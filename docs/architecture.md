# Architecture Reference

This document describes the internal architecture, layer boundaries, data contracts, threat classification model, and correlation engine of **MCP Wireshark Enterprise** (`mcp-wireshark-enterprise`).

---

## 1. Layered Architecture

The codebase is organized into seven decoupled layers under `src/mcp_wireshark_enterprise/`:

```text
  MCP Client (JSON-RPC 2.0 over STDIO)
       │
       ▼
  [1] Server & Transport (`server.py`, `__main__.py`)
       │  - FastMCP("mcp-wireshark-enterprise"), STDERR-only structured logging
       │  - Lifespan + weakref atexit shutdown cleanup
       ▼
  [2] MCP Interface (`tools/*.py`, `resources/resource_registry.py`)
       │  - 39 async MCP Tools (offloaded via `anyio.to_thread.run_sync`)
       │  - 4 JSON MCP Resources (`wireshark://*`)
       │  - 5 DFIR/SOC MCP Prompts
       ▼
  [3] Application Services (`services/`)
       │  - `AnalysisService`: central orchestrator & bounded `AnalysisRecord` store (max 100)
       │  - `EvidenceService`: redaction, deduplication, severity/confidence scoring
       │  - `CorrelationService`: multi-analyzer execution & entity/time clustering
       │  - `ReportingService`: `TechnicalReport`, `ExecutiveReport`, & safe JSON export
       │  - `TemporalAnalysisService`: window slicing, pinning, & recent alert history
       ▼
  [4] Security & Audit (`security/`)               [5] Domain Engines (`analyzers/`, `capture/`)
       │  - `AccessController`                          │  - 10 PCAP/protocol/threat analyzers
       │  - `path_validation`                           │  - `LiveCaptureManager` (dumpcap/tshark)
       │  - `filter_validation`                         │  - `ContinuousMonitorManager` & `CircularBufferManager`
       │  - `validation` & `process_security`           │  - `InterfaceManager` & `CaptureLimitEnforcer`
       │  - `AuditLogger` (STDERR JSON)                 │  - `CaptureSessionManager`
       │  - `AuditLogger` (STDERR JSON)                 │
       └──────────────────────────┬─────────────────────┘
                                  ▼
  [6] Subprocess & TShark Runtime (`utils/tshark_runner.py`, `utils/subprocess_manager.py`)
       │  - `shell=False`, isolated process groups, timeouts, bounded stdout/stderr
       ▼
  [7] Local Binaries & Storage (`tshark`, `dumpcap`, `mergecap`, `capinfos`, PCAPs, Buffer, Reports)
```

---

## 2. Module Responsibilities

### Transport & Registration
- **`__main__.py`**: Lightweight module entrypoint invoking `server.main()`.
- **`server.py`**:
  - Configures STDERR-only JSON logging via `configure_logging()`.
  - Instantiates `FastMCP` (`create_server` / `create_mcp_server`) with server instructions emphasizing strictly tool-grounded reporting.
  - Registers all 39 tools (`register_all_tools`) and all 4 resources + 5 prompts (`register_resources_and_prompts`).
  - Manages clean shutdown of active single-shot live captures and continuous monitoring processes via both FastMCP `lifespan` and weakref `atexit` hooks (`AnalysisService.shutdown()`).
- **`tools/`**:
  - `diagnostic_tools.py` (3 tools): `get_tshark_version`, `get_wireshark_environment`, `list_capture_interfaces`.
  - `packet_tools.py` (4 tools): `get_capture_file_info`, `analyze_capture`, `get_packet_details`, `filter_packets`.
  - `protocol_tools.py` (5 tools): `get_protocol_hierarchy`, `analyze_dns`, `analyze_tcp`, `analyze_tls`, `analyze_http`.
  - `network_tools.py` (2 tools): `get_conversations`, `get_endpoints`.
  - `threat_hunting_tools.py` (4 tools): `search_ip_in_capture`, `search_domain_in_capture`, `search_indicator_in_capture`, `detect_network_anomalies`.
  - `capture_tools.py` (4 tools): `start_live_capture`, `get_live_capture_status`, `stop_live_capture`, `analyze_live_capture`.
  - `reporting_tools.py` (3 tools): `generate_network_report`, `generate_executive_report`, `export_analysis_json`.
  - `detection_tools.py` (8 tools): `detect_port_scanning`, `detect_c2_beaconing`, `detect_dns_tunneling`, `detect_data_exfiltration`, `detect_lateral_movement`, `detect_dos_patterns`, `analyze_tcp_udp_behavior`, `correlate_network_threats`.
  - `monitoring_tools.py` (6 tools): `start_continuous_monitoring`, `stop_continuous_monitoring`, `get_monitoring_status`, `analyze_recent_traffic`, `get_recent_network_connections`, `get_recent_network_alerts`.
- **`resources/resource_registry.py`**:
  - Exposes `wireshark://environment`, `wireshark://capabilities` (`total_tools=39` across 8 `tool_groups` plus buffer/monitoring limits), `wireshark://sessions` (live capture sessions, `continuous_monitoring`, `circular_buffer`, and recent analyses), and `wireshark://analysis` as `application/json`, plus the 5 DFIR/SOC prompts.

### Services Layer (`services/`)
- **`AnalysisService`** (`analysis_service.py`):
  - Thread-safe (`threading.RLock`) central facade used by every MCP tool and resource.
  - Validates all inputs and enforces `AccessController` policies **before** calling analyzers or `LiveCaptureManager`.
  - Maintains an in-memory bounded FIFO/LRU-evicted store of up to `100` (`_DEFAULT_MAX_RECORDS`) `AnalysisRecord` objects keyed by `analysis_id`.
  - Routes all exceptions through `_handle_failure`, emitting structured audit events (`access_denied`, `validation_failed`) and returning sanitized `ToolResponse(success=False, ...)` payloads without host path leaks.
- **`EvidenceService`** (`evidence_service.py`):
  - Strips forbidden raw payload keys (`raw_payload`, `packet_payload`, `packet_bytes`, `raw_bytes`, `hex_dump`, `payload_hex`, `http_body`) and replaces them with `[OMITTED_PAYLOAD]`.
  - Recursively redacts credentials and tokens via `redact_dict` / `redact_sensitive_data`.
  - Deduplicates `EvidenceItem` and `ThreatFinding` instances (merging evidence, taking highest severity/confidence, and preserving timestamp bounds).
  - Computes overall `Severity` (`Severity.highest`) and `Confidence` (anchored on the highest-severity findings).
- **`CorrelationService`** (`correlation_service.py`):
  - Executes `CaptureAnalyzer` (fatal if file is corrupt/unreadable), then runs `DnsAnalyzer`, `TcpAnalyzer`, `TlsAnalyzer`, `HttpAnalyzer`, `AnomalyAnalyzer`, and all 6 `ThreatDetector` methods (recording individual analyzer errors as `limitations` rather than aborting the whole correlation).
  - Clusters findings and builds multi-signal threat chains (detailed in Section 5).
- **`ReportingService`** (`reporting_service.py`):
  - Generates `TechnicalReport` (packet stats, protocol breakdown, findings, evidence timeline, limitations, recommendations, Markdown narrative) and `ExecutiveReport` (risk rating, business/operational impact derived from observed categories, top 5 findings, prioritized actions).
  - Exports redacted JSON artifacts strictly inside `OUTPUT_ALLOWED_DIRECTORY` (`validate_output_path(..., allowed_extensions=(".json",))`) and logs `export_created` audit events.
- **`TemporalAnalysisService`** (`temporal_service.py`):
  - Orchestrates temporal window queries (`analyze_recent_traffic`, `get_recent_network_connections`, `get_recent_network_alerts`) over `CircularBufferManager` and `ContinuousMonitorManager`.
  - Pins overlapping segments with `pin_files(...)`, creates shared snapshot copies in `tempfile.TemporaryDirectory`, slices `[window_start, window_end]` via `tshark -Y "frame.time_epoch >= ... && frame.time_epoch <= ..."` (gracefully keeping valid slices if an active capture ends mid-packet), merges multiple slices with `mergecap` (or falls back cleanly when `mergecap` is absent), and dispatches to existing analyzers / `CorrelationService` without duplicating detection logic.
  - Maintains a thread-safe bounded alert history (`_alert_history`, max `1000` entries) and recent full-run cache (`_recent_runs`, max `50`, `30.0s` freshness window) so `get_recent_network_alerts` auto-analyzes fresh buffer contents when needed.

### Security Layer (`security/`)
- **`access_control.py` (`AccessController`)**: Enforces strict read-only operations on input captures (`read`, `inspect`, `analyze`, `stat`, `export_from`) and multi-gate live capture authorization (`ENABLE_LIVE_CAPTURE=true`, `explicit_authorization=True`, non-empty `ALLOWED_CAPTURE_INTERFACES` containing the requested interface).
- **`path_validation.py`**: Validates `PCAP_ALLOWED_DIRECTORIES`, `OUTPUT_ALLOWED_DIRECTORY`, and `BUFFER_DIRECTORY` (`validate_buffer_directory`); blocks null bytes, control chars, `..` traversal, escaping symlinks (and any leaf/ancestor symlinks on `BUFFER_DIRECTORY`), Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`9`, `LPT1`–`9`), disallowed extensions, and verifies 4-byte PCAP/PCAPNG magic headers (`0xa1b2c3d4`, `0xd4c3b2a1`, `0xa1b23c4d`, `0x4d3cb2a1`, `0x0a0d0d0a`).
- **`filter_validation.py`**: Separates Wireshark display filters (`-Y`, max 1024 chars) from libpcap BPF capture filters (`-f`, max 512 chars), rejecting leading `-`, shell metacharacters, unbalanced quotes/parens/brackets, and display-filter-only syntax (`==`, `~=`, `contains`, `matches`, `http.request`, etc.) in BPF filters.
- **`validation.py`**: Canonical validators for IPv4/IPv6, domains/hostnames, MAC addresses, IOCs (`ip`, `ipv4`, `ipv6`, `cidr`, `domain`, `mac`, `hash`), 1-based packet numbers, pagination (`limit`/`offset`), UUIDs, interface IDs, and TShark `-e` field names (`[a-z0-9][a-z0-9_.-]*`).
- **`process_security.py`**: Blocks dangerous TShark flags (`-X`, `-o`, `-C`, `--lua-script`, `--pref`, `--config-profile`, `--temp-dir`, `--log-file`, `--export-objects`) and ensures value flags (`-Y`, `-f`, `-e`, `-i`, `-r`, `-w`, `-z`) cannot receive flag-like operands.
- **`audit.py` (`AuditLogger`)**: Emits structured JSON events (`live_capture_start`, `live_capture_stop`, `continuous_monitoring_start`, `continuous_monitoring_stop`, `continuous_monitoring_recovery`, `access_denied`, `validation_failed`, `export_created`, `analysis_executed`, `temporal_analysis_executed`) strictly to `STDERR` via `mcp_wireshark_enterprise.audit`.

### Analyzers & Capture (`analyzers/`, `capture/`)
- **Analyzers**:
  - `capture_analyzer.py`: File metadata, protocol hierarchy, top talkers/ports, cleartext HTTP credentials, legacy TLS, TCP retransmissions/RSTs, DNS NXDOMAIN overview.
  - `packet_analyzer.py`: Bounded packet summaries, validated `-e` field extraction, display-filter querying, IP/domain/IOC searches.
  - `protocol_analyzer.py`: `io,phs` protocol hierarchy, `conv,<proto>` conversations, `endpoints,<type>` tables, shared IP/entropy/parsing helpers.
  - `dns_analyzer.py`: Query volumes, RCODE spikes (`NXDOMAIN`/`SERVFAIL`), record types, high-entropy/long subdomains.
  - `tcp_analyzer.py` & `udp_analyzer.py`: Handshake completion, SYN/RST/retransmission ratios, window anomalies, unanswered UDP probes, flow byte asymmetry.
  - `tls_analyzer.py`: Cleartext TLS handshake metadata (versions, cipher suites, SNI, ALPN, certificate SANs); flags legacy TLS (`SSL 3.0`, `TLS 1.0`, `TLS 1.1`), weak ciphers, and missing SNI.
  - `http_analyzer.py`: Methods, hosts, status codes, URIs, and cleartext credential/cookie header detection with redaction.
  - `anomaly_analyzer.py`: Population z-score (`>= 2.0`) traffic outliers, 1-second PPS rate bursts, port fan-out, protocol error ratios, and combined `analyze_tcp_udp_behavior`.
  - `threat_detection.py` (`ThreatDetector`): Six dedicated heuristic detectors (`detect_port_scanning`, `detect_c2_beaconing`, `detect_dns_tunneling`, `detect_data_exfiltration`, `detect_lateral_movement`, `detect_dos_patterns`).
- **Capture**:
  - `interface_manager.py`: Discovers interfaces via `tshark -D`, matches allowlist by index/name/description, diagnoses Windows Npcap and POSIX `dumpcap` permissions without modifying host state.
  - `capture_limits.py`: Enforces `CaptureLimits` against `Settings` hard caps (`max_duration_seconds`, `max_packets`, `max_file_size_mb`, `max_concurrent_captures`).
  - `capture_session.py`: Thread-safe `CaptureSession` state machine (`pending`, `running`, `stopped`, `completed`, `failed`, `timeout`) and `cleanup_expired(retention_days)`.
  - `live_capture.py`: Spawns `dumpcap` (preferred) or `tshark` with `-a duration:...`, `-a filesize:...`, `-c ...`, optional validated `-f`, writing `capture_<capture_id>.pcapng` inside `OUTPUT_ALLOWED_DIRECTORY`.
  - `circular_buffer.py` (`CircularBufferManager`, `WindowSelectionResult`): Discovers `.pcap`/`.pcapng` ring segments in `BUFFER_DIRECTORY`, parses ring filename timestamps (`YYYYMMDDHHMMSS`) in host-local or UTC time, manages refcounted `RLock` in-use file pinning (`acquire_files` / `release_files` / `pin_files`), enforces age/size/file limits (`enforce_limits`), and selects overlapping window segments (`select_files_for_window`) with partial-history detection.
  - `continuous_monitor.py` (`ContinuousMonitorManager`): Launches `dumpcap` (preferred) or `tshark` with native ring-buffer flags (`-b duration:<rotation_seconds> -b files:<max_files>`), performs a `0.4s` startup health check with Windows Npcap / POSIX capability diagnostics, runs a `2.0s` `Event`-interruptible `_watchdog_loop` calling `enforce_limits`, and executes bounded crash recovery up to `CONTINUOUS_MONITORING_MAX_RESTARTS`.

### Subprocess & TShark Execution (`utils/`)
- **`subprocess_manager.py`**: Invokes `subprocess.Popen(..., shell=False)` in isolated process groups (`CREATE_NEW_PROCESS_GROUP` + `CREATE_NO_WINDOW` on Windows; `start_new_session=True` on POSIX), drains stdout/stderr with bounded byte caps, and terminates the entire process tree on timeout or shutdown (`taskkill /F /T` on Windows; `os.killpg` `SIGTERM` -> `SIGKILL` on POSIX).
- **`tshark_runner.py`**: Resolves `tshark`, `dumpcap`, and `capinfos`, parses `-T json` (with incremental recovery if stdout is truncated) and `-T fields`, executes `-q -z` statistics, and computes SHA-256 + `capinfos` metadata (with `tshark` fallback).

---

## 3. Standard `ToolResponse` Contract

Every MCP tool returns a serialized `ToolResponse` (`src/mcp_wireshark_enterprise/models/analysis.py`):

| Field | Type | Description |
| --- | --- | --- |
| `success` | `bool` | `True` on completion; `False` when blocked by policy, validation, or TShark errors. |
| `analysis_id` | `str` (UUID) | Unique identifier for this tool run (usable in reporting tools if stored). |
| `correlation_id` | `str` (UUID) | Request-scoped ID linking tool execution and STDERR audit log entries. |
| `capture_id` | `str \| None` | Live capture session UUID when applicable. |
| `timestamp` | `str` | UTC ISO-8601 timestamp. |
| `source_file` | `str \| None` | Target capture file path (or sanitized basename on error). |
| `summary` | `dict[str, Any]` | Concise, redacted metrics and key counts. |
| `findings` | `list[ThreatFinding]` | Deduplicated, sorted findings (highest severity/confidence first). |
| `evidence` | `list[EvidenceItem]` | Bounded, redacted, deduplicated supporting packet/flow evidence. |
| `severity` | `Severity` | Overall severity (`critical`, `high`, `medium`, `low`, `informational`). |
| `confidence` | `Confidence` | Overall confidence (`low`, `medium`, `high`). |
| `limitations` | `list[str]` | Explicit blind spots, truncation notes, and benign explanations. |
| `recommendations` | `list[str]` | Actionable verification and containment steps. |
| `truncated` | `bool` | `True` if packet reads or stdout hit configured caps. |
| `error` | `dict \| str \| None` | Structured sanitized error (`error_type`, `code`, `message`, optional `details`) when `success=False`. |
| `data` | `dict[str, Any]` | Detailed structured payload (protocol tables, packets, clusters, report objects, export metadata). |

---

## 4. Threat Classification Model

Each `ThreatFinding` (`src/mcp_wireshark_enterprise/models/findings.py`) enforces explainability:

- **`Severity`** (ranked 0–4): `informational` (0) < `low` (1) < `medium` (2) < `high` (3) < `critical` (4).
- **`Confidence`**: `low`, `medium`, `high` — reflects signal quality and evidence completeness, **not** certainty of malicious intent.
- **Required Narrative & Grounding Fields**:
  - `what_observed`: Factual description of observed packet/flow telemetry.
  - `why_suspicious`: Security rationale for why the heuristic fired.
  - `rule_triggered`: Exact heuristic condition/threshold expression evaluated.
  - `evidence`: List of `EvidenceItem` records (`source`, optional 1-based `packet_frame`, `timestamp`, `summary`, redacted `fields`).
  - `limitations`: Explicit caveats, false-positive scenarios, and analytical blind spots.
  - `recommendations`: Concrete next investigative or defensive actions.
  - `mitre_technique`: Optional MITRE ATT&CK ID when clearly mapped (e.g., `T1568.002`, `T1071.004`, `T1041`, `T1021`, `T1498`), never fabricated.

---

## 5. Multi-Signal Correlation Logic (`CorrelationService`)

`correlate_network_threats` consolidates and correlates findings across all analyzers (`src/mcp_wireshark_enterprise/services/correlation_service.py`):

1. **Collection & Sanitization**: Sanitizes and deduplicates raw findings by `(category, rule_triggered, sorted(source_ips), sorted(destination_ips))`.
2. **Graph Clustering (Union-Find)**: Compares every pair of findings and links them when their timestamp windows overlap within `_TIME_PROXIMITY_SECONDS = 60.0` (or timestamps are absent) **and** they share:
   - **Shared IPs** (`shared_ips`), or
   - **Shared Ports** (`shared_ports`, when IPs overlap or at least one finding has no IP scope), or
   - **Shared Protocols** (`shared_protocol`, for capture-wide findings lacking IPs across distinct categories).
3. **Cluster Selection**: Any connected component containing **>= 2 findings across >= 2 distinct categories** forms a correlated cluster.
4. **Confidence & Severity Calibration**:
   - Member findings sharing common IPs have their `confidence` stepped up one tier (`low -> medium -> high`) with an explicit calibration note appended to `limitations`.
   - Each cluster synthesizes a `correlated_threat_chain` finding (`_describe_chain_pattern` recognizes patterns such as Reconnaissance + Lateral Movement, Covert Channel/DNS/Beaconing + Exfiltration, Aggressive Probing + High-Rate Burst, Cleartext Credentials + Secondary Anomaly, or general Multi-Signal Indicators).
   - If `>= 3` distinct categories align on shared IPs, the chain's `severity` is conservatively stepped up one tier (`informational -> low -> medium -> high`, keeping `critical` unchanged).
5. **Strict Grounding Caveat**: Every correlated response explicitly states that co-occurring heuristics raise analytical confidence **without constituting proof of compromise** until corroborated with host, endpoint, and identity telemetry.

---

## 6. Continuous Monitoring, Circular Buffer & Temporal Window Lifecycle

1. **Ring-Buffer Capture (`ContinuousMonitorManager`)**:
   - Validates `BUFFER_ENABLED=true`, `ENABLE_LIVE_CAPTURE=true`, `authorized=True`, and `ALLOWED_CAPTURE_INTERFACES` membership before enumerating or opening an adapter.
   - Spawns `dumpcap` (or `tshark` fallback) writing `<BUFFER_DIRECTORY>/continuous.pcapng` with `-b duration:<rotation_seconds>` and `-b files:<max_files>` (plus optional validated `-f <capture_filter>` and `-q`). Dumpcap automatically emits rotating files named `continuous_<index>_<YYYYMMDDHHMMSS>.pcapng`.
   - `MonitoringState` tracks lifecycle transitions: `idle` -> `running` -> (`recovering` -> `running` | `failed`) -> `stopping` -> `stopped`.
2. **Watchdog Retention & In-Use Protection (`CircularBufferManager`)**:
   - Every `2.0` seconds, `_watchdog_loop` identifies the newest active segment (`get_active_file()`) and invokes `enforce_limits(retention_minutes=..., max_size_mb=..., max_files=..., active_file=...)`.
   - Phase 1 removes expired segments older than `retention_minutes`; Phase 2 removes oldest segments until both `total_files <= max_files` and `total_bytes <= max_size_mb * 1024 * 1024`.
   - Both the active capture file and any segment pinned (`in_use`) via `pin_files()` are strictly skipped during deletion.
3. **Temporal Window Slicing & Merging (`TemporalAnalysisService`)**:
   - `select_files_for_window(minutes)` selects non-empty `.pcap`/`.pcapng` files with valid 4-byte magic headers whose `[start_timestamp, end_timestamp]` overlaps `[now - minutes, now]`.
   - Coverage is computed as `actual_available_minutes`; if `actual_available_minutes < minutes * 0.90`, `has_sufficient_history` is `False` and `partial_history_reason` is populated in both `summary` and `limitations`.
   - Selected files are pinned via `pin_files(selection.selected_paths)`, snapshot-copied (`_copy_file_shared`) into a `tempfile.TemporaryDirectory`, and filtered via `tshark -r <snap> -Y "frame.time_epoch >= <start> && frame.time_epoch <= <end>" -w <slice.pcapng>`.
   - If the active segment was mid-write and `tshark` warns on a truncated trailing packet while still writing a valid non-empty slice, complete packets inside the window are preserved and noted in `limitations`.
   - Multiple non-empty slices are combined with `mergecap` (located next to `tshark` or on `PATH`), falling back cleanly to the primary slice if `mergecap` is unavailable or fails.
4. **Analyzer Reuse & Alert History**:
   - `analyze_recent_traffic(minutes, focus=...)` dispatches the sliced window capture to `CorrelationService` (`focus="all"`) or the targeted analyzer/detector (`overview`, `dns`, `tcp`, `udp`, `tls`, `http`, `anomalies`, `port_scanning`, `c2_beaconing`, `dns_tunneling`, `data_exfiltration`, `lateral_movement`, `dos_patterns`), then stores findings in `_alert_history`.
   - `get_recent_network_connections(...)` calls `ProtocolAnalyzer.get_conversations(...)` and filters by `ip_address`, `port`, and `protocol` (`all`/`tcp`/`udp`).
   - `get_recent_network_alerts(minutes=15, min_severity=None)` checks `_recent_runs` (`30.0s` freshness); if buffer files exist and no fresh `focus="all"` run covers `minutes`, it triggers `analyze_recent_traffic(minutes, focus="all")` first, then returns severity-filtered, deduplicated findings.
