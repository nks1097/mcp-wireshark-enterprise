# Configuration Reference

**MCP Wireshark Enterprise** loads configuration through `Settings` (`src/mcp_wireshark_enterprise/config.py`) using Pydantic v2 `BaseSettings`. Values are read from process environment variables and, if present in the working directory, a local `.env` file (`case_sensitive=False`, `extra="ignore"`).

Copy `.env.example` to `.env` before customizing:

```bash
cp .env.example .env
```

> **Security Warning:** Never commit `.env`, `.env.local`, or private keys to version control. The repository's `.github/workflows/security.yml` hygiene job explicitly checks that `.env` is not tracked and `.env.example` keeps live capture disabled.

---

## 1. Binary & Subprocess Execution Settings

| Env Variable | Field (`Settings`) | Type & Bounds | Default | Description |
| --- | --- | --- | --- | --- |
| `TSHARK_PATH` | `tshark_path` | `str \| None` | `None` | Optional explicit path to the `tshark` executable. Whitespace-only values normalize to `None`, triggering auto-detection via `PATH` and standard OS directories. |
| `TSHARK_TIMEOUT_SECONDS` | `tshark_timeout_seconds` | `int` (`1..600`) | `30` | Timeout in seconds for offline `tshark` and `capinfos` subprocess invocations. Timed-out process trees are forcibly terminated and raise `TSharkTimeoutError`. |
| `MAX_STDOUT_BYTES` | `max_stdout_bytes` | `int` (`1024..104857600`) | `10485760` (10 MiB) | Maximum stdout bytes buffered from a single `tshark` command. Exceeding this cap marks the response `truncated=True` and triggers resilient JSON/TSV recovery. |
| `MAX_PACKET_RESULTS` | `max_packet_results` | `int` (`1..5000`) | `200` | Default maximum packets returned by packet inspection and IOC search tools when `limit` is omitted. |

---

## 2. Filesystem & Path Guardrails

| Env Variable | Field (`Settings`) | Type & Bounds | Default | Description |
| --- | --- | --- | --- | --- |
| `PCAP_ALLOWED_DIRECTORIES` | `pcap_allowed_directories` | `list[str]` | `["./captures"]` | Allowed directories for reading PCAP/PCAPNG inputs. Accepts comma-separated paths or a JSON array. Relative paths resolve against `cwd` (`~` expanded). |
| `OUTPUT_ALLOWED_DIRECTORY` | `output_allowed_directory` | `str` | `"./reports"` | Single directory where `export_analysis_json` writes reports and `LiveCaptureManager` writes `capture_<id>.pcapng` files. Must not be a symlink. |
| `MAX_PCAP_FILE_SIZE_MB` | `max_pcap_file_size_mb` | `int` (`1..10240`) | `500` | Maximum allowed size in MiB (`* 1024 * 1024` bytes) for offline PCAP/PCAPNG input validation. |
| `RETENTION_DAYS` | `retention_days` | `int` (`1..365`) | `7` | Retention period in days used when purging completed/failed `CaptureSession` records via `CaptureSessionManager.cleanup_expired`. |

### List Variable Formatting

Both `PCAP_ALLOWED_DIRECTORIES` and `ALLOWED_CAPTURE_INTERFACES` are parsed by `_parse_str_list`, supporting:

- **Comma-separated string** (recommended in `.env`):
  ```env
  PCAP_ALLOWED_DIRECTORIES=./captures,/var/forensics/pcaps
  ```
- **JSON array string** (useful for paths containing spaces or commas):
  ```env
  PCAP_ALLOWED_DIRECTORIES=["C:\\Forensics\\Captures", "D:\\SOC\\Shared PCAPs"]
  ```

### Path Validation Guarantees

`validate_pcap_input_path` (`src/mcp_wireshark_enterprise/security/path_validation.py`) enforces:
1. No null bytes, control characters, empty strings, or `..` traversal segments.
2. No symlinks escaping `PCAP_ALLOWED_DIRECTORIES` (or `OUTPUT_ALLOWED_DIRECTORY` when `allow_output_dir=True` for `analyze_live_capture`).
3. Target must exist, be a regular file, be non-empty (`> 0` bytes), and stay within `MAX_PCAP_FILE_SIZE_MB`.
4. First 4 bytes must match a valid PCAP (`a1b2c3d4`, `d4c3b2a1`, `a1b23c4d`, `4d3cb2a1`) or PCAPNG (`0a0d0d0a`) magic header.

---

## 3. Live Capture Controls (Disabled by Default)

| Env Variable | Field (`Settings`) | Type & Bounds | Default | Description |
| --- | --- | --- | --- | --- |
| `ENABLE_LIVE_CAPTURE` | `enable_live_capture` | `bool` | `false` | Master switch for `start_live_capture` and `start_continuous_monitoring`. Must be `true` in configuration **and** paired with `authorized=True` at tool invocation. |
| `ALLOWED_CAPTURE_INTERFACES` | `allowed_capture_interfaces` | `list[str]` | `[]` | Explicit allowlist of permitted interface names, descriptions, or numeric indices (from `list_capture_interfaces`). Empty means **all** live captures and continuous monitoring sessions are denied. |
| `MAX_CAPTURE_DURATION_SECONDS` | `max_capture_duration_seconds` | `int` (`1..3600`) | `60` | Hard upper limit for live capture duration (`-a duration:<n>`). Requested values exceeding this raise `CaptureLimitError`. |
| `MAX_CAPTURE_FILE_SIZE_MB` | `max_capture_file_size_mb` | `int` (`1..1024`) | `50` | Hard upper limit for live capture file size (`-a filesize:<kb>`). |
| `MAX_CAPTURE_PACKETS` | `max_capture_packets` | `int` (`1..1000000`) | `10000` | Hard upper limit for captured packet count (`-c <n>`). |
| `MAX_CONCURRENT_CAPTURES` | `max_concurrent_captures` | `int` (`1..10`) | `1` | Maximum simultaneous `PENDING` or `RUNNING` single-shot capture sessions. |

---

## 4. Continuous Monitoring & Circular PCAP Buffer Settings

| Env Variable | Field (`Settings`) | Type & Bounds | Default | Description |
| --- | --- | --- | --- | --- |
| `BUFFER_ENABLED` | `buffer_enabled` | `bool` | `true` | Enables circular PCAP ring-buffer management for continuous monitoring. If `false`, `start_continuous_monitoring` raises `CaptureDisabledError`. |
| `BUFFER_DIRECTORY` | `buffer_directory` | `str` | `"./buffer"` | Directory where rotating `continuous_*.pcapng` ring-buffer segments are written. Must be non-empty and passes `validate_buffer_directory` (rejects `..` traversal, non-directory targets, and symlinks). |
| `BUFFER_RETENTION_MINUTES` | `buffer_retention_minutes` | `int` (`1..10080`) | `60` | Maximum age in minutes (up to 7 days) before closed, unpinned ring-buffer segments are removed by `CircularBufferManager.enforce_limits`. |
| `BUFFER_ROTATION_SECONDS` | `buffer_rotation_seconds` | `int` (`5..3600`) | `60` | Segment rotation interval passed to `dumpcap`/`tshark` as `-b duration:<n>`. (`start_continuous_monitoring` accepts per-session overrides in `1..3600`). |
| `BUFFER_MAX_SIZE_MB` | `buffer_max_size_mb` | `int` (`10..102400`) | `2048` | Maximum total disk budget in MiB (`* 1024 * 1024` bytes) for buffered segments; oldest unpinned files are pruned first when exceeded. (`start_continuous_monitoring` accepts per-session overrides in `1..102400`). |
| `BUFFER_MAX_FILES` | `buffer_max_files` | `int` (`2..10000`) | `120` | Maximum number of ring files passed as `-b files:<n>` and enforced by watchdog cleanup. |
| `CONTINUOUS_MONITORING_MAX_RESTARTS` | `continuous_monitoring_max_restarts` | `int` (`0..20`) | `3` | Maximum automatic crash-recovery restart attempts by `ContinuousMonitorManager._watchdog_loop` before transitioning to `failed`. |
| `AUTO_START_CONTINUOUS_MONITORING` | `auto_start_continuous_monitoring` | `bool` | `false` | When `true` alongside `ENABLE_LIVE_CAPTURE=true`, `BUFFER_ENABLED=true`, and non-empty `ALLOWED_CAPTURE_INTERFACES` (supports `*` / `all`), automatically starts continuous ring-buffer monitoring when the MCP server initializes. |
| `CONTINUOUS_MONITORING_INTERFACES` | `continuous_monitoring_interfaces` | `list[str]` | `[]` | Comma-separated list, JSON array, or `*` / `all` selecting interfaces for automatic startup monitoring (defaults to all allowlisted interfaces when empty). |

> **Important:** Setting `BUFFER_ENABLED=true` does **not** start packet capture automatically while `ENABLE_LIVE_CAPTURE=false` and `AUTO_START_CONTINUOUS_MONITORING=false`. Continuous monitoring runs only when `ENABLE_LIVE_CAPTURE=true`, `ALLOWED_CAPTURE_INTERFACES` permits the target(s) (explicit names or `*`/`all`), and either `start_continuous_monitoring(..., authorized=True)` is called or `AUTO_START_CONTINUOUS_MONITORING=true` is explicitly configured.

---

## 5. Logging Configuration

| Env Variable | Field (`Settings`) | Type & Bounds | Default | Description |
| --- | --- | --- | --- | --- |
| `LOG_LEVEL` | `log_level` | `DEBUG \| INFO \| WARNING \| ERROR \| CRITICAL` | `INFO` | Controls verbosity of structured JSON logs and audit records emitted strictly to `STDERR` (case-insensitive input normalized to uppercase). |

---

## 6. Threat Hunting & Anomaly Detection Thresholds

| Env Variable | Field (`Settings`) | Type & Bounds | Default | Where Applied |
| --- | --- | --- | --- | --- |
| `PORT_SCAN_PORT_THRESHOLD` | `port_scan_port_threshold` | `int` (`>= 2`) | `20` | `ThreatDetector.detect_port_scanning` and `AnomalyAnalyzer` port fan-out detection (distinct destination ports from one source). |
| `DNS_ENTROPY_THRESHOLD` | `dns_entropy_threshold` | `float` (`0.0..8.0`) | `3.5` | `DnsAnalyzer.analyze_dns` and `ThreatDetector.detect_dns_tunneling` (minimum Shannon entropy of leftmost subdomain labels). |
| `BEACON_JITTER_THRESHOLD` | `beacon_jitter_threshold` | `float` (`0.0..1.0`) | `0.20` | `ThreatDetector.detect_c2_beaconing` (maximum coefficient of variation `std / mean` across inter-arrival intervals). |
| `EXFIL_BYTES_THRESHOLD` | `exfil_bytes_threshold` | `int` (`>= 1024`) | `1048576` (1 MiB) | `ThreatDetector.detect_data_exfiltration` (outbound internal-to-external bytes from a single internal source). |
| `DOS_PPS_THRESHOLD` | `dos_pps_threshold` | `int` (`>= 1`) | `100` | `ThreatDetector.detect_dos_patterns` and `AnomalyAnalyzer` burst detection (packets per second in 1s bucket or effective burst). |
| `LATERAL_MOVEMENT_HOST_THRESHOLD` | `lateral_movement_host_threshold` | `int` (`>= 2`) | `5` | `ThreatDetector.detect_lateral_movement` (distinct internal destination hosts contacted on admin ports `22, 135, 139, 445, 3389, 5985, 5986`). |

### Tuning Recommendations

- **High-Throughput Server Segments**: Increase `EXFIL_BYTES_THRESHOLD` (e.g., `52428800` for 50 MiB) and `DOS_PPS_THRESHOLD` (e.g., `1000`) to reduce noise from legitimate backups or application servers.
- **Strict DNS Monitoring**: Lower `DNS_ENTROPY_THRESHOLD` slightly (e.g., `3.2`) when hunting encoded subdomain tunneling in quiet subnets, keeping in mind CDN/DKIM/PTR labels can naturally exhibit high entropy.
- **Large Offline Forensics PCAPs**: Increase `TSHARK_TIMEOUT_SECONDS` (e.g., `120`) and `MAX_PCAP_FILE_SIZE_MB` (e.g., `2048`) when analyzing multi-hundred-megabyte captures.
- **Continuous Ring-Buffer Sizing**: Keep `BUFFER_MAX_FILES * BUFFER_ROTATION_SECONDS >= BUFFER_RETENTION_MINUTES * 60` so Dumpcap's `-b files` ring does not overwrite segments before your desired retention window (for example, `60` files × `60` seconds = `60` minutes; default `120` files × `60` seconds provides 2 hours of slot headroom for the 60-minute retention window). On busy links, increase `BUFFER_MAX_SIZE_MB` or narrow capture scope with a BPF `capture_filter`.

---

## 7. Programmatic Settings Caching

`get_settings()` in [src/mcp_wireshark_enterprise/config.py](../src/mcp_wireshark_enterprise/config.py) is decorated with `@lru_cache(maxsize=1)`. When writing tests or programmatically modifying environment variables at runtime, call `reset_settings_cache()` or pass an explicit `Settings(...)` instance to `create_server(settings=...)` or `AnalysisService(settings=...)`.
