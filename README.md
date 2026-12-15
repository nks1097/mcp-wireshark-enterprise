# MCP Wireshark Enterprise (`mcp-wireshark-enterprise`)

An enterprise-grade **Model Context Protocol (MCP)** STDIO server wrapping local **Wireshark / TShark / Dumpcap / Capinfos** binaries for **read-only PCAP/PCAPNG forensic analysis**, **threat hunting**, **multi-signal correlation**, **SOC/executive reporting**, **policy-gated live packet capture**, and **continuous ring-buffer monitoring with temporal window analysis**.

Designed for **SOC analysts**, **MSSPs**, **DFIR teams**, and **Threat Hunters**, `mcp-wireshark-enterprise` runs **100% locally** over your own packet captures and Wireshark installation—requiring **no Wireshark cloud accounts, no external API keys, and no outbound telemetry**.

---

## Key Capabilities & Problem Solved

Traditional network forensics with AI assistants often suffers from ungrounded hallucinations, unsafe shell interpolation, unrestricted filesystem access, or leaked credentials in HTTP/session headers. `mcp-wireshark-enterprise` solves this with:

- **Local TShark Execution Engine**: Uses locally installed `tshark`, `dumpcap`, and `capinfos` subprocesses (`shell=False`, strict flag allowlisting/blocking, timeouts, and process-tree cleanup).
- **Evidence-Backed Responses (`ToolResponse`)**: Every analysis returns structured JSON with `analysis_id`, `correlation_id`, `summary`, `findings`, `evidence`, `severity`, `confidence`, explicit `limitations`, and `recommendations`.
- **Read-Only PCAP Forensics**: Input `.pcap` and `.pcapng` files are validated against `PCAP_ALLOWED_DIRECTORIES`, magic-header checked, size-bounded, and never modified.
- **Defense-in-Depth Redaction**: Automatically strips raw packet payload keys and redacts `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `Bearer`/`Basic` tokens, and `password`/`secret`/`token`/`api_key` values from tool outputs, JSON exports, and STDERR audit logs.
- **Policy-Gated Live Capture & Continuous Monitoring**: Live capture and continuous background monitoring are **disabled by default** (`ENABLE_LIVE_CAPTURE=false`) and require configuration enablement, an explicit `ALLOWED_CAPTURE_INTERFACES` allowlist, and `authorized=True` at call time. Bounded captures enforce duration, packet, file-size, and concurrency caps; continuous monitoring uses native Dumpcap/TShark `-b duration` / `-b files` ring rotation, age/size/file-count enforcement, in-use file pinning during temporal slicing, and bounded crash recovery.
- **Temporal Window Analysis**: Query recent rolling traffic (`analyze_recent_traffic`, `get_recent_network_connections`, `get_recent_network_alerts`) over `1`–`10080` minute windows using shared snapshot copies, TShark epoch slicing, optional `mergecap` merging, and explicit partial-history reporting when less than the requested window is buffered.
- **Zero External Dependencies on Cloud APIs**: Performs purely local packet dissection, statistical baselining, and heuristic correlation.

---

## Architecture Overview

```text
+-------------------------------------------------------------------------+
| MCP Client (Antigravity, Claude Desktop, Python mcp.client.stdio, etc.) |
+------------------------------------+------------------------------------+
                                     | JSON-RPC 2.0 over STDIO
                                     | (STDOUT = JSON-RPC only; STDERR = JSON logs/audit)
                                     v
+-------------------------------------------------------------------------+
| FastMCP STDIO Server (`server.py`, `tools/`, `resources/`)              |
|  - 39 MCP Tools (offloaded via `anyio.to_thread.run_sync`)              |
|  - 4 MCP Resources (`wireshark://*`)                                    |
|  - 5 MCP Prompts (DFIR / SOC guided workflows)                          |
+------------------------------------+------------------------------------+
                                     v
+-------------------------------------------------------------------------+
| Services Layer (`services/analysis_service.py`)                         |
|  - Orchestrates validation, execution, bounded AnalysisRecord store     |
|  - `EvidenceService` (redaction, deduplication, severity/confidence)    |
|  - `CorrelationService` (multi-signal clustering & chain synthesis)     |
|  - `ReportingService` (TechnicalReport, ExecutiveReport, JSON export)   |
|  - `TemporalAnalysisService` (window slicing, pinning, alert history)   |
+------------------+---------------------------------+--------------------+
                   |                                 |
                   v                                 v
+-----------------------------------+  +----------------------------------+
| Security & Guardrails (`security/`)|  | Analyzers & Capture             |
|  - `AccessController`             |  |  - `CaptureAnalyzer`,            |
|  - `path_validation` (magic/dirs) |  |    `PacketAnalyzer`,             |
|  - `filter_validation` (-Y vs -f) |  |    `ProtocolAnalyzer`,           |
|  - `validation` (IP/domain/fields)|  |    `Dns/Tcp/Udp/Tls/HttpAnalyzer`|
|  - `process_security` (flag guard)|  |    `AnomalyAnalyzer`,            |
|  - `AuditLogger` (STDERR JSON)    |  |    `ThreatDetector`              |
+------------------+----------------+  |  - `LiveCaptureManager` (gated)  |
                   |                   |  - `ContinuousMonitorManager` &    |
                   |                   |    `CircularBufferManager`         |
                   +-----------------+-------------------+
                                     v
+-------------------------------------------------------------------------+
| `TSharkRunner` & `subprocess_manager` (`utils/`)                        |
|  - `shell=False`, isolated process groups, timeout & stdout bounds      |
+------------------------------------+------------------------------------+
                                     v
+-------------------------------------------------------------------------+
| Local Binaries & Data: `tshark` / `dumpcap` / `mergecap` / `capinfos`   |
|  - Allowed PCAPs | Circular Buffer (`BUFFER_DIRECTORY`) | Reports       |
+-------------------------------------------------------------------------+
```

For full module responsibilities, `ToolResponse` schemas, classification rules, and correlation mechanics, see [docs/architecture.md](docs/architecture.md).

---

## Requirements

- **Python**: `>= 3.11` (tested on Python 3.11 and 3.12 in CI; compatible with 3.13+)
- **Wireshark CLI suite**: `tshark` (required), `dumpcap` (recommended for least-privilege live capture), and `capinfos` (optional; falls back to `tshark` metadata if unavailable)
- **OS Packet Capture Driver / Permissions (only needed for live capture)**:
  - **Windows 10/11**: Npcap (installed with Wireshark or standalone)
  - **Linux**: `dumpcap` with `cap_net_raw,cap_net_admin=eip` and `wireshark` group membership
  - **macOS**: Homebrew Wireshark + `ChmodBPF` (`access_bpf` group) — *experimental/compatible, not locally validated in CI*

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/nks1097/mcp-wireshark-enterprise.git
cd mcp-wireshark-enterprise
```

### 2. Install with `uv` (recommended) or `pip`

Using **`uv`**:

```bash
uv venv
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

# Standard editable install:
uv pip install -e .

# Or include development, test, lint, typecheck, and security tools:
uv pip install -e ".[dev]"
```

Using **`pip`**:

```bash
python -m venv .venv
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

pip install --upgrade pip
pip install -e .
# Or with dev extras:
pip install -e ".[dev]"
```

The `[dev]` extra installs `pytest`, `pytest-cov`, `ruff`, `mypy`, `bandit`, and `pip-audit` as defined in [pyproject.toml](pyproject.toml).

---

## Wireshark & TShark Setup by Operating System

`TSharkRunner` resolves `tshark` in the following order:
1. Explicit `TSHARK_PATH` from `.env` / environment variables
2. `shutil.which("tshark")` (`PATH`)
3. Standard OS installation paths (`C:\Program Files\Wireshark\tshark.exe`, `C:\Program Files (x86)\Wireshark\tshark.exe`, `/usr/bin/tshark`, `/usr/local/bin/tshark`, `/opt/homebrew/bin/tshark`, `/Applications/Wireshark.app/Contents/MacOS/tshark`)

### Windows 10 / 11

1. Download and install **Wireshark** from [wireshark.org](https://www.wireshark.org/download.html), ensuring **TShark** is selected in the installer components.
2. If `tshark.exe` is not on your `PATH`, set it explicitly in `.env`:
   ```env
   TSHARK_PATH=C:\Program Files\Wireshark\tshark.exe
   ```
3. **Offline PCAP/PCAPNG analysis vs. Live Capture**:
   - **Offline analysis** (`analyze_capture`, `filter_packets`, `correlate_network_threats`, etc.) **does not require Administrator privileges** and works even without Npcap.
   - **Live capture** requires **Npcap**. To allow non-Administrator live captures, install Npcap **without** enabling *"Restrict Npcap driver's access to Administrators only"*. Verify readiness anytime using `get_wireshark_environment`.

### Linux (Debian / Ubuntu / RHEL / Fedora / Arch)

1. Install `tshark` (and `wireshark-common` / `dumpcap`):
   - **Debian / Ubuntu**:
     ```bash
     sudo apt-get update
     sudo apt-get install -y tshark wireshark-common
     ```
   - **RHEL / Rocky / Fedora**:
     ```bash
     sudo dnf install -y wireshark-cli
     ```
   - **Arch Linux**:
     ```bash
     sudo pacman -S wireshark-cli
     ```
2. **Non-root live capture permissions** (only if enabling live capture):
   - On Debian/Ubuntu, configure `dumpcap` for non-root users:
     ```bash
     sudo dpkg-reconfigure wireshark-common   # Choose "Yes"
     sudo usermod -aG wireshark "$USER"
     # Log out and log back in (or start a new login session)
     ```
   - Or manually verify/set file capabilities on `dumpcap`:
     ```bash
     getcap "$(which dumpcap)"
     sudo setcap cap_net_raw,cap_net_admin=eip "$(which dumpcap)"
     ```
> **Security Note:** `mcp-wireshark-enterprise` **never modifies system permissions, groups, or `setcap` capabilities automatically**. Never run the MCP server itself as `root` or Administrator.

### macOS *(Experimental / Compatible — Not Locally Validated in CI)*

1. Install Wireshark CLI / app via Homebrew:
   ```bash
   brew install --cask wireshark
   # Or CLI-only formula (includes tshark/dumpcap):
   brew install wireshark
   ```
2. For non-root live capture, install Wireshark's `ChmodBPF` package (bundled with the Wireshark `.dmg` or `brew install --cask wireshark-chmodbpf`) so the user belongs to the `access_bpf` group.
3. **Limitation**: CI runs on `ubuntu-latest` and development validation was performed on Windows 11 and Ubuntu Linux; macOS paths (`/opt/homebrew/bin/tshark`, `/Applications/Wireshark.app/Contents/MacOS/tshark`) and `ChmodBPF` guidance are implemented for compatibility but have not been executed in automated macOS CI.

---

## Configuration

Copy `.env.example` to `.env` and adjust for your workspace:

```bash
cp .env.example .env
```

| Variable | Default | Description |
| --- | --- | --- |
| `TSHARK_PATH` | *(empty / auto)* | Explicit path to `tshark` executable (`C:\Program Files\Wireshark\tshark.exe`, `/usr/bin/tshark`, etc.). |
| `TSHARK_TIMEOUT_SECONDS` | `30` | Subprocess timeout in seconds (`1`–`600`) for offline `tshark` commands. |
| `MAX_STDOUT_BYTES` | `10485760` | Maximum stdout bytes buffered per `tshark` call (`1024`–`104857600`, default 10 MiB). |
| `MAX_PACKET_RESULTS` | `200` | Default maximum packets returned by packet inspection/search tools (`1`–`5000`). |
| `PCAP_ALLOWED_DIRECTORIES` | `./captures` | Comma-separated list or JSON array of directories permitted for reading PCAP/PCAPNG files. |
| `OUTPUT_ALLOWED_DIRECTORY` | `./reports` | Single directory permitted for writing JSON exports and live capture artifacts. |
| `MAX_PCAP_FILE_SIZE_MB` | `500` | Maximum allowed PCAP/PCAPNG file size in MB for offline inspection (`1`–`10240`). |
| `RETENTION_DAYS` | `7` | Retention window in days (`1`–`365`) for capture session cleanup. |
| `ENABLE_LIVE_CAPTURE` | `false` | Must be explicitly `true` to allow live capture tools. |
| `ALLOWED_CAPTURE_INTERFACES` | *(empty)* | Comma-separated list or JSON array of permitted interface IDs/names/descriptions, or `*` / `all` to explicitly authorize all host interfaces. |
| `MAX_CAPTURE_DURATION_SECONDS` | `60` | Hard upper limit on live capture duration (`1`–`3600`). |
| `MAX_CAPTURE_FILE_SIZE_MB` | `50` | Hard upper limit on live capture file size in MB (`1`–`1024`). |
| `MAX_CAPTURE_PACKETS` | `10000` | Hard upper limit on live capture packet count (`1`–`1000000`). |
| `MAX_CONCURRENT_CAPTURES` | `1` | Maximum concurrent active live capture sessions (`1`–`10`). |
| `BUFFER_ENABLED` | `true` | Enable circular PCAP ring-buffer management for continuous monitoring. |
| `BUFFER_DIRECTORY` | `./buffer` | Directory where rotating circular-buffer `.pcapng` segments are stored. |
| `BUFFER_RETENTION_MINUTES` | `60` | Retention window in minutes (`1`–`10080`) for circular-buffer segments. |
| `BUFFER_ROTATION_SECONDS` | `60` | Rotation interval in seconds (`5`–`3600` in config) for each ring segment. |
| `BUFFER_MAX_SIZE_MB` | `2048` | Maximum total disk size in MB (`10`–`102400`) allocated to the circular buffer. |
| `BUFFER_MAX_FILES` | `120` | Maximum number of ring-buffer files retained on disk (`2`–`10000`). |
| `CONTINUOUS_MONITORING_MAX_RESTARTS` | `3` | Maximum automatic restart attempts (`0`–`20`) on unexpected capture crash. |
| `AUTO_START_CONTINUOUS_MONITORING` | `false` | Automatically start continuous ring-buffer capture when the MCP server starts (requires `ENABLE_LIVE_CAPTURE=true`, `BUFFER_ENABLED=true`, and `ALLOWED_CAPTURE_INTERFACES`). |
| `CONTINUOUS_MONITORING_INTERFACES` | *(empty)* | Interfaces monitored automatically on startup (comma-separated, `*` / `all`, or empty for all allowlisted interfaces). |
| `LOG_LEVEL` | `INFO` | Logging level (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`), written strictly to `STDERR`. |
| `PORT_SCAN_PORT_THRESHOLD` | `20` | Distinct destination ports from a single source to trigger port scan detection (`>= 2`). |
| `DNS_ENTROPY_THRESHOLD` | `3.5` | Minimum Shannon entropy for DNS subdomains to flag potential DNS tunneling (`0.0`–`8.0`). |
| `BEACON_JITTER_THRESHOLD` | `0.20` | Maximum coefficient of variation (`std/mean`) for periodic C2 beacon detection (`0.0`–`1.0`). |
| `EXFIL_BYTES_THRESHOLD` | `1048576` | Outbound byte threshold from an internal host to flag potential exfiltration (`>= 1024`). |
| `DOS_PPS_THRESHOLD` | `100` | Packets-per-second threshold for DoS/flood burst detection (`>= 1`). |
| `LATERAL_MOVEMENT_HOST_THRESHOLD` | `5` | Distinct internal destination hosts on admin ports (`22, 135, 139, 445, 3389, 5985, 5986`) (`>= 2`). |

See [docs/configuration.md](docs/configuration.md) for validation rules and environment tuning details.

---

## Running the Server (STDIO)

The server communicates exclusively over **STDIO** (`STDOUT` is reserved strictly for MCP JSON-RPC frames; all logs and audit events go to `STDERR`):

```bash
# Via installed console script:
mcp-wireshark-enterprise

# Or via Python module:
python -m mcp_wireshark_enterprise
```

> **Tip:** Running `mcp-wireshark-enterprise` directly in a terminal will wait on `STDIN` for MCP JSON-RPC messages. Normally, configure your MCP client to spawn it automatically.

---

## Connecting to an MCP Client (STDIO)

### Antigravity (`mcp_config.json`) — Windows Example (Read-Only Default)

```json
{
  "mcpServers": {
    "wireshark-enterprise": {
      "command": "C:\\path\\to\\mcp-wireshark-enterprise\\.venv\\Scripts\\python.exe",
      "args": ["-m", "mcp_wireshark_enterprise"],
      "env": {
        "TSHARK_PATH": "C:\\Program Files\\Wireshark\\tshark.exe",
        "PCAP_ALLOWED_DIRECTORIES": "C:\\forensics\\captures",
        "OUTPUT_ALLOWED_DIRECTORY": "C:\\forensics\\reports",
        "ENABLE_LIVE_CAPTURE": "false",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

### Antigravity (`mcp_config.json`) — Windows 10/11 Continuous Monitoring Example

```json
{
  "mcpServers": {
    "wireshark-enterprise": {
      "command": "C:\\path\\to\\mcp-wireshark-enterprise\\.venv\\Scripts\\python.exe",
      "args": ["-m", "mcp_wireshark_enterprise"],
      "env": {
        "TSHARK_PATH": "C:\\Program Files\\Wireshark\\tshark.exe",
        "PCAP_ALLOWED_DIRECTORIES": "C:\\forensics\\captures",
        "OUTPUT_ALLOWED_DIRECTORY": "C:\\forensics\\reports",
        "ENABLE_LIVE_CAPTURE": "true",
        "ALLOWED_CAPTURE_INTERFACES": "\\Device\\NPF_Loopback,Ethernet",
        "BUFFER_ENABLED": "true",
        "BUFFER_DIRECTORY": "C:\\forensics\\buffer",
        "BUFFER_RETENTION_MINUTES": "60",
        "BUFFER_ROTATION_SECONDS": "60",
        "BUFFER_MAX_SIZE_MB": "2048",
        "BUFFER_MAX_FILES": "120",
        "CONTINUOUS_MONITORING_MAX_RESTARTS": "3",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

> **Windows 10/11 Npcap Note:** For non-Administrator live capture and continuous monitoring, install Npcap **without** enabling *"Restrict Npcap driver's access to Administrators only"*, verify the `npcap` service is running, and confirm `dumpcap.exe` is present next to `tshark.exe`. Run `list_capture_interfaces()` to get the exact interface name (e.g., `\Device\NPF_{...}` or friendly description) to add to `ALLOWED_CAPTURE_INTERFACES`.

### Claude Desktop / Generic MCP Client — Linux / macOS Example

```json
{
  "mcpServers": {
    "wireshark-enterprise": {
      "command": "/opt/mcp-wireshark-enterprise/.venv/bin/python",
      "args": ["-m", "mcp_wireshark_enterprise"],
      "env": {
        "PCAP_ALLOWED_DIRECTORIES": "/var/forensics/captures",
        "OUTPUT_ALLOWED_DIRECTORY": "/var/forensics/reports",
        "ENABLE_LIVE_CAPTURE": "false",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

See [docs/mcp-integration.md](docs/mcp-integration.md) for full Antigravity, Claude Desktop, and programmatic Python (`mcp.client.stdio`) setup instructions.

---

## Usage Examples

### 1. Offline PCAP Forensics Workflow

1. Verify local tooling readiness:
   - Call `get_wireshark_environment()`
2. Record forensic integrity and triage overview:
   - Call `get_capture_file_info(file_path="./captures/incident.pcapng")`
   - Call `analyze_capture(file_path="./captures/incident.pcapng")`
3. Inspect specific protocols or filtered frames:
   - Call `analyze_dns(file_path="./captures/incident.pcapng")`
   - Call `filter_packets(file_path="./captures/incident.pcapng", display_filter="dns.flags.rcode == 3", limit=50)`
4. Generate a technical report and export redacted JSON:
   - Call `generate_network_report(file_path="./captures/incident.pcapng")`
   - Call `export_analysis_json(output_filename="incident-report.json", file_path="./captures/incident.pcapng")`

### 2. Multi-Signal Threat Hunting Workflow

1. Run correlated detection across all protocol analyzers and 6 threat detectors:
   - Call `correlate_network_threats(file_path="./captures/suspect.pcap")`
2. Pivot on an identified suspicious IP or domain:
   - Call `search_ip_in_capture(file_path="./captures/suspect.pcap", ip_address="192.168.10.50")`
   - Call `search_domain_in_capture(file_path="./captures/suspect.pcap", domain="tunnel.example.invalid")`
3. Produce an executive risk summary using the returned `analysis_id`:
   - Call `generate_executive_report(analysis_id="<analysis_id>")`

### 3. Policy-Gated Live Capture Workflow

1. Enable live capture explicitly in `.env` (or client `env` block) and allowlist only the intended interface:
   ```env
   ENABLE_LIVE_CAPTURE=true
   ALLOWED_CAPTURE_INTERFACES=eth0
   MAX_CAPTURE_DURATION_SECONDS=60
   MAX_CAPTURE_PACKETS=10000
   ```
2. Discover interfaces and confirm allowlist status:
   - Call `list_capture_interfaces()`
3. Start a bounded capture with `authorized=True` and optional BPF filter:
   - Call `start_live_capture(interface_id="eth0", authorized=True, duration_seconds=30, max_packets=2000, capture_filter="tcp port 443")`
4. Monitor, stop, and analyze the generated `.pcapng` artifact in `OUTPUT_ALLOWED_DIRECTORY`:
   - Call `get_live_capture_status(capture_id="<capture_id>")`
   - Call `stop_live_capture(capture_id="<capture_id>")`
   - Call `analyze_live_capture(capture_id="<capture_id>", analysis_type="full")`

### 4. Continuous Monitoring & Temporal Window Analysis Workflow

Continuous monitoring runs `dumpcap` (preferred) or `tshark` in the background with native ring rotation (`-b duration:<rotation_seconds>` and `-b files:<max_files>` writing `continuous_*.pcapng` into `BUFFER_DIRECTORY`). A background watchdog runs every 2 seconds to enforce age (`BUFFER_RETENTION_MINUTES`), disk size (`BUFFER_MAX_SIZE_MB`), and file-count (`BUFFER_MAX_FILES`) limits—while protecting the active capture file and any segments pinned (`in_use`) by concurrent temporal queries—and performs bounded crash recovery (`CONTINUOUS_MONITORING_MAX_RESTARTS`).

1. Ensure `ENABLE_LIVE_CAPTURE=true`, `BUFFER_ENABLED=true`, and your target interface is in `ALLOWED_CAPTURE_INTERFACES`.
2. Start continuous monitoring with explicit authorization:
   - Call `start_continuous_monitoring(interface_id="\\Device\\NPF_Loopback", authorized=True)`
3. Check monitoring health, PID, uptime, and circular buffer coverage:
   - Call `get_monitoring_status()`
4. Query the trailing 5-minute or 15-minute window (safe while capture is still running):
   - Call `analyze_recent_traffic(minutes=5, focus="all")`
   - Call `get_recent_network_connections(minutes=5, protocol="all", limit=50)`
   - Call `get_recent_network_alerts(minutes=15, min_severity="medium")`
5. Stop continuous monitoring cleanly when finished (existing buffer segments remain queryable until retention cleanup):
   - Call `stop_continuous_monitoring()`

> **Partial History Reporting:** If the circular buffer holds less history than requested (for example, monitoring started 2 minutes ago and you query `minutes=5`), responses succeed with explicit `actual_available_minutes`, `has_sufficient_history=false`, and `partial_history_reason` in `summary` and `limitations`.

---

## Complete MCP Tools Catalog (39 Tools)

### Group A: Diagnostics & Environment (3)

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `get_tshark_version` | *(none)* | Return resolved `tshark` binary path, version, and Npcap/libpcap build metadata. |
| `get_wireshark_environment` | *(none)* | Inspect `tshark`, `dumpcap`, `capinfos`, OS capture permissions, and active policy limits without capturing. |
| `list_capture_interfaces` | *(none)* | List local capture interfaces (`tshark -D`) with allowlist status and live capture availability. |

### Group B: PCAP Inspection & Protocol Hierarchy (5)

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `get_capture_file_info` | `file_path: str` | Return SHA-256 hash, file/data byte sizes, encapsulation, packet count, and capture duration. |
| `analyze_capture` | `file_path: str` | Run high-level triage: metadata, protocol hierarchy, top IP talkers, top ports, and initial anomaly indicators. |
| `get_packet_details` | `file_path: str`, `packet_numbers: list[int] \| None = None`, `fields: list[str] \| None = None`, `limit: int \| None = None` | Inspect bounded, redacted packet summaries or specific validated TShark `-e` fields. |
| `filter_packets` | `file_path: str`, `display_filter: str`, `limit: int \| None = None` | Filter packets using a strictly validated Wireshark display filter (`-Y`) with bounded, redacted results. |
| `get_protocol_hierarchy` | `file_path: str` | Extract TShark protocol hierarchy frame and byte distribution (`-z io,phs`). |

### Group C: Network Topology & Protocol Analyzers (6)

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `get_conversations` | `file_path: str`, `protocol: str = "all"`, `limit: int \| None = None` | Return bounded network conversations (`all`, `ip`, `ipv6`, `tcp`, `udp`, `eth`) sorted by traffic volume. |
| `get_endpoints` | `file_path: str`, `endpoint_type: str = "all"`, `limit: int \| None = None` | Return bounded host/port endpoint statistics (`all`, `ip`, `ipv6`, `tcp`, `udp`, `eth`) sorted by traffic volume. |
| `analyze_dns` | `file_path: str` | Analyze DNS query volume, response codes (`NXDOMAIN`/`SERVFAIL`), record types, top domains, and suspicious patterns. |
| `analyze_tcp` | `file_path: str` | Analyze TCP flows, SYN/ACK handshakes, resets, retransmissions, and window anomalies. |
| `analyze_tls` | `file_path: str` | Analyze cleartext TLS handshake metadata (versions, cipher suites, SNI, ALPN, certificate SANs) without decryption. |
| `analyze_http` | `file_path: str` | Analyze HTTP methods, hosts, status codes, and URIs with automatic credential, cookie, and token redaction. |

### Group D: Threat Hunting & Anomaly Detection (4)

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `search_ip_in_capture` | `file_path: str`, `ip_address: str`, `limit: int \| None = None` | Search packets involving a validated IPv4 or IPv6 address. |
| `search_domain_in_capture` | `file_path: str`, `domain: str`, `limit: int \| None = None` | Search DNS queries, HTTP Host headers, and TLS SNI records matching a validated domain. |
| `search_indicator_in_capture` | `file_path: str`, `indicator: str`, `indicator_type: str \| None = None`, `limit: int \| None = None` | Search packets matching an IOC (`ip`, `domain`, `mac`, `port`, `uri`, or `protocol`; auto-detected if omitted). |
| `detect_network_anomalies` | `file_path: str` | Run statistical traffic baseline and anomaly detection (volume outliers, PPS bursts, port fan-out, protocol errors). |

### Group E: Policy-Gated Live Capture (4)

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `start_live_capture` | `interface_id: str`, `authorized: bool = False`, `duration_seconds: int \| None = None`, `max_packets: int \| None = None`, `max_file_size_mb: int \| None = None`, `capture_filter: str \| None = None` | Start a gated, resource-bounded live capture on an allowlisted interface (requires `ENABLE_LIVE_CAPTURE=true` and `authorized=True`). |
| `get_live_capture_status` | `capture_id: str` | Retrieve state (`pending`, `running`, `stopped`, `completed`, `failed`, `timeout`), packet count, and file size for a capture session. |
| `stop_live_capture` | `capture_id: str` | Stop an active live capture session cleanly and collect final output file statistics. |
| `analyze_live_capture` | `capture_id: str`, `analysis_type: str = "full"` | Analyze a live capture artifact (during or after capture) using `full`, `overview`, `capture`, `file_info`, `dns`, `tcp`, `udp`, `tls`, `http`, `anomalies`, `port_scanning`, `c2_beaconing`, `dns_tunneling`, `data_exfiltration`, `lateral_movement`, or `dos_patterns`. |

### Group F: SOC / Executive Reporting & Export (3)

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `generate_network_report` | `file_path: str \| None = None`, `analysis_id: str \| None = None`, `title: str \| None = None` | Generate a structured technical DFIR/SOC `TechnicalReport` + Markdown narrative from a PCAP or stored `analysis_id`. |
| `generate_executive_report` | `file_path: str \| None = None`, `analysis_id: str \| None = None`, `title: str \| None = None` | Generate a risk-oriented `ExecutiveReport` + Markdown summary from a PCAP or stored `analysis_id`. |
| `export_analysis_json` | `output_filename: str`, `file_path: str \| None = None`, `analysis_id: str \| None = None`, `overwrite: bool = False` | Export a redacted analysis JSON artifact strictly inside `OUTPUT_ALLOWED_DIRECTORY`. |

### Group G: Advanced TCP/UDP Threat Detection & Correlation (8)

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `detect_port_scanning` | `file_path: str` | Detect TCP SYN, RST, and UDP port scanning against `PORT_SCAN_PORT_THRESHOLD`. |
| `detect_c2_beaconing` | `file_path: str` | Detect periodic connection intervals and payload consistency using `BEACON_JITTER_THRESHOLD`. |
| `detect_dns_tunneling` | `file_path: str` | Detect high-entropy subdomains (`DNS_ENTROPY_THRESHOLD`), long labels, and TXT/NULL-heavy DNS traffic. |
| `detect_data_exfiltration` | `file_path: str` | Detect high-volume internal-to-external outbound byte transfers exceeding `EXFIL_BYTES_THRESHOLD`. |
| `detect_lateral_movement` | `file_path: str` | Detect internal-to-internal fan-out across admin ports (`22, 135, 139, 445, 3389, 5985, 5986`) meeting `LATERAL_MOVEMENT_HOST_THRESHOLD`. |
| `detect_dos_patterns` | `file_path: str` | Detect high-PPS traffic bursts (`DOS_PPS_THRESHOLD`) and SYN flood indicators. |
| `analyze_tcp_udp_behavior` | `file_path: str` | Combine TCP/UDP protocol metrics with statistical traffic behavior analysis. |
| `correlate_network_threats` | `file_path: str` | Run capture, protocol, anomaly, and all 6 threat detectors, then correlate findings into multi-signal threat chains. |

### Group H: Continuous Monitoring & Temporal Analysis (6)

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `start_continuous_monitoring` | `interface_id: str`, `authorized: bool = False`, `capture_filter: str \| None = None`, `rotation_seconds: int \| None = None`, `retention_minutes: int \| None = None`, `max_size_mb: int \| None = None`, `max_files: int \| None = None` | Start background continuous ring-buffer monitoring on an allowlisted interface (requires `BUFFER_ENABLED=true`, `ENABLE_LIVE_CAPTURE=true`, and `authorized=True`). |
| `stop_continuous_monitoring` | *(none)* | Cleanly terminate the active continuous monitoring process tree and watchdog thread while preserving existing buffer segments until retention cleanup. |
| `get_monitoring_status` | *(none)* | Return continuous monitoring state (`idle`, `running`, `recovering`, `stopping`, `stopped`, `failed`), uptime, PID, restart count, and circular buffer coverage. |
| `analyze_recent_traffic` | `minutes: int = 5`, `focus: str = "all"` | Slice and analyze the trailing `minutes` (`1`–`10080`) of buffered traffic using `all` (full correlation + overview), `overview`, `dns`, `tcp`, `udp`, `tls`, `http`, `anomalies`, `port_scanning`, `c2_beaconing`, `dns_tunneling`, `data_exfiltration`, `lateral_movement`, or `dos_patterns`. |
| `get_recent_network_connections` | `minutes: int = 5`, `ip_address: str \| None = None`, `port: int \| None = None`, `protocol: str = "all"`, `limit: int \| None = None` | Extract recent conversations over the trailing `minutes` (`1`–`10080`), optionally filtered by IPv4/IPv6 address, port (`1`–`65535`), and protocol (`all`, `tcp`, `udp`). |
| `get_recent_network_alerts` | `minutes: int = 15`, `min_severity: str \| None = None` | Return deduplicated security alerts covering the trailing `minutes` (`1`–`10080`), optionally filtered by minimum severity (`informational`, `low`, `medium`, `high`, `critical`), auto-analyzing fresh buffer files when needed. |

---

## MCP Resources Catalog (4 Resources)

| Resource URI | Resource Name | MIME Type | Description |
| --- | --- | --- | --- |
| `wireshark://environment` | `wireshark_environment` | `application/json` | Sanitized snapshot of TShark/Dumpcap/Capinfos availability, capture permissions, and active security policy configuration. |
| `wireshark://capabilities` | `wireshark_capabilities` | `application/json` | Server capabilities, security guardrails, supported formats (`pcap`, `pcapng`), detection thresholds, and analytical limitations. |
| `wireshark://sessions` | `wireshark_sessions` | `application/json` | Sanitized active/recent live capture sessions, continuous monitoring state, circular buffer status, and recent analysis summaries (no raw packet payloads). |
| `wireshark://analysis` | `wireshark_analysis` | `application/json` | Sanitized index of stored `AnalysisRecord` entries, finding counts, severities, and summary metadata. |

---

## MCP Prompts Catalog (5 Prompts)

| Prompt Name | Parameters | Purpose |
| --- | --- | --- |
| `investigate_network_traffic` | `file_path`, `focus_ip`, `incident_context` | Guided first-response triage workflow (`get_capture_file_info` -> `analyze_capture` -> `get_protocol_hierarchy` -> `get_conversations`/`get_endpoints` -> `correlate_network_threats`). |
| `analyze_pcap_forensics` | `file_path`, `focus_ip`, `domain`, `incident_context` | Deep forensic workflow covering SHA-256 hashes, multi-signal correlation, DNS/TCP/TLS/HTTP analyzers, IOC pivoting, and `generate_network_report`. |
| `investigate_dns_anomalies` | `file_path`, `domain`, `incident_context` | Focused DNS investigation using `analyze_dns`, `detect_dns_tunneling`, `search_domain_in_capture`, `filter_packets`, and `correlate_network_threats`. |
| `investigate_tcp_connections` | `file_path`, `focus_ip`, `incident_context` | Transport-layer investigation combining `analyze_tcp`, `analyze_tcp_udp_behavior`, `get_conversations`, and port-scan/beaconing/lateral/DoS detectors. |
| `generate_soc_network_report` | `file_path`, `analysis_id`, `report_type`, `output_filename`, `incident_context` | Workflow to build a technical (`network`) or executive (`executive`) report and optionally export redacted JSON via `export_analysis_json`. |

---

## Technical & Analytical Limitations

- **Heuristic Findings Are Not Proof of Compromise**: All detections (port scanning, C2 beaconing, DNS tunneling, data exfiltration, lateral movement, DoS patterns, and statistical anomalies) are heuristic indicators derived from packet and flow metadata. Benign workloads (monitoring probes, backups, CDNs, scheduled admin jobs) can trigger thresholds and require endpoint/identity log verification.
- **No Automatic TLS Decryption**: `analyze_tls` inspects cleartext handshake metadata only (TLS version, cipher suite, SNI, ALPN, certificate SANs). Encrypted application payloads are never decrypted, and `-o` / `-X` TShark preference overrides are blocked by `process_security`.
- **No External Threat Intelligence or IP Reputation**: The server makes zero outbound network calls and never fabricates IP reputation, geolocation, or threat actor attribution.
- **Live Capture Disabled by Default**: `ENABLE_LIVE_CAPTURE` defaults to `false` and `ALLOWED_CAPTURE_INTERFACES` defaults to empty so passive deployments cannot accidentally capture live network traffic.
- **Bounded Execution & Partial Temporal Windows**: Packet reads and TShark stdout are bounded (`MAX_PACKET_RESULTS`, `MAX_STDOUT_BYTES`, `TSHARK_TIMEOUT_SECONDS`, `MAX_PCAP_FILE_SIZE_MB`), and `truncated=True` is set whenever output limits are reached. Temporal queries over the circular buffer report `has_sufficient_history=false` and `partial_history_reason` whenever less than `90%` of the requested `minutes` window is available.

---

## Security & Privacy

`mcp-wireshark-enterprise` treats both PCAP files and LLM-supplied tool arguments as **untrusted inputs**:
- Path allowlisting, `..` traversal rejection, symlink escape checks, and PCAP/PCAPNG magic-header verification
- Strict separation and validation of Wireshark display filters (`-Y`) vs. libpcap BPF capture filters (`-f`)
- Subprocess hardening (`shell=False`, blocked `-X`/`-o`/`-C`/`--lua-script`/`--pref`, isolated process groups, full process-tree cleanup)
- STDERR-only JSON logging and automatic redaction of credentials, cookies, and raw packet payloads

Read the full threat model and vulnerability disclosure policy in [SECURITY.md](SECURITY.md).

---

## Troubleshooting

| Symptom / Error | Likely Cause | Resolution |
| --- | --- | --- |
| `TSHARK_NOT_FOUND` | `tshark` is not in `PATH` or standard OS directories. | Install Wireshark/TShark and set `TSHARK_PATH` in `.env` (e.g., `C:\Program Files\Wireshark\tshark.exe` or `/usr/bin/tshark`). |
| `PATH_SECURITY_ERROR` ("outside configured allowed directories") | Target file is not inside `PCAP_ALLOWED_DIRECTORIES`, or uses `..`/symlinks escaping the allowlist. | Place captures inside an allowed directory (default `./captures`) or add the directory to `PCAP_ALLOWED_DIRECTORIES`. |
| `CAPTURE_DISABLED` (`ENABLE_LIVE_CAPTURE=false` or `BUFFER_ENABLED=false`) | Live capture or circular buffer monitoring is disabled by configuration policy. | Set `ENABLE_LIVE_CAPTURE=true` (and `BUFFER_ENABLED=true` for continuous monitoring), add the target interface to `ALLOWED_CAPTURE_INTERFACES`, and pass `authorized=True`. |
| `ACCESS_CONTROL_ERROR` ("not in ALLOWED_CAPTURE_INTERFACES") | Interface ID/name is not allowlisted, or `authorized` is not `True`. | Run `list_capture_interfaces()`, add the exact interface name/ID to `ALLOWED_CAPTURE_INTERFACES`, and pass `authorized=True`. |
| Npcap / permission denied on live capture | Missing Npcap on Windows, Npcap restricted to Admins, or missing `dumpcap` caps / `wireshark` group on Linux. | Run `get_wireshark_environment()` and follow OS-specific permission steps above. Never run the server as `root` unless isolated. |
| `CAPTURE_SESSION_ERROR` ("Continuous monitoring is already active") | `start_continuous_monitoring` was called while monitoring is already `running`, `recovering`, or `stopping`. | Check `get_monitoring_status()` and call `stop_continuous_monitoring()` before starting a new session on another interface or with new parameters. |
| `has_sufficient_history: false` on temporal queries | Monitoring started recently, buffer retention/size limits pruned older segments, or capture process was stopped earlier. | Wait for more traffic to accumulate, or raise `BUFFER_RETENTION_MINUTES` / `BUFFER_MAX_SIZE_MB` / `BUFFER_MAX_FILES` as needed. |
| `VALIDATION_ERROR` ("valid PCAP or PCAPNG magic header") or `TSHARK_EXECUTION_ERROR` | File is empty, truncated, malformed, or exceeds `MAX_PCAP_FILE_SIZE_MB`. | Verify the capture file integrity locally with `capinfos` / `tshark -r <file>`, or raise `MAX_PCAP_FILE_SIZE_MB` if legitimately larger. |
| `FILTER_VALIDATION_ERROR` on `start_live_capture` | Wireshark display filter syntax (e.g., `http.request`, `tcp.port == 443`) passed to BPF `capture_filter`. | Use libpcap BPF syntax for `capture_filter` (e.g., `tcp port 443 and host 10.0.0.1`) and reserve `-Y` syntax for `filter_packets`. |

---

## Documentation Index

- [Architecture & Data Flow](docs/architecture.md)
- [Configuration Reference](docs/configuration.md)
- [MCP Client Integration Guide](docs/mcp-integration.md)
- [Testing, Fixtures & CI/Security Checks](docs/testing.md)
- [Security Policy & Threat Model](SECURITY.md)
- [License (MIT)](LICENSE)
