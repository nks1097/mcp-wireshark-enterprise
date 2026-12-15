# MCP Client Integration Guide

**MCP Wireshark Enterprise** runs as a local **FastMCP STDIO server** (`mcp-wireshark-enterprise` / `python -m mcp_wireshark_enterprise`). Because the MCP STDIO transport uses `STDOUT` exclusively for JSON-RPC 2.0 protocol frames, all server logs and audit events are routed strictly to `STDERR`.

---

## 1. Prerequisites Before Client Integration

1. Complete installation in a virtual environment (`.venv`) and verify Wireshark/TShark availability:
   ```bash
   # Windows
   .venv\Scripts\python.exe -m mcp_wireshark_enterprise --help 2>&1 | Out-Null

   # Quick import check:
   # Windows:
   .venv\Scripts\python.exe -c "import mcp_wireshark_enterprise; print(mcp_wireshark_enterprise.__version__)"
   # Linux / macOS:
   .venv/bin/python -c "import mcp_wireshark_enterprise; print(mcp_wireshark_enterprise.__version__)"
   ```
2. Prepare your allowed directories on disk:
   - Read-only PCAP folder(s): e.g., `C:\forensics\captures` or `/var/forensics/captures`
   - Output/report folder: e.g., `C:\forensics\reports` or `/var/forensics/reports`
   - Circular buffer folder (if using continuous monitoring): e.g., `C:\forensics\buffer` or `/var/forensics/buffer`

> **Important:** Relative paths in `PCAP_ALLOWED_DIRECTORIES`, `OUTPUT_ALLOWED_DIRECTORY`, and `BUFFER_DIRECTORY` (such as `./captures` or `./buffer`) resolve against the **current working directory (`cwd`)** of the MCP client process that spawns the server. For MCP desktop/IDE integrations, **always use absolute paths** in `env` so path resolution never depends on the client's launch directory.

---

## 2. Antigravity (`mcp_config.json`)

Add `wireshark-enterprise` under `mcpServers` in your Antigravity `mcp_config.json`:

### Windows 10/11 (Read-Only Default)

```json
{
  "mcpServers": {
    "wireshark-enterprise": {
      "command": "C:\\Users\\<user>\\mcp-wireshark-enterprise\\.venv\\Scripts\\python.exe",
      "args": ["-m", "mcp_wireshark_enterprise"],
      "env": {
        "TSHARK_PATH": "C:\\Program Files\\Wireshark\\tshark.exe",
        "PCAP_ALLOWED_DIRECTORIES": "C:\\Users\\<user>\\captures",
        "OUTPUT_ALLOWED_DIRECTORY": "C:\\Users\\<user>\\reports",
        "ENABLE_LIVE_CAPTURE": "false",
        "ALLOWED_CAPTURE_INTERFACES": "",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

### Windows 10/11 (Continuous Monitoring Enabled)

```json
{
  "mcpServers": {
    "wireshark-enterprise": {
      "command": "C:\\Users\\<user>\\mcp-wireshark-enterprise\\.venv\\Scripts\\python.exe",
      "args": ["-m", "mcp_wireshark_enterprise"],
      "env": {
        "TSHARK_PATH": "C:\\Program Files\\Wireshark\\tshark.exe",
        "PCAP_ALLOWED_DIRECTORIES": "C:\\Users\\<user>\\captures",
        "OUTPUT_ALLOWED_DIRECTORY": "C:\\Users\\<user>\\reports",
        "ENABLE_LIVE_CAPTURE": "true",
        "ALLOWED_CAPTURE_INTERFACES": "\\Device\\NPF_Loopback,Ethernet",
        "BUFFER_ENABLED": "true",
        "BUFFER_DIRECTORY": "C:\\Users\\<user>\\buffer",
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

> **Windows 10/11 Npcap Considerations:**
> - **Do not run the MCP server as Administrator** unless strictly required in an isolated environment; `mcp-wireshark-enterprise` never auto-elevates privileges.
> - Install **Npcap** (bundled with Wireshark or from `npcap.com`) **without** checking *"Restrict Npcap driver's access to Administrators only"* so `dumpcap.exe` can capture under your normal user account.
> - Ensure `dumpcap.exe` and `mergecap.exe` are present in `C:\Program Files\Wireshark\` alongside `tshark.exe` (installed by default with Wireshark).
> - Use `get_wireshark_environment()` and `list_capture_interfaces()` first to confirm `npcap_detected: true` and copy the exact interface identifier (such as `\Device\NPF_{...}` or `\Device\NPF_Loopback`) into `ALLOWED_CAPTURE_INTERFACES`.

### Linux / macOS

```json
{
  "mcpServers": {
    "wireshark-enterprise": {
      "command": "/home/<user>/mcp-wireshark-enterprise/.venv/bin/python",
      "args": ["-m", "mcp_wireshark_enterprise"],
      "env": {
        "PCAP_ALLOWED_DIRECTORIES": "/home/<user>/captures",
        "OUTPUT_ALLOWED_DIRECTORY": "/home/<user>/reports",
        "ENABLE_LIVE_CAPTURE": "false",
        "ALLOWED_CAPTURE_INTERFACES": "",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

Alternatively, you can point `"command"` directly to the installed script (`.../.venv/Scripts/mcp-wireshark-enterprise.exe` on Windows or `.../.venv/bin/mcp-wireshark-enterprise` on POSIX) with `"args": []`.

---

## 3. Claude Desktop (`claude_desktop_config.json`)

Locate your Claude Desktop configuration file:
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`
- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux**: `~/.config/Claude/claude_desktop_config.json`

Add the server block:

```json
{
  "mcpServers": {
    "wireshark-enterprise": {
      "command": "/path/to/mcp-wireshark-enterprise/.venv/bin/python",
      "args": ["-m", "mcp_wireshark_enterprise"],
      "env": {
        "PCAP_ALLOWED_DIRECTORIES": "/path/to/captures",
        "OUTPUT_ALLOWED_DIRECTORY": "/path/to/reports",
        "ENABLE_LIVE_CAPTURE": "false",
        "MAX_PACKET_RESULTS": "200",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

Restart Claude Desktop after saving. Confirm the 39 tools, 4 resources, and 5 prompts appear in the tools/connectors panel, then run `get_wireshark_environment` as a smoke check.

---

## 4. Programmatic Python MCP Client (`mcp.client.stdio`)

You can automate forensic pipelines directly in Python using the official `mcp` SDK (`mcp>=1.2.0`):

```python
import asyncio
import json
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main() -> None:
    server_params = StdioServerParameters(
        command="python",
        args=["-m", "mcp_wireshark_enterprise"],
        env={
            "PCAP_ALLOWED_DIRECTORIES": "./tests/fixtures",
            "OUTPUT_ALLOWED_DIRECTORY": "./reports",
            "ENABLE_LIVE_CAPTURE": "false",
            "LOG_LEVEL": "INFO",
        },
    )

    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            # 1. Discover tools, resources, and prompts
            tools = await session.list_tools()
            resources = await session.list_resources()
            prompts = await session.list_prompts()
            print(
                f"Connected: {len(tools.tools)} tools, "
                f"{len(resources.resources)} resources, "
                f"{len(prompts.prompts)} prompts"
            )

            # 2. Check local TShark environment
            env_res = await session.call_tool("get_tshark_version", arguments={})
            print("TShark:", env_res.content[0].text)

            # 3. Run correlated threat detection on a capture
            corr_res = await session.call_tool(
                "correlate_network_threats",
                arguments={"file_path": "./tests/fixtures/tcp_anomalies_and_scan.pcap"},
            )
            payload = json.loads(corr_res.content[0].text)
            print(
                "Correlated findings:",
                payload["summary"]["total_finding_count"],
                "severity:",
                payload["severity"],
            )

            # 4. Read the sanitized analysis index resource
            analysis_index = await session.read_resource("wireshark://analysis")
            print("Stored analyses:", analysis_index.contents[0].text)


if __name__ == "__main__":
    asyncio.run(main())
```

---

## 5. Enabling Controlled Live Capture & Continuous Monitoring in MCP Clients

If an authorized incident response or continuous SOC monitoring workflow requires live packet capture:

1. **Pre-flight permissions**:
   - Windows: Confirm Npcap is installed without *"Restrict Npcap driver's access to Administrators only"*, the `npcap` service is running, and `dumpcap.exe` is available next to `tshark.exe`.
   - Linux: Confirm the user is in the `wireshark` group and `dumpcap` has `cap_net_raw,cap_net_admin=eip`.
2. **Allowlist the exact interface(s) (or `*` for all host interfaces)**, buffer directory, and optional auto-start in the client `env` block:
   ```json
   "env": {
     "PCAP_ALLOWED_DIRECTORIES": "/var/forensics/captures",
     "OUTPUT_ALLOWED_DIRECTORY": "/var/forensics/reports",
     "ENABLE_LIVE_CAPTURE": "true",
     "ALLOWED_CAPTURE_INTERFACES": "*",
     "AUTO_START_CONTINUOUS_MONITORING": "true",
     "CONTINUOUS_MONITORING_INTERFACES": "*",
     "BUFFER_ENABLED": "true",
     "BUFFER_DIRECTORY": "/var/forensics/buffer",
     "BUFFER_RETENTION_MINUTES": "60",
     "BUFFER_ROTATION_SECONDS": "60",
     "BUFFER_MAX_SIZE_MB": "2048",
     "BUFFER_MAX_FILES": "120",
     "CONTINUOUS_MONITORING_MAX_RESTARTS": "3",
     "MAX_CAPTURE_DURATION_SECONDS": "60",
     "MAX_CAPTURE_PACKETS": "10000",
     "MAX_CAPTURE_FILE_SIZE_MB": "50",
     "MAX_CONCURRENT_CAPTURES": "1"
   }
   ```
3. **Explicit authorization**: Manual calls require `authorized=True` on `start_live_capture(...)` or `start_continuous_monitoring(interface_id="all", authorized=True)` (omitting `interface_id` defaults to `"all"` allowlisted adapters). Setting `AUTO_START_CONTINUOUS_MONITORING=true` acts as explicit operator startup authorization when `ENABLE_LIVE_CAPTURE=true` and `ALLOWED_CAPTURE_INTERFACES` is non-empty.

### Example: Continuous Monitoring & Last-5-Minute Query Sequence

Via MCP tool calls (e.g., from Antigravity or a Python `ClientSession`):

```python
# 1. Start continuous monitoring on an allowlisted Windows NPF or Linux interface
await session.call_tool(
    "start_continuous_monitoring",
    arguments={
        "interface_id": "\\Device\\NPF_Loopback",
        "authorized": True,
        "rotation_seconds": 60,
        "retention_minutes": 60,
    },
)

# 2. Inspect process health, PID, uptime, and circular buffer coverage
status = await session.call_tool("get_monitoring_status", arguments={})

# 3. Analyze the last 5 minutes of buffered traffic (all analyzers + correlation)
traffic_5m = await session.call_tool(
    "analyze_recent_traffic",
    arguments={"minutes": 5, "focus": "all"},
)

# 4. Inspect recent TCP/UDP conversations from the last 5 minutes
conns_5m = await session.call_tool(
    "get_recent_network_connections",
    arguments={"minutes": 5, "protocol": "all", "limit": 50},
)

# 5. Retrieve recent security alerts (auto-analyzes buffer if no recent full run exists)
alerts_5m = await session.call_tool(
    "get_recent_network_alerts",
    arguments={"minutes": 5},
)

# 6. Stop continuous monitoring cleanly when finished
await session.call_tool("stop_continuous_monitoring", arguments={})
```

---

## 6. Recommended SOC & DFIR Prompt Workflows

The server exposes **5 built-in MCP Prompts** (`src/mcp_wireshark_enterprise/resources/resource_registry.py`) that enforce strict tool-grounding instructions:

1. **`investigate_network_traffic`** (`file_path`, `focus_ip`, `incident_context`) — Initial triage: integrity hashes -> capture overview -> protocol hierarchy -> conversations/endpoints -> optional IP pivot -> multi-signal correlation.
2. **`analyze_pcap_forensics`** (`file_path`, `focus_ip`, `domain`, `incident_context`) — Deep forensic workflow running `correlate_network_threats`, `analyze_dns`/`tcp`/`tls`/`http`, indicator pivoting, and `generate_network_report`.
3. **`investigate_dns_anomalies`** (`file_path`, `domain`, `incident_context`) — Focused DNS tunneling/DGA investigation combining `analyze_dns`, `detect_dns_tunneling`, `search_domain_in_capture`, and `filter_packets`.
4. **`investigate_tcp_connections`** (`file_path`, `focus_ip`, `incident_context`) — Transport-layer investigation combining `analyze_tcp`, `analyze_tcp_udp_behavior`, `get_conversations`, and `detect_port_scanning`/`detect_c2_beaconing`/`detect_lateral_movement`/`detect_dos_patterns`.
5. **`generate_soc_network_report`** (`file_path`, `analysis_id`, `report_type`, `output_filename`, `incident_context`) — Synthesizes a `network` (technical) or `executive` report and optionally writes a redacted JSON export via `export_analysis_json`.
