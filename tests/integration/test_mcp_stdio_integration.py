"""End-to-end MCP STDIO client integration tests against the live server process."""

from __future__ import annotations

import json
import os
import socket
import sys
import time
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from mcp_wireshark_enterprise.capture.interface_manager import InterfaceManager
from mcp_wireshark_enterprise.utils.tshark_runner import TSharkRunner

pytestmark = pytest.mark.integration

EXPECTED_TOOLS_COUNT = 39
EXPECTED_MONITORING_TOOLS = {
    "start_continuous_monitoring",
    "stop_continuous_monitoring",
    "get_monitoring_status",
    "analyze_recent_traffic",
    "get_recent_network_connections",
    "get_recent_network_alerts",
}
EXPECTED_RESOURCES = {
    "wireshark://environment",
    "wireshark://capabilities",
    "wireshark://sessions",
    "wireshark://analysis",
}
EXPECTED_PROMPTS = {
    "investigate_network_traffic",
    "analyze_pcap_forensics",
    "investigate_dns_anomalies",
    "investigate_tcp_connections",
    "generate_soc_network_report",
}


def _extract_tool_json(call_result: Any) -> dict[str, Any]:
    """Extract JSON payload from an MCP CallToolResult."""
    assert call_result.isError is False
    if call_result.structuredContent is not None and isinstance(
        call_result.structuredContent, dict
    ):
        return call_result.structuredContent
    text_parts = [
        block.text for block in call_result.content if getattr(block, "type", None) == "text"
    ]
    assert text_parts, "Expected text content in MCP tool result"
    parsed = json.loads(text_parts[0])
    assert isinstance(parsed, dict)
    return parsed


def test_mcp_stdio_server_discovery_resources_prompts_and_tools(
    populate_fixtures: dict[str, Path],
    allowed_pcap_dir: Path,
    output_dir: Path,
    tshark_available: Path,
    tmp_path: Path,
) -> None:
    """Spawn `python -m mcp_wireshark_enterprise` over STDIO and test full MCP protocol flow."""
    errlog_path = tmp_path / "server_stderr.log"
    scan_pcap = populate_fixtures["tcp_anomalies_and_scan.pcap"]

    env = dict(os.environ)
    env["PCAP_ALLOWED_DIRECTORIES"] = str(allowed_pcap_dir)
    env["OUTPUT_ALLOWED_DIRECTORY"] = str(output_dir)
    env["BUFFER_DIRECTORY"] = str(tmp_path / "stdio_buffer")
    env["BUFFER_ENABLED"] = "true"
    env["ENABLE_LIVE_CAPTURE"] = "false"
    env["ALLOWED_CAPTURE_INTERFACES"] = ""
    env["LOG_LEVEL"] = "INFO"

    server_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_wireshark_enterprise"],
        env=env,
        cwd=Path(__file__).resolve().parents[2],
    )

    async def _run_client() -> None:
        with errlog_path.open("w", encoding="utf-8") as err_handle:
            async with (
                stdio_client(server_params, errlog=err_handle) as (read_stream, write_stream),
                ClientSession(read_stream, write_stream) as session,
            ):
                init_result = await session.initialize()
                assert init_result.serverInfo.name == "mcp-wireshark-enterprise"

                # 1. Verify all 39 tools (including 6 monitoring/temporal tools) are discovered
                tools_result = await session.list_tools()
                tool_names = {tool.name for tool in tools_result.tools}
                assert len(tool_names) == EXPECTED_TOOLS_COUNT
                assert EXPECTED_MONITORING_TOOLS.issubset(tool_names)

                # 2. Verify all 4 resources are listed and readable as JSON
                resources_result = await session.list_resources()
                resource_uris = {str(res.uri) for res in resources_result.resources}
                assert resource_uris == EXPECTED_RESOURCES
                for uri in EXPECTED_RESOURCES:
                    read_res = await session.read_resource(uri)  # type: ignore[arg-type]
                    assert read_res.contents
                    parsed_res = json.loads(read_res.contents[0].text)  # type: ignore[union-attr]
                    assert isinstance(parsed_res, dict)

                # 3. Verify all 5 prompts are listed and gettable
                prompts_result = await session.list_prompts()
                prompt_names = {p.name for p in prompts_result.prompts}
                assert prompt_names == EXPECTED_PROMPTS
                prompt_resp = await session.get_prompt(
                    "investigate_network_traffic",
                    arguments={"file_path": str(scan_pcap), "focus_ip": "192.168.10.60"},
                )
                assert prompt_resp.messages
                assert "192.168.10.60" in str(prompt_resp.messages[0].content)

                # 4. Invoke representative tools over STDIO
                ver = _extract_tool_json(await session.call_tool("get_tshark_version", {}))
                assert ver["success"] is True
                assert ver["data"]["version"]

                ifaces = _extract_tool_json(await session.call_tool("list_capture_interfaces", {}))
                assert ifaces["success"] is True

                overview = _extract_tool_json(
                    await session.call_tool("analyze_capture", {"file_path": str(scan_pcap)})
                )
                assert overview["success"] is True
                assert overview["summary"]["packet_count"] == 73

                scan_res = _extract_tool_json(
                    await session.call_tool("detect_port_scanning", {"file_path": str(scan_pcap)})
                )
                assert scan_res["success"] is True
                assert scan_res["findings"]

                export_res = _extract_tool_json(
                    await session.call_tool(
                        "export_analysis_json",
                        {
                            "output_filename": "stdio_scan_export.json",
                            "analysis_id": scan_res["analysis_id"],
                        },
                    )
                )
                assert export_res["success"] is True
                exported_file = Path(export_res["data"]["export"]["output_path"])
                assert exported_file.is_file()
                assert exported_file.parent == output_dir.resolve()

                # 5. Invoke continuous monitoring status & empty temporal query over STDIO
                mon_status = _extract_tool_json(
                    await session.call_tool("get_monitoring_status", {})
                )
                assert mon_status["success"] is True
                assert mon_status["summary"]["state"] == "idle"
                assert mon_status["summary"]["process_alive"] is False

                recent_res = _extract_tool_json(
                    await session.call_tool("analyze_recent_traffic", {"minutes": 5})
                )
                assert recent_res["success"] is True
                assert recent_res["summary"]["packet_count"] == 0
                assert recent_res["summary"]["has_sufficient_history"] is False

    anyio.run(_run_client)
    stderr_text = errlog_path.read_text(encoding="utf-8")
    assert stderr_text.strip(), "Expected structured STDERR logs from server"


def _send_loopback_burst(duration_seconds: float = 6.0) -> None:
    """Send real UDP and TCP loopback packets over 127.0.0.1 for live capture E2E tests."""
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_listener.bind(("127.0.0.1", 0))
    tcp_listener.listen(8)
    tcp_port = tcp_listener.getsockname()[1]

    deadline = time.monotonic() + duration_seconds
    seq = 0
    try:
        while time.monotonic() < deadline:
            udp_sock.sendto(f"mcp-stdio-loopback-{seq}".encode("ascii"), ("127.0.0.1", 54322))
            if seq % 5 == 0:
                try:
                    client = socket.create_connection(("127.0.0.1", tcp_port), timeout=0.5)
                    conn, _ = tcp_listener.accept()
                    client.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    conn.recv(128)
                    conn.close()
                    client.close()
                except OSError:
                    pass
            seq += 1
            time.sleep(0.25)
    finally:
        udp_sock.close()
        tcp_listener.close()


def test_mcp_stdio_live_loopback_continuous_monitoring(
    allowed_pcap_dir: Path,
    output_dir: Path,
    tshark_available: Path,
    tmp_path: Path,
) -> None:
    """Exercise live continuous loopback monitoring & temporal queries end-to-end over STDIO."""
    runner = TSharkRunner()
    dumpcap = runner.resolve_dumpcap_path()
    if dumpcap is None:
        pytest.skip("dumpcap binary unavailable for live loopback STDIO test")
    loopback_ifaces = [
        iface
        for iface in runner.list_interfaces()
        if "loopback" in iface.name.lower() or "npf_loopback" in iface.name.lower()
    ]
    if not loopback_ifaces:
        pytest.skip("Loopback capture interface unavailable on host")
    loopback_name = loopback_ifaces[0].name

    buffer_dir = tmp_path / "stdio_live_buffer"
    errlog_path = tmp_path / "server_live_stderr.log"

    env = dict(os.environ)
    env["PCAP_ALLOWED_DIRECTORIES"] = str(allowed_pcap_dir)
    env["OUTPUT_ALLOWED_DIRECTORY"] = str(output_dir)
    env["BUFFER_DIRECTORY"] = str(buffer_dir)
    env["BUFFER_ENABLED"] = "true"
    env["BUFFER_ROTATION_SECONDS"] = "5"
    env["ENABLE_LIVE_CAPTURE"] = "true"
    env["ALLOWED_CAPTURE_INTERFACES"] = loopback_name
    env["LOG_LEVEL"] = "INFO"

    server_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_wireshark_enterprise"],
        env=env,
        cwd=Path(__file__).resolve().parents[2],
    )

    async def _run_live_client() -> None:
        with errlog_path.open("w", encoding="utf-8") as err_handle:
            async with (
                stdio_client(server_params, errlog=err_handle) as (read_stream, write_stream),
                ClientSession(read_stream, write_stream) as session,
            ):
                await session.initialize()

                started = _extract_tool_json(
                    await session.call_tool(
                        "start_continuous_monitoring",
                        {
                            "interface_id": loopback_name,
                            "authorized": True,
                            "rotation_seconds": 5,
                        },
                    )
                )
                assert started["success"] is True
                assert started["summary"]["state"] == "running"

                try:
                    await anyio.to_thread.run_sync(_send_loopback_burst, 8.5)

                    status = _extract_tool_json(
                        await session.call_tool("get_monitoring_status", {})
                    )
                    assert status["success"] is True
                    assert status["summary"]["state"] == "running"
                    assert status["summary"]["process_alive"] is True
                    assert status["summary"]["uptime_seconds"] > 0
                    assert status["summary"]["total_bytes_captured"] > 0

                    recent = _extract_tool_json(
                        await session.call_tool("analyze_recent_traffic", {"minutes": 5})
                    )
                    assert recent["success"] is True
                    assert recent["summary"]["packet_count"] > 0
                    assert recent["summary"]["has_sufficient_history"] is False

                    conns = _extract_tool_json(
                        await session.call_tool(
                            "get_recent_network_connections",
                            {"minutes": 5, "protocol": "udp"},
                        )
                    )
                    assert conns["success"] is True
                    assert conns["summary"]["packet_count"] > 0

                    alerts = _extract_tool_json(
                        await session.call_tool("get_recent_network_alerts", {"minutes": 5})
                    )
                    assert alerts["success"] is True
                finally:
                    stopped = _extract_tool_json(
                        await session.call_tool("stop_continuous_monitoring", {})
                    )
                    assert stopped["success"] is True
                    assert stopped["summary"]["state"] == "stopped"
                    assert stopped["data"]["monitoring_status"]["process_alive"] is False

    anyio.run(_run_live_client)
    assert errlog_path.read_text(encoding="utf-8").strip()


def test_mcp_stdio_autostart_all_interfaces_monitoring(
    allowed_pcap_dir: Path,
    output_dir: Path,
    tshark_available: Path,
    tmp_path: Path,
) -> None:
    """Verify AUTO_START_CONTINUOUS_MONITORING=true + ALLOWED_CAPTURE_INTERFACES='*' over STDIO."""
    runner = TSharkRunner()
    if runner.resolve_dumpcap_path() is None:
        pytest.skip("dumpcap binary unavailable for auto-start STDIO test")
    if not runner.list_interfaces():
        pytest.skip("No capture interfaces available on host")
    if os.name != "nt":
        diag = InterfaceManager(runner).diagnose_capture_permissions()
        details = diag.get("platform_details", {})
        if (
            isinstance(details, dict)
            and not details.get("is_privileged")
            and not details.get("in_wireshark_group")
            and not details.get("dumpcap_setuid")
        ):
            pytest.skip("Unprivileged POSIX host lacks dumpcap/wireshark capture permissions")

    buffer_dir = tmp_path / "stdio_autostart_buffer"
    errlog_path = tmp_path / "server_autostart_stderr.log"

    env = dict(os.environ)
    env["PCAP_ALLOWED_DIRECTORIES"] = str(allowed_pcap_dir)
    env["OUTPUT_ALLOWED_DIRECTORY"] = str(output_dir)
    env["BUFFER_DIRECTORY"] = str(buffer_dir)
    env["BUFFER_ENABLED"] = "true"
    env["BUFFER_ROTATION_SECONDS"] = "5"
    env["ENABLE_LIVE_CAPTURE"] = "true"
    env["ALLOWED_CAPTURE_INTERFACES"] = "*"
    env["AUTO_START_CONTINUOUS_MONITORING"] = "true"
    env["CONTINUOUS_MONITORING_INTERFACES"] = "*"
    env["LOG_LEVEL"] = "INFO"

    server_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_wireshark_enterprise"],
        env=env,
        cwd=Path(__file__).resolve().parents[2],
    )

    async def _run_autostart_client() -> None:
        with errlog_path.open("w", encoding="utf-8") as err_handle:
            async with (
                stdio_client(server_params, errlog=err_handle) as (read_stream, write_stream),
                ClientSession(read_stream, write_stream) as session,
            ):
                await session.initialize()

                # Monitoring must already be RUNNING without calling start_continuous_monitoring
                status = _extract_tool_json(await session.call_tool("get_monitoring_status", {}))
                assert status["success"] is True
                assert status["summary"]["state"] == "running"
                assert status["summary"]["process_alive"] is True
                assert status["summary"]["interface_count"] >= 1

                ifaces = _extract_tool_json(await session.call_tool("list_capture_interfaces", {}))
                assert ifaces["success"] is True
                assert all(item["allowlisted"] is True for item in ifaces["data"]["interfaces"])

                await anyio.to_thread.run_sync(_send_loopback_burst, 8.5)

                recent = _extract_tool_json(
                    await session.call_tool("analyze_recent_traffic", {"minutes": 5})
                )
                assert recent["success"] is True
                assert recent["summary"]["packet_count"] > 0

                stopped = _extract_tool_json(
                    await session.call_tool("stop_continuous_monitoring", {})
                )
                assert stopped["success"] is True
                assert stopped["summary"]["state"] == "stopped"

    anyio.run(_run_autostart_client)
    assert errlog_path.read_text(encoding="utf-8").strip()
