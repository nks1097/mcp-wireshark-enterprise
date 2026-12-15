"""Policy-gated continuous monitoring and temporal traffic analysis MCP tools."""

from __future__ import annotations

from functools import partial
from typing import Any

import anyio
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from mcp_wireshark_enterprise.services.analysis_service import AnalysisService

_START_MONITORING_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=True,
)
_STOP_MONITORING_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)
_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


def register_monitoring_tools(mcp: FastMCP, service: AnalysisService) -> None:
    """Register continuous monitoring and temporal analysis tools on FastMCP."""

    @mcp.tool(
        name="start_continuous_monitoring",
        description=(
            "Start policy-gated continuous ring-buffer monitoring on one, several, or all "
            "allowlisted interfaces ('all'/'*', single ID/name, or comma-separated list) using "
            "Dumpcap with bounded rotation, retention, size, and file count limits. "
            "Requires ENABLE_LIVE_CAPTURE=true and authorized=true."
        ),
        annotations=_START_MONITORING_ANNOTATIONS,
    )
    async def start_continuous_monitoring(
        interface_id: str = "all",
        authorized: bool = False,
        capture_filter: str | None = None,
        rotation_seconds: int | None = None,
        retention_minutes: int | None = None,
        max_size_mb: int | None = None,
        max_files: int | None = None,
    ) -> dict[str, Any]:
        """Start policy-gated continuous circular-buffer packet monitoring.

        Args:
            interface_id: Allowlisted interface ID/name/index, comma-separated list, or 'all'/'*'.
            authorized: Explicit confirmation flag (must be True to start monitoring).
            capture_filter: Optional validated BPF capture filter expression.
            rotation_seconds: Optional segment rotation interval in seconds.
            retention_minutes: Optional ring-buffer retention window in minutes.
            max_size_mb: Optional total ring-buffer size cap in MB.
            max_files: Optional maximum rotating segment files to retain.
        """
        response = await anyio.to_thread.run_sync(
            partial(
                service.start_continuous_monitoring,
                interface_id,
                authorized=authorized,
                capture_filter=capture_filter,
                rotation_seconds=rotation_seconds,
                retention_minutes=retention_minutes,
                max_size_mb=max_size_mb,
                max_files=max_files,
            )
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="stop_continuous_monitoring",
        description=(
            "Stop the active continuous monitoring Dumpcap process and watchdog cleanly "
            "while preserving existing circular buffer segments for temporal queries."
        ),
        annotations=_STOP_MONITORING_ANNOTATIONS,
    )
    async def stop_continuous_monitoring() -> dict[str, Any]:
        """Stop active continuous monitoring cleanly and return final counters."""
        response = await anyio.to_thread.run_sync(service.stop_continuous_monitoring)
        return response.model_dump(mode="json")

    @mcp.tool(
        name="get_monitoring_status",
        description=(
            "Retrieve current continuous monitoring state, uptime, restart count, "
            "captured byte counters, and circular buffer time coverage."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def get_monitoring_status() -> dict[str, Any]:
        """Return continuous monitoring health, uptime, and circular buffer coverage."""
        response = await anyio.to_thread.run_sync(service.get_monitoring_status)
        return response.model_dump(mode="json")

    @mcp.tool(
        name="analyze_recent_traffic",
        description=(
            "Slice and analyze buffered network traffic from the trailing N minutes "
            "(1-10080) across circular buffer segments using full correlation or a "
            "targeted analyzer focus mode."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def analyze_recent_traffic(
        minutes: int = 5,
        focus: str = "all",
    ) -> dict[str, Any]:
        """Analyze recent buffered network traffic over the trailing minutes window.

        Args:
            minutes: Trailing time window in minutes (1 to 10080).
            focus: Analysis mode (`all`, `overview`, `dns`, `tcp`, `udp`, `tls`, `http`,
                `anomalies`, `port_scanning`, `c2_beaconing`, `dns_tunneling`,
                `data_exfiltration`, `lateral_movement`, or `dos_patterns`).
        """
        response = await anyio.to_thread.run_sync(
            partial(service.analyze_recent_traffic, minutes, focus=focus)
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="get_recent_network_connections",
        description=(
            "Extract TCP/UDP conversations observed in buffered traffic over the trailing "
            "N minutes, with optional IP, port, protocol, and limit filters."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def get_recent_network_connections(
        minutes: int = 5,
        ip_address: str | None = None,
        port: int | None = None,
        protocol: str = "all",
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Extract recent network conversations over the trailing minutes window.

        Args:
            minutes: Trailing time window in minutes (1 to 10080).
            ip_address: Optional IPv4/IPv6 endpoint filter.
            port: Optional TCP/UDP port filter (1 to 65535).
            protocol: Transport filter (`all`, `tcp`, or `udp`).
            limit: Optional maximum number of conversations to return.
        """
        response = await anyio.to_thread.run_sync(
            partial(
                service.get_recent_network_connections,
                minutes,
                ip_address=ip_address,
                port=port,
                protocol=protocol,
                limit=limit,
            )
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="get_recent_network_alerts",
        description=(
            "Retrieve deduplicated security findings and alerts from recent temporal "
            "traffic analysis over the trailing N minutes, optionally filtered by "
            "minimum severity."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def get_recent_network_alerts(
        minutes: int = 15,
        min_severity: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve deduplicated security alerts within the trailing minutes window.

        Args:
            minutes: Trailing time window in minutes (1 to 10080).
            min_severity: Optional minimum severity filter (`informational`, `low`,
                `medium`, `high`, or `critical`).
        """
        response = await anyio.to_thread.run_sync(
            partial(service.get_recent_network_alerts, minutes, min_severity=min_severity)
        )
        return response.model_dump(mode="json")
