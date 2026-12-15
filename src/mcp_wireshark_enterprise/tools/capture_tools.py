"""Policy-gated live packet capture MCP tools."""

from __future__ import annotations

from functools import partial
from typing import Any

import anyio
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from mcp_wireshark_enterprise.services.analysis_service import AnalysisService

_START_CAPTURE_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=True,
)
_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)
_STOP_CAPTURE_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


def register_capture_tools(mcp: FastMCP, service: AnalysisService) -> None:
    """Register gated live packet capture lifecycle tools on FastMCP."""

    @mcp.tool(
        name="start_live_capture",
        description=(
            "Start a policy-gated, resource-bounded live packet capture on an allowlisted "
            "interface. Requires ENABLE_LIVE_CAPTURE=true and authorized=true."
        ),
        annotations=_START_CAPTURE_ANNOTATIONS,
    )
    async def start_live_capture(
        interface_id: str,
        authorized: bool = False,
        duration_seconds: int | None = None,
        max_packets: int | None = None,
        max_file_size_mb: int | None = None,
        capture_filter: str | None = None,
    ) -> dict[str, Any]:
        """Start a policy-gated, resource-bounded live capture on an allowlisted interface.

        Args:
            interface_id: Allowlisted interface ID, name, or index.
            authorized: Explicit confirmation flag (must be True to start capture).
            duration_seconds: Optional duration cap (clamped to server policy maximum).
            max_packets: Optional packet count cap (clamped to server policy maximum).
            max_file_size_mb: Optional file size cap in MB (clamped to server policy maximum).
            capture_filter: Optional validated BPF capture filter expression.
        """
        response = await anyio.to_thread.run_sync(
            partial(
                service.start_live_capture,
                interface_id,
                authorized=authorized,
                duration_seconds=duration_seconds,
                max_packets=max_packets,
                max_file_size_mb=max_file_size_mb,
                capture_filter=capture_filter,
            )
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="get_live_capture_status",
        description=(
            "Retrieve current execution state, packet count, and file size counters for "
            "a live capture session by capture_id."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def get_live_capture_status(capture_id: str) -> dict[str, Any]:
        """Retrieve current status and byte/packet counters for a capture session.

        Args:
            capture_id: UUID of the live capture session.
        """
        response = await anyio.to_thread.run_sync(
            partial(service.get_live_capture_status, capture_id)
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="stop_live_capture",
        description=(
            "Stop an active live capture session cleanly and collect final output file statistics."
        ),
        annotations=_STOP_CAPTURE_ANNOTATIONS,
    )
    async def stop_live_capture(capture_id: str) -> dict[str, Any]:
        """Stop an active live capture session safely and collect output file statistics.

        Args:
            capture_id: UUID of the live capture session to stop.
        """
        response = await anyio.to_thread.run_sync(partial(service.stop_live_capture, capture_id))
        return response.model_dump(mode="json")

    @mcp.tool(
        name="analyze_live_capture",
        description=(
            "Analyze the PCAP artifact produced by a live capture session (during or after "
            "capture) using full correlation or a targeted analyzer mode."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def analyze_live_capture(
        capture_id: str,
        analysis_type: str = "full",
    ) -> dict[str, Any]:
        """Analyze a live capture artifact once valid on disk.

        Args:
            capture_id: UUID of the live capture session.
            analysis_type: Analysis mode (`full`, `overview`, `capture`, `file_info`,
                `dns`, `tcp`, `udp`, `tls`, `http`, `anomalies`, `port_scanning`,
                `c2_beaconing`, `dns_tunneling`, `data_exfiltration`, `lateral_movement`,
                or `dos_patterns`).
        """
        response = await anyio.to_thread.run_sync(
            partial(service.analyze_live_capture, capture_id, analysis_type=analysis_type)
        )
        return response.model_dump(mode="json")
