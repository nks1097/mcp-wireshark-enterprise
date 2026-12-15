"""Diagnostic MCP tools for TShark availability, environment, and capture interfaces."""

from __future__ import annotations

from typing import Any

import anyio
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from mcp_wireshark_enterprise.services.analysis_service import AnalysisService

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


def register_diagnostic_tools(mcp: FastMCP, service: AnalysisService) -> None:
    """Register diagnostic and environment inspection tools on the FastMCP server."""

    @mcp.tool(
        name="get_tshark_version",
        description=(
            "Return the installed TShark executable path, version string, and build metadata."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def get_tshark_version() -> dict[str, Any]:
        """Return installed TShark binary path and version metadata."""
        response = await anyio.to_thread.run_sync(service.get_tshark_version)
        return response.model_dump(mode="json")

    @mcp.tool(
        name="get_wireshark_environment",
        description=(
            "Inspect TShark, Dumpcap, Capinfos, packet capture permissions, and active "
            "security policy limits without starting any capture."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def get_wireshark_environment() -> dict[str, Any]:
        """Inspect TShark/Dumpcap/Npcap capabilities and server policy configuration."""
        response = await anyio.to_thread.run_sync(service.get_wireshark_environment)
        return response.model_dump(mode="json")

    @mcp.tool(
        name="list_capture_interfaces",
        description=(
            "List local network capture interfaces along with their allowlist status and "
            "live capture policy availability."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def list_capture_interfaces() -> dict[str, Any]:
        """List local network capture interfaces and their allowlist status."""
        response = await anyio.to_thread.run_sync(service.list_capture_interfaces)
        return response.model_dump(mode="json")
