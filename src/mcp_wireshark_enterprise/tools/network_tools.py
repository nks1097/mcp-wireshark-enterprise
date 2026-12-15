"""Network topology and traffic volume MCP tools (conversations and endpoints)."""

from __future__ import annotations

from functools import partial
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


def register_network_tools(mcp: FastMCP, service: AnalysisService) -> None:
    """Register network conversation and endpoint tools on the FastMCP server."""

    @mcp.tool(
        name="get_conversations",
        description=(
            "Return bounded network conversations sorted by traffic volume for an allowed "
            "PCAP/PCAPNG file."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def get_conversations(
        file_path: str,
        protocol: str = "all",
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Return bounded network conversations sorted by traffic volume.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
            protocol: Conversation table protocol (e.g. `all`, `ip`, `ipv6`, `tcp`, `udp`, `eth`).
            limit: Optional maximum number of conversations to return.
        """
        response = await anyio.to_thread.run_sync(
            partial(service.get_conversations, file_path, protocol=protocol, limit=limit)
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="get_endpoints",
        description=(
            "Return bounded host or port endpoint statistics sorted by traffic volume for "
            "an allowed PCAP/PCAPNG file."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def get_endpoints(
        file_path: str,
        endpoint_type: str = "all",
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Return bounded host/port endpoint statistics sorted by traffic volume.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
            endpoint_type: Endpoint table type (e.g. `all`, `ip`, `ipv6`, `tcp`, `udp`, `eth`).
            limit: Optional maximum number of endpoints to return.
        """
        response = await anyio.to_thread.run_sync(
            partial(service.get_endpoints, file_path, endpoint_type=endpoint_type, limit=limit)
        )
        return response.model_dump(mode="json")
