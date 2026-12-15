"""Packet-level and capture-overview MCP tools for PCAP/PCAPNG inspection."""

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


def register_packet_tools(mcp: FastMCP, service: AnalysisService) -> None:
    """Register capture overview and packet inspection tools on the FastMCP server."""

    @mcp.tool(
        name="get_capture_file_info",
        description=(
            "Return integrity hashes (SHA-256), link encapsulation, packet count, "
            "capture duration, and file metadata for an allowed PCAP/PCAPNG file."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def get_capture_file_info(file_path: str) -> dict[str, Any]:
        """Return capture integrity hashes, encapsulation, packet count, and duration metadata.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(partial(service.get_capture_file_info, file_path))
        return response.model_dump(mode="json")

    @mcp.tool(
        name="analyze_capture",
        description=(
            "Run high-level PCAP/PCAPNG triage including file metadata, protocol hierarchy, "
            "top talkers, conversations, and initial anomaly indicators."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def analyze_capture(file_path: str) -> dict[str, Any]:
        """Run high-level capture triage: metadata, protocol hierarchy, talkers, and anomalies.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(partial(service.analyze_capture, file_path))
        return response.model_dump(mode="json")

    @mcp.tool(
        name="get_packet_details",
        description=(
            "Inspect bounded, credential-redacted packet summaries or specific validated "
            "TShark fields for an allowed PCAP/PCAPNG file."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def get_packet_details(
        file_path: str,
        packet_numbers: list[int] | None = None,
        fields: list[str] | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Inspect bounded, redacted packet summaries or validated TShark fields.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
            packet_numbers: Optional list of 1-based packet frame numbers to inspect.
            fields: Optional list of validated TShark `-e` field names to extract.
            limit: Optional maximum number of packets to return (capped by server policy).
        """
        response = await anyio.to_thread.run_sync(
            partial(
                service.get_packet_details,
                file_path,
                packet_numbers=packet_numbers,
                fields=fields,
                limit=limit,
            )
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="filter_packets",
        description=(
            "Filter packets in an allowed PCAP/PCAPNG file using a strictly validated "
            "Wireshark display filter (`-Y`) with bounded, redacted results."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def filter_packets(
        file_path: str,
        display_filter: str,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Filter packets using a validated Wireshark display filter (`-Y`).

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
            display_filter: Validated Wireshark display filter expression.
            limit: Optional maximum number of matching packets to return.
        """
        response = await anyio.to_thread.run_sync(
            partial(service.filter_packets, file_path, display_filter, limit=limit)
        )
        return response.model_dump(mode="json")
