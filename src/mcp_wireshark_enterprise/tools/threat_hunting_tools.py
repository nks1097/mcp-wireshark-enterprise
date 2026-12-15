"""Threat-hunting and IOC search MCP tools for PCAP/PCAPNG captures."""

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


def register_threat_hunting_tools(mcp: FastMCP, service: AnalysisService) -> None:
    """Register IOC search and statistical anomaly hunting tools on FastMCP."""

    @mcp.tool(
        name="search_ip_in_capture",
        description=(
            "Search packets involving a validated IPv4 or IPv6 address in an allowed "
            "PCAP/PCAPNG file with bounded, redacted results."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def search_ip_in_capture(
        file_path: str,
        ip_address: str,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Search packets involving a validated IPv4 or IPv6 address.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
            ip_address: Validated IPv4 or IPv6 address to search for.
            limit: Optional maximum number of matching packets to return.
        """
        response = await anyio.to_thread.run_sync(
            partial(service.search_ip_in_capture, file_path, ip_address, limit=limit)
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="search_domain_in_capture",
        description=(
            "Search DNS queries, HTTP Host headers, and TLS SNI records matching a "
            "validated domain name in an allowed PCAP/PCAPNG file."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def search_domain_in_capture(
        file_path: str,
        domain: str,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Search DNS queries, HTTP Host headers, and TLS SNI matching a validated domain.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
            domain: Validated domain or hostname to search for.
            limit: Optional maximum number of matching packets to return.
        """
        response = await anyio.to_thread.run_sync(
            partial(service.search_domain_in_capture, file_path, domain, limit=limit)
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="search_indicator_in_capture",
        description=(
            "Search packets matching an IOC such as an IP address, domain, MAC address, "
            "TCP/UDP port, URI fragment, or protocol name."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def search_indicator_in_capture(
        file_path: str,
        indicator: str,
        indicator_type: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Search packets matching an IOC (IP, domain, MAC, port, URI, or protocol).

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
            indicator: Indicator value to search for in the capture.
            indicator_type: Optional explicit type (`ip`, `domain`, `mac`, `port`, `uri`,
                or `protocol`).
            limit: Optional maximum number of matching packets to return.
        """
        response = await anyio.to_thread.run_sync(
            partial(
                service.search_indicator_in_capture,
                file_path,
                indicator,
                indicator_type=indicator_type,
                limit=limit,
            )
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="detect_network_anomalies",
        description=(
            "Run statistical traffic baseline and anomaly detection across an allowed "
            "PCAP/PCAPNG capture."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def detect_network_anomalies(file_path: str) -> dict[str, Any]:
        """Run statistical baseline and anomaly detection across capture traffic.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(
            partial(service.detect_network_anomalies, file_path)
        )
        return response.model_dump(mode="json")
