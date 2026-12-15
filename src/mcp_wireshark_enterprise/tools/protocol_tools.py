"""Protocol-specific MCP tools for hierarchy, DNS, TCP, TLS, and HTTP analysis."""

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


def register_protocol_tools(mcp: FastMCP, service: AnalysisService) -> None:
    """Register protocol analysis tools on the FastMCP server."""

    @mcp.tool(
        name="get_protocol_hierarchy",
        description=(
            "Extract protocol hierarchy frame and byte distribution (`io,phs`) from an "
            "allowed PCAP/PCAPNG file."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def get_protocol_hierarchy(file_path: str) -> dict[str, Any]:
        """Extract protocol hierarchy frame and byte distribution (`io,phs`).

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(
            partial(service.get_protocol_hierarchy, file_path)
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="analyze_dns",
        description=(
            "Analyze DNS queries, response codes (NXDOMAIN/SERVFAIL), record types, "
            "top domains, and suspicious DNS patterns."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def analyze_dns(file_path: str) -> dict[str, Any]:
        """Analyze DNS queries, response codes, top domains, and suspicious patterns.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(partial(service.analyze_dns, file_path))
        return response.model_dump(mode="json")

    @mcp.tool(
        name="analyze_tcp",
        description=(
            "Analyze TCP flows, SYN/ACK handshake completion, resets, retransmissions, "
            "and window anomalies in a PCAP/PCAPNG file."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def analyze_tcp(file_path: str) -> dict[str, Any]:
        """Analyze TCP flows, handshake completion, resets, retransmissions, and window flags.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(partial(service.analyze_tcp, file_path))
        return response.model_dump(mode="json")

    @mcp.tool(
        name="analyze_tls",
        description=(
            "Analyze cleartext TLS handshake metadata including versions, cipher suites, "
            "SNI hostnames, ALPN, and certificate SANs without decryption."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def analyze_tls(file_path: str) -> dict[str, Any]:
        """Analyze cleartext TLS handshake metadata (versions, ciphers, SNI, ALPN, SANs).

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(partial(service.analyze_tls, file_path))
        return response.model_dump(mode="json")

    @mcp.tool(
        name="analyze_http",
        description=(
            "Analyze HTTP methods, hosts, status codes, and URIs with automatic "
            "redaction of credentials, cookies, and authorization tokens."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def analyze_http(file_path: str) -> dict[str, Any]:
        """Analyze HTTP requests/responses with automatic credential and cookie redaction.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(partial(service.analyze_http, file_path))
        return response.model_dump(mode="json")
