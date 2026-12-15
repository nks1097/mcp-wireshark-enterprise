"""Advanced threat detection and multi-signal correlation MCP tools."""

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


def register_detection_tools(mcp: FastMCP, service: AnalysisService) -> None:
    """Register advanced TCP/UDP threat detection and correlation tools on FastMCP."""

    @mcp.tool(
        name="detect_port_scanning",
        description=(
            "Detect TCP SYN, RST, and UDP port scanning patterns using configured "
            "distinct-port thresholds."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def detect_port_scanning(file_path: str) -> dict[str, Any]:
        """Detect TCP SYN/RST/UDP port scanning patterns.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(partial(service.detect_port_scanning, file_path))
        return response.model_dump(mode="json")

    @mcp.tool(
        name="detect_c2_beaconing",
        description=(
            "Detect periodic C2-like connection intervals and payload size consistency "
            "using inter-arrival jitter thresholds."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def detect_c2_beaconing(file_path: str) -> dict[str, Any]:
        """Detect periodic C2-like connection intervals and payload size consistency.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(partial(service.detect_c2_beaconing, file_path))
        return response.model_dump(mode="json")

    @mcp.tool(
        name="detect_dns_tunneling",
        description=(
            "Detect high-entropy subdomains, abnormally long labels, and TXT/NULL-heavy "
            "DNS tunneling patterns."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def detect_dns_tunneling(file_path: str) -> dict[str, Any]:
        """Detect high-entropy, long-subdomain, or TXT/NULL-heavy DNS tunneling patterns.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(partial(service.detect_dns_tunneling, file_path))
        return response.model_dump(mode="json")

    @mcp.tool(
        name="detect_data_exfiltration",
        description=(
            "Detect high-volume outbound internal-to-external byte transfer asymmetries "
            "exceeding configured exfiltration thresholds."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def detect_data_exfiltration(file_path: str) -> dict[str, Any]:
        """Detect high-volume outbound internal-to-external transfer asymmetries.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(
            partial(service.detect_data_exfiltration, file_path)
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="detect_lateral_movement",
        description=(
            "Detect internal-to-internal fan-out across administrative and remote "
            "execution ports (SMB, RDP, WinRM, SSH, WMI/RPC)."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def detect_lateral_movement(file_path: str) -> dict[str, Any]:
        """Detect internal-to-internal fan-out across administrative/lateral ports.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(
            partial(service.detect_lateral_movement, file_path)
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="detect_dos_patterns",
        description=(
            "Detect high-PPS packet bursts and SYN flood indicators for defensive triage."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def detect_dos_patterns(file_path: str) -> dict[str, Any]:
        """Detect high-PPS packet bursts and SYN flood indicators for defensive triage.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(partial(service.detect_dos_patterns, file_path))
        return response.model_dump(mode="json")

    @mcp.tool(
        name="analyze_tcp_udp_behavior",
        description=(
            "Combine TCP/UDP protocol metrics with statistical traffic behavior analysis "
            "to surface transport anomalies."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def analyze_tcp_udp_behavior(file_path: str) -> dict[str, Any]:
        """Combine TCP/UDP protocol metrics with statistical traffic behavior analysis.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(
            partial(service.analyze_tcp_udp_behavior, file_path)
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="correlate_network_threats",
        description=(
            "Run all relevant protocol analyzers and threat detectors on a PCAP/PCAPNG "
            "file and correlate findings into evidence-backed threat clusters."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def correlate_network_threats(file_path: str) -> dict[str, Any]:
        """Run all relevant analyzers/detectors and correlate findings into threat chains.

        Args:
            file_path: Path to a PCAP/PCAPNG file inside an allowed directory.
        """
        response = await anyio.to_thread.run_sync(
            partial(service.correlate_network_threats, file_path)
        )
        return response.model_dump(mode="json")
