"""SOC/DFIR reporting and redacted JSON export MCP tools."""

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
_EXPORT_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


def register_reporting_tools(mcp: FastMCP, service: AnalysisService) -> None:
    """Register technical report, executive report, and JSON export tools."""

    @mcp.tool(
        name="generate_network_report",
        description=(
            "Generate a structured technical DFIR/SOC network analysis report from either "
            "a PCAP/PCAPNG file path or a stored analysis_id."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def generate_network_report(
        file_path: str | None = None,
        analysis_id: str | None = None,
        title: str | None = None,
    ) -> dict[str, Any]:
        """Generate a technical DFIR/SOC report from a PCAP file or stored analysis_id.

        Args:
            file_path: Optional path to an allowed PCAP/PCAPNG file.
            analysis_id: Optional UUID of a previously stored analysis record.
            title: Optional custom report title.
        """
        response = await anyio.to_thread.run_sync(
            partial(
                service.generate_network_report,
                file_path=file_path,
                analysis_id=analysis_id,
                title=title,
            )
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="generate_executive_report",
        description=(
            "Generate an executive-level risk and findings summary report from either "
            "a PCAP/PCAPNG file path or a stored analysis_id."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def generate_executive_report(
        file_path: str | None = None,
        analysis_id: str | None = None,
        title: str | None = None,
    ) -> dict[str, Any]:
        """Generate an executive risk summary report from a PCAP file or stored analysis_id.

        Args:
            file_path: Optional path to an allowed PCAP/PCAPNG file.
            analysis_id: Optional UUID of a previously stored analysis record.
            title: Optional custom report title.
        """
        response = await anyio.to_thread.run_sync(
            partial(
                service.generate_executive_report,
                file_path=file_path,
                analysis_id=analysis_id,
                title=title,
            )
        )
        return response.model_dump(mode="json")

    @mcp.tool(
        name="export_analysis_json",
        description=(
            "Export a redacted analysis JSON report strictly inside the configured "
            "OUTPUT_ALLOWED_DIRECTORY from a PCAP/PCAPNG file or stored analysis_id."
        ),
        annotations=_EXPORT_ANNOTATIONS,
    )
    async def export_analysis_json(
        output_filename: str,
        file_path: str | None = None,
        analysis_id: str | None = None,
        overwrite: bool = False,
    ) -> dict[str, Any]:
        """Export a redacted analysis JSON report strictly inside OUTPUT_ALLOWED_DIRECTORY.

        Args:
            output_filename: Target filename (resolved strictly inside output directory).
            file_path: Optional path to an allowed PCAP/PCAPNG file.
            analysis_id: Optional UUID of a previously stored analysis record.
            overwrite: Whether to overwrite an existing export file with the same name.
        """
        response = await anyio.to_thread.run_sync(
            partial(
                service.export_analysis_json,
                output_filename,
                file_path=file_path,
                analysis_id=analysis_id,
                overwrite=overwrite,
            )
        )
        return response.model_dump(mode="json")
