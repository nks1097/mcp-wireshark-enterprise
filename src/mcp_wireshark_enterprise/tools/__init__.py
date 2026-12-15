"""MCP tool registration package for MCP Wireshark Enterprise."""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from mcp_wireshark_enterprise.services.analysis_service import AnalysisService
from mcp_wireshark_enterprise.tools.capture_tools import register_capture_tools
from mcp_wireshark_enterprise.tools.detection_tools import register_detection_tools
from mcp_wireshark_enterprise.tools.diagnostic_tools import register_diagnostic_tools
from mcp_wireshark_enterprise.tools.monitoring_tools import register_monitoring_tools
from mcp_wireshark_enterprise.tools.network_tools import register_network_tools
from mcp_wireshark_enterprise.tools.packet_tools import register_packet_tools
from mcp_wireshark_enterprise.tools.protocol_tools import register_protocol_tools
from mcp_wireshark_enterprise.tools.reporting_tools import register_reporting_tools
from mcp_wireshark_enterprise.tools.threat_hunting_tools import register_threat_hunting_tools

__all__ = [
    "register_all_tools",
    "register_capture_tools",
    "register_detection_tools",
    "register_diagnostic_tools",
    "register_monitoring_tools",
    "register_network_tools",
    "register_packet_tools",
    "register_protocol_tools",
    "register_reporting_tools",
    "register_threat_hunting_tools",
]


def register_all_tools(mcp: FastMCP, service: AnalysisService) -> None:
    """Register all 39 MCP Wireshark Enterprise tools on the given FastMCP server."""
    register_diagnostic_tools(mcp, service)
    register_packet_tools(mcp, service)
    register_protocol_tools(mcp, service)
    register_network_tools(mcp, service)
    register_threat_hunting_tools(mcp, service)
    register_capture_tools(mcp, service)
    register_monitoring_tools(mcp, service)
    register_reporting_tools(mcp, service)
    register_detection_tools(mcp, service)
