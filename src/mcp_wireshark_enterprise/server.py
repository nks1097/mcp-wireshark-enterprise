"""FastMCP server assembly, lifecycle management, and STDIO entrypoint."""

from __future__ import annotations

import atexit
import weakref
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import anyio
from mcp.server.fastmcp import FastMCP

from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.resources import register_resources_and_prompts
from mcp_wireshark_enterprise.services.analysis_service import AnalysisService
from mcp_wireshark_enterprise.tools import register_all_tools
from mcp_wireshark_enterprise.utils.logger import configure_logging, get_logger

_LOGGER = get_logger("server")

_SERVER_INSTRUCTIONS = (
    "MCP Wireshark Enterprise provides read-only PCAP/PCAPNG forensic analysis, "
    "threat hunting, multi-signal correlation, SOC/executive reporting, "
    "policy-gated live packet capture, and continuous circular-buffer monitoring "
    "with temporal traffic analysis via TShark/Dumpcap. "
    "Only report findings and metrics returned directly by tool outputs."
)


def _register_weak_atexit_shutdown(service: AnalysisService) -> None:
    """Ensure active captures and continuous monitoring stop on exit without pinning instances."""
    service_ref = weakref.ref(service)

    def _cleanup() -> None:
        instance = service_ref()
        if instance is not None:
            try:
                instance.shutdown()
            except Exception as exc:
                _LOGGER.warning("Error during atexit service shutdown: %s", exc)

    atexit.register(_cleanup)


def create_server(
    settings: Settings | None = None,
    service: AnalysisService | None = None,
) -> tuple[FastMCP, AnalysisService]:
    """Create and configure the FastMCP server with all 39 tools, 4 resources, and 5 prompts."""
    active_settings = settings or (service.settings if service is not None else get_settings())
    active_service = service or AnalysisService(settings=active_settings)

    @asynccontextmanager
    async def _lifespan(_app: FastMCP) -> AsyncIterator[None]:
        await anyio.to_thread.run_sync(active_service.auto_start_monitoring_if_configured)
        try:
            yield
        finally:
            try:
                stopped = active_service.shutdown()
                if stopped:
                    _LOGGER.info("Stopped %d active capture(s) during shutdown.", len(stopped))
            except Exception as exc:
                _LOGGER.warning("Error stopping captures during lifespan shutdown: %s", exc)

    mcp = FastMCP(
        name="mcp-wireshark-enterprise",
        instructions=_SERVER_INSTRUCTIONS,
        log_level=active_settings.log_level,
        lifespan=_lifespan,
    )
    # Re-apply STDERR-only structured logging after FastMCP initialization.
    configure_logging(active_settings.log_level)

    register_all_tools(mcp, active_service)
    register_resources_and_prompts(mcp, active_service)
    _register_weak_atexit_shutdown(active_service)

    return mcp, active_service


create_mcp_server = create_server


def main() -> None:
    """Configure STDERR-only logging and run the MCP server over STDIO."""
    settings = get_settings()
    configure_logging(settings.log_level)

    mcp, service = create_server(settings=settings)
    try:
        mcp.run(transport="stdio")
    finally:
        try:
            service.shutdown()
        except Exception as exc:
            _LOGGER.warning("Error during final service shutdown: %s", exc)


if __name__ == "__main__":
    main()
