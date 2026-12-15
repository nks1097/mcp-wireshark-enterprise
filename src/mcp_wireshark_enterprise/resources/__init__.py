"""MCP resource and prompt registry package for MCP Wireshark Enterprise."""

from __future__ import annotations

from mcp_wireshark_enterprise.resources.resource_registry import (
    register_prompts,
    register_resources,
    register_resources_and_prompts,
)

__all__ = [
    "register_prompts",
    "register_resources",
    "register_resources_and_prompts",
]
