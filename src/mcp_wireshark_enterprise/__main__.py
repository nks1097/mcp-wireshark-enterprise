"""Module entrypoint (`python -m mcp_wireshark_enterprise` / `mcp-wireshark-enterprise`)."""

from __future__ import annotations

import importlib
from collections.abc import Callable
from typing import cast


def main() -> None:
    """Invoke the MCP Wireshark Enterprise server entrypoint."""
    server_module = importlib.import_module("mcp_wireshark_enterprise.server")
    server_main = cast(Callable[[], None], server_module.main)
    server_main()


if __name__ == "__main__":
    main()
