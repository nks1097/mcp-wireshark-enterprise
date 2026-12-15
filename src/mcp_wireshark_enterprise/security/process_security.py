"""Subprocess argument and executable path validation for TShark/Dumpcap/Capinfos."""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Sequence
from pathlib import Path

from mcp_wireshark_enterprise.utils.exceptions import ValidationError

_DISALLOWED_CONTROL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

# Flags that allow Lua scripts, profile overrides, or arbitrary preference injection
_BLOCKED_SHORT_FLAG_PREFIXES: tuple[str, ...] = ("-X", "-o", "-C")
_BLOCKED_LONG_FLAG_PREFIXES: tuple[str, ...] = (
    "--lua-script",
    "--pref",
    "--config-profile",
    "--temp-dir",
    "--log-file",
    "--export-objects",
)

# Value flags whose immediate operand must never look like an option flag
_NON_FLAG_VALUE_FLAGS: frozenset[str] = frozenset({"-Y", "-f", "-e", "-i", "-r", "-w", "-z"})


def validate_tshark_args(args: Sequence[str]) -> list[str]:
    """Validate TShark/Dumpcap CLI arguments against injection and unsafe flags."""
    if isinstance(args, (str, bytes)):
        raise ValidationError("TShark arguments must be provided as a sequence of strings.")

    arg_list = list(args)
    if not arg_list:
        raise ValidationError("TShark argument list must not be empty.")

    validated: list[str] = []
    expect_value_for: str | None = None

    for index, raw_arg in enumerate(arg_list):
        if not isinstance(raw_arg, str):
            raise ValidationError(
                f"TShark argument at index {index} must be a string.",
                details={"index": index},
            )
        if _DISALLOWED_CONTROL_RE.search(raw_arg):
            raise ValidationError(
                f"TShark argument at index {index} contains null byte or control character.",
                details={"index": index},
            )

        if expect_value_for is not None:
            if not raw_arg.strip():
                raise ValidationError(
                    f"Operand for TShark flag '{expect_value_for}' must not be empty.",
                    details={"flag": expect_value_for, "index": index},
                )
            if raw_arg.startswith("-"):
                raise ValidationError(
                    f"Operand for TShark flag '{expect_value_for}' must not start with '-'.",
                    details={"flag": expect_value_for, "index": index},
                )
            expect_value_for = None
            validated.append(raw_arg)
            continue

        lowered = raw_arg.lower()
        for blocked_prefix in _BLOCKED_SHORT_FLAG_PREFIXES:
            if raw_arg == blocked_prefix or raw_arg.startswith(blocked_prefix):
                raise ValidationError(
                    f"Disallowed TShark flag '{blocked_prefix}' "
                    "(preference/script injection guard).",
                    details={"flag": raw_arg, "index": index},
                )

        for blocked_long in _BLOCKED_LONG_FLAG_PREFIXES:
            if lowered == blocked_long or lowered.startswith(f"{blocked_long}="):
                raise ValidationError(
                    f"Disallowed TShark option '{raw_arg}'.",
                    details={"flag": raw_arg, "index": index},
                )

        if raw_arg in _NON_FLAG_VALUE_FLAGS:
            expect_value_for = raw_arg

        validated.append(raw_arg)

    if expect_value_for is not None:
        raise ValidationError(
            f"TShark flag '{expect_value_for}' is missing its required operand.",
            details={"flag": expect_value_for},
        )

    return validated


def validate_executable_path(path: str | Path) -> Path:
    """Verify an executable path is free of traversal/control chars and points to a regular file."""
    if not isinstance(path, (str, Path)):
        raise ValidationError("Executable path must be a string or Path.")

    text = str(path)
    if "\x00" in text or re.search(r"[\x00-\x1f\x7f]", text):
        raise ValidationError("Executable path contains null bytes or control characters.")

    stripped = text.strip()
    if not stripped:
        raise ValidationError("Executable path must not be empty.")

    if ".." in Path(stripped).parts or ".." in re.split(r"[/\\]+", stripped):
        raise ValidationError(
            "Executable path must not contain path traversal ('..') segments.",
            details={"path": stripped},
        )

    candidate = Path(stripped).expanduser()
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise ValidationError(
            f"Executable path does not exist or cannot be resolved: {stripped}",
            details={"path": stripped},
        ) from exc

    try:
        file_stat = resolved.stat()
    except OSError as exc:
        raise ValidationError(
            f"Unable to inspect executable path: {resolved}",
            details={"path": str(resolved)},
        ) from exc

    if not stat.S_ISREG(file_stat.st_mode) or not resolved.is_file():
        raise ValidationError(
            f"Executable path is not a regular file: {resolved}",
            details={"path": str(resolved)},
        )

    if os.name != "nt" and not os.access(resolved, os.X_OK):
        raise ValidationError(
            f"Executable path is not marked executable: {resolved}",
            details={"path": str(resolved)},
        )

    return resolved
