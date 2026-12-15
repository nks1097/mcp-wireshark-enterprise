"""Separated validators for Wireshark display filters (-Y) and libpcap BPF capture filters (-f)."""

from __future__ import annotations

import re

from mcp_wireshark_enterprise.utils.exceptions import FilterValidationError

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_DISALLOWED_SHELL_TOKENS: tuple[str, ...] = (";", "&&", "||", "`", "$(", "${", ">", "<")

# Display-filter-only syntax indicators that must be rejected in libpcap BPF capture filters
_BPF_DISALLOWED_OPERATOR_RE = re.compile(r"(==|~=)")
_BPF_DISALLOWED_KEYWORD_RE = re.compile(r"\b(?:contains|matches)\b", re.IGNORECASE)
_WIRESHARK_PROTOCOL_PREFIX_RE = re.compile(
    r"\b(?:frame|eth|ip|ipv6|tcp|udp|http|http2|https|dns|tls|ssl|icmp|icmpv6|arp|"
    r"smb|smb2|ssh|rdp|ftp|smtp|dhcp|bootp|wlan|vlan|data|nbss|tpkt)\.[a-z0-9_.-]+",
    re.IGNORECASE,
)


def _check_balanced_delimiters(expr: str) -> None:
    """Validate balanced single/double quotes and unquoted parentheses/brackets."""
    in_quote: str | None = None
    paren_depth = 0
    bracket_depth = 0
    escaped = False

    for ch in expr:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            if in_quote is not None:
                escaped = True
            continue
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            continue

        if ch in {'"', "'"}:
            in_quote = ch
        elif ch == "|":
            raise FilterValidationError(
                "Filter contains disallowed unquoted '|' character.",
                details={"character": "|"},
            )
        elif ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth -= 1
            if paren_depth < 0:
                raise FilterValidationError("Filter has unmatched closing parenthesis ')'.")
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth -= 1
            if bracket_depth < 0:
                raise FilterValidationError("Filter has unmatched closing bracket ']'.")

    if escaped:
        raise FilterValidationError("Filter ends with a dangling escape character.")
    if in_quote is not None:
        raise FilterValidationError(f"Filter has an unclosed {in_quote} quote.")
    if paren_depth != 0:
        raise FilterValidationError("Filter has unbalanced parentheses.")
    if bracket_depth != 0:
        raise FilterValidationError("Filter has unbalanced square brackets.")


def _validate_common_filter(expr: str, *, max_length: int, filter_kind: str) -> str:
    """Apply shared safety validations to display and capture filter strings."""
    if not isinstance(expr, str):
        raise FilterValidationError(
            f"{filter_kind} must be a string.",
            details={"filter_kind": filter_kind},
        )
    if _CONTROL_CHAR_RE.search(expr):
        raise FilterValidationError(
            f"{filter_kind} contains disallowed control characters, newlines, or null bytes.",
            details={"filter_kind": filter_kind},
        )

    cleaned = expr.strip()
    if not cleaned:
        raise FilterValidationError(
            f"{filter_kind} must not be empty or whitespace-only.",
            details={"filter_kind": filter_kind},
        )
    if len(cleaned) > max_length:
        raise FilterValidationError(
            f"{filter_kind} exceeds maximum length of {max_length} characters.",
            details={"filter_kind": filter_kind, "max_length": max_length, "length": len(cleaned)},
        )
    if cleaned.startswith("-"):
        raise FilterValidationError(
            f"{filter_kind} must not start with '-' (argument injection guard).",
            details={"filter_kind": filter_kind},
        )

    for token in _DISALLOWED_SHELL_TOKENS:
        if token in cleaned:
            raise FilterValidationError(
                f"{filter_kind} contains disallowed shell metacharacter '{token}'.",
                details={"filter_kind": filter_kind, "token": token},
            )

    _check_balanced_delimiters(cleaned)
    return cleaned


def validate_display_filter(expr: str, *, max_length: int = 1024) -> str:
    """Validate a Wireshark/TShark display filter (`-Y`).

    Use Wireshark logical keywords (`and`, `or`, `not`, `gt`, `lt`) rather than
    shell-like tokens (`&&`, `||`, `>`, `<`).
    """
    cleaned = _validate_common_filter(
        expr,
        max_length=max_length,
        filter_kind="display_filter",
    )
    if "()" in cleaned.replace(" ", ""):
        raise FilterValidationError(
            "display_filter contains empty parentheses '()'.",
            details={"filter_kind": "display_filter"},
        )
    return cleaned


def validate_capture_filter(expr: str, *, max_length: int = 512) -> str:
    """Validate a libpcap/dumpcap BPF capture filter (`-f`).

    Rejects Wireshark display-filter-only syntax (such as `==`, `contains`, `matches`,
    or protocol-dot field names like `http.request`).
    """
    cleaned = _validate_common_filter(
        expr,
        max_length=max_length,
        filter_kind="capture_filter",
    )
    if "()" in cleaned.replace(" ", ""):
        raise FilterValidationError(
            "capture_filter contains empty parentheses '()'.",
            details={"filter_kind": "capture_filter"},
        )

    if _BPF_DISALLOWED_OPERATOR_RE.search(cleaned):
        raise FilterValidationError(
            "capture_filter appears to use Wireshark display-filter operator ('==' or '~=') "
            "instead of BPF syntax.",
            details={"filter_kind": "capture_filter"},
        )
    if _BPF_DISALLOWED_KEYWORD_RE.search(cleaned):
        raise FilterValidationError(
            "capture_filter uses Wireshark display-filter keyword ('contains' or 'matches') "
            "which is unsupported in BPF.",
            details={"filter_kind": "capture_filter"},
        )
    if _WIRESHARK_PROTOCOL_PREFIX_RE.search(cleaned):
        raise FilterValidationError(
            "capture_filter contains Wireshark display-filter field syntax "
            "(e.g., 'http.request' or 'tcp.port') instead of BPF syntax.",
            details={"filter_kind": "capture_filter"},
        )
    return cleaned
