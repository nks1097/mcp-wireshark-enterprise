"""Structured STDERR-only logging and sensitive data redaction utilities."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any

# Patterns matching common sensitive tokens/headers in network payloads and logs
_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # HTTP Authorization / Proxy-Authorization headers
    (
        re.compile(
            r"(?i)((?:proxy-)?authorization\s*:\s*(?:bearer|basic|digest|negotiate|token)\s+)([^\r\n\s,;]+)"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)((?:proxy-)?authorization\s*:\s*)([^\r\n]+)"),
        r"\1[REDACTED]",
    ),
    # Cookie / Set-Cookie headers
    (
        re.compile(r"(?i)((?:set-)?cookie\s*:\s*)([^\r\n]+)"),
        r"\1[REDACTED]",
    ),
    # Common API key / token headers
    (
        re.compile(r"(?i)(x-(?:api-key|auth-token|access-token|session-token)\s*:\s*)([^\r\n]+)"),
        r"\1[REDACTED]",
    ),
    # Generic Bearer tokens anywhere in text
    (
        re.compile(r"(?i)\b(bearer\s+)([a-z0-9\-._~+/]+=*)"),
        r"\1[REDACTED]",
    ),
    # Generic Basic auth base64 blobs
    (
        re.compile(r"(?i)\b(basic\s+)([a-z0-9+/]{8,}=*)"),
        r"\1[REDACTED]",
    ),
    # Query parameters or key=value credentials
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|api_key|apikey|access_token|sessionid|session_id|auth)\s*([=:])\s*([^\s&;,\"']+)"
        ),
        r"\1\2[REDACTED]",
    ),
)

_SENSITIVE_KEY_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "x-api-key",
        "x-auth-token",
        "access_token",
        "refresh_token",
        "sessionid",
        "session_id",
        "credentials",
    }
)


def redact_sensitive_data(text: str) -> str:
    """Redact credentials, tokens, cookies, and authorization headers from text."""
    if not text:
        return text
    redacted = text
    for pattern, replacement in _REDACTION_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def redact_dict(data: Any) -> Any:
    """Recursively redact sensitive keys and string values inside mappings and sequences."""
    if isinstance(data, dict):
        sanitized: dict[Any, Any] = {}
        for key, value in data.items():
            key_str = str(key).strip().lower()
            if key_str in _SENSITIVE_KEY_NAMES:
                sanitized[key] = "[REDACTED]"
            else:
                sanitized[key] = redact_dict(value)
        return sanitized
    if isinstance(data, list):
        return [redact_dict(item) for item in data]
    if isinstance(data, tuple):
        return tuple(redact_dict(item) for item in data)
    if isinstance(data, str):
        return redact_sensitive_data(data)
    return data


class StructuredStderrFormatter(logging.Formatter):
    """Formats log records as single-line JSON with automatic redaction."""

    def format(self, record: logging.LogRecord) -> str:
        message = redact_sensitive_data(record.getMessage())
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": message,
        }
        if record.exc_info:
            payload["exception"] = redact_sensitive_data(self.formatException(record.exc_info))
        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict) and extra_fields:
            payload["context"] = redact_dict(extra_fields)
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure the package logger to write structured logs strictly to STDERR."""
    logger = logging.getLogger("mcp_wireshark_enterprise")
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(numeric_level)
    logger.propagate = False

    # Replace existing handlers to guarantee STDERR-only output across reloads
    logger.handlers.clear()
    handler = logging.StreamHandler(stream=sys.stderr)
    handler.setLevel(numeric_level)
    handler.setFormatter(StructuredStderrFormatter())
    logger.addHandler(handler)
    return logger


def get_logger(name: str = "mcp_wireshark_enterprise") -> logging.Logger:
    """Return a child logger under `mcp_wireshark_enterprise`, configuring STDERR if unset."""
    root_pkg_logger = logging.getLogger("mcp_wireshark_enterprise")
    if not root_pkg_logger.handlers:
        configure_logging("INFO")
    if name == "mcp_wireshark_enterprise" or name.startswith("mcp_wireshark_enterprise."):
        return logging.getLogger(name)
    return logging.getLogger(f"mcp_wireshark_enterprise.{name}")
