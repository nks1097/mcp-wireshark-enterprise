"""Typed exception hierarchy for MCP Wireshark Enterprise."""

from __future__ import annotations

from typing import Any


class McpWiresharkError(Exception):
    """Base exception for all MCP Wireshark Enterprise errors."""

    code: str = "MCP_WIRESHARK_ERROR"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code
        self.details: dict[str, Any] = details or {}

    def to_dict(self) -> dict[str, Any]:
        """Serialize the exception into a structured, tool-safe dictionary."""
        payload: dict[str, Any] = {
            "error_type": type(self).__name__,
            "code": self.code,
            "message": self.message,
        }
        if self.details:
            payload["details"] = self.details
        return payload


class TSharkNotFoundError(McpWiresharkError):
    """Raised when the tshark executable cannot be located or executed."""

    code = "TSHARK_NOT_FOUND"


class TSharkExecutionError(McpWiresharkError):
    """Raised when tshark or a companion utility exits with an error."""

    code = "TSHARK_EXECUTION_ERROR"

    def __init__(
        self,
        message: str,
        *,
        returncode: int | None = None,
        stderr_excerpt: str | None = None,
        code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        merged_details = dict(details or {})
        if returncode is not None:
            merged_details["returncode"] = returncode
        if stderr_excerpt:
            merged_details["stderr_excerpt"] = stderr_excerpt
        super().__init__(message, code=code, details=merged_details)
        self.returncode = returncode
        self.stderr_excerpt = stderr_excerpt


class TSharkTimeoutError(TSharkExecutionError):
    """Raised when a tshark or companion subprocess exceeds its configured timeout."""

    code = "TSHARK_TIMEOUT"

    def __init__(
        self,
        message: str,
        *,
        timeout_seconds: int | float | None = None,
        stderr_excerpt: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        merged_details = dict(details or {})
        if timeout_seconds is not None:
            merged_details["timeout_seconds"] = timeout_seconds
        super().__init__(
            message,
            returncode=None,
            stderr_excerpt=stderr_excerpt,
            code=self.code,
            details=merged_details,
        )
        self.timeout_seconds = timeout_seconds


class ValidationError(McpWiresharkError):
    """Raised when input arguments, paths, or filters fail validation."""

    code = "VALIDATION_ERROR"


class PathSecurityError(ValidationError):
    """Raised when a requested path violates allowlist or traversal guardrails."""

    code = "PATH_SECURITY_ERROR"


class FilterValidationError(ValidationError):
    """Raised when a display or capture filter contains invalid or disallowed syntax."""

    code = "FILTER_VALIDATION_ERROR"


class AccessControlError(McpWiresharkError):
    """Raised when an operation is blocked by security policy or allowlist controls."""

    code = "ACCESS_CONTROL_ERROR"


class CaptureDisabledError(AccessControlError):
    """Raised when live capture is invoked while ENABLE_LIVE_CAPTURE is false."""

    code = "CAPTURE_DISABLED"


class CaptureLimitError(McpWiresharkError):
    """Raised when a live capture request exceeds configured limits or concurrency."""

    code = "CAPTURE_LIMIT_EXCEEDED"


class CaptureSessionError(McpWiresharkError):
    """Raised when a live capture session cannot be started, found, or stopped."""

    code = "CAPTURE_SESSION_ERROR"
