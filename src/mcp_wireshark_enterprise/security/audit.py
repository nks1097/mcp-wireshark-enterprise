"""Structured STDERR-only audit logging with automatic payload and secret redaction."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from mcp_wireshark_enterprise.utils.logger import get_logger, redact_dict

AUDIT_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "live_capture_start",
        "live_capture_stop",
        "continuous_monitoring_start",
        "continuous_monitoring_stop",
        "continuous_monitoring_recovery",
        "access_denied",
        "validation_failed",
        "export_created",
        "analysis_executed",
        "temporal_analysis_executed",
    }
)

_FORBIDDEN_DETAIL_KEYS: frozenset[str] = frozenset(
    {
        "raw_payload",
        "packet_payload",
        "packet_bytes",
        "raw_bytes",
        "hex_dump",
        "payload_hex",
        "http_body",
    }
)


def _strip_forbidden_keys(data: Any) -> Any:
    """Remove raw packet payload keys before applying redaction."""
    if isinstance(data, dict):
        cleaned: dict[Any, Any] = {}
        for key, value in data.items():
            if str(key).strip().lower() in _FORBIDDEN_DETAIL_KEYS:
                cleaned[key] = "[OMITTED_PAYLOAD]"
            else:
                cleaned[key] = _strip_forbidden_keys(value)
        return cleaned
    if isinstance(data, list):
        return [_strip_forbidden_keys(item) for item in data]
    if isinstance(data, tuple):
        return tuple(_strip_forbidden_keys(item) for item in data)
    return data


class AuditLogger:
    """Emits structured JSON audit records to STDERR via `mcp_wireshark_enterprise.audit`."""

    def __init__(self, logger: logging.Logger | None = None) -> None:
        self._logger = logger or get_logger("mcp_wireshark_enterprise.audit")

    def log_event(
        self,
        event_type: str,
        *,
        outcome: str = "info",
        correlation_id: str | None = None,
        details: dict[str, Any] | None = None,
        level: int = logging.INFO,
    ) -> dict[str, Any]:
        """Emit a redacted structured audit event and return the recorded payload."""
        if event_type not in AUDIT_EVENT_TYPES:
            raise ValueError(
                f"Unsupported audit event_type '{event_type}'. "
                f"Expected one of: {sorted(AUDIT_EVENT_TYPES)}."
            )

        sanitized_details = redact_dict(_strip_forbidden_keys(details or {}))
        record_payload: dict[str, Any] = {
            "event_type": event_type,
            "outcome": outcome,
            "timestamp": datetime.now(UTC).isoformat(),
            "details": sanitized_details if isinstance(sanitized_details, dict) else {},
        }
        if correlation_id:
            record_payload["correlation_id"] = correlation_id

        self._logger.log(
            level,
            "audit:%s outcome=%s",
            event_type,
            outcome,
            extra={"extra_fields": record_payload},
        )
        return record_payload

    def log_live_capture_start(
        self,
        capture_id: str,
        interface_id: str,
        *,
        correlation_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record the start of an authorized live capture session."""
        merged = {"capture_id": capture_id, "interface_id": interface_id, **(details or {})}
        return self.log_event(
            "live_capture_start",
            outcome="started",
            correlation_id=correlation_id,
            details=merged,
            level=logging.INFO,
        )

    def log_live_capture_stop(
        self,
        capture_id: str,
        *,
        reason: str = "stopped",
        correlation_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record termination or completion of a live capture session."""
        merged = {"capture_id": capture_id, "reason": reason, **(details or {})}
        return self.log_event(
            "live_capture_stop",
            outcome=reason,
            correlation_id=correlation_id,
            details=merged,
            level=logging.INFO,
        )

    def log_continuous_monitoring_start(
        self,
        monitoring_id: str,
        interface_id: str,
        *,
        correlation_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record the start of an authorized continuous monitoring session."""
        merged = {
            "monitoring_id": monitoring_id,
            "interface_id": interface_id,
            **(details or {}),
        }
        return self.log_event(
            "continuous_monitoring_start",
            outcome="started",
            correlation_id=correlation_id,
            details=merged,
            level=logging.INFO,
        )

    def log_continuous_monitoring_stop(
        self,
        monitoring_id: str,
        *,
        reason: str = "stopped",
        correlation_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record termination of a continuous monitoring session."""
        merged = {"monitoring_id": monitoring_id, "reason": reason, **(details or {})}
        return self.log_event(
            "continuous_monitoring_stop",
            outcome=reason,
            correlation_id=correlation_id,
            details=merged,
            level=logging.INFO,
        )

    def log_continuous_monitoring_recovery(
        self,
        monitoring_id: str,
        *,
        attempt: int | None = None,
        reason: str = "recovering",
        correlation_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record an automatic recovery/restart attempt for continuous monitoring."""
        merged: dict[str, Any] = {
            "monitoring_id": monitoring_id,
            "reason": reason,
            **(details or {}),
        }
        if attempt is not None:
            merged["attempt"] = attempt
        return self.log_event(
            "continuous_monitoring_recovery",
            outcome=reason,
            correlation_id=correlation_id,
            details=merged,
            level=logging.WARNING,
        )

    def log_access_denied(
        self,
        action: str,
        reason: str,
        *,
        correlation_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record an access control denial."""
        merged = {"action": action, "reason": reason, **(details or {})}
        return self.log_event(
            "access_denied",
            outcome="denied",
            correlation_id=correlation_id,
            details=merged,
            level=logging.WARNING,
        )

    def log_validation_failed(
        self,
        validator: str,
        reason: str,
        *,
        correlation_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record an input, path, or filter validation failure."""
        merged = {"validator": validator, "reason": reason, **(details or {})}
        return self.log_event(
            "validation_failed",
            outcome="rejected",
            correlation_id=correlation_id,
            details=merged,
            level=logging.WARNING,
        )

    def log_export_created(
        self,
        export_path: str,
        export_format: str,
        *,
        correlation_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record creation of a report or export artifact."""
        merged = {
            "export_path": export_path,
            "export_format": export_format,
            **(details or {}),
        }
        return self.log_event(
            "export_created",
            outcome="created",
            correlation_id=correlation_id,
            details=merged,
            level=logging.INFO,
        )

    def log_analysis_executed(
        self,
        tool_name: str,
        *,
        analysis_id: str | None = None,
        correlation_id: str | None = None,
        source_file: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record completion of a forensic analysis or threat-hunting run."""
        merged: dict[str, Any] = {"tool_name": tool_name, **(details or {})}
        if analysis_id:
            merged["analysis_id"] = analysis_id
        if source_file:
            merged["source_file"] = source_file
        return self.log_event(
            "analysis_executed",
            outcome="completed",
            correlation_id=correlation_id,
            details=merged,
            level=logging.INFO,
        )
