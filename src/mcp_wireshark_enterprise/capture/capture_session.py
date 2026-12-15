"""Thread-safe lifecycle and metadata store for live capture sessions."""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from mcp_wireshark_enterprise.models.capture import (
    CaptureLimits,
    CaptureSession,
    CaptureSessionState,
)
from mcp_wireshark_enterprise.utils.exceptions import CaptureSessionError, ValidationError
from mcp_wireshark_enterprise.utils.subprocess_manager import sanitize_error_message

_ACTIVE_STATES = frozenset(
    {
        CaptureSessionState.PENDING,
        CaptureSessionState.RUNNING,
    }
)

_STOP_STATES = frozenset(
    {
        CaptureSessionState.STOPPED,
        CaptureSessionState.COMPLETED,
        CaptureSessionState.TIMEOUT,
    }
)

_TERMINAL_STATES = _STOP_STATES | frozenset({CaptureSessionState.FAILED})


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _utc_now_iso() -> str:
    return _utc_now().isoformat()


def _normalize_uuid(capture_id: str) -> str:
    if not isinstance(capture_id, str) or not capture_id.strip():
        raise ValidationError("capture_id must be a non-empty UUID string.")
    try:
        return str(UUID(capture_id.strip()))
    except ValueError as exc:
        raise ValidationError(
            f"Invalid capture_id UUID: {capture_id}",
            details={"capture_id": capture_id},
        ) from exc


def _parse_iso_utc(timestamp: str | None) -> datetime | None:
    if not timestamp:
        return None
    try:
        parsed = datetime.fromisoformat(timestamp)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


class CaptureSessionManager:
    """Thread-safe registry for active and historical ``CaptureSession`` records."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._sessions: dict[str, CaptureSession] = {}
        self._created_at: dict[str, datetime] = {}

    def create_session(
        self,
        *,
        interface: str,
        output_file: str,
        limits: CaptureLimits | None = None,
        duration_limit_seconds: int | None = None,
        packet_limit: int | None = None,
        file_size_limit_mb: int | None = None,
        capture_filter: str | None = None,
        capture_id: str | None = None,
        state: CaptureSessionState = CaptureSessionState.PENDING,
        started_at: str | None = None,
        pid: int | None = None,
    ) -> CaptureSession:
        """Create and store a new ``CaptureSession`` keyed by UUID."""
        resolved_duration = (
            duration_limit_seconds
            if duration_limit_seconds is not None
            else (limits.max_duration_seconds if limits is not None else None)
        )
        resolved_packets = (
            packet_limit
            if packet_limit is not None
            else (limits.max_packets if limits is not None else None)
        )
        resolved_file_size = (
            file_size_limit_mb
            if file_size_limit_mb is not None
            else (limits.max_file_size_mb if limits is not None else None)
        )

        if resolved_duration is None or resolved_packets is None or resolved_file_size is None:
            raise ValidationError(
                "Capture limits (duration_limit_seconds, packet_limit, file_size_limit_mb) "
                "or a CaptureLimits instance must be provided."
            )

        normalized_id = _normalize_uuid(capture_id) if capture_id is not None else str(uuid4())
        effective_started_at = started_at
        if state == CaptureSessionState.RUNNING and effective_started_at is None:
            effective_started_at = _utc_now_iso()

        session = CaptureSession(
            capture_id=normalized_id,
            interface=interface,
            state=state,
            output_file=output_file,
            capture_filter=capture_filter,
            started_at=effective_started_at,
            duration_limit_seconds=resolved_duration,
            packet_limit=resolved_packets,
            file_size_limit_mb=resolved_file_size,
            pid=pid,
        )

        with self._lock:
            if normalized_id in self._sessions:
                raise CaptureSessionError(
                    f"Capture session already exists: {normalized_id}",
                    details={"capture_id": normalized_id},
                )
            self._sessions[normalized_id] = session
            self._created_at[normalized_id] = _utc_now()
            return session.model_copy(deep=True)

    def get_session(self, capture_id: str) -> CaptureSession:
        """Retrieve a session by UUID or raise ``CaptureSessionError`` if missing."""
        if not isinstance(capture_id, str) or not capture_id.strip():
            raise ValidationError("capture_id must be a non-empty string.")
        key = capture_id.strip()
        with self._lock:
            session = self._sessions.get(key)
            if session is None:
                raise CaptureSessionError(
                    f"Capture session not found: {key}",
                    details={"capture_id": key},
                )
            return session.model_copy(deep=True)

    def list_sessions(self, active_only: bool = False) -> list[CaptureSession]:
        """List stored sessions, optionally restricted to active (PENDING/RUNNING) ones."""
        with self._lock:
            return [
                session.model_copy(deep=True)
                for session in self._sessions.values()
                if not active_only or session.state in _ACTIVE_STATES
            ]

    def update_session(
        self,
        capture_id: str,
        *,
        state: CaptureSessionState | None = None,
        started_at: str | None = None,
        ended_at: str | None = None,
        packets_captured: int | None = None,
        file_size_bytes: int | None = None,
        pid: int | None = None,
        clear_pid: bool = False,
        error_message: str | None = None,
    ) -> CaptureSession:
        """Update mutable fields on an existing capture session atomically."""
        if not isinstance(capture_id, str) or not capture_id.strip():
            raise ValidationError("capture_id must be a non-empty string.")
        key = capture_id.strip()

        with self._lock:
            existing = self._sessions.get(key)
            if existing is None:
                raise CaptureSessionError(
                    f"Capture session not found: {key}",
                    details={"capture_id": key},
                )

            updates: dict[str, Any] = {}
            if state is not None:
                updates["state"] = state
                if state == CaptureSessionState.RUNNING and existing.started_at is None:
                    updates["started_at"] = started_at or _utc_now_iso()
                if state in _TERMINAL_STATES and existing.ended_at is None and ended_at is None:
                    updates["ended_at"] = _utc_now_iso()

            if started_at is not None:
                updates["started_at"] = started_at
            if ended_at is not None:
                updates["ended_at"] = ended_at
            if packets_captured is not None:
                updates["packets_captured"] = packets_captured
            if file_size_bytes is not None:
                updates["file_size_bytes"] = file_size_bytes
            if clear_pid:
                updates["pid"] = None
            elif pid is not None:
                updates["pid"] = pid
            if error_message is not None:
                updates["error_message"] = sanitize_error_message(error_message)

            updated = existing.model_copy(update=updates)
            self._sessions[key] = updated
            return updated.model_copy(deep=True)

    def mark_stopped(
        self,
        capture_id: str,
        *,
        state: CaptureSessionState = CaptureSessionState.STOPPED,
        packets_captured: int | None = None,
        file_size_bytes: int | None = None,
        ended_at: str | None = None,
    ) -> CaptureSession:
        """Transition a capture session to a stopped/completed terminal state."""
        if state not in _STOP_STATES:
            raise ValidationError(
                f"Invalid stopped state: {state}",
                details={"state": str(state)},
            )
        return self.update_session(
            capture_id,
            state=state,
            ended_at=ended_at or _utc_now_iso(),
            packets_captured=packets_captured,
            file_size_bytes=file_size_bytes,
            clear_pid=True,
        )

    def mark_failed(
        self,
        capture_id: str,
        error_message: str,
        *,
        packets_captured: int | None = None,
        file_size_bytes: int | None = None,
        ended_at: str | None = None,
    ) -> CaptureSession:
        """Transition a capture session to FAILED with a sanitized error message."""
        cleaned_error = sanitize_error_message(error_message) or "Capture failed."
        return self.update_session(
            capture_id,
            state=CaptureSessionState.FAILED,
            ended_at=ended_at or _utc_now_iso(),
            packets_captured=packets_captured,
            file_size_bytes=file_size_bytes,
            clear_pid=True,
            error_message=cleaned_error,
        )

    def active_count(self) -> int:
        """Return the number of currently PENDING or RUNNING capture sessions."""
        with self._lock:
            return sum(1 for session in self._sessions.values() if session.state in _ACTIVE_STATES)

    def cleanup_expired(self, retention_days: int) -> int:
        """Remove non-active session records older than ``retention_days``.

        Active (PENDING/RUNNING) sessions are never removed. Returns the count
        of purged session records.
        """
        if isinstance(retention_days, bool) or not isinstance(retention_days, int):
            raise ValidationError("retention_days must be an integer.")
        if retention_days < 0:
            raise ValidationError(
                "retention_days must be non-negative.",
                details={"retention_days": retention_days},
            )

        cutoff = _utc_now() - timedelta(days=retention_days)
        removed = 0
        with self._lock:
            expired_ids: list[str] = []
            for cid, session in self._sessions.items():
                if session.state in _ACTIVE_STATES:
                    continue
                ref_time = (
                    _parse_iso_utc(session.ended_at)
                    or _parse_iso_utc(session.started_at)
                    or self._created_at.get(cid)
                )
                if ref_time is not None and ref_time <= cutoff:
                    expired_ids.append(cid)

            for cid in expired_ids:
                del self._sessions[cid]
                self._created_at.pop(cid, None)
                removed += 1

        return removed
