"""Policy-gated live packet capture orchestration via TShark/Dumpcap."""

from __future__ import annotations

import contextlib
import re
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from mcp_wireshark_enterprise.capture.capture_limits import CaptureLimitEnforcer
from mcp_wireshark_enterprise.capture.capture_session import CaptureSessionManager
from mcp_wireshark_enterprise.capture.interface_manager import InterfaceManager
from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.models.capture import (
    CaptureLimits,
    CaptureSession,
    CaptureSessionState,
)
from mcp_wireshark_enterprise.utils.exceptions import (
    AccessControlError,
    CaptureDisabledError,
    CaptureSessionError,
    FilterValidationError,
    McpWiresharkError,
    ValidationError,
)
from mcp_wireshark_enterprise.utils.logger import get_logger
from mcp_wireshark_enterprise.utils.subprocess_manager import (
    ManagedProcess,
    sanitize_error_message,
    start_managed_process,
    stop_managed_process,
)
from mcp_wireshark_enterprise.utils.tshark_runner import TSharkRunner

_LOGGER = get_logger("capture.live_capture")

_MAX_CAPTURE_FILTER_LENGTH = 512
_SHELL_META_TOKENS = (";", "&&", "||", "`", "$(", ">", "<", "|", "\x00", "\r", "\n")
_DISPLAY_FILTER_ONLY_RE = re.compile(
    r"(?:==|!=|~=|\bcontains\b|\bmatches\b|\b(?:http|dns|tls|ssl|tcp|udp|ip|ipv6|frame|smb|rdp)\.[a-z0-9_]+)",
    re.IGNORECASE,
)

_PERMISSION_ERROR_HINTS = (
    "permission denied",
    "you don't have permission",
    "operation not permitted",
    "access is denied",
    "npcap",
    "winpcap",
    "error opening adapter",
    "failed to set hardware filter",
    "couldn't run",
)


def validate_capture_filter(capture_filter: str) -> str:
    """Validate an optional libpcap/BPF capture filter expression.

    Rejects empty strings, lengths above 512 chars, control characters, leading
    '-' flags, shell metacharacters, unbalanced parentheses/quotes, and obvious
    Wireshark display-filter-only syntax.
    """
    if not isinstance(capture_filter, str):
        raise FilterValidationError("Capture filter must be a string.")
    stripped = capture_filter.strip()
    if not stripped:
        raise FilterValidationError("Capture filter must not be empty when provided.")
    if len(stripped) > _MAX_CAPTURE_FILTER_LENGTH:
        raise FilterValidationError(
            f"Capture filter exceeds maximum length of {_MAX_CAPTURE_FILTER_LENGTH} characters.",
            details={"length": len(stripped), "max_length": _MAX_CAPTURE_FILTER_LENGTH},
        )
    if stripped.startswith("-"):
        raise FilterValidationError(
            "Capture filter must not start with '-' (argument injection protection)."
        )

    for char in stripped:
        code = ord(char)
        if code < 32 or code == 127:
            raise FilterValidationError("Capture filter contains disallowed control characters.")

    for token in _SHELL_META_TOKENS:
        if token in stripped:
            raise FilterValidationError(
                f"Capture filter contains disallowed token {token!r}.",
                details={"disallowed_token": token},
            )

    if _DISPLAY_FILTER_ONLY_RE.search(stripped):
        raise FilterValidationError(
            "Capture filter appears to use Wireshark display filter syntax; "
            "provide a valid libpcap/BPF filter (e.g. 'tcp port 443 and host 10.0.0.1')."
        )

    # Verify balanced parentheses and quotes
    paren_depth = 0
    in_single = False
    in_double = False
    escaped = False
    for char in stripped:
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == "'" and not in_double:
            in_single = not in_single
        elif char == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if char == "(":
                paren_depth += 1
            elif char == ")":
                paren_depth -= 1
                if paren_depth < 0:
                    raise FilterValidationError("Capture filter has unbalanced parentheses.")

    if in_single or in_double:
        raise FilterValidationError("Capture filter has unterminated quotes.")
    if paren_depth != 0:
        raise FilterValidationError("Capture filter has unbalanced parentheses.")

    return stripped


def _format_capture_failure_message(stderr_text: str, returncode: int | None) -> str:
    """Build a sanitized, actionable error message from TShark/dumpcap stderr."""
    cleaned = sanitize_error_message(stderr_text)
    lowered = cleaned.lower()
    hint = ""
    if any(marker in lowered for marker in _PERMISSION_ERROR_HINTS):
        hint = (
            " Check capture permissions: on Windows ensure Npcap is running and permits "
            "non-admin capture; on Linux ensure dumpcap has cap_net_raw,cap_net_admin and "
            "the user belongs to the wireshark group."
        )
    if cleaned:
        return f"Capture process failed (exit code {returncode}): {cleaned}{hint}"
    return f"Capture process failed with exit code {returncode}.{hint}"


def _build_capture_args(
    executable: Path,
    interface_name: str,
    output_path: Path,
    limits: CaptureLimits,
    capture_filter: str | None,
) -> list[str]:
    """Build explicit TShark/dumpcap argument list without shell interpolation."""
    filesize_kb = limits.max_file_size_mb * 1024
    args: list[str] = [
        str(executable),
        "-i",
        interface_name,
        "-w",
        str(output_path),
        "-a",
        f"duration:{limits.max_duration_seconds}",
        "-a",
        f"filesize:{filesize_kb}",
        "-c",
        str(limits.max_packets),
    ]
    if capture_filter:
        args.extend(["-f", capture_filter])
    args.append("-q")
    return args


class LiveCaptureManager:
    """Manages gated, bounded, process-tracked live packet capture sessions."""

    def __init__(
        self,
        runner: TSharkRunner,
        settings: Settings | None = None,
        session_manager: CaptureSessionManager | None = None,
        interface_manager: InterfaceManager | None = None,
        limit_enforcer: CaptureLimitEnforcer | None = None,
    ) -> None:
        self._runner = runner
        self._settings = settings or runner.settings or get_settings()
        self._session_manager = session_manager or CaptureSessionManager()
        self._interface_manager = interface_manager or InterfaceManager(
            self._runner, self._settings
        )
        self._limit_enforcer = limit_enforcer or CaptureLimitEnforcer(self._settings)
        self._lock = threading.RLock()
        self._processes: dict[str, ManagedProcess] = {}

    @property
    def session_manager(self) -> CaptureSessionManager:
        return self._session_manager

    @property
    def interface_manager(self) -> InterfaceManager:
        return self._interface_manager

    @property
    def limit_enforcer(self) -> CaptureLimitEnforcer:
        return self._limit_enforcer

    def _resolve_capture_executable(self) -> Path:
        """Prefer dumpcap for least-privilege capture, falling back to tshark."""
        dumpcap = self._runner.resolve_dumpcap_path()
        if dumpcap is not None:
            return dumpcap
        return self._runner.resolve_tshark_path()

    def _allocate_output_path(self, capture_id: str) -> Path:
        """Create output directory if needed and allocate a non-overwriting pcapng path."""
        output_dir = self._settings.resolved_output_directory()
        if output_dir.exists() and output_dir.is_symlink():
            raise AccessControlError("Configured OUTPUT_ALLOWED_DIRECTORY must not be a symlink.")
        output_dir.mkdir(parents=True, exist_ok=True)
        resolved_dir = output_dir.resolve()
        candidate = (resolved_dir / f"capture_{capture_id}.pcapng").resolve()
        if candidate.parent != resolved_dir:
            raise AccessControlError("Resolved capture output path escaped output directory.")
        if candidate.exists():
            raise CaptureSessionError(
                f"Refusing to overwrite existing capture artifact: {candidate.name}",
                details={"capture_id": capture_id, "output_file": str(candidate)},
            )
        return candidate

    def _collect_file_stats(self, output_path: Path) -> tuple[int | None, int | None]:
        """Return ``(file_size_bytes, packet_count)`` for a finalized capture file."""
        if not output_path.is_file():
            return None, None
        size_bytes = output_path.stat().st_size
        if size_bytes == 0:
            return 0, 0
        try:
            info = self._runner.get_file_info(output_path)
            raw_packets = info.get("packet_count")
            packet_count = int(raw_packets) if isinstance(raw_packets, (int, float)) else None
            raw_size = info.get("file_size_bytes")
            final_size = int(raw_size) if isinstance(raw_size, (int, float)) else size_bytes
            return final_size, packet_count
        except (McpWiresharkError, OSError, ValueError) as exc:
            _LOGGER.debug("Could not inspect finalized capture file %s: %s", output_path.name, exc)
            return size_bytes, None

    def _cleanup_empty_artifact(self, output_path: Path) -> None:
        """Remove an empty 0-byte capture file left behind by a failed start."""
        with contextlib.suppress(OSError):
            if output_path.is_file() and output_path.stat().st_size == 0:
                output_path.unlink()

    def start_capture(
        self,
        interface_id: str,
        *,
        authorized: bool = False,
        duration_seconds: int | None = None,
        max_packets: int | None = None,
        max_file_size_mb: int | None = None,
        capture_filter: str | None = None,
    ) -> CaptureSession:
        """Start a gated, bounded live packet capture on an allowlisted interface."""
        if not self._settings.enable_live_capture:
            raise CaptureDisabledError(
                "Live packet capture is disabled by configuration (ENABLE_LIVE_CAPTURE=false)."
            )

        if authorized is not True:
            raise AccessControlError(
                "Live packet capture requires explicit authorization (authorized=True)."
            )

        if not self._settings.allowed_capture_interfaces:
            raise AccessControlError(
                "Live packet capture blocked: ALLOWED_CAPTURE_INTERFACES is empty."
            )

        try:
            iface = self._interface_manager.get_interface(interface_id, require_allowed=True)
        except ValidationError as exc:
            # Invalid format (empty/control/leading '-') remains ValidationError;
            # syntactically valid but unknown/unlisted interface is blocked by allowlist policy.
            if "not found on host" in exc.message.lower():
                raise AccessControlError(
                    f"Capture interface '{interface_id}' is not allowlisted or does not exist "
                    "on host.",
                    details={"interface_id": interface_id},
                ) from exc
            raise

        validated_filter = (
            validate_capture_filter(capture_filter) if capture_filter is not None else None
        )
        limits = self._limit_enforcer.resolve_limits(
            duration_seconds=duration_seconds,
            max_packets=max_packets,
            max_file_size_mb=max_file_size_mb,
        )

        with self._lock:
            self._limit_enforcer.check_concurrent_limit(self._session_manager.active_count())
            capture_id = str(uuid4())
            output_path = self._allocate_output_path(capture_id)
            executable = self._resolve_capture_executable()
            args = _build_capture_args(
                executable=executable,
                interface_name=iface.name,
                output_path=output_path,
                limits=limits,
                capture_filter=validated_filter,
            )

            self._session_manager.create_session(
                capture_id=capture_id,
                interface=iface.name,
                output_file=str(output_path),
                limits=limits,
                capture_filter=validated_filter,
                state=CaptureSessionState.PENDING,
            )

            try:
                managed = start_managed_process(args, cwd=output_path.parent)
            except Exception as exc:
                self._session_manager.mark_failed(capture_id, str(exc))
                self._cleanup_empty_artifact(output_path)
                sanitized_exc = sanitize_error_message(str(exc))
                raise CaptureSessionError(
                    f"Failed to start live capture on {iface.name}: {sanitized_exc}",
                    details={"capture_id": capture_id, "interface": iface.name},
                ) from exc

            # Check for immediate synchronous failure (e.g. invalid BPF, Npcap permission error)
            immediate_rc = managed.process.poll()
            if immediate_rc is not None and immediate_rc != 0:
                res = stop_managed_process(managed, grace_seconds=1.0)
                failure_msg = _format_capture_failure_message(res.stderr, res.returncode)
                self._session_manager.mark_failed(capture_id, failure_msg)
                self._cleanup_empty_artifact(output_path)
                raise CaptureSessionError(
                    failure_msg,
                    details={
                        "capture_id": capture_id,
                        "interface": iface.name,
                        "returncode": res.returncode,
                    },
                )

            if immediate_rc == 0:
                stop_managed_process(managed, grace_seconds=1.0)
                file_size, packet_count = self._collect_file_stats(output_path)
                now_iso = datetime.now(UTC).isoformat()
                return self._session_manager.mark_stopped(
                    capture_id,
                    state=CaptureSessionState.STOPPED,
                    packets_captured=packet_count,
                    file_size_bytes=file_size,
                    ended_at=now_iso,
                )

            self._processes[capture_id] = managed
            _LOGGER.info(
                "Started live capture %s on interface %s (PID %s)",
                capture_id,
                iface.name,
                managed.pid,
            )
            return self._session_manager.update_session(
                capture_id,
                state=CaptureSessionState.RUNNING,
                started_at=datetime.now(UTC).isoformat(),
                pid=managed.pid,
                file_size_bytes=output_path.stat().st_size if output_path.is_file() else 0,
            )

    def get_status(self, capture_id: str) -> CaptureSession:
        """Refresh and return the current status of a capture session.

        Updates on-disk file size and checks whether the underlying process has
        exited naturally, transitioning the session to ``STOPPED`` or ``FAILED``
        and collecting packet counts via ``runner.get_file_info`` when finished.
        """
        with self._lock:
            session = self._session_manager.get_session(capture_id)
            output_path = Path(session.output_file)
            managed = self._processes.get(capture_id)

            if managed is None:
                if output_path.is_file() and session.file_size_bytes is None:
                    return self._session_manager.update_session(
                        capture_id,
                        file_size_bytes=output_path.stat().st_size,
                    )
                return session

            returncode = managed.process.poll()
            if returncode is None:
                size_bytes = output_path.stat().st_size if output_path.is_file() else 0
                return self._session_manager.update_session(
                    capture_id,
                    file_size_bytes=size_bytes,
                )

            # Process exited naturally; finalize pipes and inspect output artifact
            self._processes.pop(capture_id, None)
            res = stop_managed_process(managed, grace_seconds=1.0)

            if returncode == 0:
                file_size, packet_count = self._collect_file_stats(output_path)
                return self._session_manager.mark_stopped(
                    capture_id,
                    state=CaptureSessionState.STOPPED,
                    packets_captured=packet_count,
                    file_size_bytes=file_size,
                )

            failed_size_bytes: int | None = (
                output_path.stat().st_size if output_path.is_file() else None
            )
            failure_msg = _format_capture_failure_message(res.stderr, returncode)
            self._cleanup_empty_artifact(output_path)
            return self._session_manager.mark_failed(
                capture_id,
                failure_msg,
                file_size_bytes=failed_size_bytes,
            )

    def stop_capture(self, capture_id: str) -> CaptureSession:
        """Stop an active capture session safely, guaranteeing process-tree cleanup."""
        with self._lock:
            session = self._session_manager.get_session(capture_id)
            output_path = Path(session.output_file)
            managed = self._processes.pop(capture_id, None)

            if managed is not None:
                stop_managed_process(managed, grace_seconds=2.0)
                # Brief file-finalization check after process termination
                deadline = time.monotonic() + 0.5
                while not output_path.is_file() and time.monotonic() < deadline:
                    time.sleep(0.05)

                file_size, packet_count = self._collect_file_stats(output_path)
                _LOGGER.info(
                    "Stopped live capture %s (size=%s, packets=%s)",
                    capture_id,
                    file_size,
                    packet_count,
                )
                return self._session_manager.mark_stopped(
                    capture_id,
                    state=CaptureSessionState.STOPPED,
                    packets_captured=packet_count,
                    file_size_bytes=file_size,
                )

            if session.state in {CaptureSessionState.PENDING, CaptureSessionState.RUNNING}:
                file_size, packet_count = self._collect_file_stats(output_path)
                return self._session_manager.mark_stopped(
                    capture_id,
                    state=CaptureSessionState.STOPPED,
                    packets_captured=packet_count,
                    file_size_bytes=file_size,
                )

            return session

    def shutdown_all(self) -> list[CaptureSession]:
        """Stop all active live capture sessions cleanly (safe for server exit)."""
        stopped: list[CaptureSession] = []
        with self._lock:
            active_ids = {
                session.capture_id
                for session in self._session_manager.list_sessions(active_only=True)
            } | set(self._processes.keys())

        for capture_id in sorted(active_ids):
            try:
                stopped.append(self.stop_capture(capture_id))
            except Exception as exc:
                _LOGGER.warning("Error stopping capture %s during shutdown: %s", capture_id, exc)
        return stopped
