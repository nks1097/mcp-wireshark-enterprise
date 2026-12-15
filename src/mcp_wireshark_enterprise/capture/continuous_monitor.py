"""Background continuous packet capture monitor with ring rotation and watchdog recovery."""

from __future__ import annotations

import contextlib
import threading
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from mcp_wireshark_enterprise.capture.circular_buffer import CircularBufferManager
from mcp_wireshark_enterprise.capture.interface_manager import InterfaceManager
from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.models.capture import (
    ContinuousMonitoringStatus,
    MonitoringState,
)
from mcp_wireshark_enterprise.security.access_control import AccessController
from mcp_wireshark_enterprise.security.audit import AuditLogger
from mcp_wireshark_enterprise.security.filter_validation import validate_capture_filter
from mcp_wireshark_enterprise.utils.exceptions import (
    CaptureDisabledError,
    CaptureSessionError,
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

_LOGGER = get_logger("capture.continuous_monitor")

_CAPTURE_EXTENSIONS: frozenset[str] = frozenset({".pcap", ".pcapng"})
_STARTUP_HEALTH_WAIT_SECONDS = 0.4
_STARTUP_POLL_INTERVAL_SECONDS = 0.05
_WATCHDOG_INTERVAL_SECONDS = 2.0
_STOP_JOIN_TIMEOUT_SECONDS = 5.0

_MIN_ROTATION_SECONDS = 1
_MAX_ROTATION_SECONDS = 3600
_MIN_RETENTION_MINUTES = 1
_MAX_RETENTION_MINUTES = 10080
_MIN_MAX_SIZE_MB = 1
_MAX_MAX_SIZE_MB = 102400
_MIN_MAX_FILES = 2
_MAX_MAX_FILES = 10000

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


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _validate_int_range(
    value: int,
    name: str,
    *,
    minimum: int,
    maximum: int,
) -> int:
    """Validate an integer override parameter within inclusive bounds."""
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum or value > maximum:
        raise ValidationError(
            f"{name} must be an integer between {minimum} and {maximum}.",
            details={name: value, "minimum": minimum, "maximum": maximum},
        )
    return value


def _format_monitoring_failure(stderr_text: str, returncode: int | None) -> str:
    """Build a sanitized error message with actionable Windows Npcap/POSIX hints."""
    cleaned = sanitize_error_message(stderr_text)
    lowered = cleaned.lower()
    hint = ""
    if any(marker in lowered for marker in _PERMISSION_ERROR_HINTS) or returncode in {1, 2}:
        hint = (
            " Check capture permissions: on Windows ensure the Npcap service is running and "
            "permits non-admin capture; on Linux ensure dumpcap has cap_net_raw,cap_net_admin "
            "and the user belongs to the wireshark group."
        )
    if cleaned:
        return f"Continuous capture process exited (code {returncode}): {cleaned}{hint}"
    return f"Continuous capture process exited unexpectedly with code {returncode}.{hint}"


def _build_ring_capture_args(
    executable: Path,
    interface_names: Sequence[str],
    output_template: Path,
    *,
    rotation_seconds: int,
    max_files: int,
    capture_filter: str | None,
) -> list[str]:
    """Construct explicit dumpcap/tshark ring-buffer arguments with no shell interpolation."""
    args: list[str] = [str(executable)]
    if executable.name.lower().startswith("dumpcap") and len(interface_names) > 1:
        args.append("-t")
    for interface_name in interface_names:
        args.extend(["-i", interface_name])
    args.extend(
        [
            "-w",
            str(output_template),
            "-b",
            f"duration:{rotation_seconds}",
            "-b",
            f"files:{max_files}",
        ]
    )
    if capture_filter:
        args.extend(["-f", capture_filter])
    args.append("-q")
    return args


def _format_interface_summary(interface_names: Sequence[str]) -> str:
    """Format single or multi-interface summary text concisely."""
    if len(interface_names) == 1:
        return interface_names[0]
    if len(interface_names) <= 3:
        return ", ".join(interface_names)
    return f"all ({len(interface_names)} interfaces)"


class ContinuousMonitorManager:
    """Manages a policy-gated continuous ring-buffer capture process with watchdog recovery."""

    def __init__(
        self,
        runner: TSharkRunner,
        settings: Settings | None = None,
        buffer_manager: CircularBufferManager | None = None,
        interface_manager: InterfaceManager | None = None,
        access_controller: AccessController | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self._runner = runner
        self._settings = settings or runner.settings or get_settings()
        self._buffer_manager = buffer_manager or CircularBufferManager(self._settings)
        self._interface_manager = interface_manager or InterfaceManager(
            self._runner, self._settings
        )
        self._audit_logger = audit_logger or AuditLogger()
        self._access_controller = access_controller or AccessController(
            self._settings, self._audit_logger
        )

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._watchdog_thread: threading.Thread | None = None
        self._managed: ManagedProcess | None = None

        self._monitoring_id: str | None = None
        self._state: MonitoringState = MonitoringState.IDLE
        self._interface_name: str | None = None
        self._interface_names: list[str] = []
        self._capture_filter: str | None = None
        self._started_dt: datetime | None = None
        self._stopped_dt: datetime | None = None
        self._restart_count: int = 0
        self._last_error: str | None = None
        self._buffer_dir: Path | None = None
        self._launch_args: list[str] = []
        self._effective_rotation_seconds: int = self._settings.buffer_rotation_seconds
        self._effective_retention_minutes: int = self._settings.buffer_retention_minutes
        self._effective_max_size_mb: int = self._settings.buffer_max_size_mb
        self._effective_max_files: int = self._settings.buffer_max_files

    @property
    def buffer_manager(self) -> CircularBufferManager:
        return self._buffer_manager

    @property
    def interface_manager(self) -> InterfaceManager:
        return self._interface_manager

    @property
    def access_controller(self) -> AccessController:
        return self._access_controller

    @property
    def audit_logger(self) -> AuditLogger:
        return self._audit_logger

    def _resolve_capture_executable(self) -> Path:
        """Prefer dumpcap for least-privilege ring capture, falling back to tshark."""
        dumpcap = self._runner.resolve_dumpcap_path()
        if dumpcap is not None:
            return dumpcap
        return self._runner.resolve_tshark_path()

    def _check_startup_health(self, managed: ManagedProcess) -> tuple[bool, str | None]:
        """Wait briefly after spawn to detect immediate startup/permission errors."""
        deadline = time.monotonic() + _STARTUP_HEALTH_WAIT_SECONDS
        while time.monotonic() < deadline:
            rc = managed.process.poll()
            if rc is not None:
                res = stop_managed_process(managed, grace_seconds=1.0)
                return False, _format_monitoring_failure(res.stderr, res.returncode)
            if self._stop_event.wait(timeout=_STARTUP_POLL_INTERVAL_SECONDS):
                return False, "Monitoring startup was cancelled."
        rc = managed.process.poll()
        if rc is not None:
            res = stop_managed_process(managed, grace_seconds=1.0)
            return False, _format_monitoring_failure(res.stderr, res.returncode)
        return True, None

    def start_monitoring(
        self,
        interface_id: str | Sequence[str] = "all",
        *,
        authorized: bool = False,
        capture_filter: str | None = None,
        rotation_seconds: int | None = None,
        retention_minutes: int | None = None,
        max_size_mb: int | None = None,
        max_files: int | None = None,
    ) -> ContinuousMonitoringStatus:
        """Start policy-gated continuous ring-buffer monitoring on allowlisted interface(s)."""
        audit_iface_label = (
            interface_id if isinstance(interface_id, str) else ",".join(interface_id)
        )
        if not self._settings.buffer_enabled:
            self._audit_logger.log_access_denied(
                action="continuous_monitoring_start",
                reason="BUFFER_ENABLED is false.",
                details={"interface_id": audit_iface_label},
            )
            raise CaptureDisabledError(
                "Continuous monitoring is disabled by configuration (BUFFER_ENABLED=false)."
            )

        # Enforce global live-capture gate, explicit authorization, and non-empty allowlist
        # before enumerating host interfaces.
        if (
            not self._settings.enable_live_capture
            or authorized is not True
            or not self._settings.allowed_capture_interfaces
        ):
            self._access_controller.require_live_capture_authorized(
                audit_iface_label or "all",
                authorized,
            )

        executable = self._resolve_capture_executable()
        exclude_pseudo = executable.name.lower().startswith("dumpcap")
        is_wildcard_spec = isinstance(interface_id, str) and interface_id.strip().lower() in {
            "*",
            "all",
        }
        try:
            resolved_ifaces = self._interface_manager.resolve_target_interfaces(
                interface_id,
                require_allowed=is_wildcard_spec,
                exclude_pseudo=exclude_pseudo,
            )
        except ValidationError as exc:
            if "not found on host" in exc.message.lower():
                self._access_controller.require_live_capture_authorized(
                    audit_iface_label,
                    authorized,
                )
            raise

        for iface in resolved_ifaces:
            aliases = [str(iface.index), iface.name, iface.description]
            self._access_controller.require_live_capture_authorized(
                iface.name,
                authorized,
                aliases=aliases,
            )

        interface_names = [iface.name for iface in resolved_ifaces]
        interface_summary = _format_interface_summary(interface_names)

        validated_filter = (
            validate_capture_filter(capture_filter) if capture_filter is not None else None
        )
        eff_rotation = (
            self._settings.buffer_rotation_seconds
            if rotation_seconds is None
            else _validate_int_range(
                rotation_seconds,
                "rotation_seconds",
                minimum=_MIN_ROTATION_SECONDS,
                maximum=_MAX_ROTATION_SECONDS,
            )
        )
        eff_retention = (
            self._settings.buffer_retention_minutes
            if retention_minutes is None
            else _validate_int_range(
                retention_minutes,
                "retention_minutes",
                minimum=_MIN_RETENTION_MINUTES,
                maximum=_MAX_RETENTION_MINUTES,
            )
        )
        eff_max_size_mb = (
            self._settings.buffer_max_size_mb
            if max_size_mb is None
            else _validate_int_range(
                max_size_mb,
                "max_size_mb",
                minimum=_MIN_MAX_SIZE_MB,
                maximum=_MAX_MAX_SIZE_MB,
            )
        )
        eff_max_files = (
            self._settings.buffer_max_files
            if max_files is None
            else _validate_int_range(
                max_files,
                "max_files",
                minimum=_MIN_MAX_FILES,
                maximum=_MAX_MAX_FILES,
            )
        )

        with self._lock:
            if self._state in {
                MonitoringState.RUNNING,
                MonitoringState.RECOVERING,
                MonitoringState.STOPPING,
            }:
                raise CaptureSessionError(
                    "Continuous monitoring is already active.",
                    details={"monitoring_id": self._monitoring_id, "state": str(self._state)},
                )

            buffer_dir = self._buffer_manager.ensure_directory()
            output_template = (buffer_dir / "continuous.pcapng").resolve()
            args = _build_ring_capture_args(
                executable=executable,
                interface_names=interface_names,
                output_template=output_template,
                rotation_seconds=eff_rotation,
                max_files=eff_max_files,
                capture_filter=validated_filter,
            )

            monitoring_id = str(uuid4())
            self._stop_event = threading.Event()
            try:
                managed = start_managed_process(args, cwd=buffer_dir)
            except Exception as exc:
                sanitized_exc = sanitize_error_message(str(exc))
                self._state = MonitoringState.FAILED
                self._last_error = sanitized_exc
                raise CaptureSessionError(
                    (
                        f"Failed to start continuous monitoring on {interface_summary}: "
                        f"{sanitized_exc}"
                    ),
                    details={
                        "monitoring_id": monitoring_id,
                        "interface": interface_summary,
                        "interfaces": interface_names,
                    },
                ) from exc

            healthy, failure_msg = self._check_startup_health(managed)
            if not healthy:
                self._managed = None
                self._monitoring_id = monitoring_id
                self._interface_name = interface_summary
                self._interface_names = list(interface_names)
                self._capture_filter = validated_filter
                self._state = MonitoringState.FAILED
                self._last_error = failure_msg or "Capture process exited immediately after start."
                self._stopped_dt = _utc_now()
                raise CaptureSessionError(
                    self._last_error,
                    details={
                        "monitoring_id": monitoring_id,
                        "interface": interface_summary,
                        "interfaces": interface_names,
                    },
                )

            now = _utc_now()
            self._monitoring_id = monitoring_id
            self._state = MonitoringState.RUNNING
            self._interface_name = interface_summary
            self._interface_names = list(interface_names)
            self._capture_filter = validated_filter
            self._started_dt = now
            self._stopped_dt = None
            self._restart_count = 0
            self._last_error = None
            self._managed = managed
            self._buffer_dir = buffer_dir
            self._launch_args = args
            self._effective_rotation_seconds = eff_rotation
            self._effective_retention_minutes = eff_retention
            self._effective_max_size_mb = eff_max_size_mb
            self._effective_max_files = eff_max_files

            watchdog = threading.Thread(
                target=self._watchdog_loop,
                name=f"continuous-monitor-{monitoring_id[:8]}",
                daemon=True,
            )
            self._watchdog_thread = watchdog
            watchdog.start()

            self._audit_logger.log_continuous_monitoring_start(
                monitoring_id=monitoring_id,
                interface_id=interface_summary,
                details={
                    "pid": managed.pid,
                    "executable": executable.name,
                    "interfaces": interface_names,
                    "interface_count": len(interface_names),
                    "rotation_seconds": eff_rotation,
                    "retention_minutes": eff_retention,
                    "max_size_mb": eff_max_size_mb,
                    "max_files": eff_max_files,
                    "has_filter": validated_filter is not None,
                },
            )
            _LOGGER.info(
                "Started continuous monitoring %s on %s (PID %s)",
                monitoring_id,
                interface_summary,
                managed.pid,
            )
            return self.get_status()

    def _attempt_recovery(self, failed_process: ManagedProcess) -> bool:
        """Attempt bounded crash recovery when the capture process exits unexpectedly."""
        res = stop_managed_process(failed_process, grace_seconds=1.0)
        failure_msg = _format_monitoring_failure(res.stderr, res.returncode)

        with self._lock:
            if self._stop_event.is_set() or self._state == MonitoringState.STOPPING:
                return False

            monitoring_id = self._monitoring_id or "unknown"
            iface_name = self._interface_name or "unknown"
            max_restarts = self._settings.continuous_monitoring_max_restarts
            self._last_error = failure_msg

            if self._restart_count >= max_restarts:
                self._managed = None
                self._state = MonitoringState.FAILED
                self._stopped_dt = _utc_now()
                self._audit_logger.log_continuous_monitoring_recovery(
                    monitoring_id=monitoring_id,
                    attempt=self._restart_count,
                    reason="failed_max_restarts",
                    details={"interface": iface_name, "error": failure_msg},
                )
                _LOGGER.error(
                    "Continuous monitoring %s failed permanently after %s restart(s): %s",
                    monitoring_id,
                    self._restart_count,
                    failure_msg,
                )
                return False

            self._restart_count += 1
            attempt = self._restart_count
            self._state = MonitoringState.RECOVERING
            args = list(self._launch_args)
            buffer_dir = self._buffer_dir or self._buffer_manager.ensure_directory()
            self._audit_logger.log_continuous_monitoring_recovery(
                monitoring_id=monitoring_id,
                attempt=attempt,
                reason="recovering",
                details={"interface": iface_name, "error": failure_msg},
            )

        backoff = min(0.5 * attempt, 2.0)
        if self._stop_event.wait(timeout=backoff):
            return False

        try:
            new_managed = start_managed_process(args, cwd=buffer_dir)
        except Exception as exc:
            err_text = sanitize_error_message(str(exc))
            with self._lock:
                self._last_error = err_text
                if self._restart_count >= self._settings.continuous_monitoring_max_restarts:
                    self._managed = None
                    self._state = MonitoringState.FAILED
                    self._stopped_dt = _utc_now()
                    return False
            return True

        healthy, startup_err = self._check_startup_health(new_managed)
        with self._lock:
            if self._stop_event.is_set() or self._state == MonitoringState.STOPPING:
                stop_managed_process(new_managed, grace_seconds=1.0)
                return False
            if healthy:
                self._managed = new_managed
                self._state = MonitoringState.RUNNING
                self._audit_logger.log_continuous_monitoring_recovery(
                    monitoring_id=self._monitoring_id or "unknown",
                    attempt=attempt,
                    reason="recovered",
                    details={"interface": self._interface_name, "pid": new_managed.pid},
                )
                _LOGGER.info(
                    "Recovered continuous monitoring %s (attempt %s, PID %s)",
                    self._monitoring_id,
                    attempt,
                    new_managed.pid,
                )
                return True

            self._managed = None
            self._last_error = startup_err or "Recovered process exited immediately."
            if self._restart_count >= self._settings.continuous_monitoring_max_restarts:
                self._state = MonitoringState.FAILED
                self._stopped_dt = _utc_now()
                self._audit_logger.log_continuous_monitoring_recovery(
                    monitoring_id=self._monitoring_id or "unknown",
                    attempt=self._restart_count,
                    reason="failed_max_restarts",
                    details={"interface": self._interface_name, "error": self._last_error},
                )
                return False
            self._state = MonitoringState.RUNNING
            return True

    def _watchdog_loop(self) -> None:
        """Periodic background loop enforcing buffer limits and recovering crashes."""
        while not self._stop_event.wait(timeout=_WATCHDOG_INTERVAL_SECONDS):
            try:
                active_file = self.get_active_file()
                self._buffer_manager.enforce_limits(
                    retention_minutes=self._effective_retention_minutes,
                    max_size_mb=self._effective_max_size_mb,
                    max_files=self._effective_max_files,
                    active_file=active_file,
                )
            except Exception as exc:
                _LOGGER.warning("Buffer enforcement error in monitoring watchdog: %s", exc)

            failed_proc: ManagedProcess | None = None
            with self._lock:
                if self._stop_event.is_set() or self._state != MonitoringState.RUNNING:
                    if self._state in {
                        MonitoringState.STOPPED,
                        MonitoringState.FAILED,
                        MonitoringState.IDLE,
                    }:
                        break
                    continue
                if self._managed is not None and self._managed.process.poll() is not None:
                    failed_proc = self._managed
                    self._managed = None

            if failed_proc is not None and not self._attempt_recovery(failed_proc):
                break

    def stop_monitoring(self) -> ContinuousMonitoringStatus:
        """Stop continuous monitoring cleanly, terminating the process tree and watchdog."""
        with self._lock:
            if (
                self._state in {MonitoringState.IDLE, MonitoringState.STOPPED}
                and self._managed is None
                and self._watchdog_thread is None
            ):
                return self.get_status()

            self._state = MonitoringState.STOPPING
            self._stop_event.set()
            watchdog = self._watchdog_thread
            managed = self._managed
            monitoring_id = self._monitoring_id
            iface_name = self._interface_name
            self._watchdog_thread = None
            self._managed = None

        if watchdog is not None and watchdog is not threading.current_thread():
            watchdog.join(timeout=_STOP_JOIN_TIMEOUT_SECONDS)

        if managed is not None:
            stop_managed_process(managed, grace_seconds=2.0)

        with self._lock:
            self._state = MonitoringState.STOPPED
            self._stopped_dt = _utc_now()
            if monitoring_id:
                self._audit_logger.log_continuous_monitoring_stop(
                    monitoring_id=monitoring_id,
                    reason="stopped",
                    details={"interface": iface_name, "restart_count": self._restart_count},
                )
            _LOGGER.info("Stopped continuous monitoring %s", monitoring_id)
            return self.get_status()

    def get_active_file(self) -> Path | None:
        """Return the newest active capture file if monitoring is currently running."""
        with self._lock:
            if self._state not in {MonitoringState.RUNNING, MonitoringState.RECOVERING}:
                return None
            buffer_dir = self._buffer_dir
        if buffer_dir is None or not buffer_dir.is_dir():
            return None

        newest_path: Path | None = None
        newest_key: tuple[float, str] | None = None
        try:
            candidates = list(buffer_dir.iterdir())
        except OSError:
            return None

        for candidate in candidates:
            if candidate.is_symlink() or not candidate.is_file():
                continue
            if candidate.suffix.lower() not in _CAPTURE_EXTENSIONS:
                continue
            try:
                mtime = candidate.stat().st_mtime
            except OSError:
                continue
            key = (mtime, candidate.name)
            if newest_key is None or key > newest_key:
                newest_key = key
                newest_path = candidate.resolve()
        return newest_path

    def get_status(self) -> ContinuousMonitoringStatus:
        """Return a thread-safe snapshot of monitoring state, process health, and buffer."""
        with self._lock:
            managed = self._managed
            process_alive = managed is not None and managed.is_running()
            pid = managed.pid if process_alive and managed is not None else None
            state = self._state
            started_dt = self._started_dt
            stopped_dt = self._stopped_dt
            monitoring_id = self._monitoring_id
            interface_name = self._interface_name
            interface_names = list(self._interface_names)
            capture_filter = self._capture_filter
            restart_count = self._restart_count
            last_error = self._last_error

        uptime_seconds = 0.0
        if started_dt is not None:
            if state in {
                MonitoringState.RUNNING,
                MonitoringState.RECOVERING,
                MonitoringState.STOPPING,
            }:
                uptime_seconds = max(0.0, (_utc_now() - started_dt).total_seconds())
            elif stopped_dt is not None:
                uptime_seconds = max(0.0, (stopped_dt - started_dt).total_seconds())

        buffer_status = self._buffer_manager.get_status()
        return ContinuousMonitoringStatus(
            monitoring_id=monitoring_id,
            state=state,
            interface=interface_name,
            interfaces=interface_names,
            capture_filter=capture_filter,
            started_at=started_dt.isoformat() if started_dt is not None else None,
            stopped_at=stopped_dt.isoformat() if stopped_dt is not None else None,
            uptime_seconds=round(uptime_seconds, 3),
            pid=pid,
            process_alive=process_alive,
            restart_count=restart_count,
            last_error=last_error,
            total_bytes_captured=buffer_status.total_size_bytes,
            buffer_status=buffer_status,
        )

    def shutdown(self) -> None:
        """Cleanly stop continuous monitoring during server shutdown."""
        with self._lock:
            active = (
                self._state
                in {
                    MonitoringState.RUNNING,
                    MonitoringState.RECOVERING,
                    MonitoringState.STOPPING,
                }
                or self._managed is not None
                or self._watchdog_thread is not None
            )
        if not active:
            return
        with contextlib.suppress(Exception):
            self.stop_monitoring()
