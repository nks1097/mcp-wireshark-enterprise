"""Unit tests for circular PCAP buffer, continuous monitor watchdog, and temporal guards."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from mcp_wireshark_enterprise.capture import (
    CircularBufferManager,
    ContinuousMonitorManager,
)
from mcp_wireshark_enterprise.capture.circular_buffer import _parse_ring_filename_timestamp
from mcp_wireshark_enterprise.config import Settings
from mcp_wireshark_enterprise.models.capture import CaptureInterface, MonitoringState
from mcp_wireshark_enterprise.security.audit import AuditLogger
from mcp_wireshark_enterprise.security.path_validation import validate_buffer_directory
from mcp_wireshark_enterprise.services.analysis_service import AnalysisService
from mcp_wireshark_enterprise.utils.exceptions import (
    AccessControlError,
    CaptureDisabledError,
    CaptureSessionError,
    FilterValidationError,
    PathSecurityError,
    TSharkExecutionError,
    ValidationError,
)
from mcp_wireshark_enterprise.utils.subprocess_manager import ManagedProcess, SubprocessResult

_PCAPNG_SHB_HEADER = b"\x0a\x0d\x0d\x0a" + (b"\x00" * 60)
_PCAP_LE_HEADER = b"\xd4\xc3\xb2\xa1" + (b"\x00" * 60)


def _write_segment(
    directory: Path,
    filename: str,
    *,
    content: bytes = _PCAPNG_SHB_HEADER,
    mtime: datetime | None = None,
) -> Path:
    """Create a capture file in ``directory`` with optional explicit UTC mtime."""
    target = directory / filename
    target.write_bytes(content)
    if mtime is not None:
        epoch = mtime.timestamp()
        os.utime(target, (epoch, epoch))
    return target


def _make_monitor_settings(
    tmp_path: Path,
    *,
    enable_live_capture: bool = True,
    buffer_enabled: bool = True,
    allowed_interfaces: list[str] | None = None,
    max_restarts: int = 2,
    rotation_seconds: int = 10,
    retention_minutes: int = 60,
    max_size_mb: int = 10,
    max_files: int = 5,
) -> Settings:
    """Create isolated Settings for circular buffer and continuous monitor unit tests."""
    pcap_dir = tmp_path / "pcaps"
    out_dir = tmp_path / "outputs"
    buf_dir = tmp_path / "buffer"
    pcap_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    return Settings(
        _env_file=None,
        pcap_allowed_directories=[str(pcap_dir)],
        output_allowed_directory=str(out_dir),
        buffer_directory=str(buf_dir),
        enable_live_capture=enable_live_capture,
        buffer_enabled=buffer_enabled,
        allowed_capture_interfaces=(
            ["eth0", "1"] if allowed_interfaces is None else allowed_interfaces
        ),
        continuous_monitoring_max_restarts=max_restarts,
        buffer_rotation_seconds=rotation_seconds,
        buffer_retention_minutes=retention_minutes,
        buffer_max_size_mb=max_size_mb,
        buffer_max_files=max_files,
    )


def _pid_alive_on_os(pid: int) -> bool:
    """Check whether ``pid`` is still present in the OS process table."""
    if sys.platform == "win32":
        probe = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True,
            text=True,
            check=False,
        )
        return str(pid) in probe.stdout
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def test_ring_filename_timestamp_parsing_and_buffer_discovery(tmp_path: Path) -> None:
    """Discover rotating PCAP/PCAPNG segments, parse timestamps, and fall back to mtime."""
    settings = _make_monitor_settings(tmp_path)
    buf = CircularBufferManager(settings)
    buf_dir = buf.ensure_directory()

    now = datetime.now(UTC).replace(microsecond=0)
    t_old = now - timedelta(minutes=20)
    t_mid = now - timedelta(minutes=10)
    t_new = now - timedelta(minutes=2)

    # Ring filename timestamp parsing (UTC-aligned mtime, invalid calendar date, non-ring name)
    parsed_utc = _parse_ring_filename_timestamp(
        f"continuous_00001_{t_old.strftime('%Y%m%d%H%M%S')}.pcapng",
        t_old,
        t_old,
    )
    assert parsed_utc == t_old
    assert (
        _parse_ring_filename_timestamp(
            "continuous_00001_20269999123045.pcapng",
            t_old,
            t_old,
        )
        is None
    )
    assert _parse_ring_filename_timestamp("custom_capture.pcap", t_old, t_old) is None

    # Create segments out of alphabetical order plus non-capture noise & invalid subdirectory
    _write_segment(
        buf_dir,
        f"continuous_00003_{t_new.strftime('%Y%m%d%H%M%S')}.pcapng",
        mtime=t_new,
    )
    _write_segment(
        buf_dir,
        f"continuous_00001_{t_old.strftime('%Y%m%d%H%M%S')}.pcapng",
        mtime=t_old,
    )
    _write_segment(buf_dir, "manual_fallback.pcap", content=_PCAP_LE_HEADER, mtime=t_mid)
    (buf_dir / "notes.txt").write_text("ignore me", encoding="utf-8")
    (buf_dir / "nested_dir").mkdir()

    entries = buf.list_buffer_files()
    assert [e.filename for e in entries] == [
        f"continuous_00001_{t_old.strftime('%Y%m%d%H%M%S')}.pcapng",
        "manual_fallback.pcap",
        f"continuous_00003_{t_new.strftime('%Y%m%d%H%M%S')}.pcapng",
    ]
    assert entries[0].start_timestamp == t_old.isoformat()
    assert entries[1].modified_at == t_mid.isoformat()
    assert buf.count_valid_files() == 3

    status = buf.get_status()
    assert status.enabled is True
    assert status.total_files == 3
    assert status.total_size_bytes == 3 * len(_PCAPNG_SHB_HEADER)
    assert status.coverage_minutes > 17.0


def test_circular_buffer_limits_and_in_use_pinning(tmp_path: Path) -> None:
    """Enforce max_files and max_size_mb oldest-first while protecting active and pinned files."""
    settings = _make_monitor_settings(tmp_path, max_files=3, max_size_mb=10, retention_minutes=120)
    buf = CircularBufferManager(settings)
    buf_dir = buf.ensure_directory()

    now = datetime.now(UTC).replace(microsecond=0)
    files: list[Path] = []
    # Write 5 segments of 300 KiB each (~1.5 MB total, exceeding 1 MB and max_files=3)
    payload = _PCAPNG_SHB_HEADER + (b"\x01" * (300 * 1024 - len(_PCAPNG_SHB_HEADER)))
    for idx in range(5):
        ts = now - timedelta(minutes=(5 - idx) * 2)
        seg = _write_segment(
            buf_dir,
            f"continuous_{idx + 1:05d}_{ts.strftime('%Y%m%d%H%M%S')}.pcapng",
            content=payload,
            mtime=ts,
        )
        files.append(seg)

    oldest_pinned = files[0]
    active = files[4]

    with buf.pin_files([oldest_pinned]):
        assert buf.is_file_in_use(oldest_pinned) is True
        counts = buf.enforce_limits(
            max_files=3,
            max_size_mb=1,
            active_file=active,
            now=now,
        )
        assert counts["skipped_in_use"] == 1
        assert counts["deleted_capacity"] == 2
        assert oldest_pinned.exists() is True
        assert active.exists() is True
        assert files[1].exists() is False
        assert files[2].exists() is False
        assert files[3].exists() is True

    # After pin release, enforcing max_files=2 removes oldest_pinned and keeps active + files[3]
    assert buf.is_file_in_use(oldest_pinned) is False
    counts_after = buf.enforce_limits(max_files=2, max_size_mb=1, active_file=active, now=now)
    assert counts_after["deleted_capacity"] == 1
    assert oldest_pinned.exists() is False
    assert files[3].exists() is True
    assert active.exists() is True

    # Invalid enforcement limits raise ValidationError
    with pytest.raises(ValidationError):
        buf.enforce_limits(max_files=0)
    with pytest.raises(ValidationError):
        buf.enforce_limits(max_size_mb=0)
    with pytest.raises(ValidationError):
        buf.enforce_limits(retention_minutes=True)  # type: ignore[arg-type]


def test_circular_buffer_retention_expiration_and_clear_unlocked(tmp_path: Path) -> None:
    """Evict expired segments only when not active or pinned; preserve in-window segments."""
    settings = _make_monitor_settings(tmp_path, retention_minutes=15, max_files=10)
    buf = CircularBufferManager(settings)
    buf_dir = buf.ensure_directory()

    now = datetime.now(UTC).replace(microsecond=0)
    expired_free = _write_segment(
        buf_dir,
        f"continuous_00001_{(now - timedelta(minutes=30)).strftime('%Y%m%d%H%M%S')}.pcapng",
        mtime=now - timedelta(minutes=30),
    )
    expired_pinned = _write_segment(
        buf_dir,
        f"continuous_00002_{(now - timedelta(minutes=25)).strftime('%Y%m%d%H%M%S')}.pcapng",
        mtime=now - timedelta(minutes=25),
    )
    expired_active = _write_segment(
        buf_dir,
        f"continuous_00003_{(now - timedelta(minutes=20)).strftime('%Y%m%d%H%M%S')}.pcapng",
        mtime=now - timedelta(minutes=20),
    )
    fresh = _write_segment(
        buf_dir,
        f"continuous_00004_{(now - timedelta(minutes=5)).strftime('%Y%m%d%H%M%S')}.pcapng",
        mtime=now - timedelta(minutes=5),
    )

    with buf.pin_files([expired_pinned]):
        res = buf.enforce_limits(retention_minutes=15, active_file=expired_active, now=now)
        assert res["deleted_retention"] == 1
        assert res["skipped_in_use"] == 1
        assert expired_free.exists() is False
        assert expired_pinned.exists() is True
        assert expired_active.exists() is True
        assert fresh.exists() is True

        # clear_unlocked deletes unpinned files while preserving pinned files
        removed = buf.clear_unlocked()
        assert removed == 2
        assert expired_pinned.exists() is True
        assert fresh.exists() is False

    # When buffer_enabled=False, get_status still inspects existing directory safely
    disabled_buf = CircularBufferManager(settings.model_copy(update={"buffer_enabled": False}))
    status = disabled_buf.get_status()
    assert status.enabled is False
    assert status.total_files == 1


def test_incomplete_zero_byte_and_corrupt_segments_skipped_cleanly(tmp_path: Path) -> None:
    """Zero-byte and non-PCAP rotating files are recorded in skipped_incomplete_files."""
    settings = _make_monitor_settings(tmp_path)
    buf = CircularBufferManager(settings)
    buf_dir = buf.ensure_directory()

    now = datetime.now(UTC).replace(microsecond=0)
    t1 = now - timedelta(minutes=3)
    t2 = now - timedelta(minutes=2)
    t3 = now - timedelta(minutes=1)

    empty_file = _write_segment(
        buf_dir,
        f"continuous_00001_{t1.strftime('%Y%m%d%H%M%S')}.pcapng",
        content=b"",
        mtime=t1,
    )
    bad_magic = _write_segment(
        buf_dir,
        f"continuous_00002_{t2.strftime('%Y%m%d%H%M%S')}.pcapng",
        content=b"NOT_PCAP_HEADER_BYTES",
        mtime=t2,
    )
    valid_file = _write_segment(
        buf_dir,
        f"continuous_00003_{t3.strftime('%Y%m%d%H%M%S')}.pcapng",
        content=_PCAPNG_SHB_HEADER,
        mtime=t3,
    )

    selection = buf.select_files_for_window(10, now=now)
    assert selection.selected_paths == [str(valid_file.resolve())]
    assert set(selection.skipped_incomplete_files) == {
        str(empty_file.resolve()),
        str(bad_magic.resolve()),
    }
    assert selection.has_sufficient_history is False
    assert selection.partial_history_reason is not None
    assert "incomplete/empty" in selection.partial_history_reason
    assert buf.count_valid_files() == 1

    # Window with only incomplete files yields empty selection and explicit reason
    valid_file.unlink()
    empty_selection = buf.select_files_for_window(10, now=now)
    assert empty_selection.selected_paths == []
    assert len(empty_selection.skipped_incomplete_files) == 2
    assert empty_selection.has_sufficient_history is False
    assert "Skipped 2 empty or incomplete" in (empty_selection.partial_history_reason or "")


def test_continuous_monitor_authorization_and_security_guards(tmp_path: Path) -> None:
    """Enforce BUFFER_ENABLED, ENABLE_LIVE_CAPTURE, authorized=True, allowlist, and BPF filter."""
    # 1. BUFFER_ENABLED=false blocks start_monitoring
    buf_disabled_settings = _make_monitor_settings(
        tmp_path, enable_live_capture=True, buffer_enabled=False
    )
    mock_runner = MagicMock()
    mock_runner.settings = buf_disabled_settings
    mgr_buf_off = ContinuousMonitorManager(runner=mock_runner, settings=buf_disabled_settings)
    with pytest.raises(CaptureDisabledError, match="BUFFER_ENABLED=false"):
        mgr_buf_off.start_monitoring("eth0", authorized=True)

    # 2. ENABLE_LIVE_CAPTURE=false blocks start_monitoring & AnalysisService wrapper
    live_disabled_settings = _make_monitor_settings(
        tmp_path, enable_live_capture=False, buffer_enabled=True
    )
    mock_runner_off = MagicMock()
    mock_runner_off.settings = live_disabled_settings
    mgr_live_off = ContinuousMonitorManager(runner=mock_runner_off, settings=live_disabled_settings)
    with pytest.raises(CaptureDisabledError, match="ENABLE_LIVE_CAPTURE=false"):
        mgr_live_off.start_monitoring("eth0", authorized=True)

    svc_off = AnalysisService(settings=live_disabled_settings, runner=mock_runner_off)
    svc_off_resp = svc_off.start_continuous_monitoring("eth0", authorized=True)
    assert svc_off_resp.success is False
    assert svc_off_resp.error is not None
    assert svc_off_resp.error["code"] == "CAPTURE_DISABLED"

    # 3. authorized=False, non-allowlisted interface, invalid BPF filter, and bad overrides
    live_on_settings = _make_monitor_settings(
        tmp_path, enable_live_capture=True, buffer_enabled=True, allowed_interfaces=["eth0", "1"]
    )
    mock_runner_on = MagicMock()
    mock_runner_on.settings = live_on_settings
    mock_runner_on.list_interfaces.return_value = [
        CaptureInterface(index=1, name="eth0", description="Ethernet"),
        CaptureInterface(index=2, name="wlan0", description="WiFi"),
    ]
    mgr = ContinuousMonitorManager(runner=mock_runner_on, settings=live_on_settings)

    with pytest.raises(AccessControlError, match="explicit_authorization=True"):
        mgr.start_monitoring("eth0", authorized=False)
    with pytest.raises(AccessControlError, match="not in ALLOWED_CAPTURE_INTERFACES"):
        mgr.start_monitoring("wlan0", authorized=True)
    with pytest.raises(FilterValidationError):
        mgr.start_monitoring("eth0", authorized=True, capture_filter="http.request")
    with pytest.raises(FilterValidationError):
        mgr.start_monitoring("eth0", authorized=True, capture_filter="tcp && calc.exe")
    with pytest.raises(ValidationError):
        mgr.start_monitoring("eth0", authorized=True, rotation_seconds=0)
    with pytest.raises(ValidationError):
        mgr.start_monitoring("eth0", authorized=True, max_files=1)

    # 4. Path security for buffer_directory rejects traversal and symlink
    bad_buf_settings = live_on_settings.model_copy(update={"buffer_directory": "../escape_buf"})
    with pytest.raises(PathSecurityError, match="traversal"):
        validate_buffer_directory(bad_buf_settings)


def test_continuous_monitor_crash_recovery_and_max_restarts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Watchdog detects unexpected exit, recovers via RECOVERING, and fails after max restarts."""
    settings = _make_monitor_settings(tmp_path, max_restarts=2)
    mock_runner = MagicMock()
    mock_runner.settings = settings
    mock_runner.resolve_dumpcap_path.return_value = Path("dumpcap.exe")
    mock_runner.list_interfaces.return_value = [
        CaptureInterface(index=1, name="eth0", description="Ethernet"),
    ]

    audit_logger = AuditLogger()
    mgr = ContinuousMonitorManager(
        runner=mock_runner,
        settings=settings,
        audit_logger=audit_logger,
    )

    # Speed up watchdog & health polling deterministically
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.continuous_monitor._WATCHDOG_INTERVAL_SECONDS",
        0.05,
    )
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.continuous_monitor._STARTUP_HEALTH_WAIT_SECONDS",
        0.04,
    )
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.continuous_monitor._STARTUP_POLL_INTERVAL_SECONDS",
        0.01,
    )

    spawn_idx = 0
    procs: list[MagicMock] = []
    states_observed: list[MonitoringState] = []

    orig_log_recovery = audit_logger.log_continuous_monitoring_recovery
    recovery_events: list[tuple[str, int | None]] = []

    def _spy_recovery(
        monitoring_id: str,
        *,
        attempt: int | None = None,
        reason: str = "recovering",
        correlation_id: str | None = None,
        details: dict[str, object] | None = None,
    ) -> dict[str, object]:
        recovery_events.append((reason, attempt))
        states_observed.append(mgr.get_status().state)
        return orig_log_recovery(
            monitoring_id,
            attempt=attempt,
            reason=reason,
            correlation_id=correlation_id,
            details=details,
        )

    monkeypatch.setattr(audit_logger, "log_continuous_monitoring_recovery", _spy_recovery)

    def _fake_start(args: list[str], cwd: Path | None = None) -> ManagedProcess:
        nonlocal spawn_idx
        spawn_idx += 1
        proc = MagicMock(spec=subprocess.Popen)
        proc.pid = 8000 + spawn_idx
        proc.poll.return_value = None
        proc.returncode = None
        procs.append(proc)
        return ManagedProcess(process=proc, command=args, started_at=time.monotonic())

    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.continuous_monitor.start_managed_process",
        _fake_start,
    )
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.continuous_monitor.stop_managed_process",
        lambda managed, grace_seconds=1.0: SubprocessResult(
            returncode=1,
            stdout="",
            stderr="unexpected adapter reset",
            truncated=False,
            timed_out=False,
            duration_seconds=0.05,
            command=managed.command,
        ),
    )

    caplog.set_level(logging.INFO, logger="mcp_wireshark_enterprise.audit")
    initial = mgr.start_monitoring("eth0", authorized=True)
    assert initial.state == MonitoringState.RUNNING
    assert initial.pid == 8001

    # Duplicate start while running is rejected
    with pytest.raises(CaptureSessionError, match="already active"):
        mgr.start_monitoring("eth0", authorized=True)

    # Crash #1 -> RECOVERING -> RUNNING (restart_count=1, pid=8002)
    procs[0].poll.return_value = 1
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        st = mgr.get_status()
        if st.restart_count == 1 and st.state == MonitoringState.RUNNING and st.pid == 8002:
            break
        time.sleep(0.03)
    assert mgr.get_status().state == MonitoringState.RUNNING
    assert mgr.get_status().restart_count == 1
    assert mgr.get_status().pid == 8002

    # Crash #2 -> RECOVERING -> RUNNING (restart_count=2, pid=8003)
    procs[1].poll.return_value = 1
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        st = mgr.get_status()
        if st.restart_count == 2 and st.state == MonitoringState.RUNNING and st.pid == 8003:
            break
        time.sleep(0.03)
    assert mgr.get_status().state == MonitoringState.RUNNING
    assert mgr.get_status().restart_count == 2

    # Crash #3 -> exceeds max_restarts=2 -> FAILED
    procs[2].poll.return_value = 1
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        st = mgr.get_status()
        if st.state == MonitoringState.FAILED:
            break
        time.sleep(0.03)

    final = mgr.get_status()
    assert final.state == MonitoringState.FAILED
    assert final.restart_count == 2
    assert final.process_alive is False
    assert final.stopped_at is not None
    assert "unexpected adapter reset" in (final.last_error or "")
    assert MonitoringState.RECOVERING in states_observed
    assert ("recovering", 1) in recovery_events
    assert ("recovered", 1) in recovery_events
    assert ("recovering", 2) in recovery_events
    assert ("recovered", 2) in recovery_events
    assert ("failed_max_restarts", 2) in recovery_events

    mgr.stop_monitoring()


def test_continuous_monitor_real_process_tree_termination_and_shutdown(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """stop_monitoring and shutdown kill the child process tree and watchdog with no orphans."""
    settings = _make_monitor_settings(tmp_path)
    mock_runner = MagicMock()
    mock_runner.settings = settings
    mock_runner.resolve_dumpcap_path.return_value = Path(sys.executable)
    mock_runner.list_interfaces.return_value = [
        CaptureInterface(index=1, name="eth0", description="Ethernet"),
    ]

    # Spawn a harmless real Python sleeper process instead of dumpcap
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.continuous_monitor._build_ring_capture_args",
        lambda **kwargs: [sys.executable, "-c", "import time; time.sleep(30)"],
    )

    mgr = ContinuousMonitorManager(runner=mock_runner, settings=settings)
    started = mgr.start_monitoring("eth0", authorized=True)
    assert started.state == MonitoringState.RUNNING
    assert started.process_alive is True
    pid1 = started.pid
    assert pid1 is not None
    assert _pid_alive_on_os(pid1) is True

    stopped = mgr.stop_monitoring()
    assert stopped.state == MonitoringState.STOPPED
    assert stopped.process_alive is False
    assert stopped.pid is None
    assert _pid_alive_on_os(pid1) is False
    assert mgr._watchdog_thread is None

    # Idempotent second stop
    stopped_again = mgr.stop_monitoring()
    assert stopped_again.state == MonitoringState.STOPPED

    # Start again and terminate via shutdown()
    started2 = mgr.start_monitoring("eth0", authorized=True)
    pid2 = started2.pid
    assert pid2 is not None
    assert _pid_alive_on_os(pid2) is True
    mgr.shutdown()
    assert mgr.get_status().state == MonitoringState.STOPPED
    assert mgr.get_status().process_alive is False
    assert _pid_alive_on_os(pid2) is False


def test_temporal_service_input_validation_and_truncated_tail_handling(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Validate temporal query parameters and handle truncated active tail segments gracefully."""
    settings = _make_monitor_settings(tmp_path)
    svc = AnalysisService(settings=settings)

    # Validation errors return structured failure ToolResponse via AnalysisService
    bad_minutes = svc.analyze_recent_traffic(0)
    assert bad_minutes.success is False
    assert bad_minutes.error is not None
    assert bad_minutes.error["code"] == "VALIDATION_ERROR"

    bad_focus = svc.analyze_recent_traffic(5, focus="invalid_focus")
    assert bad_focus.success is False

    bad_proto = svc.get_recent_network_connections(5, protocol="icmp")
    assert bad_proto.success is False

    bad_port = svc.get_recent_network_connections(5, port=70000)
    assert bad_port.success is False

    bad_sev = svc.get_recent_network_alerts(15, min_severity="super_critical")
    assert bad_sev.success is False

    # Simulated truncated tail during active segment slicing
    buf_dir = svc.buffer_manager.ensure_directory()
    now = datetime.now(UTC).replace(microsecond=0)
    seg = _write_segment(
        buf_dir,
        f"continuous_00001_{now.strftime('%Y%m%d%H%M%S')}.pcapng",
        content=_PCAPNG_SHB_HEADER,
        mtime=now,
    )

    def _fake_run_tshark(args: list[str], check: bool = False) -> SubprocessResult:
        if "-w" in args:
            return SubprocessResult(
                returncode=1,
                stdout="",
                stderr=(
                    'tshark: The file "snap_0000.pcapng" appears to have been '
                    "cut short in the middle of a packet."
                ),
                truncated=False,
                timed_out=False,
                duration_seconds=0.05,
                command=args,
            )
        return SubprocessResult(
            returncode=0,
            stdout="",
            stderr="",
            truncated=False,
            timed_out=False,
            duration_seconds=0.01,
            command=args,
        )

    monkeypatch.setattr(svc.runner, "run_tshark", _fake_run_tshark)
    trunc_resp = svc.analyze_recent_traffic(5, focus="overview")
    assert trunc_resp.success is True
    assert trunc_resp.summary["packet_count"] == 0
    assert any("no complete packets" in lim.lower() for lim in trunc_resp.limitations)

    # Hard TShark slicing error (non-truncated stderr) raises TSharkExecutionError -> failure
    monkeypatch.setattr(
        svc.runner,
        "run_tshark",
        lambda args, check=False: SubprocessResult(
            returncode=2,
            stdout="",
            stderr="fatal filter syntax crash",
            truncated=False,
            timed_out=False,
            duration_seconds=0.05,
            command=args,
        ),
    )
    err_resp = svc.analyze_recent_traffic(5, focus="overview")
    assert err_resp.success is False
    assert err_resp.error is not None
    assert err_resp.error["code"] == "TSHARK_EXECUTION_ERROR"
    assert seg.exists()
    with pytest.raises(TSharkExecutionError):
        svc.temporal_service.analyze_recent_traffic(5, focus="overview")


def test_wildcard_allowlist_multi_interface_and_autostart(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Wildcard '*' allowlists all adapters, excludes etwdump, and supports auto-start."""
    settings = _make_monitor_settings(
        tmp_path,
        enable_live_capture=True,
        buffer_enabled=True,
        allowed_interfaces=["*"],
    ).model_copy(
        update={
            "auto_start_continuous_monitoring": True,
            "continuous_monitoring_interfaces": ["*"],
        }
    )

    mock_runner = MagicMock()
    mock_runner.settings = settings
    mock_runner.resolve_dumpcap_path.return_value = Path("dumpcap.exe")
    mock_runner.list_interfaces.return_value = [
        CaptureInterface(index=1, name=r"\Device\NPF_{111}", description="Ethernet"),
        CaptureInterface(index=2, name=r"\Device\NPF_Loopback", description="Loopback"),
        CaptureInterface(index=3, name="etwdump", description="ETW reader"),
    ]

    captured_cmds: list[list[str]] = []

    class _AliveProc:
        pid = 4242

        def poll(self) -> int | None:
            return None

    def _fake_start(cmd: list[str], cwd: Path | None = None) -> ManagedProcess:
        captured_cmds.append(list(cmd))
        return ManagedProcess(
            process=_AliveProc(),  # type: ignore[arg-type]
            command=list(cmd),
            started_at=time.monotonic(),
        )

    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.continuous_monitor._STARTUP_HEALTH_WAIT_SECONDS",
        0.02,
    )
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.continuous_monitor._WATCHDOG_INTERVAL_SECONDS",
        0.05,
    )
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.continuous_monitor.start_managed_process",
        _fake_start,
    )
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.continuous_monitor.stop_managed_process",
        lambda managed, grace_seconds=2.0: SubprocessResult(
            returncode=0,
            stdout="",
            stderr="",
            truncated=False,
            timed_out=False,
            duration_seconds=0.01,
            command=managed.command,
        ),
    )

    svc = AnalysisService(settings=settings, runner=mock_runner)
    listed = svc.interface_manager.list_interfaces()
    assert all(iface.allowlisted for iface in listed)

    status = svc.auto_start_monitoring_if_configured()
    assert status is not None
    assert status.state == MonitoringState.RUNNING
    assert status.interfaces == [r"\Device\NPF_{111}", r"\Device\NPF_Loopback"]
    assert captured_cmds
    cmd = captured_cmds[0]
    assert "-i" in cmd
    assert r"\Device\NPF_{111}" in cmd
    assert r"\Device\NPF_Loopback" in cmd
    assert "etwdump" not in cmd

    svc.shutdown()
    assert svc.continuous_monitor_manager.get_status().state == MonitoringState.STOPPED
