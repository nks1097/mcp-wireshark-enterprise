"""Unit tests for capture limits, sessions, interfaces, and live capture orchestration."""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from mcp_wireshark_enterprise.capture import (
    CaptureLimitEnforcer,
    CaptureSessionManager,
    InterfaceManager,
    LiveCaptureManager,
)
from mcp_wireshark_enterprise.config import Settings
from mcp_wireshark_enterprise.models.capture import (
    CaptureInterface,
    CaptureLimits,
    CaptureSessionState,
)
from mcp_wireshark_enterprise.utils.exceptions import (
    AccessControlError,
    CaptureDisabledError,
    CaptureLimitError,
    CaptureSessionError,
    FilterValidationError,
    ValidationError,
)
from mcp_wireshark_enterprise.utils.subprocess_manager import ManagedProcess, SubprocessResult


def test_capture_limit_enforcer_bounds_and_concurrency() -> None:
    """CaptureLimitEnforcer defaults to policy maxes and blocks exceeding requests."""
    settings = Settings(
        _env_file=None,
        max_capture_duration_seconds=30,
        max_capture_packets=500,
        max_capture_file_size_mb=10,
        max_concurrent_captures=1,
    )
    enforcer = CaptureLimitEnforcer(settings)

    defaults = enforcer.resolve_limits()
    assert defaults.max_duration_seconds == 30
    assert defaults.max_packets == 500
    assert defaults.max_file_size_mb == 10

    clamped = enforcer.resolve_limits(duration_seconds=10, max_packets=100, max_file_size_mb=2)
    assert clamped.max_duration_seconds == 10
    assert clamped.max_packets == 100
    assert clamped.max_file_size_mb == 2

    with pytest.raises(ValidationError):
        enforcer.resolve_limits(duration_seconds=0)
    with pytest.raises(ValidationError):
        enforcer.resolve_limits(max_packets=True)  # type: ignore[arg-type]
    with pytest.raises(CaptureLimitError):
        enforcer.resolve_limits(duration_seconds=31)
    with pytest.raises(CaptureLimitError):
        enforcer.resolve_limits(max_packets=501)
    with pytest.raises(CaptureLimitError):
        enforcer.resolve_limits(max_file_size_mb=11)

    enforcer.check_concurrent_limit(0)
    with pytest.raises(CaptureLimitError):
        enforcer.check_concurrent_limit(1)
    with pytest.raises(ValidationError):
        enforcer.check_concurrent_limit(-1)


def test_capture_session_manager_lifecycle_and_cleanup() -> None:
    """CaptureSessionManager supports create, update, stop, fail, and retention cleanup."""
    mgr = CaptureSessionManager()
    limits = CaptureLimits(
        max_duration_seconds=30,
        max_file_size_mb=10,
        max_packets=100,
        max_concurrent_captures=1,
    )

    s1 = mgr.create_session(
        interface="eth0",
        output_file="cap1.pcapng",
        limits=limits,
        state=CaptureSessionState.RUNNING,
        pid=101,
    )
    assert mgr.active_count() == 1
    assert mgr.get_session(s1.capture_id).pid == 101

    updated = mgr.update_session(s1.capture_id, packets_captured=25, file_size_bytes=4096)
    assert updated.packets_captured == 25

    stopped = mgr.mark_stopped(s1.capture_id, packets_captured=50, file_size_bytes=8192)
    assert stopped.state == CaptureSessionState.STOPPED
    assert stopped.pid is None
    assert mgr.active_count() == 0

    s2 = mgr.create_session(
        interface="eth0",
        output_file="cap2.pcapng",
        limits=limits,
        state=CaptureSessionState.RUNNING,
        pid=202,
    )
    failed = mgr.mark_failed(s2.capture_id, "Bearer secret-tok permission denied")
    assert failed.state == CaptureSessionState.FAILED
    assert "secret-tok" not in (failed.error_message or "")

    # Age s1 beyond retention threshold and verify active session s3 is preserved
    old_ts = (datetime.now(UTC) - timedelta(days=10)).isoformat()
    mgr.update_session(s1.capture_id, ended_at=old_ts)
    s3 = mgr.create_session(
        interface="eth0",
        output_file="cap3.pcapng",
        limits=limits,
        state=CaptureSessionState.RUNNING,
        pid=303,
    )

    purged = mgr.cleanup_expired(retention_days=7)
    assert purged == 1
    with pytest.raises(CaptureSessionError):
        mgr.get_session(s1.capture_id)
    assert mgr.get_session(s3.capture_id).state == CaptureSessionState.RUNNING
    assert len(mgr.list_sessions(active_only=True)) == 1


def test_interface_manager_resolution_and_diagnostics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """InterfaceManager matches interfaces, checks allowlists, and diagnoses permissions."""
    mock_runner = MagicMock()
    settings = Settings(
        _env_file=None,
        enable_live_capture=False,
        allowed_capture_interfaces=["eth0"],
    )
    mock_runner.settings = settings
    mock_runner.list_interfaces.return_value = [
        CaptureInterface(index=1, name="eth0", description="Primary NIC"),
        CaptureInterface(index=2, name="wlan0", description="Wireless Adapter"),
    ]
    mock_runner.check_environment.return_value = {
        "tshark_available": True,
        "tshark_path": "tshark",
        "tshark_version": "5.0.0",
        "dumpcap_available": True,
        "dumpcap_path": "dumpcap",
        "npcap_detected": True,
        "npcap_version": "1.89",
        "interface_count": 2,
        "issues": [],
    }

    mgr = InterfaceManager(runner=mock_runner, settings=settings)
    listed = mgr.list_interfaces()
    assert listed[0].allowlisted is True
    assert listed[1].allowlisted is False

    assert mgr.get_interface("1").name == "eth0"
    assert mgr.get_interface("Primary NIC").name == "eth0"
    assert mgr.get_interface("ETH0").name == "eth0"

    with pytest.raises(AccessControlError):
        mgr.get_interface("wlan0", require_allowed=True)
    with pytest.raises(ValidationError):
        mgr.get_interface("missing_iface")
    with pytest.raises(ValidationError, match="must not start with '-'"):
        mgr.get_interface("-i")

    diag = mgr.diagnose_capture_permissions()
    assert diag["can_enumerate_interfaces"] is True
    assert diag["allowlisted_interface_count"] == 1
    assert any("ENABLE_LIVE_CAPTURE=false" in g for g in diag["guidance"])

    # Cover POSIX privilege info helper & invalid identifier cases cleanly without mutating os.name
    import sys
    from types import SimpleNamespace

    from mcp_wireshark_enterprise.capture.interface_manager import _posix_privilege_info

    fake_dumpcap = tmp_path / "dumpcap_dummy"
    fake_dumpcap.write_text("stub", encoding="utf-8")
    fake_grp = SimpleNamespace(
        getgrnam=lambda _name: SimpleNamespace(gr_gid=1000),
        getgrgid=lambda _gid: SimpleNamespace(gr_name="wireshark"),
    )
    monkeypatch.setitem(sys.modules, "grp", fake_grp)  # type: ignore[arg-type]
    monkeypatch.setattr("os.getgroups", lambda: [1000], raising=False)
    monkeypatch.setattr("os.getgid", lambda: 1000, raising=False)
    posix_info = _posix_privilege_info(str(fake_dumpcap))
    assert posix_info["in_wireshark_group"] is True
    assert posix_info["dumpcap_group"] == "wireshark"

    for bad_id in (123, "   ", "x" * 300, "eth\x010"):
        with pytest.raises(ValidationError):
            mgr.get_interface(bad_id)  # type: ignore[arg-type]

    # Cover missing Npcap, zero interfaces, missing dumpcap, and check_environment error branches
    from mcp_wireshark_enterprise.utils.exceptions import TSharkExecutionError

    mock_runner.check_environment.return_value = {
        "tshark_available": True,
        "tshark_path": "tshark",
        "tshark_version": "5.0.0",
        "dumpcap_available": False,
        "dumpcap_path": None,
        "npcap_detected": False,
        "npcap_version": None,
        "interface_count": 0,
        "issues": ["Npcap missing"],
    }
    mock_runner.list_interfaces.return_value = []
    diag_missing = mgr.diagnose_capture_permissions()
    assert diag_missing["can_enumerate_interfaces"] is False
    assert any("dumpcap" in g.lower() for g in diag_missing["guidance"])

    mock_runner.check_environment.return_value = {
        "tshark_available": True,
        "tshark_path": "tshark",
        "tshark_version": "5.0.0",
        "dumpcap_available": True,
        "dumpcap_path": "dumpcap",
        "npcap_detected": True,
        "npcap_version": "1.89",
        "interface_count": 0,
        "issues": [],
    }
    diag_zero = mgr.diagnose_capture_permissions()
    assert diag_zero["interface_count"] == 0

    mock_runner.check_environment.side_effect = TSharkExecutionError("failed")
    diag_err = mgr.diagnose_capture_permissions()
    assert "failed" in diag_err["issues"]


def test_live_capture_disabled_and_authorization_guards(
    test_settings: Settings, output_dir: Path
) -> None:
    """LiveCaptureManager blocks capture when disabled, unauthorized, or unallowlisted."""
    mock_runner = MagicMock()
    mock_runner.settings = test_settings
    mgr = LiveCaptureManager(runner=mock_runner, settings=test_settings)

    with pytest.raises(CaptureDisabledError):
        mgr.start_capture("eth0", authorized=True)

    enabled_no_ifaces = Settings(
        _env_file=None,
        output_allowed_directory=str(output_dir),
        enable_live_capture=True,
        allowed_capture_interfaces=[],
    )
    mgr_no_ifaces = LiveCaptureManager(runner=mock_runner, settings=enabled_no_ifaces)
    with pytest.raises(AccessControlError, match="authorized=True"):
        mgr_no_ifaces.start_capture("eth0", authorized=False)
    with pytest.raises(AccessControlError, match="ALLOWED_CAPTURE_INTERFACES is empty"):
        mgr_no_ifaces.start_capture("eth0", authorized=True)


def test_live_capture_mocked_lifecycle_start_status_stop_shutdown(
    live_capture_settings: Settings,
    output_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """LiveCaptureManager handles running, status refresh, stop, and shutdown_all cleanly."""
    mock_runner = MagicMock()
    mock_runner.settings = live_capture_settings
    mock_runner.resolve_dumpcap_path.return_value = Path("dumpcap")
    mock_runner.list_interfaces.return_value = [
        CaptureInterface(index=1, name="eth0", description="Ethernet"),
        CaptureInterface(index=2, name="wlan0", description="WiFi"),
    ]
    mock_runner.get_file_info.return_value = {
        "packet_count": 42,
        "file_size_bytes": 4096,
    }

    mgr = LiveCaptureManager(runner=mock_runner, settings=live_capture_settings)

    # Disallowed interface & invalid capture filter are rejected
    with pytest.raises(AccessControlError):
        mgr.start_capture("wlan0", authorized=True)
    with pytest.raises(FilterValidationError):
        mgr.start_capture("eth0", authorized=True, capture_filter="http.request")

    fake_proc = MagicMock(spec=subprocess.Popen)
    fake_proc.pid = 5150
    fake_proc.poll.return_value = None
    fake_proc.returncode = 0

    def _fake_start(args: list[str], cwd: Path | None = None) -> ManagedProcess:
        out_idx = args.index("-w") + 1
        out_path = Path(args[out_idx])
        out_path.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 64)
        return ManagedProcess(process=fake_proc, command=args, started_at=1.0)

    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.live_capture.start_managed_process",
        _fake_start,
    )
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.live_capture.stop_managed_process",
        lambda managed, grace_seconds=2.0: SubprocessResult(
            returncode=0,
            stdout="",
            stderr="",
            truncated=False,
            timed_out=False,
            duration_seconds=0.2,
            command=managed.command,
        ),
    )

    session = mgr.start_capture(
        "eth0",
        authorized=True,
        duration_seconds=15,
        max_packets=100,
        max_file_size_mb=5,
        capture_filter="tcp port 443",
    )
    assert session.state == CaptureSessionState.RUNNING
    assert session.pid == 5150

    # Concurrent capture limit blocks second simultaneous capture
    with pytest.raises(CaptureLimitError):
        mgr.start_capture("eth0", authorized=True)

    status = mgr.get_status(session.capture_id)
    assert status.state == CaptureSessionState.RUNNING
    assert (status.file_size_bytes or 0) > 0

    stopped = mgr.stop_capture(session.capture_id)
    assert stopped.state == CaptureSessionState.STOPPED
    assert stopped.packets_captured == 42
    assert stopped.file_size_bytes == 4096

    # Start another running capture and stop it via shutdown_all
    s2 = mgr.start_capture("eth0", authorized=True)
    assert s2.state == CaptureSessionState.RUNNING
    ended = mgr.shutdown_all()
    assert len(ended) == 1
    assert ended[0].capture_id == s2.capture_id
    assert ended[0].state == CaptureSessionState.STOPPED


def test_live_capture_permission_failure_guidance(
    live_capture_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Immediate non-zero exit with Npcap/permission error surfaces actionable guidance."""
    mock_runner = MagicMock()
    mock_runner.settings = live_capture_settings
    mock_runner.resolve_dumpcap_path.return_value = Path("dumpcap")
    mock_runner.list_interfaces.return_value = [
        CaptureInterface(index=1, name="eth0", description="Ethernet"),
    ]
    mgr = LiveCaptureManager(runner=mock_runner, settings=live_capture_settings)

    failed_proc = MagicMock(spec=subprocess.Popen)
    failed_proc.pid = 6060
    failed_proc.poll.return_value = 1
    failed_proc.returncode = 1

    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.live_capture.start_managed_process",
        lambda args, cwd=None: ManagedProcess(process=failed_proc, command=args, started_at=1.0),
    )
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.live_capture.stop_managed_process",
        lambda managed, grace_seconds=1.0: SubprocessResult(
            returncode=1,
            stdout="",
            stderr="Permission denied opening adapter via Npcap",
            truncated=False,
            timed_out=False,
            duration_seconds=0.05,
            command=managed.command,
        ),
    )

    with pytest.raises(CaptureSessionError, match="Check capture permissions"):
        mgr.start_capture("eth0", authorized=True)


def test_live_capture_natural_exit_and_analysis_service_live_flow(
    live_capture_settings: Settings,
    output_dir: Path,
    populate_fixtures: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover natural exit, failed status transition, and AnalysisService live capture flow."""
    import shutil

    from mcp_wireshark_enterprise.services.analysis_service import AnalysisService

    svc = AnalysisService(settings=live_capture_settings)
    monkeypatch.setattr(svc.runner, "resolve_dumpcap_path", lambda: Path("dumpcap"))
    monkeypatch.setattr(
        svc.runner,
        "list_interfaces",
        lambda: [CaptureInterface(index=1, name="eth0", description="Ethernet")],
    )
    monkeypatch.setattr(
        svc.runner,
        "get_file_info",
        lambda _p: {"packet_count": 14, "file_size_bytes": 1298},
    )

    sample_src = populate_fixtures["normal_traffic.pcap"]
    proc_state = {"rc": None}
    fake_proc = MagicMock(spec=subprocess.Popen)
    fake_proc.pid = 7171
    fake_proc.poll.side_effect = lambda: proc_state["rc"]

    def _fake_start(args: list[str], cwd: Path | None = None) -> ManagedProcess:
        out_path = Path(args[args.index("-w") + 1])
        shutil.copy2(sample_src, out_path)
        return ManagedProcess(process=fake_proc, command=args, started_at=1.0)

    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.live_capture.start_managed_process",
        _fake_start,
    )
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.capture.live_capture.stop_managed_process",
        lambda managed, grace_seconds=2.0: SubprocessResult(
            returncode=0 if proc_state["rc"] in (None, 0) else int(proc_state["rc"]),
            stdout="",
            stderr="" if proc_state["rc"] in (None, 0) else "capture error",
            truncated=False,
            timed_out=False,
            duration_seconds=0.1,
            command=managed.command,
        ),
    )

    started = svc.start_live_capture(
        "eth0",
        authorized=True,
        duration_seconds=10,
        max_packets=50,
        capture_filter="tcp port 80",
    )
    assert started.success is True
    cid = started.capture_id
    assert cid is not None

    # Natural exit with returncode 0 transitions RUNNING -> STOPPED on get_live_capture_status
    proc_state["rc"] = 0
    status = svc.get_live_capture_status(cid)
    assert status.success is True
    assert status.summary["state"] == "stopped"
    assert status.summary["packets_captured"] == 14

    # analyze_live_capture with file_info mode (mocked analyzer response or real tshark)
    analyzed = svc.analyze_live_capture(cid, analysis_type="file_info")
    assert analyzed.success is True
    assert analyzed.capture_id == cid

    # Invalid analysis_type returns structured error response
    bad_mode = svc.analyze_live_capture(cid, analysis_type="nonexistent_mode")
    assert bad_mode.success is False

    # Stop already-stopped capture succeeds idempotently
    stopped = svc.stop_live_capture(cid)
    assert stopped.success is True

    # Start another capture and simulate non-zero natural exit -> FAILED
    proc_state["rc"] = None
    started2 = svc.start_live_capture("eth0", authorized=True)
    assert started2.success is True
    cid2 = started2.capture_id
    assert cid2 is not None
    proc_state["rc"] = 1
    failed_status = svc.get_live_capture_status(cid2)
    assert failed_status.success is True
    assert failed_status.summary["state"] == "failed"

    # Non-existent UUID status returns structured failure
    missing_status = svc.get_live_capture_status("00000000-0000-0000-0000-000000000000")
    assert missing_status.success is False
