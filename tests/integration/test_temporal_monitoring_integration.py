"""Integration tests for temporal slicing, buffer concurrency, and live loopback monitoring."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from mcp_wireshark_enterprise.config import Settings
from mcp_wireshark_enterprise.services.analysis_service import AnalysisService
from mcp_wireshark_enterprise.utils.tshark_runner import TSharkRunner

pytestmark = pytest.mark.integration

_FIXTURE_FIRST_EPOCHS: dict[str, float] = {
    "normal_traffic.pcap": 1735000000.0,
    "normal_traffic.pcapng": 1735000100.0,
    "dns_anomalies.pcap": 1735000200.0,
    "tcp_anomalies_and_scan.pcap": 1735000300.0,
    "c2_beaconing.pcap": 1735000400.0,
    "data_exfiltration.pcap": 1735000600.0,
    "lateral_movement.pcap": 1735000800.0,
    "dos_pattern.pcap": 1735000900.0,
    "http_tls_sensitive.pcap": 1735001000.0,
}


def _resolve_editcap(tshark_path: Path) -> Path:
    """Locate `editcap` next to `tshark` (or on PATH), skipping if unavailable."""
    binary = "editcap.exe" if os.name == "nt" else "editcap"
    sibling = tshark_path.parent / binary
    if sibling.is_file():
        return sibling
    which_found = shutil.which("editcap")
    if which_found:
        return Path(which_found).resolve()
    pytest.skip("editcap binary unavailable for timestamp-shifted integration tests")


def _place_shifted_segment(
    *,
    editcap_path: Path,
    fixture_path: Path,
    buffer_dir: Path,
    seq: int,
    target_start: datetime,
) -> Path:
    """Shift synthetic fixture packet timestamps to ``target_start`` as a buffer segment."""
    base_epoch = _FIXTURE_FIRST_EPOCHS[fixture_path.name]
    target_utc = target_start.astimezone(UTC).replace(microsecond=0)
    shift_seconds = target_utc.timestamp() - base_epoch
    seg_name = f"continuous_{seq:05d}_{target_utc.strftime('%Y%m%d%H%M%S')}.pcapng"
    dest = buffer_dir / seg_name

    subprocess.run(
        [
            str(editcap_path),
            "-t",
            f"{shift_seconds:.6f}",
            "-F",
            "pcapng",
            str(fixture_path),
            str(dest),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    mtime_epoch = target_utc.timestamp()
    os.utime(dest, (mtime_epoch, mtime_epoch))
    return dest


def _pid_alive_on_os(pid: int) -> bool:
    """Verify whether ``pid`` is still active in the OS process table."""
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


def _send_loopback_traffic(duration_seconds: float = 6.2) -> None:
    """Generate real UDP and TCP loopback traffic on 127.0.0.1 for live capture verification."""
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_listener.bind(("127.0.0.1", 0))
    tcp_listener.listen(8)
    tcp_port = tcp_listener.getsockname()[1]

    deadline = time.monotonic() + duration_seconds
    seq = 0
    try:
        while time.monotonic() < deadline:
            udp_sock.sendto(f"loopback-udp-{seq}".encode("ascii"), ("127.0.0.1", 54321))
            if seq % 4 == 0:
                try:
                    client = socket.create_connection(("127.0.0.1", tcp_port), timeout=0.5)
                    conn, _ = tcp_listener.accept()
                    client.sendall(b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    conn.recv(128)
                    conn.close()
                    client.close()
                except OSError:
                    pass
            seq += 1
            time.sleep(0.25)
    finally:
        udp_sock.close()
        tcp_listener.close()


def _make_temporal_settings(
    allowed_pcap_dir: Path,
    output_dir: Path,
    buffer_dir: Path,
    *,
    enable_live_capture: bool = False,
    allowed_interfaces: list[str] | None = None,
    rotation_seconds: int = 10,
    max_files: int = 50,
) -> Settings:
    """Build isolated Settings for temporal buffer integration tests."""
    return Settings(
        _env_file=None,
        pcap_allowed_directories=[str(allowed_pcap_dir)],
        output_allowed_directory=str(output_dir),
        buffer_directory=str(buffer_dir),
        buffer_enabled=True,
        buffer_rotation_seconds=rotation_seconds,
        buffer_retention_minutes=120,
        buffer_max_size_mb=500,
        buffer_max_files=max_files,
        enable_live_capture=enable_live_capture,
        allowed_capture_interfaces=allowed_interfaces or [],
        tshark_timeout_seconds=30,
        max_packet_results=500,
    )


def test_temporal_windows_5_10_15_60_partial_history_and_alerts(
    fixtures_dir: Path,
    allowed_pcap_dir: Path,
    output_dir: Path,
    tshark_available: Path,
    tmp_path: Path,
) -> None:
    """Query 5, 10, 15, and 60 minute windows across timestamp-shifted rotated segments."""
    editcap = _resolve_editcap(tshark_available)
    buffer_dir = tmp_path / "temporal_buffer"
    settings = _make_temporal_settings(allowed_pcap_dir, output_dir, buffer_dir)
    svc = AnalysisService(settings=settings)
    svc.buffer_manager.ensure_directory()

    now = datetime.now(UTC).replace(microsecond=0)
    # Place 4 segments across distinct trailing intervals:
    # -45m: lateral_movement (90 pkts) -> 60m only
    # -13m: c2_beaconing (150 pkts, spans ~139s) -> 15m, 60m
    # -8m: dns_anomalies (64 pkts) -> 10m, 15m, 60m
    # -2m: tcp_anomalies_and_scan (73 pkts) -> 5m, 10m, 15m, 60m
    _place_shifted_segment(
        editcap_path=editcap,
        fixture_path=fixtures_dir / "lateral_movement.pcap",
        buffer_dir=buffer_dir,
        seq=1,
        target_start=now - timedelta(minutes=45),
    )
    _place_shifted_segment(
        editcap_path=editcap,
        fixture_path=fixtures_dir / "c2_beaconing.pcap",
        buffer_dir=buffer_dir,
        seq=2,
        target_start=now - timedelta(minutes=13),
    )
    _place_shifted_segment(
        editcap_path=editcap,
        fixture_path=fixtures_dir / "dns_anomalies.pcap",
        buffer_dir=buffer_dir,
        seq=3,
        target_start=now - timedelta(minutes=8),
    )
    _place_shifted_segment(
        editcap_path=editcap,
        fixture_path=fixtures_dir / "tcp_anomalies_and_scan.pcap",
        buffer_dir=buffer_dir,
        seq=4,
        target_start=now - timedelta(minutes=2),
    )

    # 5-minute window: only tcp_anomalies_and_scan (73 pkts), partial history
    r5 = svc.analyze_recent_traffic(5, focus="all")
    assert r5.success is True
    assert r5.summary["packet_count"] == 73
    assert r5.summary["files_selected"] == 1
    assert r5.summary["has_sufficient_history"] is False
    assert r5.summary["actual_available_minutes"] < 5.0
    assert r5.summary["partial_history_reason"]
    assert any("covers" in lim.lower() for lim in r5.limitations)
    assert any("scan" in f.title.lower() or "port" in f.title.lower() for f in r5.findings)

    # 10-minute window: dns_anomalies + tcp_anomalies_and_scan (64 + 73 = 137 pkts)
    r10 = svc.analyze_recent_traffic(10, focus="all")
    assert r10.success is True
    assert r10.summary["packet_count"] == 137
    assert r10.summary["files_selected"] == 2
    assert r10.summary["merged_with_mergecap"] is True
    assert r10.summary["has_sufficient_history"] is False

    # 15-minute window: c2_beaconing + dns_anomalies + tcp_anomalies_and_scan (150 + 64 + 73 = 287)
    r15 = svc.analyze_recent_traffic(15, focus="all")
    assert r15.success is True
    assert r15.summary["packet_count"] == 287
    assert r15.summary["files_selected"] == 3
    assert r15.summary["merged_with_mergecap"] is True
    assert r15.summary["has_sufficient_history"] is False

    # 60-minute window: all 4 segments (90 + 150 + 64 + 73 = 377 pkts)
    r60 = svc.analyze_recent_traffic(60, focus="all")
    assert r60.success is True
    assert r60.summary["packet_count"] == 377
    assert r60.summary["files_selected"] == 4
    assert r60.summary["merged_with_mergecap"] is True
    assert r60.summary["has_sufficient_history"] is False
    assert r60.summary["actual_available_minutes"] >= 44.0

    # Connections across 10-minute and 60-minute windows
    tcp_conns = svc.get_recent_network_connections(10, protocol="tcp", limit=20)
    assert tcp_conns.success is True
    assert tcp_conns.summary["packet_count"] == 137
    assert tcp_conns.data["total_count"] > 0

    udp_conns = svc.get_recent_network_connections(10, protocol="udp", limit=20)
    assert udp_conns.success is True
    assert udp_conns.data["total_count"] > 0

    # Alerts retrieval with and without min_severity filter
    all_alerts = svc.get_recent_network_alerts(15)
    assert all_alerts.success is True
    assert all_alerts.summary["total_alerts"] > 0
    assert all_alerts.findings

    high_alerts = svc.get_recent_network_alerts(15, min_severity="high")
    assert high_alerts.success is True
    for alert in high_alerts.findings:
        assert alert.severity.rank >= 3

    # Adding a segment near the start of the 5-minute window satisfies sufficient history (>=90%)
    fresh_now = datetime.now(UTC).replace(microsecond=0)
    _place_shifted_segment(
        editcap_path=editcap,
        fixture_path=fixtures_dir / "normal_traffic.pcap",
        buffer_dir=buffer_dir,
        seq=5,
        target_start=fresh_now - timedelta(minutes=4, seconds=50),
    )
    r5_full = svc.analyze_recent_traffic(5, focus="overview")
    assert r5_full.success is True
    assert r5_full.summary["has_sufficient_history"] is True
    assert r5_full.summary["packet_count"] == 73 + 14


def test_temporal_empty_window_and_out_of_window_segments(
    fixtures_dir: Path,
    allowed_pcap_dir: Path,
    output_dir: Path,
    tshark_available: Path,
    tmp_path: Path,
) -> None:
    """Empty buffer and out-of-window segments return clean empty results with limitations."""
    editcap = _resolve_editcap(tshark_available)
    buffer_dir = tmp_path / "empty_buffer"
    settings = _make_temporal_settings(allowed_pcap_dir, output_dir, buffer_dir)
    svc = AnalysisService(settings=settings)

    # 1. Completely empty buffer
    empty_traffic = svc.analyze_recent_traffic(5)
    assert empty_traffic.success is True
    assert empty_traffic.summary["packet_count"] == 0
    assert empty_traffic.summary["has_sufficient_history"] is False
    assert empty_traffic.findings == []
    assert empty_traffic.limitations

    empty_conns = svc.get_recent_network_connections(5)
    assert empty_conns.success is True
    assert empty_conns.summary["total_conversations"] == 0

    empty_alerts = svc.get_recent_network_alerts(15)
    assert empty_alerts.success is True
    assert empty_alerts.summary["total_alerts"] == 0

    # 2. Segment older than requested 5-minute window (placed at -30 min)
    svc.buffer_manager.ensure_directory()
    now = datetime.now(UTC).replace(microsecond=0)
    _place_shifted_segment(
        editcap_path=editcap,
        fixture_path=fixtures_dir / "normal_traffic.pcap",
        buffer_dir=buffer_dir,
        seq=1,
        target_start=now - timedelta(minutes=30),
    )
    outside_resp = svc.analyze_recent_traffic(5)
    assert outside_resp.success is True
    assert outside_resp.summary["packet_count"] == 0
    assert outside_resp.summary["files_selected"] == 0


def test_temporal_reuses_all_detectors_and_protocol_analyzers(
    fixtures_dir: Path,
    allowed_pcap_dir: Path,
    output_dir: Path,
    tshark_available: Path,
    tmp_path: Path,
) -> None:
    """All focus modes (detectors + protocol analyzers) work over time-sliced buffer captures."""
    editcap = _resolve_editcap(tshark_available)
    buffer_dir = tmp_path / "detectors_buffer"
    settings = _make_temporal_settings(allowed_pcap_dir, output_dir, buffer_dir)
    svc = AnalysisService(settings=settings)
    svc.buffer_manager.ensure_directory()

    now = datetime.now(UTC).replace(microsecond=0)
    # Stagger all threat & protocol fixtures within the trailing 5-minute window
    staggered_fixtures: list[tuple[str, int]] = [
        ("c2_beaconing.pcap", 270),
        ("dns_anomalies.pcap", 110),
        ("tcp_anomalies_and_scan.pcap", 90),
        ("data_exfiltration.pcap", 70),
        ("lateral_movement.pcap", 50),
        ("dos_pattern.pcap", 30),
        ("http_tls_sensitive.pcap", 15),
    ]
    for seq, (fname, offset_secs) in enumerate(staggered_fixtures, start=1):
        _place_shifted_segment(
            editcap_path=editcap,
            fixture_path=fixtures_dir / fname,
            buffer_dir=buffer_dir,
            seq=seq,
            target_start=now - timedelta(seconds=offset_secs),
        )

    focus_modes_expecting_findings = (
        "port_scanning",
        "c2_beaconing",
        "dns_tunneling",
        "data_exfiltration",
        "lateral_movement",
        "dos_patterns",
    )
    for focus in focus_modes_expecting_findings:
        resp = svc.analyze_recent_traffic(5, focus=focus)
        assert resp.success is True, f"focus={focus} failed: {resp.error}"
        assert resp.summary["packet_count"] > 0
        assert resp.findings, f"Expected findings for focus={focus}"

    for proto_focus in ("overview", "dns", "tcp", "udp", "tls", "http", "anomalies"):
        resp = svc.analyze_recent_traffic(5, focus=proto_focus)
        assert resp.success is True, f"focus={proto_focus} failed: {resp.error}"
        assert resp.summary["packet_count"] > 0


def test_temporal_concurrency_pin_files_enforce_limits_and_parallel_queries(
    fixtures_dir: Path,
    allowed_pcap_dir: Path,
    output_dir: Path,
    tshark_available: Path,
    tmp_path: Path,
) -> None:
    """Concurrent analyze_recent_traffic and enforce_limits respect pinning and active_file."""
    editcap = _resolve_editcap(tshark_available)
    buffer_dir = tmp_path / "concurrent_buffer"
    settings = _make_temporal_settings(allowed_pcap_dir, output_dir, buffer_dir, max_files=3)
    svc = AnalysisService(settings=settings)
    svc.buffer_manager.ensure_directory()

    now = datetime.now(UTC).replace(microsecond=0)
    seg1 = _place_shifted_segment(
        editcap_path=editcap,
        fixture_path=fixtures_dir / "normal_traffic.pcap",
        buffer_dir=buffer_dir,
        seq=1,
        target_start=now - timedelta(minutes=4),
    )
    _place_shifted_segment(
        editcap_path=editcap,
        fixture_path=fixtures_dir / "dns_anomalies.pcap",
        buffer_dir=buffer_dir,
        seq=2,
        target_start=now - timedelta(minutes=2),
    )
    active_seg = _place_shifted_segment(
        editcap_path=editcap,
        fixture_path=fixtures_dir / "tcp_anomalies_and_scan.pcap",
        buffer_dir=buffer_dir,
        seq=3,
        target_start=now - timedelta(seconds=20),
    )

    def _query_worker(idx: int) -> int:
        if idx % 2 == 0:
            resp = svc.analyze_recent_traffic(5, focus="overview")
            assert resp.success is True
            return int(resp.summary["packet_count"])
        conn_resp = svc.get_recent_network_connections(5)
        assert conn_resp.success is True
        return int(conn_resp.summary["packet_count"])

    def _enforcer_worker() -> dict[str, int]:
        return svc.buffer_manager.enforce_limits(
            max_files=2,
            retention_minutes=1,
            active_file=active_seg,
        )

    # Pin seg1 while parallel queries and limit enforcement run concurrently
    with svc.buffer_manager.pin_files([seg1]):
        with ThreadPoolExecutor(max_workers=5) as pool:
            query_futures = [pool.submit(_query_worker, i) for i in range(6)]
            enforce_futures = [pool.submit(_enforcer_worker) for _ in range(3)]
            counts = [f.result() for f in query_futures]
            enforce_results = [f.result() for f in enforce_futures]

        assert all(c > 0 for c in counts)
        assert seg1.exists() is True
        assert active_seg.exists() is True
        assert any(res["skipped_in_use"] >= 1 for res in enforce_results)


def test_windows_live_loopback_continuous_monitoring_e2e(
    allowed_pcap_dir: Path,
    output_dir: Path,
    tshark_available: Path,
    tmp_path: Path,
) -> None:
    """Real Windows 11 live continuous capture E2E against \\Device\\NPF_Loopback."""
    probe_runner = TSharkRunner()
    if probe_runner.resolve_dumpcap_path() is None:
        pytest.skip("dumpcap binary unavailable for live loopback E2E test")
    loopback_ifaces = [
        iface
        for iface in probe_runner.list_interfaces()
        if "loopback" in iface.name.lower() or "npf_loopback" in iface.name.lower()
    ]
    if not loopback_ifaces:
        pytest.skip("\\Device\\NPF_Loopback interface unavailable on host")
    loopback_iface = loopback_ifaces[0].name

    buffer_dir = tmp_path / "live_loopback_buffer"
    settings = _make_temporal_settings(
        allowed_pcap_dir,
        output_dir,
        buffer_dir,
        enable_live_capture=True,
        allowed_interfaces=[loopback_iface],
        rotation_seconds=5,
        max_files=10,
    )
    svc = AnalysisService(settings=settings)

    started = svc.start_continuous_monitoring(
        interface_id=loopback_iface,
        authorized=True,
        rotation_seconds=5,
    )
    assert started.success is True, f"Failed to start monitoring: {started.error}"
    assert started.summary["state"] == "running"
    assert started.summary["process_alive"] is True
    dumpcap_pid = started.summary["pid"]
    assert isinstance(dumpcap_pid, int)
    assert dumpcap_pid > 0

    try:
        _send_loopback_traffic(duration_seconds=6.2)

        status = svc.get_monitoring_status()
        assert status.success is True
        assert status.summary["state"] == "running"
        assert status.summary["process_alive"] is True
        assert status.summary["uptime_seconds"] > 0
        assert status.summary["total_bytes_captured"] > 0
        assert status.summary["buffer_total_files"] >= 1

        recent = svc.analyze_recent_traffic(minutes=5)
        assert recent.success is True
        assert recent.summary["packet_count"] > 0
        assert recent.summary["has_sufficient_history"] is False
        assert recent.summary["partial_history_reason"]

        udp_conns = svc.get_recent_network_connections(minutes=5, protocol="udp")
        assert udp_conns.success is True
        assert udp_conns.summary["packet_count"] > 0
        assert udp_conns.data["total_count"] >= 1

        alerts = svc.get_recent_network_alerts(minutes=5)
        assert alerts.success is True
    finally:
        stopped = svc.stop_continuous_monitoring()
        assert stopped.success is True
        assert stopped.summary["state"] == "stopped"
        assert stopped.data["monitoring_status"]["process_alive"] is False
        assert stopped.data["monitoring_status"]["pid"] is None

    # Verify no leftover dumpcap PID remains running on the OS
    time.sleep(0.1)
    assert _pid_alive_on_os(dumpcap_pid) is False
