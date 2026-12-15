"""Unit tests for TSharkRunner discovery, parsing, and fallback paths."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_wireshark_enterprise.config import Settings
from mcp_wireshark_enterprise.utils.exceptions import (
    TSharkExecutionError,
    TSharkNotFoundError,
)
from mcp_wireshark_enterprise.utils.subprocess_manager import SubprocessResult
from mcp_wireshark_enterprise.utils.tshark_runner import (
    TSharkRunner,
    _parse_capinfos_output,
    _parse_json_packets_resilient,
)


def test_resolve_tshark_path_explicit_and_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TSharkRunner resolves explicit paths, which lookups, or raises TSharkNotFoundError."""
    fake_bin = tmp_path / "tshark.exe"
    fake_bin.write_text("stub", encoding="utf-8")
    fake_dumpcap = tmp_path / "dumpcap.exe"
    fake_dumpcap.write_text("stub", encoding="utf-8")
    fake_capinfos = tmp_path / "capinfos.exe"
    fake_capinfos.write_text("stub", encoding="utf-8")

    settings = Settings(_env_file=None, tshark_path=str(fake_bin))
    runner = TSharkRunner(settings=settings)
    assert runner.resolve_tshark_path() == fake_bin.resolve()
    # Companion binaries next to tshark are discovered when present (on Windows)
    if runner.resolve_dumpcap_path() is not None:
        assert runner.resolve_dumpcap_path() is not None

    bad_settings = Settings(_env_file=None, tshark_path=str(tmp_path / "missing_tshark"))
    bad_runner = TSharkRunner(settings=bad_settings)
    monkeypatch.setattr("mcp_wireshark_enterprise.utils.tshark_runner.shutil.which", lambda _: None)
    with pytest.raises(TSharkNotFoundError, match="TSHARK_PATH"):
        bad_runner.resolve_tshark_path()

    none_runner = TSharkRunner(settings=Settings(_env_file=None, tshark_path=None))
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.utils.tshark_runner._WINDOWS_TSHARK_CANDIDATES", ()
    )
    monkeypatch.setattr("mcp_wireshark_enterprise.utils.tshark_runner._POSIX_TSHARK_CANDIDATES", ())
    with pytest.raises(TSharkNotFoundError, match="TShark executable not found"):
        none_runner.resolve_tshark_path()


def test_version_and_interface_parsing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """get_version and list_interfaces parse TShark output and mark allowlisted/virtual flags."""
    fake_bin = tmp_path / "tshark.exe"
    fake_bin.write_text("stub", encoding="utf-8")
    settings = Settings(
        _env_file=None,
        tshark_path=str(fake_bin),
        allowed_capture_interfaces=["eth0", "2"],
    )
    runner = TSharkRunner(settings=settings)

    def _fake_run(cmd: list[str], **_kwargs: object) -> SubprocessResult:
        if "--version" in cmd:
            return SubprocessResult(
                returncode=0,
                stdout=(
                    "TShark (Wireshark) 5.0.0 (v5.0.0).\n"
                    "Running on Windows 11, with Npcap 1.89 (libpcap 1.10.5).\n"
                ),
                stderr="",
                truncated=False,
                timed_out=False,
                duration_seconds=0.02,
                command=cmd,
            )
        if "-D" in cmd:
            return SubprocessResult(
                returncode=0,
                stdout=(
                    "1. eth0 (Ethernet Adapter)\n"
                    "2. \\Device\\NPF_Loopback (Adapter for loopback traffic capture)\n"
                    "3. vmnet8 (VMware Virtual Ethernet)\n"
                ),
                stderr="",
                truncated=False,
                timed_out=False,
                duration_seconds=0.02,
                command=cmd,
            )
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr("mcp_wireshark_enterprise.utils.tshark_runner.run_command", _fake_run)

    version_info = runner.get_version()
    assert version_info["version"] == "5.0.0"
    assert version_info["npcap_version"] == "1.89"
    assert version_info["libpcap_version"] == "1.10.5"

    ifaces = runner.list_interfaces()
    assert len(ifaces) == 3
    assert ifaces[0].name == "eth0"
    assert ifaces[0].allowlisted is True
    assert ifaces[1].is_loopback is True
    assert ifaces[1].allowlisted is True
    assert ifaces[2].is_virtual is True
    assert ifaces[2].allowlisted is False


def test_check_environment_when_tshark_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    """check_environment degrades gracefully and records issues if tshark is absent."""
    runner = TSharkRunner(settings=Settings(_env_file=None, tshark_path=None))
    monkeypatch.setattr("mcp_wireshark_enterprise.utils.tshark_runner.shutil.which", lambda _: None)
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.utils.tshark_runner._WINDOWS_TSHARK_CANDIDATES", ()
    )
    monkeypatch.setattr("mcp_wireshark_enterprise.utils.tshark_runner._POSIX_TSHARK_CANDIDATES", ())

    env_info = runner.check_environment()
    assert env_info["tshark_available"] is False
    assert env_info["interface_count"] == 0
    assert env_info["issues"]


def test_parse_json_packets_resilient_recovers_truncated_json() -> None:
    """Truncated TShark JSON stream recovers complete packet dicts and flags truncation."""
    assert _parse_json_packets_resilient("   ") == ([], False)
    assert _parse_json_packets_resilient('[{"_index": "1"}]') == ([{"_index": "1"}], False)

    partial = '[{"_index": "1"}, {"_index": "2"}, {"_index": "trunc'
    recovered, truncated = _parse_json_packets_resilient(partial)
    assert truncated is True
    assert recovered == [{"_index": "1"}, {"_index": "2"}]

    with pytest.raises(json.JSONDecodeError):
        _parse_json_packets_resilient("not json at all")


def test_read_packets_json_and_fields_truncation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """read_packets_json enforces max_packets limit and sets truncated=True appropriately."""
    fake_bin = tmp_path / "tshark.exe"
    fake_bin.write_text("stub", encoding="utf-8")
    runner = TSharkRunner(settings=Settings(_env_file=None, tshark_path=str(fake_bin)))

    def _fake_fields(cmd: list[str], **_kwargs: object) -> SubprocessResult:
        if "-T" in cmd and "fields" in cmd:
            return SubprocessResult(
                returncode=0,
                stdout="1\t10.0.0.1\n2\t10.0.0.2\n3\tpartial",
                stderr="",
                truncated=True,
                timed_out=False,
                duration_seconds=0.01,
                command=cmd,
            )
        return SubprocessResult(
            returncode=0,
            stdout='[{"frame": 1}, {"frame": 2}, {"frame": 3}]',
            stderr="",
            truncated=False,
            timed_out=False,
            duration_seconds=0.01,
            command=cmd,
        )

    monkeypatch.setattr("mcp_wireshark_enterprise.utils.tshark_runner.run_command", _fake_fields)

    rows, trunc_fields = runner.read_packets_json(
        tmp_path / "sample.pcap",
        fields=["frame.number", "ip.src"],
        max_packets=1,
    )
    assert trunc_fields is True
    assert len(rows) == 1
    assert rows[0]["frame.number"] == "1"

    pkts, trunc_json = runner.read_packets_json(tmp_path / "sample.pcap", max_packets=2)
    assert trunc_json is True
    assert len(pkts) == 2


def test_run_tshark_nonzero_raises_sanitized_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Non-zero exit code raises TSharkExecutionError with redacted stderr excerpt."""
    fake_bin = tmp_path / "tshark.exe"
    fake_bin.write_text("stub", encoding="utf-8")
    runner = TSharkRunner(settings=Settings(_env_file=None, tshark_path=str(fake_bin)))

    monkeypatch.setattr(
        "mcp_wireshark_enterprise.utils.tshark_runner.run_command",
        lambda cmd, **_kw: SubprocessResult(
            returncode=14,
            stdout="",
            stderr="Authorization: Bearer secret-leak cut short",
            truncated=False,
            timed_out=False,
            duration_seconds=0.01,
            command=cmd,
        ),
    )

    with pytest.raises(TSharkExecutionError) as exc_info:
        runner.run_tshark(["-r", "bad.pcap"])
    assert exc_info.value.returncode == 14
    assert "secret-leak" not in (exc_info.value.stderr_excerpt or "")


def test_parse_capinfos_output_and_tshark_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_parse_capinfos_output normalizes fields and get_file_info falls back to TShark."""
    sample_out = (
        "File name:           sample.pcap\n"
        "File type:           Wireshark/tcpdump/... - pcap\n"
        "File encapsulation:  Ethernet\n"
        "Number of packets:   14\n"
        "File size:           1298 bytes\n"
        "Data size:           1050 bytes\n"
        "Capture duration:    1.250000 seconds\n"
    )
    parsed = _parse_capinfos_output(sample_out)
    assert parsed["packet_count"] == 14
    assert parsed["data_size_bytes"] == 1050
    assert parsed["capture_duration_seconds"] == pytest.approx(1.25)

    pcap = tmp_path / "sample.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    fake_bin = tmp_path / "tshark.exe"
    fake_bin.write_text("stub", encoding="utf-8")

    runner = TSharkRunner(settings=Settings(_env_file=None, tshark_path=str(fake_bin)))
    monkeypatch.setattr(runner, "resolve_capinfos_path", lambda: None)
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.utils.tshark_runner.run_command",
        lambda cmd, **_kw: SubprocessResult(
            returncode=0,
            stdout="100.0\t64\t1\n102.5\t128\t1\n",
            stderr="",
            truncated=False,
            timed_out=False,
            duration_seconds=0.01,
            command=cmd,
        ),
    )

    info = runner.get_file_info(pcap)
    assert info["metadata_source"] == "tshark_fallback"
    assert info["packet_count"] == 2
    assert info["data_size_bytes"] == 192
    assert info["capture_duration_seconds"] == pytest.approx(2.5)
    assert len(info["sha256"]) == 64
