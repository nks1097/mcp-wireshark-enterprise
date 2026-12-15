"""Security tests for malformed/oversized files, timeout cleanup, pagination, and redaction."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_wireshark_enterprise.config import Settings
from mcp_wireshark_enterprise.security.path_validation import validate_pcap_input_path
from mcp_wireshark_enterprise.services.analysis_service import AnalysisService
from mcp_wireshark_enterprise.utils.exceptions import (
    PathSecurityError,
    TSharkTimeoutError,
    ValidationError,
)
from mcp_wireshark_enterprise.utils.logger import StructuredStderrFormatter
from mcp_wireshark_enterprise.utils.subprocess_manager import run_command


def test_malformed_empty_and_non_pcap_files_rejected(
    allowed_pcap_dir: Path,
    populate_fixtures: dict[str, Path],
    test_settings: Settings,
    tshark_available: Path,
) -> None:
    """Malformed PCAP fails gracefully; non-PCAP, empty, and oversized files fail validation."""
    # Non-PCAP magic header file
    fake_pcap = allowed_pcap_dir / "not_a_pcap.pcap"
    fake_pcap.write_bytes(b"NOTAPCAP_MAGIC_HEADER_1234567890")
    with pytest.raises(ValidationError, match="magic header"):
        validate_pcap_input_path(fake_pcap, test_settings)

    # Empty 0-byte file
    empty_pcap = allowed_pcap_dir / "empty.pcap"
    empty_pcap.write_bytes(b"")
    with pytest.raises(ValidationError, match="empty"):
        validate_pcap_input_path(empty_pcap, test_settings)

    # Oversized file check (exceeds 1 MB threshold)
    oversized_settings = test_settings.model_copy(update={"max_pcap_file_size_mb": 1})
    big_pcap = allowed_pcap_dir / "oversized.pcap"
    big_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + (b"\x00" * (1024 * 1024 + 64)))
    with pytest.raises(ValidationError, match="exceeds maximum allowed size"):
        validate_pcap_input_path(big_pcap, oversized_settings)

    # Malformed PCAP fixture fails cleanly through AnalysisService without crashing
    service = AnalysisService(settings=test_settings)
    malformed_path = populate_fixtures["malformed.pcap"]
    resp = service.analyze_capture(malformed_path)
    assert resp.success is False
    assert isinstance(resp.error, dict)
    assert resp.error["code"] in {"TSHARK_EXECUTION_ERROR", "VALIDATION_ERROR"}

    # Missing file raises PathSecurityError in validator
    with pytest.raises(PathSecurityError, match="does not exist"):
        validate_pcap_input_path(allowed_pcap_dir / "missing.pcap", test_settings)


def test_subprocess_timeout_terminates_process_cleanly(tmp_path: Path) -> None:
    """Timed-out subprocess raises TSharkTimeoutError and leaves no running child process."""
    pid_file = tmp_path / "child.pid"
    script = (
        "import pathlib, time; "
        f"pathlib.Path({str(pid_file)!r}).write_text(str(__import__('os').getpid())); "
        "time.sleep(30)"
    )

    with pytest.raises(TSharkTimeoutError):
        run_command([sys.executable, "-c", script], timeout=1)

    if pid_file.exists():
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        if sys.platform == "win32":
            probe = subprocess.run(
                ["tasklist", "/FI", f"PID eq {child_pid}", "/NH"],
                capture_output=True,
                text=True,
                check=False,
            )
            assert str(child_pid) not in probe.stdout


def test_output_pagination_and_truncation(
    populate_fixtures: dict[str, Path],
    allowed_pcap_dir: Path,
    output_dir: Path,
    tshark_available: Path,
) -> None:
    """max_packet_results and explicit limit bound packet output and set truncated=True."""
    bounded_settings = Settings(
        _env_file=None,
        pcap_allowed_directories=[str(allowed_pcap_dir)],
        output_allowed_directory=str(output_dir),
        max_packet_results=5,
    )
    service = AnalysisService(settings=bounded_settings)
    scan_pcap = populate_fixtures["tcp_anomalies_and_scan.pcap"]  # 73 packets

    details_resp = service.get_packet_details(scan_pcap, limit=5)
    assert details_resp.success is True
    assert details_resp.truncated is True
    assert details_resp.summary["packets_returned"] == 5

    filtered_resp = service.filter_packets(scan_pcap, "tcp", limit=5)
    assert filtered_resp.success is True
    assert filtered_resp.truncated is True
    assert filtered_resp.summary["matched_packets_returned"] == 5


def test_sensitive_headers_redacted_in_responses_exports_and_stderr_logs(
    populate_fixtures: dict[str, Path],
    test_settings: Settings,
    tshark_available: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Secrets in http_tls_sensitive.pcap never appear in ToolResponse, exports, or logs."""
    sensitive_pcap = populate_fixtures["http_tls_sensitive.pcap"]
    service = AnalysisService(settings=test_settings)

    # Attach StructuredStderrFormatter handler to capture actual serialized STDERR JSON log lines
    pkg_logger = logging.getLogger("mcp_wireshark_enterprise")
    log_records: list[str] = []

    class _CaptureHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            log_records.append(self.format(record))

    capture_handler = _CaptureHandler()
    capture_handler.setFormatter(StructuredStderrFormatter())
    pkg_logger.addHandler(capture_handler)

    try:
        http_resp = service.analyze_http(sensitive_pcap)
        pkt_resp = service.get_packet_details(sensitive_pcap, limit=50)
        corr_resp = service.correlate_network_threats(sensitive_pcap)
        export_resp = service.export_analysis_json(
            "sensitive_export.json",
            analysis_id=http_resp.analysis_id,
        )
    finally:
        pkg_logger.removeHandler(capture_handler)

    assert http_resp.success is True
    assert pkt_resp.success is True
    assert corr_resp.success is True
    assert export_resp.success is True

    export_text = Path(export_resp.data["export"]["output_path"]).read_text(encoding="utf-8")
    all_outputs = "\n".join(
        [
            json.dumps(http_resp.model_dump(mode="json")),
            json.dumps(pkt_resp.model_dump(mode="json")),
            json.dumps(corr_resp.model_dump(mode="json")),
            export_text,
            *log_records,
        ]
    )

    synthetic_secrets = (
        "secret-token-123",
        "sessionid=xyz987",
        "xyz987",
        "synthetic-key-9999",
    )
    for secret in synthetic_secrets:
        assert secret not in all_outputs, f"Secret '{secret}' leaked unredacted!"
    assert "[REDACTED]" in json.dumps(http_resp.model_dump(mode="json"))
