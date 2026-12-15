"""Unit tests for Pydantic domain models and typed exceptions."""

from __future__ import annotations

from mcp_wireshark_enterprise.models.analysis import AnalysisRecord, ToolResponse
from mcp_wireshark_enterprise.models.capture import (
    CaptureInterface,
    CaptureLimits,
    CaptureSession,
    CaptureSessionState,
)
from mcp_wireshark_enterprise.models.findings import (
    Confidence,
    EvidenceItem,
    Severity,
    ThreatFinding,
)
from mcp_wireshark_enterprise.models.reports import (
    ExecutiveReport,
    ExportResult,
    TechnicalReport,
)
from mcp_wireshark_enterprise.utils.exceptions import (
    AccessControlError,
    CaptureDisabledError,
    CaptureLimitError,
    CaptureSessionError,
    FilterValidationError,
    McpWiresharkError,
    PathSecurityError,
    TSharkExecutionError,
    TSharkNotFoundError,
    TSharkTimeoutError,
    ValidationError,
)


def test_severity_ranking_and_highest() -> None:
    """Severity ordering and highest() helper behave deterministically."""
    assert Severity.INFORMATIONAL.rank < Severity.LOW.rank < Severity.MEDIUM.rank
    assert Severity.MEDIUM.rank < Severity.HIGH.rank < Severity.CRITICAL.rank
    assert Severity.highest([]) == Severity.INFORMATIONAL
    assert Severity.highest([Severity.LOW, Severity.CRITICAL, Severity.MEDIUM]) == Severity.CRITICAL


def test_threat_finding_and_tool_response_roundtrip() -> None:
    """EvidenceItem, ThreatFinding, ToolResponse, and AnalysisRecord serialize cleanly."""
    ev = EvidenceItem(
        source="unit-test",
        packet_frame=4,
        timestamp="1700000000.000000",
        summary="SYN packet to port 22",
        fields={"dst_port": 22},
    )
    finding = ThreatFinding(
        title="Port Scan Detected",
        category="port_scan",
        what_observed="Host scanned 30 ports",
        why_suspicious="High distinct port count",
        evidence=[ev],
        rule_triggered="distinct_ports >= 20",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        limitations=["Could be authorized scanner"],
        recommendations=["Verify scanner host"],
        mitre_technique="T1046",
        source_ips=["192.168.10.60"],
        destination_ips=["192.168.10.10"],
        ports=[22, 80],
        protocols=["tcp"],
        timestamp_range=("1700000000.0", "1700000001.0"),
    )
    response = ToolResponse(
        source_file="scan.pcap",
        summary={"packets": 73},
        findings=[finding],
        evidence=[ev],
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        limitations=["Passive capture only"],
        recommendations=["Check firewall logs"],
        data={"count": 1},
    )
    record = AnalysisRecord(
        analysis_id=response.analysis_id,
        correlation_id=response.correlation_id,
        tool_name="detect_port_scanning",
        source_file="scan.pcap",
        response=response,
    )

    dumped = record.model_dump(mode="json")
    restored = AnalysisRecord.model_validate(dumped)
    assert restored.analysis_id == response.analysis_id
    assert restored.response.findings[0].severity == Severity.HIGH
    assert restored.response.findings[0].evidence[0].packet_frame == 4


def test_capture_and_report_models() -> None:
    """CaptureSession, TechnicalReport, ExecutiveReport, and ExportResult validate fields."""
    iface = CaptureInterface(index=1, name="eth0", description="Ethernet", allowlisted=True)
    limits = CaptureLimits(
        max_duration_seconds=30,
        max_file_size_mb=10,
        max_packets=1000,
        max_concurrent_captures=1,
    )
    session = CaptureSession(
        interface=iface.name,
        state=CaptureSessionState.RUNNING,
        output_file="capture_1.pcapng",
        duration_limit_seconds=limits.max_duration_seconds,
        packet_limit=limits.max_packets,
        file_size_limit_mb=limits.max_file_size_mb,
        pid=4242,
    )
    assert session.state == CaptureSessionState.RUNNING

    tech = TechnicalReport(
        title="Technical Report",
        scope="Single PCAP",
        methodology="TShark",
        executive_summary="1 finding",
        overall_severity=Severity.MEDIUM,
        overall_confidence=Confidence.MEDIUM,
    )
    exec_rep = ExecutiveReport(
        title="Executive Report",
        overall_risk_rating=Severity.HIGH,
        confidence=Confidence.HIGH,
        summary="High risk observed",
        business_impact="Potential lateral movement",
        findings_count_by_severity={"high": 1},
    )
    export_res = ExportResult(
        format="json",
        output_path="/tmp/report.json",
        bytes_written=512,
        sha256="a" * 64,
    )

    assert tech.overall_severity == Severity.MEDIUM
    assert exec_rep.overall_risk_rating == Severity.HIGH
    assert export_res.redacted is True


def test_exception_hierarchy_and_serialization() -> None:
    """All custom exceptions serialize cleanly via to_dict()."""
    base = McpWiresharkError("boom", code="CUSTOM", details={"k": "v"})
    assert base.to_dict() == {
        "error_type": "McpWiresharkError",
        "code": "CUSTOM",
        "message": "boom",
        "details": {"k": "v"},
    }

    exec_err = TSharkExecutionError("failed", returncode=2, stderr_excerpt="bad arg")
    assert exec_err.details["returncode"] == 2
    assert exec_err.details["stderr_excerpt"] == "bad arg"

    timeout_err = TSharkTimeoutError("timed out", timeout_seconds=5, stderr_excerpt="partial")
    assert timeout_err.code == "TSHARK_TIMEOUT"
    assert timeout_err.timeout_seconds == 5

    assert issubclass(TSharkNotFoundError, McpWiresharkError)
    assert issubclass(PathSecurityError, ValidationError)
    assert issubclass(FilterValidationError, ValidationError)
    assert issubclass(CaptureDisabledError, AccessControlError)
    assert issubclass(CaptureLimitError, McpWiresharkError)
    assert issubclass(CaptureSessionError, McpWiresharkError)
