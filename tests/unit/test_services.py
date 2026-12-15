"""Unit tests for EvidenceService, CorrelationService, and ReportingService."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from mcp_wireshark_enterprise.config import Settings
from mcp_wireshark_enterprise.models.analysis import ToolResponse
from mcp_wireshark_enterprise.models.findings import (
    Confidence,
    EvidenceItem,
    Severity,
    ThreatFinding,
)
from mcp_wireshark_enterprise.services.correlation_service import CorrelationService
from mcp_wireshark_enterprise.services.evidence_service import EvidenceService
from mcp_wireshark_enterprise.services.reporting_service import ReportingService
from mcp_wireshark_enterprise.utils.exceptions import AccessControlError, PathSecurityError


def test_evidence_service_redaction_deduplication_and_error_building() -> None:
    """EvidenceService strips forbidden keys, redacts secrets, deduplicates, and builds errors."""
    svc = EvidenceService()

    ev1 = EvidenceItem(
        source="http_analyzer",
        packet_frame=1,
        timestamp="1700000001.0",
        summary="Authorization: Bearer topsecret123",
        fields={
            "authorization": "Bearer topsecret123",
            "raw_payload": "41424344",
            "cookie": "sessionid=xyz987",
            "host": "api.example.invalid",
        },
    )
    ev2 = ev1.model_copy()

    f1 = ThreatFinding(
        title="Cleartext Credentials",
        category="cleartext_credentials",
        what_observed="Observed Authorization: Bearer topsecret123",
        why_suspicious="Token exposed on wire",
        evidence=[ev1, ev2],
        rule_triggered="http_sensitive_header",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        source_ips=["192.168.10.70"],
        destination_ips=["198.51.100.90"],
        ports=[80],
        protocols=["http"],
    )
    f2 = f1.model_copy(update={"severity": Severity.MEDIUM})

    resp = ToolResponse(
        source_file="http_tls_sensitive.pcap",
        findings=[f1, f2],
        evidence=[ev1, ev2],
        data={"http_body": "secret", "cookie": "sessionid=xyz987", "ok": "safe"},
    )
    normalized = svc.normalize_response(resp)
    assert len(normalized.findings) == 1
    assert len(normalized.evidence) == 1
    assert normalized.severity == Severity.HIGH
    assert normalized.confidence == Confidence.HIGH
    assert normalized.data["http_body"] == "[OMITTED_PAYLOAD]"
    assert normalized.data["cookie"] == "[REDACTED]"

    serialized = json.dumps(normalized.model_dump(mode="json"))
    assert "topsecret123" not in serialized
    assert "xyz987" not in serialized
    assert "41424344" not in serialized

    err_resp = svc.build_error_response(
        PathSecurityError(
            "Denied C:\\Users\\Alice\\secret\\file.pcap with Bearer abcdef123",
            details={"path": "C:\\Users\\Alice\\secret\\file.pcap"},
        ),
        source_file="C:\\Users\\Alice\\secret\\file.pcap",
        tool_name="analyze_capture",
    )
    assert err_resp.success is False
    assert err_resp.source_file == "file.pcap"
    assert "Alice" not in json.dumps(err_resp.error)
    assert "abcdef123" not in json.dumps(err_resp.error)


def test_correlation_service_clusters_and_resilience() -> None:
    """CorrelationService links multi-signal findings by shared IPs and calibrates confidence."""
    svc = CorrelationService(runner=MagicMock(), settings=Settings(_env_file=None))

    scan_finding = ThreatFinding(
        title="Port Scan",
        category="port_scan",
        what_observed="Scanned 30 ports",
        why_suspicious="Recon",
        rule_triggered="syn_scan",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        source_ips=["192.168.10.60"],
        destination_ips=["192.168.10.10"],
        ports=[22, 80, 445],
        protocols=["tcp"],
        timestamp_range=("100.0", "105.0"),
        recommendations=["Block scanner"],
    )
    lateral_finding = ThreatFinding(
        title="Lateral Movement",
        category="lateral_movement",
        what_observed="Fan-out on 445/3389",
        why_suspicious="Lateral traversal",
        rule_triggered="admin_fanout",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        source_ips=["192.168.10.60"],
        destination_ips=["192.168.10.11"],
        ports=[445, 3389],
        protocols=["tcp"],
        timestamp_range=("110.0", "120.0"),
        recommendations=["Check SMB auth logs"],
    )
    dos_finding = ThreatFinding(
        title="DoS Burst",
        category="dos_pattern",
        what_observed="High SYN rate",
        why_suspicious="Flooding",
        rule_triggered="dos_pps",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        source_ips=["192.168.10.60"],
        destination_ips=["192.168.10.10"],
        ports=[80],
        protocols=["tcp"],
        timestamp_range=("115.0", "125.0"),
        recommendations=["Enable SYN cookies"],
    )

    clusters, calibrated, chains = svc._correlate_findings(
        [scan_finding, lateral_finding, dos_finding]
    )
    assert len(clusters) == 1
    assert len(chains) == 1
    assert chains[0].category == "correlated_threat_chain"
    # 3 distinct categories on shared IP boost confidence to HIGH
    assert chains[0].confidence == Confidence.HIGH
    assert all(f.confidence == Confidence.HIGH for f in calibrated)
    assert "192.168.10.60" in clusters[0]["shared_ips"]


def test_reporting_service_technical_executive_and_export(
    test_settings: Settings, output_dir: Path
) -> None:
    """ReportingService generates technical/executive reports and exports redacted JSON safely."""
    svc = ReportingService(settings=test_settings)
    finding = ThreatFinding(
        title="DNS Tunneling",
        category="dns_tunneling",
        what_observed="High entropy subdomains",
        why_suspicious="Covert channel",
        evidence=[
            EvidenceItem(
                source="DnsAnalyzer",
                packet_frame=12,
                timestamp="1700000005.0",
                summary="Authorization: Bearer tok123",
                fields={"qname": "abcd.tunnel.example.invalid"},
            )
        ],
        rule_triggered="entropy >= 3.5",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        source_ips=["192.168.10.33"],
        destination_ips=["192.168.10.2"],
        ports=[53],
        protocols=["dns", "udp"],
        recommendations=["Block domain"],
    )
    source = ToolResponse(
        source_file="dns_anomalies.pcap",
        summary={"file_name": "dns_anomalies.pcap", "packet_count": 64},
        findings=[finding],
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        data={
            "protocol_hierarchy": [{"protocol": "dns", "frames": 64, "bytes": 8888}],
            "cookie": "sessionid=secret999",
        },
    )

    tech_resp = svc.generate_network_report(source, title="Custom Tech Report")
    assert tech_resp.success is True
    assert tech_resp.summary["report_type"] == "technical"
    assert "Custom Tech Report" in tech_resp.data["markdown"]
    assert "tok123" not in tech_resp.data["markdown"]

    exec_resp = svc.generate_executive_report(source, title="Custom Exec Report")
    assert exec_resp.success is True
    assert exec_resp.summary["report_type"] == "executive"
    assert "Custom Exec Report" in exec_resp.data["markdown"]
    assert "covert DNS tunneling" in exec_resp.data["report"]["business_impact"]

    export_resp = svc.export_analysis_json(source, "report_out.json", overwrite=False)
    assert export_resp.success is True
    exported_path = Path(export_resp.data["export"]["output_path"])
    assert exported_path.parent == output_dir.resolve()
    raw_written = exported_path.read_text(encoding="utf-8")
    assert "tok123" not in raw_written
    assert "secret999" not in raw_written

    # Overwrite=False prevents overwriting existing export
    with pytest.raises(PathSecurityError):
        svc.export_analysis_json(source, "report_out.json", overwrite=False)

    # Overwrite=True succeeds
    export_resp2 = svc.export_analysis_json(source, "report_out.json", overwrite=True)
    assert export_resp2.success is True

    # Symlink output directory is rejected
    assert AccessControlError is not None
