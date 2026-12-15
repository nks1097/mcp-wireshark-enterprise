"""Real TShark integration tests across all 10 synthetic PCAP/PCAPNG fixtures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_wireshark_enterprise.config import Settings
from mcp_wireshark_enterprise.models.findings import Severity
from mcp_wireshark_enterprise.services.analysis_service import AnalysisService

pytestmark = pytest.mark.integration


def test_diagnostics_and_normal_pcap_and_pcapng(
    populate_fixtures: dict[str, Path],
    test_settings: Settings,
    tshark_available: Path,
) -> None:
    """Verify diagnostics, PCAP + PCAPNG reading, hierarchy, talkers, and reporting."""
    svc = AnalysisService(settings=test_settings)

    ver = svc.get_tshark_version()
    assert ver.success is True
    assert ver.data["version"] != "unknown"

    env = svc.get_wireshark_environment()
    assert env.success is True
    assert env.data["tshark_available"] is True
    assert env.data["live_capture_enabled"] is False

    ifaces = svc.list_capture_interfaces()
    assert ifaces.success is True
    assert isinstance(ifaces.data["interfaces"], list)

    for fname in ("normal_traffic.pcap", "normal_traffic.pcapng"):
        pcap = populate_fixtures[fname]
        info = svc.get_capture_file_info(pcap)
        assert info.success is True
        assert info.summary["packet_count"] == 14
        assert len(info.summary["sha256"]) == 64

        overview = svc.analyze_capture(pcap)
        assert overview.success is True
        assert overview.summary["packet_count"] == 14

        details = svc.get_packet_details(pcap, packet_numbers=[1, 2], limit=10)
        assert details.success is True
        assert details.summary["packets_returned"] == 2

        fields_resp = svc.get_packet_details(
            pcap,
            fields=["frame.number", "ip.src", "ip.dst"],
            limit=5,
        )
        assert fields_resp.success is True
        assert fields_resp.summary["packets_returned"] == 5

        filtered = svc.filter_packets(pcap, "dns", limit=10)
        assert filtered.success is True
        assert filtered.summary["matched_packets_returned"] >= 2

        phs = svc.get_protocol_hierarchy(pcap)
        assert phs.success is True
        assert phs.data["hierarchy"]

        convs = svc.get_conversations(pcap, protocol="ip", limit=10)
        assert convs.success is True
        assert convs.data["conversations"]

        eps = svc.get_endpoints(pcap, endpoint_type="ip", limit=10)
        assert eps.success is True
        assert eps.data["endpoints"]

        behavior = svc.analyze_tcp_udp_behavior(pcap)
        assert behavior.success is True

        anomalies = svc.detect_network_anomalies(pcap)
        assert anomalies.success is True

    # Reporting & JSON export from normal traffic
    normal = populate_fixtures["normal_traffic.pcap"]
    tech_rep = svc.generate_network_report(file_path=normal, title="Normal Traffic Technical")
    assert tech_rep.success is True
    assert "Normal Traffic Technical" in tech_rep.data["markdown"]

    exec_rep = svc.generate_executive_report(
        analysis_id=tech_rep.analysis_id,
        title="Normal Traffic Exec",
    )
    assert exec_rep.success is True
    assert "Normal Traffic Exec" in exec_rep.data["markdown"]

    exported = svc.export_analysis_json("normal_export.json", file_path=normal)
    assert exported.success is True
    out_file = Path(exported.data["export"]["output_path"])
    assert out_file.is_file()
    parsed = json.loads(out_file.read_text(encoding="utf-8"))
    assert parsed["success"] is True


def test_dns_anomalies_and_tunneling_detection(
    populate_fixtures: dict[str, Path],
    test_settings: Settings,
    tshark_available: Path,
) -> None:
    """dns_anomalies.pcap triggers NXDOMAIN/DNS anomalies, tunneling, and domain search."""
    svc = AnalysisService(settings=test_settings)
    dns_pcap = populate_fixtures["dns_anomalies.pcap"]

    dns_resp = svc.analyze_dns(dns_pcap)
    assert dns_resp.success is True
    assert dns_resp.summary["rcode_counts"]["NXDOMAIN"] >= 20
    assert dns_resp.findings

    tunnel_resp = svc.detect_dns_tunneling(dns_pcap)
    assert tunnel_resp.success is True
    assert tunnel_resp.findings
    assert any(f.category == "dns_tunneling" for f in tunnel_resp.findings)
    assert tunnel_resp.severity.rank >= Severity.MEDIUM.rank

    dom_search = svc.search_domain_in_capture(dns_pcap, "tunnel.example.invalid", limit=20)
    assert dom_search.success is True
    assert dom_search.summary["matched_packets_returned"] >= 1


def test_tcp_anomalies_port_scan_ioc_search_and_correlation(
    populate_fixtures: dict[str, Path],
    test_settings: Settings,
    tshark_available: Path,
) -> None:
    """tcp_anomalies_and_scan.pcap detects retransmissions/RSTs, port scanning, and IOC matches."""
    svc = AnalysisService(settings=test_settings)
    scan_pcap = populate_fixtures["tcp_anomalies_and_scan.pcap"]

    tcp_resp = svc.analyze_tcp(scan_pcap)
    assert tcp_resp.success is True
    assert tcp_resp.summary["retransmission_count"] >= 3
    assert tcp_resp.summary["rst_count"] >= 5

    scan_resp = svc.detect_port_scanning(scan_pcap)
    assert scan_resp.success is True
    assert scan_resp.findings
    assert any("192.168.10.60" in f.source_ips for f in scan_resp.findings)

    ip_search = svc.search_ip_in_capture(scan_pcap, "192.168.10.60", limit=20)
    assert ip_search.success is True
    assert ip_search.summary["matched_packets_returned"] >= 1

    ind_search = svc.search_indicator_in_capture(
        scan_pcap,
        "192.168.10.60",
        indicator_type="ip",
        limit=10,
    )
    assert ind_search.success is True
    assert ind_search.summary["matched_packets_returned"] >= 1

    corr = svc.correlate_network_threats(scan_pcap)
    assert corr.success is True
    assert corr.findings
    assert corr.summary["total_finding_count"] >= 1


def test_c2_beaconing_detection_and_caveats(
    populate_fixtures: dict[str, Path],
    test_settings: Settings,
    tshark_available: Path,
) -> None:
    """c2_beaconing.pcap detects periodic beaconing and states periodicity-only caveats."""
    svc = AnalysisService(settings=test_settings)
    c2_pcap = populate_fixtures["c2_beaconing.pcap"]

    resp = svc.detect_c2_beaconing(c2_pcap)
    assert resp.success is True
    assert resp.findings
    finding = resp.findings[0]
    assert finding.category == "c2_beaconing"
    assert "192.168.10.50" in finding.source_ips
    assert "198.51.100.77" in finding.destination_ips
    combined_lims = " ".join([*finding.limitations, *resp.limitations]).lower()
    assert "not proof" in combined_lims or "does not prove" in combined_lims


def test_data_exfiltration_detection(
    populate_fixtures: dict[str, Path],
    test_settings: Settings,
    tshark_available: Path,
) -> None:
    """data_exfiltration.pcap detects asymmetric outbound internal->external transfer."""
    svc = AnalysisService(settings=test_settings)
    exfil_pcap = populate_fixtures["data_exfiltration.pcap"]

    resp = svc.detect_data_exfiltration(exfil_pcap)
    assert resp.success is True
    assert resp.findings
    finding = resp.findings[0]
    assert finding.category == "data_exfiltration"
    assert "192.168.10.25" in finding.source_ips
    assert "203.0.113.88" in finding.destination_ips


def test_lateral_movement_detection(
    populate_fixtures: dict[str, Path],
    test_settings: Settings,
    tshark_available: Path,
) -> None:
    """lateral_movement.pcap detects internal host fan-out across SMB/RDP/WinRM/SSH."""
    svc = AnalysisService(settings=test_settings)
    lat_pcap = populate_fixtures["lateral_movement.pcap"]

    resp = svc.detect_lateral_movement(lat_pcap)
    assert resp.success is True
    assert resp.findings
    finding = resp.findings[0]
    assert finding.category == "lateral_movement"
    assert "192.168.10.40" in finding.source_ips
    assert set(finding.ports) >= {22, 445, 3389, 5985}


def test_dos_pattern_detection(
    populate_fixtures: dict[str, Path],
    test_settings: Settings,
    tshark_available: Path,
) -> None:
    """dos_pattern.pcap detects high-PPS SYN flood targeting 192.168.10.100:80."""
    svc = AnalysisService(settings=test_settings)
    dos_pcap = populate_fixtures["dos_pattern.pcap"]

    resp = svc.detect_dos_patterns(dos_pcap)
    assert resp.success is True
    assert resp.findings
    finding = resp.findings[0]
    assert finding.category == "dos_pattern"
    assert "192.168.10.100" in finding.destination_ips
    assert 80 in finding.ports


def test_http_and_tls_sensitive_metadata_and_redaction(
    populate_fixtures: dict[str, Path],
    test_settings: Settings,
    tshark_available: Path,
) -> None:
    """http_tls_sensitive.pcap extracts TLS metadata and redacts all cleartext HTTP secrets."""
    svc = AnalysisService(settings=test_settings)
    sens_pcap = populate_fixtures["http_tls_sensitive.pcap"]

    http_resp = svc.analyze_http(sens_pcap)
    assert http_resp.success is True
    assert http_resp.findings
    serialized_http = json.dumps(http_resp.model_dump(mode="json"))
    assert "secret-token-123" not in serialized_http
    assert "xyz987" not in serialized_http
    assert "synthetic-key-9999" not in serialized_http
    assert "[REDACTED]" in serialized_http

    tls_resp = svc.analyze_tls(sens_pcap)
    assert tls_resp.success is True
    serialized_tls = json.dumps(tls_resp.model_dump(mode="json"))
    assert "secure.example.invalid" in serialized_tls
    assert "legacy.example.invalid" in serialized_tls


def test_malformed_pcap_returns_structured_failure(
    populate_fixtures: dict[str, Path],
    test_settings: Settings,
    tshark_available: Path,
) -> None:
    """malformed.pcap fails cleanly with structured ToolResponse error."""
    svc = AnalysisService(settings=test_settings)
    malformed = populate_fixtures["malformed.pcap"]

    resp = svc.analyze_capture(malformed)
    assert resp.success is False
    assert isinstance(resp.error, dict)
    assert resp.error["code"] in {"TSHARK_EXECUTION_ERROR", "VALIDATION_ERROR"}
