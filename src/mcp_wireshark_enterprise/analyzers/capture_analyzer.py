"""Capture-level metadata inspection and comprehensive triage overview analyzer."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from mcp_wireshark_enterprise.analyzers.protocol_analyzer import (
    ProtocolAnalyzer,
    is_truthy_flag,
    parse_endpoints_table,
    parse_tshark_int,
)
from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.models.analysis import ToolResponse
from mcp_wireshark_enterprise.models.findings import (
    Confidence,
    EvidenceItem,
    Severity,
    ThreatFinding,
)
from mcp_wireshark_enterprise.utils.tshark_runner import TSharkRunner

_MAX_TRIAGE_PACKETS = 50_000


class CaptureAnalyzer:
    """High-level capture metadata and traffic overview analyzer."""

    def __init__(
        self,
        runner: TSharkRunner | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._settings = settings or (runner.settings if runner else get_settings())
        self._runner = runner or TSharkRunner(settings=self._settings)
        self._protocol_analyzer = ProtocolAnalyzer(runner=self._runner, settings=self._settings)

    def get_file_info(self, pcap_path: str | Path) -> ToolResponse:
        """Return capture file integrity hashes, packet counts, encapsulation, and duration."""
        target = str(pcap_path)
        info = self._runner.get_file_info(target)

        evidence = [
            EvidenceItem(
                source="capinfos / tshark metadata",
                summary=(
                    f"Capture '{info.get('file_name')}' contains "
                    f"{info.get('packet_count', 'unknown')} "
                    f"packets ({info.get('file_size_bytes', 0)} file bytes) over "
                    f"{info.get('capture_duration_seconds', 0.0)}s."
                ),
                fields=info,
            )
        ]

        return ToolResponse(
            source_file=target,
            summary={
                "file_name": info.get("file_name"),
                "file_size_bytes": info.get("file_size_bytes"),
                "sha256": info.get("sha256"),
                "packet_count": info.get("packet_count"),
                "data_size_bytes": info.get("data_size_bytes"),
                "capture_duration_seconds": info.get("capture_duration_seconds"),
                "encapsulation": info.get("file_encapsulation") or info.get("encapsulation_type"),
                "metadata_source": info.get("metadata_source"),
            },
            evidence=evidence,
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            limitations=[
                (
                    "Metadata reflects the capture file as recorded on disk and does not inspect "
                    "packet payloads."
                ),
            ],
            recommendations=[
                "Run capture overview or protocol-specific analyzers to inspect traffic behaviors."
            ],
            truncated=bool(info.get("packet_count_truncated", False)),
            data=info,
        )

    def analyze_capture(self, pcap_path: str | Path) -> ToolResponse:
        """Synthesize capture metadata, protocol hierarchy, top talkers/ports, and anomaly "
        "overview."""
        target = str(pcap_path)
        file_info = self._runner.get_file_info(target)
        phs_resp = self._protocol_analyzer.get_protocol_hierarchy(target)
        hierarchy = phs_resp.data.get("hierarchy", [])

        ip_endpoints = parse_endpoints_table(
            self._runner.run_statistics(target, "endpoints,ip"), "ip"
        )
        ipv6_endpoints = parse_endpoints_table(
            self._runner.run_statistics(target, "endpoints,ipv6"), "ipv6"
        )
        tcp_endpoints = parse_endpoints_table(
            self._runner.run_statistics(target, "endpoints,tcp"), "tcp"
        )
        udp_endpoints = parse_endpoints_table(
            self._runner.run_statistics(target, "endpoints,udp"), "udp"
        )

        all_ip_talkers = sorted(
            [*ip_endpoints, *ipv6_endpoints],
            key=lambda item: (item["bytes"], item["packets"]),
            reverse=True,
        )

        # Aggregate port activity across TCP and UDP endpoints
        port_totals: dict[tuple[str, int], dict[str, Any]] = {}
        for proto_label, ep_list in (("tcp", tcp_endpoints), ("udp", udp_endpoints)):
            for ep in ep_list:
                port = ep.get("port")
                if not isinstance(port, int):
                    continue
                key = (proto_label, port)
                if key not in port_totals:
                    port_totals[key] = {
                        "protocol": proto_label,
                        "port": port,
                        "packets": 0,
                        "bytes": 0,
                        "endpoints": set(),
                    }
                port_totals[key]["packets"] += ep["packets"]
                port_totals[key]["bytes"] += ep["bytes"]
                port_totals[key]["endpoints"].add(ep["address"])

        top_ports = sorted(
            [
                {
                    "protocol": item["protocol"],
                    "port": item["port"],
                    "packets": item["packets"],
                    "bytes": item["bytes"],
                    "host_count": len(item["endpoints"]),
                }
                for item in port_totals.values()
            ],
            key=lambda item: (item["bytes"], item["packets"]),
            reverse=True,
        )[:20]

        # Lightweight packet-level anomaly telemetry scan via TSV fields
        telemetry_fields = [
            "frame.number",
            "tcp.flags.reset",
            "tcp.flags.syn",
            "tcp.flags.ack",
            "tcp.analysis.retransmission",
            "tcp.analysis.zero_window",
            "dns.flags.rcode",
            "http.authorization",
            "http.cookie",
            "tls.handshake.version",
        ]
        rows, triage_truncated = self._runner.read_packets_json(
            target,
            fields=telemetry_fields,
            max_packets=_MAX_TRIAGE_PACKETS,
        )

        rst_count = 0
        syn_only_count = 0
        retransmission_count = 0
        zero_window_count = 0
        dns_nxdomain_count = 0
        dns_error_rcodes: Counter[int] = Counter()
        cleartext_http_creds = 0
        legacy_tls_frames: list[int] = []

        for row in rows:
            frame_num = parse_tshark_int(row.get("frame.number"))
            if is_truthy_flag(row.get("tcp.flags.reset")):
                rst_count += 1
            if is_truthy_flag(row.get("tcp.flags.syn")) and not is_truthy_flag(
                row.get("tcp.flags.ack")
            ):
                syn_only_count += 1
            if is_truthy_flag(row.get("tcp.analysis.retransmission")):
                retransmission_count += 1
            if is_truthy_flag(row.get("tcp.analysis.zero_window")):
                zero_window_count += 1

            rcode_raw = str(row.get("dns.flags.rcode") or "").strip()
            if rcode_raw:
                rcode = parse_tshark_int(rcode_raw, -1)
                if rcode > 0:
                    dns_error_rcodes[rcode] += 1
                if rcode == 3:
                    dns_nxdomain_count += 1

            if (
                str(row.get("http.authorization") or "").strip()
                or str(row.get("http.cookie") or "").strip()
            ):
                cleartext_http_creds += 1

            tls_ver = str(row.get("tls.handshake.version") or "").strip().lower()
            if tls_ver in {"0x0300", "0x0301", "0x0302"} and frame_num > 0:
                legacy_tls_frames.append(frame_num)

        packet_count = parse_tshark_int(file_info.get("packet_count"), len(rows))
        duration = float(file_info.get("capture_duration_seconds") or 0.0)
        data_bytes = parse_tshark_int(file_info.get("data_size_bytes"), 0)
        avg_pps = round(packet_count / duration, 2) if duration > 0 else 0.0
        avg_bps = round((data_bytes * 8.0) / duration, 2) if duration > 0 else 0.0

        anomalies_overview: dict[str, Any] = {
            "tcp_rst_packets": rst_count,
            "tcp_syn_only_packets": syn_only_count,
            "tcp_retransmissions": retransmission_count,
            "tcp_zero_window_packets": zero_window_count,
            "dns_nxdomain_responses": dns_nxdomain_count,
            "dns_error_rcodes": dict(dns_error_rcodes),
            "cleartext_http_credential_packets": cleartext_http_creds,
            "legacy_tls_handshake_packets": len(legacy_tls_frames),
        }

        findings: list[ThreatFinding] = []
        if cleartext_http_creds > 0:
            findings.append(
                ThreatFinding(
                    title="Cleartext HTTP Authentication or Session Headers Observed",
                    category="cleartext_credentials",
                    what_observed=(
                        f"Observed {cleartext_http_creds} HTTP packet(s) carrying Authorization or "
                        "Cookie headers over unencrypted HTTP."
                    ),
                    why_suspicious=(
                        "Credentials and session cookies transmitted over cleartext HTTP can be "
                        "intercepted passively by on-path observers."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="CaptureAnalyzer telemetry scan",
                            summary=(
                                f"{cleartext_http_creds} HTTP frames with "
                                "Authorization/Cookie headers."
                            ),
                            fields={"cleartext_http_credential_packets": cleartext_http_creds},
                        )
                    ],
                    rule_triggered="cleartext_http_credential_packets >= 1",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; internal "
                            "reverse-proxy termination or test environments cannot be "
                            "distinguished from external exposure without topology context."
                        ),
                    ],
                    recommendations=[
                        (
                            "Run HttpAnalyzer for redacted details and enforce HTTPS/TLS for "
                            "authenticated endpoints."
                        ),
                    ],
                    protocols=["http", "tcp"],
                )
            )

        if legacy_tls_frames:
            findings.append(
                ThreatFinding(
                    title="Legacy TLS Version (< 1.2) Observed in Handshake",
                    category="legacy_tls",
                    what_observed=(
                        f"Observed {len(legacy_tls_frames)} TLS handshake frame(s) advertising "
                        "TLS 1.0/1.1 or SSLv3."
                    ),
                    why_suspicious=(
                        "Deprecated TLS versions (< 1.2) have known cryptographic weaknesses and "
                        "do not meet modern transport security baselines."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="CaptureAnalyzer telemetry scan",
                            packet_frame=legacy_tls_frames[0],
                            summary=(
                                f"Legacy TLS handshake observed at frame {legacy_tls_frames[0]}."
                            ),
                            fields={"legacy_tls_frames": legacy_tls_frames[:20]},
                        )
                    ],
                    rule_triggered="tls.handshake.version in {0x0300, 0x0301, 0x0302}",
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; ClientHello "
                            "version fields may differ from the final negotiated extension "
                            "version."
                        ),
                    ],
                    recommendations=[
                        (
                            "Run TlsAnalyzer to inspect full ClientHello/ServerHello negotiation "
                            "details."
                        ),
                    ],
                    protocols=["tls", "tcp"],
                )
            )

        if retransmission_count >= 3 or rst_count >= 10:
            findings.append(
                ThreatFinding(
                    title="Elevated TCP Retransmissions or Resets",
                    category="tcp_transport_anomaly",
                    what_observed=(
                        f"Observed {retransmission_count} TCP retransmission(s) and {rst_count} "
                        "TCP RST packet(s)."
                    ),
                    why_suspicious=(
                        "Elevated retransmissions or RST packets can indicate packet loss, "
                        "port scanning, refused connections, or mid-stream session termination."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="CaptureAnalyzer telemetry scan",
                            summary=(
                                f"TCP anomalies: retransmissions={retransmission_count}, "
                                f"rst={rst_count}."
                            ),
                            fields={
                                "tcp_retransmissions": retransmission_count,
                                "tcp_rst_packets": rst_count,
                            },
                        )
                    ],
                    rule_triggered="tcp_retransmissions >= 3 OR tcp_rst_packets >= 10",
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; network "
                            "congestion or intentional application aborts can produce similar "
                            "transport signals."
                        ),
                    ],
                    recommendations=[
                        (
                            "Run TcpAnalyzer and ThreatDetector.detect_port_scanning to "
                            "differentiate congestion from scanning."
                        ),
                    ],
                    protocols=["tcp"],
                )
            )

        if dns_nxdomain_count >= 5:
            findings.append(
                ThreatFinding(
                    title="Elevated DNS NXDOMAIN Responses",
                    category="dns_anomaly",
                    what_observed=(
                        f"Observed {dns_nxdomain_count} DNS NXDOMAIN (rcode=3) responses."
                    ),
                    why_suspicious=(
                        "Clusters of NXDOMAIN responses can indicate misconfigured services, DGA "
                        "beaconing attempts, or DNS tunneling probes."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="CaptureAnalyzer telemetry scan",
                            summary=f"Observed {dns_nxdomain_count} NXDOMAIN responses.",
                            fields={"dns_nxdomain_responses": dns_nxdomain_count},
                        )
                    ],
                    rule_triggered="dns_nxdomain_responses >= 5",
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; stale "
                            "bookmarks, typos, or internal search-domain suffixes can also yield "
                            "NXDOMAIN."
                        ),
                    ],
                    recommendations=[
                        (
                            "Run DnsAnalyzer and ThreatDetector.detect_dns_tunneling to inspect "
                            "queried names."
                        ),
                    ],
                    protocols=["dns", "udp"],
                )
            )

        overall_severity = Severity.highest([f.severity for f in findings])
        top_talkers = all_ip_talkers[:15]

        evidence = [
            EvidenceItem(
                source="CaptureAnalyzer summary",
                summary=(
                    f"Capture '{file_info.get('file_name')}': {packet_count} packets, "
                    f"{data_bytes} bytes over {duration:.3f}s (avg {avg_pps} pps)."
                ),
                fields={
                    "packet_count": packet_count,
                    "data_size_bytes": data_bytes,
                    "duration_seconds": duration,
                    "avg_pps": avg_pps,
                    "avg_bps": avg_bps,
                },
            )
        ]

        limitations = [
            (
                "Analysis is based solely on packets present in the capture file; no external "
                "threat intelligence or active probing was performed."
            ),
            (
                "Encrypted payloads (TLS/SSH) are analyzed only via cleartext metadata without "
                "decryption."
            ),
        ]
        if triage_truncated:
            limitations.append(
                "Packet-level telemetry overview was bounded to the first "
                f"{_MAX_TRIAGE_PACKETS} packets."
            )

        return ToolResponse(
            source_file=target,
            summary={
                "file_name": file_info.get("file_name"),
                "sha256": file_info.get("sha256"),
                "packet_count": packet_count,
                "file_size_bytes": file_info.get("file_size_bytes"),
                "data_size_bytes": data_bytes,
                "capture_duration_seconds": duration,
                "avg_packets_per_second": avg_pps,
                "avg_bits_per_second": avg_bps,
                "leaf_protocols": phs_resp.summary.get("leaf_protocols", []),
                "unique_ip_endpoints": len(all_ip_talkers),
                "anomalies_overview": anomalies_overview,
                "finding_count": len(findings),
            },
            findings=findings,
            evidence=evidence,
            severity=overall_severity,
            confidence=Confidence.HIGH,
            limitations=limitations,
            recommendations=[
                "Follow up on any triage findings with dedicated protocol and threat detectors."
            ],
            truncated=triage_truncated or bool(file_info.get("packet_count_truncated", False)),
            data={
                "file_info": file_info,
                "protocol_hierarchy": hierarchy,
                "top_ip_talkers": top_talkers,
                "top_ports": top_ports,
                "anomalies_overview": anomalies_overview,
            },
        )
