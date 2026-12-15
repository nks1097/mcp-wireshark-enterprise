"""Statistical network anomaly detection and combined TCP/UDP transport behavior analyzer."""

from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from mcp_wireshark_enterprise.analyzers.protocol_analyzer import (
    extract_ips,
    is_internal_ip,
    is_truthy_flag,
    parse_tshark_float,
    parse_tshark_int,
)
from mcp_wireshark_enterprise.analyzers.tcp_analyzer import TcpAnalyzer
from mcp_wireshark_enterprise.analyzers.udp_analyzer import UdpAnalyzer
from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.models.analysis import ToolResponse
from mcp_wireshark_enterprise.models.findings import (
    Confidence,
    EvidenceItem,
    Severity,
    ThreatFinding,
)
from mcp_wireshark_enterprise.utils.tshark_runner import TSharkRunner

_MAX_ANOMALY_PACKETS = 100_000

_ANOMALY_FIELDS: list[str] = [
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "ip.proto",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.flags.reset",
    "tcp.analysis.retransmission",
    "udp.srcport",
    "udp.dstport",
    "dns.flags.rcode",
]


def _compute_z_outliers(counts: dict[str, float], z_threshold: float = 2.0) -> list[dict[str, Any]]:
    """Identify statistical outliers via population z-score when sample size >= 3."""
    if len(counts) < 3:
        return []
    values = list(counts.values())
    mean_val = statistics.mean(values)
    stdev_val = statistics.pstdev(values)
    if stdev_val <= 0.0:
        return []
    outliers: list[dict[str, Any]] = []
    for key, val in counts.items():
        z_score = (val - mean_val) / stdev_val
        if z_score >= z_threshold:
            outliers.append(
                {
                    "key": key,
                    "value": round(val, 2),
                    "mean": round(mean_val, 2),
                    "stdev": round(stdev_val, 2),
                    "z_score": round(z_score, 3),
                }
            )
    outliers.sort(key=lambda item: item["z_score"], reverse=True)
    return outliers


class AnomalyAnalyzer:
    """Statistical baseline anomaly detector and TCP/UDP behavioral analyzer."""

    def __init__(
        self,
        runner: TSharkRunner | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._settings = settings or (runner.settings if runner else get_settings())
        self._runner = runner or TSharkRunner(settings=self._settings)
        self._tcp_analyzer = TcpAnalyzer(runner=self._runner, settings=self._settings)
        self._udp_analyzer = UdpAnalyzer(runner=self._runner, settings=self._settings)

    def detect_network_anomalies(self, pcap_path: str | Path) -> ToolResponse:
        """Detect statistical traffic outliers, rate spikes, port skew, and protocol errors."""
        target = str(pcap_path)
        rows, truncated_read = self._runner.read_packets_json(
            target,
            fields=_ANOMALY_FIELDS,
            max_packets=_MAX_ANOMALY_PACKETS,
        )

        host_packets: Counter[str] = Counter()
        host_bytes: Counter[str] = Counter()
        host_dst_ports: defaultdict[str, set[int]] = defaultdict(set)
        host_dst_ips: defaultdict[str, set[str]] = defaultdict(set)
        port_counts: Counter[int] = Counter()
        proto_counts: Counter[str] = Counter()
        second_buckets: Counter[int] = Counter()
        packet_sizes: list[int] = []

        epochs: list[float] = []
        rst_count = 0
        syn_only_count = 0
        retrans_count = 0
        dns_nxdomain_count = 0

        for row in rows:
            epoch = parse_tshark_float(row.get("frame.time_epoch"))
            length = parse_tshark_int(row.get("frame.len"))
            src_ip, dst_ip = extract_ips(row)
            protocols = str(row.get("frame.protocols") or "")

            if epoch > 0:
                epochs.append(epoch)
                second_buckets[math.floor(epoch)] += 1
            if length > 0:
                packet_sizes.append(length)

            if src_ip:
                host_packets[src_ip] += 1
                host_bytes[src_ip] += length
                if dst_ip:
                    host_dst_ips[src_ip].add(dst_ip)
            if dst_ip:
                host_packets[dst_ip] += 1
                host_bytes[dst_ip] += length

            tcp_dport = parse_tshark_int(row.get("tcp.dstport"), 0)
            udp_dport = parse_tshark_int(row.get("udp.dstport"), 0)
            dport = tcp_dport or udp_dport
            if dport > 0:
                port_counts[dport] += 1
                if src_ip:
                    host_dst_ports[src_ip].add(dport)

            if protocols:
                proto_counts[protocols.split(":")[-1]] += 1

            if is_truthy_flag(row.get("tcp.flags.reset")):
                rst_count += 1
            if is_truthy_flag(row.get("tcp.flags.syn")) and not is_truthy_flag(
                row.get("tcp.flags.ack")
            ):
                syn_only_count += 1
            if is_truthy_flag(row.get("tcp.analysis.retransmission")):
                retrans_count += 1
            rcode_raw = str(row.get("dns.flags.rcode") or "").strip()
            if rcode_raw and parse_tshark_int(rcode_raw, -1) == 3:
                dns_nxdomain_count += 1

        total_packets = len(rows)
        duration = (max(epochs) - min(epochs)) if len(epochs) >= 2 else 0.0
        avg_pps = (total_packets / duration) if duration > 0 else float(total_packets)
        peak_bucket_pps = max(second_buckets.values()) if second_buckets else 0

        byte_outliers = _compute_z_outliers(
            {k: float(v) for k, v in host_bytes.items()}, z_threshold=2.0
        )
        packet_outliers = _compute_z_outliers(
            {k: float(v) for k, v in host_packets.items()}, z_threshold=2.0
        )
        bucket_outliers = _compute_z_outliers(
            {str(k): float(v) for k, v in second_buckets.items()}, z_threshold=2.0
        )

        # Port concentration / distribution metrics
        unique_dst_ports = len(port_counts)
        high_fanout_port_hosts: list[dict[str, Any]] = [
            {
                "src_ip": ip,
                "distinct_dst_ports": len(ports),
                "distinct_dst_ips": len(host_dst_ips[ip]),
            }
            for ip, ports in host_dst_ports.items()
            if len(ports) >= max(10, self._settings.port_scan_port_threshold // 2)
        ]
        high_fanout_port_hosts.sort(key=lambda item: int(item["distinct_dst_ports"]), reverse=True)

        findings: list[ThreatFinding] = []

        if byte_outliers:
            top = byte_outliers[0]
            findings.append(
                ThreatFinding(
                    title="Statistical Traffic Volume Outlier Host Detected",
                    category="statistical_volume_outlier",
                    what_observed=(
                        f"Host {top['key']} accounted for {int(top['value'])} bytes "
                        f"(z-score={top['z_score']}, cohort mean={top['mean']}, "
                        f"stdev={top['stdev']})."
                    ),
                    why_suspicious=(
                        "Single hosts generating disproportionately high byte volumes "
                        "relative to the "
                        "capture baseline may indicate bulk transfers, exfiltration, or "
                        "noisy services."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="AnomalyAnalyzer z-score baseline",
                            summary=f"Host byte outlier(s): {byte_outliers[:5]}.",
                            fields={"byte_outliers": byte_outliers[:10]},
                        )
                    ],
                    rule_triggered="host_bytes_z_score >= 2.0 (min 3 hosts)",
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; servers, "
                            "gateways, or file-transfer hosts naturally produce higher volume "
                            "than client workstations."
                        ),
                    ],
                    recommendations=[
                        (
                            "Inspect top talker directionality and run "
                            "ThreatDetector.detect_data_exfiltration."
                        ),
                    ],
                    source_ips=[o["key"] for o in byte_outliers[:5]],
                    protocols=list(proto_counts.keys())[:10],
                )
            )

        if bucket_outliers or peak_bucket_pps >= self._settings.dos_pps_threshold:
            findings.append(
                ThreatFinding(
                    title="Packet Rate Burst Anomaly Detected",
                    category="traffic_rate_burst",
                    what_observed=(
                        f"Peak 1-second packet rate reached {peak_bucket_pps} packets/sec "
                        f"(capture average={avg_pps:.2f} pps, "
                        f"outlier_windows={len(bucket_outliers)})."
                    ),
                    why_suspicious=(
                        "Abrupt per-second packet rate spikes can reflect SYN floods, active "
                        "scanning, "
                        "or bursty batch transfers."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="AnomalyAnalyzer 1s time-bucket baseline",
                            summary=(
                                f"peak_1s_pps={peak_bucket_pps}, avg_pps={avg_pps:.2f}, "
                                f"dos_threshold={self._settings.dos_pps_threshold}."
                            ),
                            fields={
                                "peak_1s_pps": peak_bucket_pps,
                                "avg_pps": round(avg_pps, 2),
                                "bucket_outliers": bucket_outliers[:10],
                            },
                        )
                    ],
                    rule_triggered=(
                        "bucket_pps_z_score >= 2.0 OR peak_1s_pps >= "
                        f"{self._settings.dos_pps_threshold}"
                    ),
                    severity=Severity.MEDIUM
                    if peak_bucket_pps >= self._settings.dos_pps_threshold
                    else Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; legitimate "
                            "software updates or short captures with few packets can skew "
                            "per-second averages."
                        ),
                    ],
                    recommendations=[
                        (
                            "Run ThreatDetector.detect_dos_patterns to assess SYN ratios and "
                            "source distribution."
                        )
                    ],
                    protocols=list(proto_counts.keys())[:10],
                )
            )

        if high_fanout_port_hosts:
            findings.append(
                ThreatFinding(
                    title="High Destination-Port Fan-Out by Source Host",
                    category="port_fanout_anomaly",
                    what_observed=(
                        f"Observed {len(high_fanout_port_hosts)} host(s) contacting >= "
                        f"{max(10, self._settings.port_scan_port_threshold // 2)} distinct "
                        "destination ports "
                        f"(top={high_fanout_port_hosts[0]['src_ip']} with "
                        f"{high_fanout_port_hosts[0]['distinct_dst_ports']} ports)."
                    ),
                    why_suspicious=(
                        "Broad destination port fan-out from a single host is characteristic "
                        "of port "
                        "enumeration or service discovery."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="AnomalyAnalyzer port distribution",
                            summary=f"High port fan-out hosts: {high_fanout_port_hosts[:5]}.",
                            fields={"high_fanout_hosts": high_fanout_port_hosts[:10]},
                        )
                    ],
                    rule_triggered=(
                        "distinct_dst_ports >= "
                        f"{max(10, self._settings.port_scan_port_threshold // 2)}"
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; authorized "
                            "vulnerability scanners or NAT gateways can exhibit high port "
                            "fan-out."
                        ),
                    ],
                    recommendations=[
                        (
                            "Run ThreatDetector.detect_port_scanning for full SYN/RST/unanswered "
                            "correlation."
                        )
                    ],
                    source_ips=[str(h["src_ip"]) for h in high_fanout_port_hosts[:5]],
                    protocols=["tcp", "udp"],
                )
            )

        if (total_packets >= 10 and (rst_count / total_packets) >= 0.25) or dns_nxdomain_count >= 5:
            findings.append(
                ThreatFinding(
                    title="Elevated Transport or Name-Resolution Error Ratio",
                    category="protocol_error_ratio_anomaly",
                    what_observed=(
                        f"Observed TCP RST={rst_count}/{total_packets} "
                        f"({(rst_count / max(1, total_packets)):.1%}), "
                        f"retransmissions={retrans_count}, "
                        f"and DNS NXDOMAIN={dns_nxdomain_count}."
                    ),
                    why_suspicious=(
                        "High proportions of TCP resets or DNS NXDOMAIN errors indicate failed "
                        "connection attempts, probing, or degraded infrastructure."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="AnomalyAnalyzer error-ratio baseline",
                            summary=(
                                f"rst={rst_count}, retransmissions={retrans_count}, "
                                f"dns_nxdomain={dns_nxdomain_count}."
                            ),
                            fields={
                                "rst_count": rst_count,
                                "retransmission_count": retrans_count,
                                "dns_nxdomain_count": dns_nxdomain_count,
                                "total_packets": total_packets,
                            },
                        )
                    ],
                    rule_triggered="rst_ratio >= 0.25 (total >= 10) OR dns_nxdomain >= 5",
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic without "
                            "endpoint application logs."
                        ),
                    ],
                    recommendations=[
                        "Inspect TcpAnalyzer and DnsAnalyzer outputs for root causes."
                    ],
                    protocols=["tcp", "dns"],
                )
            )

        pkt_len_stats = {
            "min": min(packet_sizes) if packet_sizes else 0,
            "max": max(packet_sizes) if packet_sizes else 0,
            "mean": round(statistics.mean(packet_sizes), 2) if packet_sizes else 0.0,
            "stdev": round(statistics.pstdev(packet_sizes), 2) if len(packet_sizes) > 1 else 0.0,
        }

        limit = self._settings.max_packet_results
        evidence = [
            EvidenceItem(
                source="AnomalyAnalyzer baseline summary",
                summary=(
                    f"Baselined {total_packets} packets over {duration:.3f}s "
                    f"(avg_pps={avg_pps:.2f}, peak_1s_pps={peak_bucket_pps}, "
                    f"unique_hosts={len(host_packets)}, unique_dst_ports={unique_dst_ports})."
                ),
                fields={
                    "total_packets": total_packets,
                    "duration_seconds": round(duration, 6),
                    "avg_pps": round(avg_pps, 2),
                    "peak_1s_pps": peak_bucket_pps,
                    "unique_hosts": len(host_packets),
                    "unique_dst_ports": unique_dst_ports,
                },
            )
        ]

        return ToolResponse(
            source_file=target,
            summary={
                "total_packets": total_packets,
                "duration_seconds": round(duration, 6),
                "avg_pps": round(avg_pps, 2),
                "peak_1s_pps": peak_bucket_pps,
                "unique_hosts": len(host_packets),
                "unique_dst_ports": unique_dst_ports,
                "packet_size_stats": pkt_len_stats,
                "byte_outlier_count": len(byte_outliers),
                "packet_outlier_count": len(packet_outliers),
                "bucket_outlier_count": len(bucket_outliers),
                "high_fanout_host_count": len(high_fanout_port_hosts),
                "finding_count": len(findings),
            },
            findings=findings,
            evidence=evidence,
            severity=Severity.highest([f.severity for f in findings]),
            confidence=Confidence.MEDIUM,
            limitations=[
                (
                    "Statistical baselines are derived strictly from within this single capture "
                    "file; historical organizational baselines are not available."
                ),
                (
                    "Heuristics highlight anomalous distributions and do not constitute proof of "
                    "malicious activity."
                ),
            ],
            recommendations=[
                "Correlate statistical outliers with ThreatDetector modules and host telemetry."
            ],
            truncated=truncated_read,
            data={
                "protocol_distribution": dict(proto_counts),
                "top_ports": [{"port": p, "packets": c} for p, c in port_counts.most_common(limit)],
                "byte_outliers": byte_outliers[:limit],
                "packet_outliers": packet_outliers[:limit],
                "bucket_outliers": bucket_outliers[:limit],
                "high_fanout_hosts": high_fanout_port_hosts[:limit],
                "internal_hosts_observed": sorted(ip for ip in host_packets if is_internal_ip(ip))[
                    :limit
                ],
                "external_hosts_observed": sorted(
                    ip for ip in host_packets if not is_internal_ip(ip)
                )[:limit],
            },
        )

    def analyze_tcp_udp_behavior(self, pcap_path: str | Path) -> ToolResponse:
        """Correlate TCP and UDP transport behaviors, balance, and anomalies."""
        target = str(pcap_path)
        tcp_resp = self._tcp_analyzer.analyze_tcp(target)
        udp_resp = self._udp_analyzer.analyze_udp(target)

        tcp_packets = int(tcp_resp.summary.get("total_tcp_packets", 0))
        udp_packets = int(udp_resp.summary.get("total_udp_packets", 0))
        total_transport = tcp_packets + udp_packets
        tcp_share = round(tcp_packets / total_transport, 4) if total_transport else 0.0
        udp_share = round(udp_packets / total_transport, 4) if total_transport else 0.0

        combined_findings = [*tcp_resp.findings, *udp_resp.findings]
        combined_evidence = [*tcp_resp.evidence, *udp_resp.evidence]

        return ToolResponse(
            source_file=target,
            summary={
                "total_transport_packets": total_transport,
                "tcp_packets": tcp_packets,
                "udp_packets": udp_packets,
                "tcp_share": tcp_share,
                "udp_share": udp_share,
                "tcp_summary": tcp_resp.summary,
                "udp_summary": udp_resp.summary,
                "finding_count": len(combined_findings),
            },
            findings=combined_findings,
            evidence=combined_evidence,
            severity=Severity.highest([f.severity for f in combined_findings]),
            confidence=Confidence.HIGH,
            limitations=[
                (
                    "Transport behavior analysis covers TCP and UDP packets observed in the "
                    "capture; non-TCP/UDP protocols (e.g., ICMP, ARP) are excluded."
                ),
            ],
            recommendations=[
                (
                    "Review combined TCP/UDP findings alongside ThreatDetector results for port "
                    "scans, floods, or exfiltration."
                )
            ],
            truncated=tcp_resp.truncated or udp_resp.truncated,
            data={
                "tcp": tcp_resp.data,
                "udp": udp_resp.data,
            },
        )
