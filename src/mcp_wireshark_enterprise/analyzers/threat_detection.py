"""Evidence-based network threat hunting detectors with explainable findings and caveats."""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from mcp_wireshark_enterprise.analyzers.dns_analyzer import _base_domain, _leftmost_subdomain
from mcp_wireshark_enterprise.analyzers.protocol_analyzer import (
    classify_ip,
    extract_ips,
    is_internal_ip,
    is_truthy_flag,
    parse_tshark_float,
    parse_tshark_int,
    shannon_entropy,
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

_MAX_DETECTOR_PACKETS = 100_000
_LATERAL_ADMIN_PORTS: frozenset[int] = frozenset({22, 135, 139, 445, 3389, 5985, 5986})
_LATERAL_PORT_NAMES: dict[int, str] = {
    22: "SSH",
    135: "MSRPC",
    139: "NetBIOS-SSN",
    445: "SMB",
    3389: "RDP",
    5985: "WinRM-HTTP",
    5986: "WinRM-HTTPS",
}


class ThreatDetector:
    """Six explainable, evidence-backed threat hunting detectors over capture telemetry."""

    def __init__(
        self,
        runner: TSharkRunner | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._settings = settings or (runner.settings if runner else get_settings())
        self._runner = runner or TSharkRunner(settings=self._settings)

    def detect_port_scanning(self, pcap_path: str | Path) -> ToolResponse:
        """Detect TCP SYN / RST / UDP horizontal or vertical port scanning patterns."""
        target = str(pcap_path)
        fields = [
            "frame.number",
            "frame.time_epoch",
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
            "udp.dstport",
        ]
        rows, truncated_read = self._runner.read_packets_json(
            target,
            display_filter="tcp or udp",
            fields=fields,
            max_packets=_MAX_DETECTOR_PACKETS,
        )

        threshold = self._settings.port_scan_port_threshold
        syn_ports_by_pair: defaultdict[tuple[str, str], set[int]] = defaultdict(set)
        syn_frames_by_pair: defaultdict[tuple[str, str], list[int]] = defaultdict(list)
        syn_times_by_pair: defaultdict[tuple[str, str], list[float]] = defaultdict(list)
        rst_from_target_to_src: defaultdict[tuple[str, str], set[int]] = defaultdict(set)
        syn_ack_from_target_to_src: defaultdict[tuple[str, str], set[int]] = defaultdict(set)
        udp_ports_by_pair: defaultdict[tuple[str, str], set[int]] = defaultdict(set)

        for row in rows:
            frame_num = parse_tshark_int(row.get("frame.number"))
            epoch = parse_tshark_float(row.get("frame.time_epoch"))
            src_ip, dst_ip = extract_ips(row)
            if not src_ip or not dst_ip:
                continue

            tcp_dport = parse_tshark_int(row.get("tcp.dstport"), 0)
            tcp_sport = parse_tshark_int(row.get("tcp.srcport"), 0)
            udp_dport = parse_tshark_int(row.get("udp.dstport"), 0)
            is_syn = is_truthy_flag(row.get("tcp.flags.syn"))
            is_ack = is_truthy_flag(row.get("tcp.flags.ack"))
            is_rst = is_truthy_flag(row.get("tcp.flags.reset"))

            if tcp_dport > 0:
                if is_syn and not is_ack:
                    pair = (src_ip, dst_ip)
                    syn_ports_by_pair[pair].add(tcp_dport)
                    if frame_num > 0:
                        syn_frames_by_pair[pair].append(frame_num)
                    if epoch > 0:
                        syn_times_by_pair[pair].append(epoch)
                elif is_syn and is_ack and tcp_sport > 0:
                    syn_ack_from_target_to_src[(dst_ip, src_ip)].add(tcp_sport)
                elif is_rst and tcp_sport > 0:
                    rst_from_target_to_src[(dst_ip, src_ip)].add(tcp_sport)
            elif udp_dport > 0:
                udp_ports_by_pair[(src_ip, dst_ip)].add(udp_dport)

        findings: list[ThreatFinding] = []
        scan_candidates: list[dict[str, Any]] = []

        for pair, ports in syn_ports_by_pair.items():
            if len(ports) < threshold:
                continue
            src_ip, dst_ip = pair
            rst_ports = rst_from_target_to_src.get(pair, set())
            syn_ack_ports = syn_ack_from_target_to_src.get(pair, set())
            frames = syn_frames_by_pair[pair]
            times = syn_times_by_pair[pair]
            duration = (max(times) - min(times)) if len(times) >= 2 else 0.0
            rst_ratio = len(rst_ports & ports) / len(ports)
            sorted_ports = sorted(ports)

            candidate = {
                "scanner_ip": src_ip,
                "target_ip": dst_ip,
                "protocol": "tcp",
                "distinct_ports_probed": len(ports),
                "rst_closed_ports": len(rst_ports & ports),
                "syn_ack_open_ports": len(syn_ack_ports & ports),
                "rst_ratio": round(rst_ratio, 3),
                "duration_seconds": round(duration, 4),
                "sample_ports": sorted_ports[:25],
                "sample_frames": frames[:15],
            }
            scan_candidates.append(candidate)

            ts_range = (f"{min(times):.6f}", f"{max(times):.6f}") if times else None
            severity = (
                Severity.HIGH
                if (len(ports) >= threshold * 2 or rst_ratio >= 0.5)
                else Severity.MEDIUM
            )
            findings.append(
                ThreatFinding(
                    title=f"TCP SYN Port Scan Pattern from {src_ip} to {dst_ip}",
                    category="port_scan",
                    what_observed=(
                        f"Source {src_ip} sent TCP SYN packets to {len(ports)} distinct "
                        "destination "
                        f"ports on {dst_ip} over {duration:.3f}s; target returned RST on "
                        f"{len(rst_ports & ports)} port(s) and SYN-ACK on "
                        f"{len(syn_ack_ports & ports)} port(s)."
                    ),
                    why_suspicious=(
                        "Probing many distinct destination ports on a host in a short window with "
                        "high RST responses is characteristic of TCP SYN reconnaissance/port "
                        "scanning."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="ThreatDetector.detect_port_scanning",
                            packet_frame=frames[0] if frames else None,
                            timestamp=f"{times[0]:.6f}" if times else None,
                            summary=(
                                f"{src_ip} -> {dst_ip}: {len(ports)} distinct SYN ports "
                                f"(threshold={threshold}), RST={len(rst_ports & ports)}, "
                                f"SYN-ACK={len(syn_ack_ports & ports)}."
                            ),
                            fields=candidate,
                        )
                    ],
                    rule_triggered=(
                        f"distinct_tcp_syn_ports_per_src_dst >= {threshold} (observed={len(ports)})"
                    ),
                    severity=severity,
                    confidence=Confidence.HIGH if rst_ratio >= 0.3 else Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; authorized "
                            "vulnerability scanners, load-balancer health checks, or service "
                            "discovery tools can trigger similar patterns."
                        ),
                        "No external threat intelligence or host inventory was consulted.",
                    ],
                    recommendations=[
                        f"Verify whether {src_ip} is an authorized network/vulnerability scanner.",
                        (
                            "Inspect open ports (SYN-ACK) and block unauthorized scanning at "
                            "host/network firewalls."
                        ),
                    ],
                    mitre_technique="T1046",
                    source_ips=[src_ip],
                    destination_ips=[dst_ip],
                    ports=sorted_ports[:30],
                    protocols=["tcp"],
                    timestamp_range=ts_range,
                )
            )

        for pair, u_ports in udp_ports_by_pair.items():
            if len(u_ports) < threshold:
                continue
            src_ip, dst_ip = pair
            sorted_uports = sorted(u_ports)
            candidate = {
                "scanner_ip": src_ip,
                "target_ip": dst_ip,
                "protocol": "udp",
                "distinct_ports_probed": len(u_ports),
                "sample_ports": sorted_uports[:25],
            }
            scan_candidates.append(candidate)
            findings.append(
                ThreatFinding(
                    title=f"UDP Port Probing Pattern from {src_ip} to {dst_ip}",
                    category="port_scan",
                    what_observed=(
                        f"Source {src_ip} sent UDP datagrams to {len(u_ports)} distinct "
                        "destination "
                        f"ports on {dst_ip}."
                    ),
                    why_suspicious=(
                        "Sending UDP probes across many distinct ports on one target often "
                        "reflects "
                        "UDP service discovery or scanning."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="ThreatDetector.detect_port_scanning",
                            summary=f"UDP {src_ip} -> {dst_ip}: {len(u_ports)} distinct ports.",
                            fields=candidate,
                        )
                    ],
                    rule_triggered=(
                        f"distinct_udp_dst_ports_per_src_dst >= {threshold} "
                        f"(observed={len(u_ports)})"
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; traceroute, "
                            "VoIP/RTP port negotiation, or peer-to-peer protocols can use wide "
                            "UDP port ranges."
                        ),
                    ],
                    recommendations=[
                        f"Confirm whether {src_ip} is authorized to probe UDP services on {dst_ip}."
                    ],
                    mitre_technique="T1046",
                    source_ips=[src_ip],
                    destination_ips=[dst_ip],
                    ports=sorted_uports[:30],
                    protocols=["udp"],
                )
            )

        return ToolResponse(
            source_file=target,
            summary={
                "detector": "port_scanning",
                "port_threshold": threshold,
                "packets_analyzed": len(rows),
                "scan_candidates_count": len(scan_candidates),
                "finding_count": len(findings),
            },
            findings=findings,
            evidence=[ev for f in findings for ev in f.evidence[:2]],
            severity=Severity.highest([f.severity for f in findings]),
            confidence=Confidence.HIGH if findings else Confidence.MEDIUM,
            limitations=[
                (
                    "Detection is based strictly on observed capture packets and configured port "
                    "threshold."
                ),
                (
                    "Slow/distributed scans spanning longer than the capture window or fewer "
                    "than the port threshold will not trigger."
                ),
            ],
            recommendations=[
                (
                    "Review flagged scanner IPs against authorized asset/vulnerability scanner "
                    "inventories."
                )
            ],
            truncated=truncated_read,
            data={"scan_candidates": scan_candidates[: self._settings.max_packet_results]},
        )

    def detect_c2_beaconing(self, pcap_path: str | Path) -> ToolResponse:
        """Detect periodic outbound connections via inter-arrival jitter and payload consistency."""
        target = str(pcap_path)
        fields = [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "ipv6.src",
            "ipv6.dst",
            "tcp.srcport",
            "tcp.dstport",
            "tcp.stream",
            "tcp.len",
            "tcp.flags.syn",
            "tcp.flags.ack",
        ]
        rows, truncated_read = self._runner.read_packets_json(
            target,
            display_filter="tcp",
            fields=fields,
            max_packets=_MAX_DETECTOR_PACKETS,
        )

        # Group by tcp.stream to reconstruct each session's start time and directional payload sizes
        streams: dict[str, dict[str, Any]] = {}
        for row in rows:
            frame_num = parse_tshark_int(row.get("frame.number"))
            epoch = parse_tshark_float(row.get("frame.time_epoch"))
            src_ip, dst_ip = extract_ips(row)
            sport = parse_tshark_int(row.get("tcp.srcport"))
            dport = parse_tshark_int(row.get("tcp.dstport"))
            tcp_len = parse_tshark_int(row.get("tcp.len"))
            stream_id = str(row.get("tcp.stream") or "").strip()
            if not stream_id or not src_ip or not dst_ip:
                continue

            stream = streams.get(stream_id)
            if stream is None:
                stream = {
                    "stream_id": stream_id,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dport,
                    "start_epoch": epoch,
                    "first_frame": frame_num,
                    "outbound_payload_bytes": 0,
                    "inbound_payload_bytes": 0,
                }
                streams[stream_id] = stream

            stream["start_epoch"] = min(stream["start_epoch"], epoch)
            if src_ip == stream["src_ip"] and sport != stream["dst_port"]:
                stream["outbound_payload_bytes"] += tcp_len
            else:
                stream["inbound_payload_bytes"] += tcp_len

        # Aggregate sessions by (src_ip, dst_ip, dst_port)
        grouped: defaultdict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
        for stream in streams.values():
            grouped[(stream["src_ip"], stream["dst_ip"], stream["dst_port"])].append(stream)

        jitter_threshold = self._settings.beacon_jitter_threshold
        min_sessions = 5
        findings: list[ThreatFinding] = []
        beacon_candidates: list[dict[str, Any]] = []

        for (src_ip, dst_ip, dport), sess_list in grouped.items():
            if len(sess_list) < min_sessions:
                continue
            sess_list.sort(key=lambda s: s["start_epoch"])
            starts = [s["start_epoch"] for s in sess_list]
            intervals = [
                starts[i + 1] - starts[i]
                for i in range(len(starts) - 1)
                if starts[i + 1] >= starts[i]
            ]
            if len(intervals) < min_sessions - 1:
                continue

            mean_interval = statistics.mean(intervals)
            if mean_interval <= 0.05:
                # Sub-50ms bursts are flood/bulk activity rather than periodic beaconing
                continue
            stdev_interval = statistics.pstdev(intervals)
            cv_interval = stdev_interval / mean_interval

            if cv_interval > jitter_threshold:
                continue

            out_sizes = [float(s["outbound_payload_bytes"]) for s in sess_list]
            in_sizes = [float(s["inbound_payload_bytes"]) for s in sess_list]
            out_mean = statistics.mean(out_sizes)
            out_cv = (statistics.pstdev(out_sizes) / out_mean) if out_mean > 0 else 0.0
            in_mean = statistics.mean(in_sizes)
            in_cv = (statistics.pstdev(in_sizes) / in_mean) if in_mean > 0 else 0.0

            src_internal = is_internal_ip(src_ip)
            dst_external = not is_internal_ip(dst_ip)
            payload_consistent = out_cv <= 0.25 and in_cv <= 0.25

            candidate = {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "dst_port": dport,
                "src_is_internal": src_internal,
                "dst_is_external": dst_external,
                "session_count": len(sess_list),
                "mean_interval_seconds": round(mean_interval, 4),
                "stdev_interval_seconds": round(stdev_interval, 4),
                "jitter_cv": round(cv_interval, 4),
                "outbound_payload_mean_bytes": round(out_mean, 2),
                "inbound_payload_mean_bytes": round(in_mean, 2),
                "outbound_payload_cv": round(out_cv, 4),
                "inbound_payload_cv": round(in_cv, 4),
                "payload_consistent": payload_consistent,
                "sample_frames": [s["first_frame"] for s in sess_list[:10]],
            }
            beacon_candidates.append(candidate)

            severity = (
                Severity.HIGH
                if (src_internal and dst_external and payload_consistent and len(sess_list) >= 10)
                else Severity.MEDIUM
            )
            confidence = (
                Confidence.MEDIUM if (payload_consistent and dst_external) else Confidence.LOW
            )

            findings.append(
                ThreatFinding(
                    title=f"Periodic Connection Beaconing Pattern: {src_ip} -> {dst_ip}:{dport}",
                    category="c2_beaconing",
                    what_observed=(
                        f"Observed {len(sess_list)} sequential TCP sessions from {src_ip} to "
                        f"{dst_ip}:{dport} occurring every {mean_interval:.2f}s "
                        f"(stdev={stdev_interval:.3f}s, jitter CV={cv_interval:.4f}), with mean "
                        f"payloads outbound={out_mean:.1f}B and inbound={in_mean:.1f}B."
                    ),
                    why_suspicious=(
                        "Low-jitter periodic outbound connections with uniform payload sizes can "
                        "indicate automated C2 check-in beaconing, especially from internal hosts "
                        "to external endpoints."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="ThreatDetector.detect_c2_beaconing",
                            packet_frame=sess_list[0]["first_frame"] or None,
                            timestamp=f"{starts[0]:.6f}",
                            summary=(
                                f"{len(sess_list)} sessions {src_ip} -> {dst_ip}:{dport}, "
                                f"interval={mean_interval:.2f}s, jitter_cv={cv_interval:.4f} "
                                f"(<= {jitter_threshold}), payload_consistent={payload_consistent}."
                            ),
                            fields=candidate,
                        )
                    ],
                    rule_triggered=(
                        f"session_count >= {min_sessions} AND mean_interval > 0.05s AND "
                        f"jitter_cv <= {jitter_threshold} (observed={cv_interval:.4f})"
                    ),
                    severity=severity,
                    confidence=confidence,
                    limitations=[
                        (
                            "Periodicity and payload consistency alone are NOT proof of "
                            "Command-and-Control (C2); legitimate monitoring agents, health "
                            "checks, NTP/telemetry pollers, and SaaS sync clients also exhibit "
                            "regular intervals."
                        ),
                        (
                            "Findings are based solely on observed capture traffic; no external "
                            "IP reputation or process telemetry was consulted."
                        ),
                    ],
                    recommendations=[
                        (
                            f"Identify the host process on {src_ip} initiating periodic sessions "
                            f"to {dst_ip}:{dport}."
                        ),
                        (
                            "Inspect HTTP/TLS metadata (URI, Host, SNI, User-Agent) for those "
                            "sessions."
                        ),
                    ],
                    mitre_technique="T1071",
                    source_ips=[src_ip],
                    destination_ips=[dst_ip],
                    ports=[dport],
                    protocols=["tcp"],
                    timestamp_range=(f"{starts[0]:.6f}", f"{starts[-1]:.6f}"),
                )
            )

        return ToolResponse(
            source_file=target,
            summary={
                "detector": "c2_beaconing",
                "jitter_threshold": jitter_threshold,
                "min_sessions": min_sessions,
                "streams_analyzed": len(streams),
                "beacon_candidates_count": len(beacon_candidates),
                "finding_count": len(findings),
            },
            findings=findings,
            evidence=[ev for f in findings for ev in f.evidence[:2]],
            severity=Severity.highest([f.severity for f in findings]),
            confidence=Confidence.MEDIUM,
            limitations=[
                (
                    "Periodicity alone does not prove C2 activity; benign polling/heartbeat "
                    "services frequently display low jitter."
                ),
                (
                    "Beaconing with high randomized jitter (> threshold) or long intervals "
                    "exceeding capture duration may not be detected."
                ),
            ],
            recommendations=[
                (
                    "Correlate flagged periodic flows with endpoint process execution and DNS "
                    "resolution logs."
                )
            ],
            truncated=truncated_read,
            data={"beacon_candidates": beacon_candidates[: self._settings.max_packet_results]},
        )

    def detect_dns_tunneling(self, pcap_path: str | Path) -> ToolResponse:
        """Detect potential DNS tunneling via entropy, label length, TXT/NULL/CNAME ratio, "
        "and rate."""
        target = str(pcap_path)
        fields = [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "ipv6.src",
            "ipv6.dst",
            "dns.qry.name",
            "dns.qry.type",
            "dns.flags.response",
            "dns.flags.rcode",
        ]
        rows, truncated_read = self._runner.read_packets_json(
            target,
            display_filter="dns",
            fields=fields,
            max_packets=_MAX_DETECTOR_PACKETS,
        )

        entropy_threshold = self._settings.dns_entropy_threshold
        by_base_domain: dict[str, dict[str, Any]] = {}

        for row in rows:
            if is_truthy_flag(row.get("dns.flags.response")):
                continue
            qname = str(row.get("dns.qry.name") or "").strip().lower()
            if not qname:
                continue
            frame_num = parse_tshark_int(row.get("frame.number"))
            epoch = parse_tshark_float(row.get("frame.time_epoch"))
            src_ip, _ = extract_ips(row)
            qtype_num = parse_tshark_int(row.get("dns.qry.type"), 0)

            base = _base_domain(qname)
            sub = _leftmost_subdomain(qname)
            ent = shannon_entropy(sub) if sub else 0.0

            entry = by_base_domain.get(base)
            if entry is None:
                entry = {
                    "base_domain": base,
                    "query_count": 0,
                    "unique_subdomains": set(),
                    "entropies": [],
                    "subdomain_lengths": [],
                    "txt_null_cname_count": 0,
                    "src_ips": Counter(),
                    "sample_qnames": [],
                    "frames": [],
                    "epochs": [],
                }
                by_base_domain[base] = entry

            entry["query_count"] += 1
            if sub:
                entry["unique_subdomains"].add(sub)
                entry["entropies"].append(ent)
                entry["subdomain_lengths"].append(len(sub))
            if qtype_num in {10, 16, 5}:  # NULL, TXT, CNAME
                entry["txt_null_cname_count"] += 1
            if src_ip:
                entry["src_ips"][src_ip] += 1
            if len(entry["sample_qnames"]) < 10:
                entry["sample_qnames"].append(qname)
            if frame_num > 0:
                entry["frames"].append(frame_num)
            if epoch > 0:
                entry["epochs"].append(epoch)

        findings: list[ThreatFinding] = []
        tunnel_candidates: list[dict[str, Any]] = []

        for base, info in by_base_domain.items():
            q_count = info["query_count"]
            if q_count < 5 or not info["entropies"]:
                continue

            mean_entropy = statistics.mean(info["entropies"])
            max_entropy = max(info["entropies"])
            mean_sub_len = statistics.mean(info["subdomain_lengths"])
            max_sub_len = max(info["subdomain_lengths"])
            unique_ratio = len(info["unique_subdomains"]) / q_count
            tunnel_qtype_ratio = info["txt_null_cname_count"] / q_count
            epochs = info["epochs"]
            duration = (max(epochs) - min(epochs)) if len(epochs) >= 2 else 0.0
            qps = (q_count / duration) if duration > 0 else float(q_count)

            # Multi-signal scoring: entropy + length + uniqueness + TXT/NULL/CNAME usage
            signals = 0
            if mean_entropy >= entropy_threshold:
                signals += 1
            if mean_sub_len >= 24 or max_sub_len >= 40:
                signals += 1
            if unique_ratio >= 0.7 and q_count >= 10:
                signals += 1
            if tunnel_qtype_ratio >= 0.5:
                signals += 1

            if signals < 2:
                continue

            candidate = {
                "base_domain": base,
                "query_count": q_count,
                "unique_subdomain_count": len(info["unique_subdomains"]),
                "unique_ratio": round(unique_ratio, 3),
                "mean_subdomain_entropy": round(mean_entropy, 4),
                "max_subdomain_entropy": round(max_entropy, 4),
                "mean_subdomain_length": round(mean_sub_len, 2),
                "max_subdomain_length": max_sub_len,
                "txt_null_cname_count": info["txt_null_cname_count"],
                "txt_null_cname_ratio": round(tunnel_qtype_ratio, 3),
                "queries_per_second": round(qps, 2),
                "source_ips": dict(info["src_ips"]),
                "sample_queries": info["sample_qnames"][:5],
                "sample_frames": info["frames"][:10],
                "signals_matched": signals,
            }
            tunnel_candidates.append(candidate)

            severity = Severity.HIGH if signals >= 3 and q_count >= 10 else Severity.MEDIUM
            confidence = Confidence.HIGH if signals >= 3 else Confidence.MEDIUM
            ts_range = (f"{min(epochs):.6f}", f"{max(epochs):.6f}") if epochs else None

            findings.append(
                ThreatFinding(
                    title=f"Potential DNS Tunneling Pattern Under Base Domain '{base}'",
                    category="dns_tunneling",
                    what_observed=(
                        f"Observed {q_count} DNS queries under '{base}' "
                        f"({len(info['unique_subdomains'])} "
                        f"unique subdomains) with mean Shannon entropy={mean_entropy:.2f} "
                        f"(threshold={entropy_threshold}), mean subdomain "
                        f"length={mean_sub_len:.1f} chars, "
                        f"and TXT/NULL/CNAME ratio={tunnel_qtype_ratio:.1%}."
                    ),
                    why_suspicious=(
                        "DNS tunneling encodes data into unique, high-entropy subdomain labels and "
                        "frequently leverages TXT, CNAME, or NULL records to carry "
                        "bi-directional payloads."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="ThreatDetector.detect_dns_tunneling",
                            packet_frame=info["frames"][0] if info["frames"] else None,
                            timestamp=f"{epochs[0]:.6f}" if epochs else None,
                            summary=(
                                f"Base domain '{base}': {q_count} queries, "
                                f"entropy={mean_entropy:.2f}, "
                                f"mean_len={mean_sub_len:.1f}, "
                                f"TXT/NULL/CNAME={tunnel_qtype_ratio:.1%}, "
                                f"signals={signals}/4."
                            ),
                            fields=candidate,
                        )
                    ],
                    rule_triggered=(
                        f"signals >= 2 (entropy >= {entropy_threshold}, mean_len >= 24, "
                        "unique_ratio >= 0.7, txt_null_cname_ratio >= 0.5) AND query_count >= 5"
                    ),
                    severity=severity,
                    confidence=confidence,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic and "
                            "statistical heuristics; legitimate CDNs, DKIM/SPF/DMARC email "
                            "authentication, anti-virus/anti-spam reputation lookups, and cloud "
                            "telemetry agents commonly use high-entropy subdomains and TXT/CNAME "
                            "records."
                        ),
                        "No domain reputation or WHOIS intelligence was consulted.",
                    ],
                    recommendations=[
                        f"Verify ownership and business purpose of base domain '{base}'.",
                        (
                            "Investigate querying endpoint(s) "
                            f"{list(info['src_ips'].keys())[:5]} for tunneling tools or "
                            "unauthorized agents."
                        ),
                    ],
                    mitre_technique="T1071.004",
                    source_ips=list(info["src_ips"].keys())[:10],
                    ports=[53],
                    protocols=["dns", "udp"],
                    timestamp_range=ts_range,
                )
            )

        return ToolResponse(
            source_file=target,
            summary={
                "detector": "dns_tunneling",
                "entropy_threshold": entropy_threshold,
                "dns_packets_analyzed": len(rows),
                "base_domains_evaluated": len(by_base_domain),
                "tunnel_candidates_count": len(tunnel_candidates),
                "finding_count": len(findings),
            },
            findings=findings,
            evidence=[ev for f in findings for ev in f.evidence[:2]],
            severity=Severity.highest([f.severity for f in findings]),
            confidence=Confidence.MEDIUM,
            limitations=[
                (
                    "DNS heuristics can produce false positives on CDNs, DKIM/DMARC, security "
                    "vendor lookups, and cloud telemetry."
                ),
                "Encrypted DNS (DoH/DoT) is not visible to DNS dissectors.",
            ],
            recommendations=[
                "Allowlist verified CDN, email authentication, and security telemetry base domains."
            ],
            truncated=truncated_read,
            data={"tunnel_candidates": tunnel_candidates[: self._settings.max_packet_results]},
        )

    def detect_data_exfiltration(self, pcap_path: str | Path) -> ToolResponse:
        """Detect large or strongly asymmetric internal-to-external outbound data transfers."""
        target = str(pcap_path)
        fields = [
            "frame.number",
            "frame.time_epoch",
            "frame.len",
            "ip.src",
            "ip.dst",
            "ipv6.src",
            "ipv6.dst",
            "tcp.srcport",
            "tcp.dstport",
            "tcp.len",
            "udp.srcport",
            "udp.dstport",
            "udp.length",
        ]
        rows, truncated_read = self._runner.read_packets_json(
            target,
            display_filter="ip or ipv6",
            fields=fields,
            max_packets=_MAX_DETECTOR_PACKETS,
        )

        # Aggregate directional bytes per (internal_ip, external_ip, service_port)
        transfers: dict[tuple[str, str, int], dict[str, Any]] = {}

        for row in rows:
            frame_num = parse_tshark_int(row.get("frame.number"))
            epoch = parse_tshark_float(row.get("frame.time_epoch"))
            frame_len = parse_tshark_int(row.get("frame.len"))
            src_ip, dst_ip = extract_ips(row)
            if not src_ip or not dst_ip:
                continue

            src_info = classify_ip(src_ip)
            dst_info = classify_ip(dst_ip)
            if not (src_info["valid"] and dst_info["valid"]):
                continue

            src_internal = is_internal_ip(src_ip)
            dst_internal = is_internal_ip(dst_ip)

            sport = parse_tshark_int(row.get("tcp.srcport") or row.get("udp.srcport"), 0)
            dport = parse_tshark_int(row.get("tcp.dstport") or row.get("udp.dstport"), 0)
            payload_len = parse_tshark_int(row.get("tcp.len"), 0)
            if payload_len == 0:
                udp_len = parse_tshark_int(row.get("udp.length"), 0)
                if udp_len >= 8:
                    payload_len = udp_len - 8

            # Only evaluate internal <-> external pairs for exfiltration heuristics
            if src_internal and not dst_internal and not dst_info["is_multicast"]:
                key = (src_ip, dst_ip, dport)
                direction = "outbound"
            elif dst_internal and not src_internal and not src_info["is_multicast"]:
                key = (dst_ip, src_ip, sport)
                direction = "inbound"
            else:
                continue

            rec = transfers.get(key)
            if rec is None:
                rec = {
                    "internal_ip": key[0],
                    "external_ip": key[1],
                    "external_port": key[2],
                    "outbound_packets": 0,
                    "outbound_bytes": 0,
                    "outbound_payload_bytes": 0,
                    "inbound_packets": 0,
                    "inbound_bytes": 0,
                    "inbound_payload_bytes": 0,
                    "start_epoch": epoch,
                    "end_epoch": epoch,
                    "first_frame": frame_num,
                }
                transfers[key] = rec

            rec["start_epoch"] = min(rec["start_epoch"], epoch) if epoch > 0 else rec["start_epoch"]
            rec["end_epoch"] = max(rec["end_epoch"], epoch) if epoch > 0 else rec["end_epoch"]
            if direction == "outbound":
                rec["outbound_packets"] += 1
                rec["outbound_bytes"] += frame_len
                rec["outbound_payload_bytes"] += payload_len
            else:
                rec["inbound_packets"] += 1
                rec["inbound_bytes"] += frame_len
                rec["inbound_payload_bytes"] += payload_len

        volume_threshold = self._settings.exfil_bytes_threshold
        asymmetric_min_bytes = min(volume_threshold, 100_000)

        findings: list[ThreatFinding] = []
        exfil_candidates: list[dict[str, Any]] = []

        for rec in transfers.values():
            out_bytes = rec["outbound_bytes"]
            in_bytes = rec["inbound_bytes"]
            out_payload = rec["outbound_payload_bytes"]
            in_payload = rec["inbound_payload_bytes"]
            ratio_wire = out_bytes / max(1, in_bytes)
            ratio_payload = out_payload / max(1, in_payload)
            duration = max(0.0, rec["end_epoch"] - rec["start_epoch"])

            exceeds_volume = out_bytes >= volume_threshold
            extreme_asymmetry = out_bytes >= asymmetric_min_bytes and ratio_wire >= 10.0

            if not (exceeds_volume or extreme_asymmetry):
                continue

            candidate = {
                **rec,
                "duration_seconds": round(duration, 4),
                "outbound_to_inbound_wire_ratio": round(ratio_wire, 2),
                "outbound_to_inbound_payload_ratio": round(ratio_payload, 2),
                "exceeds_configured_volume_threshold": exceeds_volume,
            }
            exfil_candidates.append(candidate)

            severity = Severity.HIGH if (exceeds_volume and ratio_wire >= 5.0) else Severity.MEDIUM
            rule = (
                f"outbound_bytes >= {volume_threshold}"
                if exceeds_volume
                else (
                    f"outbound_bytes >= {asymmetric_min_bytes} AND "
                    "outbound_to_inbound_ratio >= 10.0"
                )
            )
            findings.append(
                ThreatFinding(
                    title=(
                        f"Asymmetric Outbound Data Transfer: {rec['internal_ip']} -> "
                        f"{rec['external_ip']}:{rec['external_port']}"
                    ),
                    category="data_exfiltration",
                    what_observed=(
                        f"Internal host {rec['internal_ip']} transmitted {out_bytes} wire bytes "
                        f"({out_payload} payload bytes) to external IP {rec['external_ip']}:"
                        f"{rec['external_port']} over {duration:.3f}s, receiving only {in_bytes} "
                        f"wire bytes ({in_payload} payload bytes; wire ratio={ratio_wire:.1f}:1)."
                    ),
                    why_suspicious=(
                        "Large or heavily outbound-skewed transfers from an internal host to an "
                        "external destination can indicate data staging or exfiltration."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="ThreatDetector.detect_data_exfiltration",
                            packet_frame=rec["first_frame"] or None,
                            timestamp=f"{rec['start_epoch']:.6f}",
                            summary=(
                                f"{rec['internal_ip']} -> "
                                f"{rec['external_ip']}:{rec['external_port']}: "
                                f"out={out_bytes}B, in={in_bytes}B, ratio={ratio_wire:.1f}:1."
                            ),
                            fields=candidate,
                        )
                    ],
                    rule_triggered=rule,
                    severity=severity,
                    confidence=Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; legitimate "
                            "cloud backups, file uploads, video streaming, or CI artifact pushes "
                            "also exhibit large outbound-to-inbound ratios."
                        ),
                        (
                            "No external IP reputation, GeoIP, or DLP payload inspection was "
                            "performed."
                        ),
                    ],
                    recommendations=[
                        (
                            f"Verify whether {rec['external_ip']} is an authorized cloud/storage "
                            f"endpoint for {rec['internal_ip']}."
                        ),
                        (
                            "Inspect host process/DLP logs on the internal source IP during the "
                            "transfer window."
                        ),
                    ],
                    mitre_technique="T1041",
                    source_ips=[rec["internal_ip"]],
                    destination_ips=[rec["external_ip"]],
                    ports=[rec["external_port"]] if rec["external_port"] else [],
                    protocols=["ip", "tcp"],
                    timestamp_range=(f"{rec['start_epoch']:.6f}", f"{rec['end_epoch']:.6f}"),
                )
            )

        return ToolResponse(
            source_file=target,
            summary={
                "detector": "data_exfiltration",
                "exfil_bytes_threshold": volume_threshold,
                "asymmetric_bytes_threshold": asymmetric_min_bytes,
                "packets_analyzed": len(rows),
                "internal_external_flows": len(transfers),
                "exfiltration_candidates_count": len(exfil_candidates),
                "finding_count": len(findings),
            },
            findings=findings,
            evidence=[ev for f in findings for ev in f.evidence[:2]],
            severity=Severity.highest([f.severity for f in findings]),
            confidence=Confidence.MEDIUM,
            limitations=[
                (
                    "High outbound volume ratio is not proof of unauthorized exfiltration; "
                    "legitimate uploads and backups produce similar telemetry."
                ),
                "Internal-to-internal transfers are excluded from external exfiltration scoring.",
            ],
            recommendations=[
                "Validate destination IP ownership and TLS SNI/HTTP Host context where available."
            ],
            truncated=truncated_read,
            data={"exfil_candidates": exfil_candidates[: self._settings.max_packet_results]},
        )

    def detect_lateral_movement(self, pcap_path: str | Path) -> ToolResponse:
        """Detect internal-to-internal fan-out across administrative/lateral-movement ports."""
        target = str(pcap_path)
        fields = [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "ipv6.src",
            "ipv6.dst",
            "tcp.dstport",
            "tcp.flags.syn",
            "tcp.flags.ack",
        ]
        rows, truncated_read = self._runner.read_packets_json(
            target,
            display_filter="tcp",
            fields=fields,
            max_packets=_MAX_DETECTOR_PACKETS,
        )

        host_threshold = self._settings.lateral_movement_host_threshold
        fanout_by_src: dict[str, dict[str, Any]] = {}

        for row in rows:
            src_ip, dst_ip = extract_ips(row)
            if not src_ip or not dst_ip or src_ip == dst_ip:
                continue
            if not (is_internal_ip(src_ip) and is_internal_ip(dst_ip)):
                continue
            dport = parse_tshark_int(row.get("tcp.dstport"), 0)
            if dport not in _LATERAL_ADMIN_PORTS:
                continue

            frame_num = parse_tshark_int(row.get("frame.number"))
            epoch = parse_tshark_float(row.get("frame.time_epoch"))

            entry = fanout_by_src.get(src_ip)
            if entry is None:
                entry = {
                    "src_ip": src_ip,
                    "target_hosts": set(),
                    "ports": set(),
                    "pairs": Counter(),
                    "frames": [],
                    "epochs": [],
                }
                fanout_by_src[src_ip] = entry

            entry["target_hosts"].add(dst_ip)
            entry["ports"].add(dport)
            entry["pairs"][f"{dst_ip}:{dport}"] += 1
            if frame_num > 0:
                entry["frames"].append(frame_num)
            if epoch > 0:
                entry["epochs"].append(epoch)

        findings: list[ThreatFinding] = []
        candidates: list[dict[str, Any]] = []

        for src_ip, info in fanout_by_src.items():
            target_count = len(info["target_hosts"])
            if target_count < host_threshold:
                continue

            sorted_targets = sorted(info["target_hosts"])
            sorted_ports = sorted(info["ports"])
            port_labels = [f"{p} ({_LATERAL_PORT_NAMES.get(p, 'admin')})" for p in sorted_ports]
            epochs = info["epochs"]
            duration = (max(epochs) - min(epochs)) if len(epochs) >= 2 else 0.0

            candidate = {
                "src_ip": src_ip,
                "distinct_internal_targets": target_count,
                "target_ips": sorted_targets,
                "admin_ports": sorted_ports,
                "admin_port_labels": port_labels,
                "target_port_packet_counts": dict(info["pairs"].most_common(30)),
                "duration_seconds": round(duration, 4),
                "sample_frames": info["frames"][:15],
            }
            candidates.append(candidate)

            findings.append(
                ThreatFinding(
                    title=f"Internal Administrative Port Fan-Out from {src_ip}",
                    category="lateral_movement",
                    what_observed=(
                        f"Internal host {src_ip} connected to {target_count} distinct internal "
                        f"hosts ({', '.join(sorted_targets[:8])}) across administrative ports "
                        f"{', '.join(port_labels)} over {duration:.3f}s."
                    ),
                    why_suspicious=(
                        "One internal host reaching many internal peers on SMB (445), RDP (3389), "
                        "WinRM (5985/5986), SSH (22), or RPC (135) is a primary network indicator "
                        "of lateral movement or credentialed internal reconnaissance."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="ThreatDetector.detect_lateral_movement",
                            packet_frame=info["frames"][0] if info["frames"] else None,
                            timestamp=f"{epochs[0]:.6f}" if epochs else None,
                            summary=(
                                f"{src_ip} targeted {target_count} internal hosts "
                                f"(threshold={host_threshold}) on ports {sorted_ports}."
                            ),
                            fields=candidate,
                        )
                    ],
                    rule_triggered=(
                        f"internal_to_internal_distinct_hosts_on_admin_ports >= {host_threshold} "
                        f"(observed={target_count}, ports={sorted(_LATERAL_ADMIN_PORTS)})"
                    ),
                    severity=Severity.HIGH if target_count >= host_threshold else Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; IT jump "
                            "hosts, Ansible/WinRM/SCCM management servers, backup servers, and "
                            "patch-management tools legitimately connect to many internal hosts "
                            "on administrative ports."
                        ),
                    ],
                    recommendations=[
                        (
                            f"Verify whether {src_ip} is an authorized administrative bastion or "
                            "management server."
                        ),
                        (
                            "Correlate SMB/RDP/WinRM/SSH connections with Windows Event Logs "
                            "(4624/4648) or SSH auth logs."
                        ),
                    ],
                    mitre_technique="T1021",
                    source_ips=[src_ip],
                    destination_ips=sorted_targets[:20],
                    ports=sorted_ports,
                    protocols=["tcp"],
                    timestamp_range=(f"{min(epochs):.6f}", f"{max(epochs):.6f}")
                    if epochs
                    else None,
                )
            )

        return ToolResponse(
            source_file=target,
            summary={
                "detector": "lateral_movement",
                "host_threshold": host_threshold,
                "monitored_admin_ports": sorted(_LATERAL_ADMIN_PORTS),
                "packets_analyzed": len(rows),
                "lateral_candidates_count": len(candidates),
                "finding_count": len(findings),
            },
            findings=findings,
            evidence=[ev for f in findings for ev in f.evidence[:2]],
            severity=Severity.highest([f.severity for f in findings]),
            confidence=Confidence.MEDIUM,
            limitations=[
                (
                    "Management/bastion servers legitimately exhibit internal administrative "
                    "fan-out; asset role context is required."
                ),
            ],
            recommendations=[
                (
                    "Cross-check flagged internal source IPs against authorized "
                    "admin/orchestration host lists."
                )
            ],
            truncated=truncated_read,
            data={"lateral_candidates": candidates[: self._settings.max_packet_results]},
        )

    def detect_dos_patterns(self, pcap_path: str | Path) -> ToolResponse:
        """Detect high-rate packet bursts / SYN flood patterns for defensive triage only."""
        target = str(pcap_path)
        fields = [
            "frame.number",
            "frame.time_epoch",
            "frame.len",
            "ip.src",
            "ip.dst",
            "ipv6.src",
            "ipv6.dst",
            "tcp.dstport",
            "tcp.flags.syn",
            "tcp.flags.ack",
            "udp.dstport",
        ]
        rows, truncated_read = self._runner.read_packets_json(
            target,
            display_filter="ip or ipv6",
            fields=fields,
            max_packets=_MAX_DETECTOR_PACKETS,
        )

        pps_threshold = self._settings.dos_pps_threshold
        target_stats: dict[tuple[str, int], dict[str, Any]] = {}

        for row in rows:
            frame_num = parse_tshark_int(row.get("frame.number"))
            epoch = parse_tshark_float(row.get("frame.time_epoch"))
            frame_len = parse_tshark_int(row.get("frame.len"))
            src_ip, dst_ip = extract_ips(row)
            if not dst_ip:
                continue
            dport = parse_tshark_int(row.get("tcp.dstport") or row.get("udp.dstport"), 0)
            is_syn_only = is_truthy_flag(row.get("tcp.flags.syn")) and not is_truthy_flag(
                row.get("tcp.flags.ack")
            )

            key = (dst_ip, dport)
            rec = target_stats.get(key)
            if rec is None:
                rec = {
                    "dst_ip": dst_ip,
                    "dst_port": dport,
                    "packets": 0,
                    "bytes": 0,
                    "syn_only_packets": 0,
                    "sources": Counter(),
                    "epochs": [],
                    "frames": [],
                }
                target_stats[key] = rec

            rec["packets"] += 1
            rec["bytes"] += frame_len
            if is_syn_only:
                rec["syn_only_packets"] += 1
            if src_ip:
                rec["sources"][src_ip] += 1
            if epoch > 0:
                rec["epochs"].append(epoch)
            if frame_num > 0 and len(rec["frames"]) < 20:
                rec["frames"].append(frame_num)

        findings: list[ThreatFinding] = []
        dos_candidates: list[dict[str, Any]] = []

        for rec in target_stats.values():
            pkt_count = rec["packets"]
            if pkt_count < pps_threshold:
                continue
            epochs = sorted(rec["epochs"])
            if not epochs:
                continue

            # Compute peak packets in any 1.0s sliding window plus effective burst PPS
            max_1s_window = 0
            left = 0
            for right in range(len(epochs)):
                while epochs[right] - epochs[left] > 1.0:
                    left += 1
                window_count = right - left + 1
                if window_count > max_1s_window:
                    max_1s_window = window_count

            total_span = max(0.001, epochs[-1] - epochs[0]) if len(epochs) >= 2 else 1.0
            effective_pps = pkt_count / total_span if total_span < 1.0 else float(max_1s_window)
            syn_ratio = rec["syn_only_packets"] / pkt_count
            unique_sources = len(rec["sources"])

            if max_1s_window < pps_threshold and effective_pps < pps_threshold:
                continue

            distribution = (
                "distributed_multi_source" if unique_sources >= 10 else "concentrated_few_sources"
            )
            candidate = {
                "target_ip": rec["dst_ip"],
                "target_port": rec["dst_port"],
                "total_packets": pkt_count,
                "total_bytes": rec["bytes"],
                "syn_only_packets": rec["syn_only_packets"],
                "syn_ratio": round(syn_ratio, 4),
                "unique_source_count": unique_sources,
                "source_distribution": distribution,
                "window_span_seconds": round(total_span, 4),
                "max_packets_in_1s_window": max_1s_window,
                "effective_burst_pps": round(effective_pps, 2),
                "top_sources": dict(rec["sources"].most_common(10)),
                "sample_frames": rec["frames"][:10],
            }
            dos_candidates.append(candidate)

            is_syn_flood = syn_ratio >= 0.7 and rec["syn_only_packets"] >= pps_threshold
            severity = (
                Severity.HIGH
                if (is_syn_flood or effective_pps >= pps_threshold * 2)
                else Severity.MEDIUM
            )

            findings.append(
                ThreatFinding(
                    title=(
                        f"High-Rate {'SYN Flood' if is_syn_flood else 'Packet Burst'} Pattern "
                        f"Targeting {rec['dst_ip']}:{rec['dst_port']}"
                    ),
                    category="dos_pattern",
                    what_observed=(
                        f"Target {rec['dst_ip']}:{rec['dst_port']} received {pkt_count} packets "
                        f"from {unique_sources} distinct source IP(s) ({distribution}) within "
                        f"{total_span:.3f}s (max 1s window={max_1s_window} pkts, effective burst="
                        f"{effective_pps:.1f} pps; SYN-only={rec['syn_only_packets']} "
                        f"[{syn_ratio:.1%}])."
                    ),
                    why_suspicious=(
                        "Sustained high-PPS bursts—particularly SYN-only packets from many sources "
                        "without corresponding ACK completion—are indicative of volumetric or "
                        "SYN-flood denial-of-service patterns."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="ThreatDetector.detect_dos_patterns",
                            packet_frame=rec["frames"][0] if rec["frames"] else None,
                            timestamp=f"{epochs[0]:.6f}",
                            summary=(
                                f"Target {rec['dst_ip']}:{rec['dst_port']}: {pkt_count} pkts, "
                                f"effective_pps={effective_pps:.1f} (threshold={pps_threshold}), "
                                f"syn_ratio={syn_ratio:.1%}, unique_sources={unique_sources}."
                            ),
                            fields=candidate,
                        )
                    ],
                    rule_triggered=(
                        f"max_1s_window_packets >= {pps_threshold} OR effective_burst_pps >= "
                        f"{pps_threshold}"
                    ),
                    severity=severity,
                    confidence=Confidence.HIGH if is_syn_flood else Confidence.MEDIUM,
                    limitations=[
                        (
                            "Defensive-only passive analysis based solely on observed capture "
                            "traffic; legitimate flash crowds, load-testing tools, or "
                            "high-throughput benchmarks can also exceed PPS thresholds."
                        ),
                        (
                            "Source IP spoofing cannot be confirmed from packet headers alone "
                            "without upstream BCP38/flow telemetry."
                        ),
                    ],
                    recommendations=[
                        (
                            "Verify SYN cookies / rate-limiting and firewall state-table "
                            "utilization on the target host."
                        ),
                        (
                            "Confirm whether traffic reflects an authorized load test or "
                            "external flood."
                        ),
                    ],
                    mitre_technique="T1498",
                    source_ips=[ip for ip, _ in rec["sources"].most_common(15)],
                    destination_ips=[rec["dst_ip"]],
                    ports=[rec["dst_port"]] if rec["dst_port"] else [],
                    protocols=["tcp"] if is_syn_flood else ["ip"],
                    timestamp_range=(f"{epochs[0]:.6f}", f"{epochs[-1]:.6f}"),
                )
            )

        return ToolResponse(
            source_file=target,
            summary={
                "detector": "dos_patterns",
                "pps_threshold": pps_threshold,
                "packets_analyzed": len(rows),
                "dos_candidates_count": len(dos_candidates),
                "finding_count": len(findings),
            },
            findings=findings,
            evidence=[ev for f in findings for ev in f.evidence[:2]],
            severity=Severity.highest([f.severity for f in findings]),
            confidence=Confidence.MEDIUM,
            limitations=[
                (
                    "Defensive-only passive burst analysis; legitimate load tests or "
                    "high-throughput transfers can trigger PPS thresholds."
                ),
            ],
            recommendations=[
                (
                    "Correlate flagged targets with server health, SYN backlog, and upstream "
                    "edge mitigation logs."
                )
            ],
            truncated=truncated_read,
            data={"dos_candidates": dos_candidates[: self._settings.max_packet_results]},
        )
