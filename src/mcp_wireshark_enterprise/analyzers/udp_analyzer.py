"""UDP flow, port distribution, volume asymmetry, and unanswered probe analyzer."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from mcp_wireshark_enterprise.analyzers.protocol_analyzer import (
    extract_ips,
    parse_tshark_float,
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

_MAX_UDP_PACKETS = 100_000

_UDP_FIELDS: list[str] = [
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "udp.srcport",
    "udp.dstport",
    "udp.length",
    "udp.stream",
]


class UdpAnalyzer:
    """Analyze UDP flows, port usage, byte asymmetry, and unanswered datagram probes."""

    def __init__(
        self,
        runner: TSharkRunner | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._settings = settings or (runner.settings if runner else get_settings())
        self._runner = runner or TSharkRunner(settings=self._settings)

    def analyze_udp(self, pcap_path: str | Path) -> ToolResponse:
        """Analyze UDP flows, volume asymmetry, and unanswered probes."""
        target = str(pcap_path)
        rows, truncated_read = self._runner.read_packets_json(
            target,
            display_filter="udp",
            fields=_UDP_FIELDS,
            max_packets=_MAX_UDP_PACKETS,
        )

        flows: dict[str, dict[str, Any]] = {}
        dst_port_counts: Counter[int] = Counter()
        app_protocols: Counter[str] = Counter()

        for row in rows:
            frame_num = parse_tshark_int(row.get("frame.number"))
            epoch = parse_tshark_float(row.get("frame.time_epoch"))
            frame_len = parse_tshark_int(row.get("frame.len"))
            udp_len = parse_tshark_int(row.get("udp.length"))
            src_ip, dst_ip = extract_ips(row)
            src_port = parse_tshark_int(row.get("udp.srcport"))
            dst_port = parse_tshark_int(row.get("udp.dstport"))
            protocols = str(row.get("frame.protocols") or "")

            if dst_port > 0:
                dst_port_counts[dst_port] += 1
            if protocols:
                app_protocols[protocols.split(":")[-1]] += 1

            ep_src = f"{src_ip}:{src_port}"
            ep_dst = f"{dst_ip}:{dst_port}"
            pair = tuple(sorted((ep_src, ep_dst)))
            flow_key = f"{pair[0]}<->{pair[1]}"

            flow = flows.get(flow_key)
            if flow is None:
                flow = {
                    "flow_key": flow_key,
                    "initiator_ip": src_ip,
                    "initiator_port": src_port,
                    "responder_ip": dst_ip,
                    "responder_port": dst_port,
                    "packets_a_to_b": 0,
                    "bytes_a_to_b": 0,
                    "packets_b_to_a": 0,
                    "bytes_b_to_a": 0,
                    "udp_payload_bytes": 0,
                    "start_epoch": epoch,
                    "end_epoch": epoch,
                    "first_frame": frame_num,
                }
                flows[flow_key] = flow

            flow["end_epoch"] = max(flow["end_epoch"], epoch)
            flow["udp_payload_bytes"] += max(0, udp_len - 8) if udp_len >= 8 else 0
            if src_ip == flow["initiator_ip"] and src_port == flow["initiator_port"]:
                flow["packets_a_to_b"] += 1
                flow["bytes_a_to_b"] += frame_len
            else:
                flow["packets_b_to_a"] += 1
                flow["bytes_b_to_a"] += frame_len

        flow_records: list[dict[str, Any]] = []
        unanswered_flows: list[dict[str, Any]] = []
        asymmetric_flows: list[dict[str, Any]] = []

        for flow in flows.values():
            total_packets = flow["packets_a_to_b"] + flow["packets_b_to_a"]
            total_bytes = flow["bytes_a_to_b"] + flow["bytes_b_to_a"]
            duration = max(0.0, flow["end_epoch"] - flow["start_epoch"])
            unanswered = flow["packets_b_to_a"] == 0
            min_bytes = min(flow["bytes_a_to_b"], flow["bytes_b_to_a"])
            max_bytes = max(flow["bytes_a_to_b"], flow["bytes_b_to_a"])
            asymmetry_ratio = round(max_bytes / max(1, min_bytes), 2)

            record = {
                "flow_key": flow["flow_key"],
                "initiator": f"{flow['initiator_ip']}:{flow['initiator_port']}",
                "responder": f"{flow['responder_ip']}:{flow['responder_port']}",
                "initiator_ip": flow["initiator_ip"],
                "initiator_port": flow["initiator_port"],
                "responder_ip": flow["responder_ip"],
                "responder_port": flow["responder_port"],
                "packets_a_to_b": flow["packets_a_to_b"],
                "bytes_a_to_b": flow["bytes_a_to_b"],
                "packets_b_to_a": flow["packets_b_to_a"],
                "bytes_b_to_a": flow["bytes_b_to_a"],
                "total_packets": total_packets,
                "total_bytes": total_bytes,
                "asymmetry_ratio": asymmetry_ratio,
                "unanswered": unanswered,
                "duration_seconds": round(duration, 6),
                "first_frame": flow["first_frame"],
            }
            flow_records.append(record)
            if unanswered:
                unanswered_flows.append(record)
            if total_bytes >= 10_000 and asymmetry_ratio >= 10.0:
                asymmetric_flows.append(record)

        flow_records.sort(
            key=lambda item: (item["total_bytes"], item["total_packets"]), reverse=True
        )

        findings: list[ThreatFinding] = []
        if len(unanswered_flows) >= 5:
            findings.append(
                ThreatFinding(
                    title="Multiple Unanswered UDP Flows Observed",
                    category="udp_unanswered_probes",
                    what_observed=(
                        f"Observed {len(unanswered_flows)} UDP flows (out of {len(flow_records)}) "
                        "with packets sent in only one direction and no UDP response."
                    ),
                    why_suspicious=(
                        "Clusters of one-way UDP flows can indicate UDP port scanning, service "
                        "discovery probes, or fire-and-forget telemetry/syslog traffic."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="UdpAnalyzer flow directionality",
                            packet_frame=item["first_frame"] or None,
                            summary=(
                                f"Unanswered UDP flow {item['initiator']} -> {item['responder']}: "
                                f"{item['packets_a_to_b']} packet(s), {item['bytes_a_to_b']} bytes."
                            ),
                            fields=item,
                        )
                        for item in unanswered_flows[:10]
                    ],
                    rule_triggered="unanswered_udp_flows >= 5",
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; stateless "
                            "telemetry, syslog, NTP/SNMP traps, or multicast traffic "
                            "legitimately lack UDP responses."
                        ),
                    ],
                    recommendations=[
                        (
                            "Verify whether the destination ports correspond to expected one-way "
                            "services or UDP scanning."
                        )
                    ],
                    source_ips=sorted(
                        {f["initiator_ip"] for f in unanswered_flows if f["initiator_ip"]}
                    )[:10],
                    destination_ips=sorted(
                        {f["responder_ip"] for f in unanswered_flows if f["responder_ip"]}
                    )[:10],
                    ports=sorted(
                        {f["responder_port"] for f in unanswered_flows if f["responder_port"]}
                    )[:20],
                    protocols=["udp"],
                )
            )

        if asymmetric_flows:
            findings.append(
                ThreatFinding(
                    title="High-Volume Asymmetric UDP Traffic Observed",
                    category="udp_volume_asymmetry",
                    what_observed=(
                        f"Observed {len(asymmetric_flows)} UDP flow(s) exceeding 10,000 bytes with "
                        "send/receive byte asymmetry >= 10:1."
                    ),
                    why_suspicious=(
                        "Strongly asymmetric UDP byte transfers can reflect UDP amplification, "
                        "bulk data transfer/exfiltration, or streaming media."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="UdpAnalyzer byte asymmetry check",
                            packet_frame=item["first_frame"] or None,
                            summary=(
                                f"Asymmetric UDP flow {item['flow_key']}: "
                                f"total={item['total_bytes']}B, "
                                f"ratio={item['asymmetry_ratio']}:1."
                            ),
                            fields=item,
                        )
                        for item in asymmetric_flows[:10]
                    ],
                    rule_triggered="udp_flow_total_bytes >= 10000 AND asymmetry_ratio >= 10.0",
                    severity=Severity.LOW,
                    confidence=Confidence.LOW,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; QUIC/HTTP3 "
                            "media streams, backups, and telemetry naturally exhibit high "
                            "asymmetry."
                        ),
                    ],
                    recommendations=[
                        (
                            "Check destination IP scope and application protocol on "
                            "high-asymmetry UDP flows."
                        )
                    ],
                    protocols=["udp"],
                )
            )

        limit = self._settings.max_packet_results
        list_truncated = truncated_read or len(flow_records) > limit

        evidence = [
            EvidenceItem(
                source="UdpAnalyzer summary",
                summary=(
                    f"Analyzed {len(rows)} UDP packets across {len(flow_records)} flows "
                    f"({len(unanswered_flows)} unanswered)."
                ),
                fields={
                    "total_udp_packets": len(rows),
                    "flow_count": len(flow_records),
                    "unanswered_flow_count": len(unanswered_flows),
                    "top_ports": dict(dst_port_counts.most_common(10)),
                },
            )
        ]

        return ToolResponse(
            source_file=target,
            summary={
                "total_udp_packets": len(rows),
                "flow_count": len(flow_records),
                "unanswered_flow_count": len(unanswered_flows),
                "asymmetric_flow_count": len(asymmetric_flows),
                "top_ports": [
                    {"port": port, "packets": cnt} for port, cnt in dst_port_counts.most_common(15)
                ],
                "application_protocols": dict(app_protocols),
                "finding_count": len(findings),
            },
            findings=findings,
            evidence=evidence,
            severity=Severity.highest([f.severity for f in findings]),
            confidence=Confidence.HIGH,
            limitations=[
                (
                    "UDP is connectionless; 'unanswered' flows may be normal for one-way "
                    "protocols or truncated captures."
                ),
            ],
            recommendations=[
                "Inspect unknown UDP destination ports and unanswered flows if unexpected."
            ],
            truncated=list_truncated,
            data={
                "flows": flow_records[:limit],
                "unanswered_flows": unanswered_flows[:limit],
                "asymmetric_flows": asymmetric_flows[:limit],
            },
        )
