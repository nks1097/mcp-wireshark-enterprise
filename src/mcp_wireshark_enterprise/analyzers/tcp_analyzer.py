"""TCP connection, handshake, reset, retransmission, and window anomaly analyzer."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from mcp_wireshark_enterprise.analyzers.protocol_analyzer import (
    extract_ips,
    is_truthy_flag,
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

_MAX_TCP_PACKETS = 100_000

_TCP_FIELDS: list[str] = [
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.flags.reset",
    "tcp.flags.fin",
    "tcp.stream",
    "tcp.len",
    "tcp.analysis.retransmission",
    "tcp.analysis.fast_retransmission",
    "tcp.analysis.duplicate_ack",
    "tcp.analysis.zero_window",
    "tcp.analysis.out_of_order",
    "tcp.analysis.lost_segment",
]


class TcpAnalyzer:
    """Analyze TCP handshakes, resets, retransmissions, duplicate ACKs, and window stalls."""

    def __init__(
        self,
        runner: TSharkRunner | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._settings = settings or (runner.settings if runner else get_settings())
        self._runner = runner or TSharkRunner(settings=self._settings)

    def analyze_tcp(self, pcap_path: str | Path) -> ToolResponse:
        """Analyze TCP transport metrics, per-stream state, and anomalies."""
        target = str(pcap_path)
        rows, truncated_read = self._runner.read_packets_json(
            target,
            display_filter="tcp",
            fields=_TCP_FIELDS,
            max_packets=_MAX_TCP_PACKETS,
        )

        syn_only_count = 0
        syn_ack_count = 0
        rst_count = 0
        fin_count = 0
        retransmission_frames: list[int] = []
        dup_ack_frames: list[int] = []
        zero_window_frames: list[int] = []
        out_of_order_frames: list[int] = []
        lost_segment_frames: list[int] = []
        unexpected_rst_events: list[dict[str, Any]] = []

        streams: dict[str, dict[str, Any]] = {}
        syn_without_handshake_by_src: defaultdict[str, set[int]] = defaultdict(set)

        for row in rows:
            frame_num = parse_tshark_int(row.get("frame.number"))
            epoch = parse_tshark_float(row.get("frame.time_epoch"))
            frame_len = parse_tshark_int(row.get("frame.len"))
            payload_len = parse_tshark_int(row.get("tcp.len"))
            src_ip, dst_ip = extract_ips(row)
            src_port = parse_tshark_int(row.get("tcp.srcport"))
            dst_port = parse_tshark_int(row.get("tcp.dstport"))

            is_syn = is_truthy_flag(row.get("tcp.flags.syn"))
            is_ack = is_truthy_flag(row.get("tcp.flags.ack"))
            is_rst = is_truthy_flag(row.get("tcp.flags.reset"))
            is_fin = is_truthy_flag(row.get("tcp.flags.fin"))

            if is_syn and not is_ack:
                syn_only_count += 1
            elif is_syn and is_ack:
                syn_ack_count += 1
            if is_rst:
                rst_count += 1
            if is_fin:
                fin_count += 1

            is_retrans = is_truthy_flag(row.get("tcp.analysis.retransmission")) or is_truthy_flag(
                row.get("tcp.analysis.fast_retransmission")
            )
            is_dup_ack = is_truthy_flag(row.get("tcp.analysis.duplicate_ack"))
            is_zero_win = is_truthy_flag(row.get("tcp.analysis.zero_window"))
            is_ooo = is_truthy_flag(row.get("tcp.analysis.out_of_order"))
            is_lost = is_truthy_flag(row.get("tcp.analysis.lost_segment"))

            if is_retrans and frame_num > 0:
                retransmission_frames.append(frame_num)
            if is_dup_ack and frame_num > 0:
                dup_ack_frames.append(frame_num)
            if is_zero_win and frame_num > 0:
                zero_window_frames.append(frame_num)
            if is_ooo and frame_num > 0:
                out_of_order_frames.append(frame_num)
            if is_lost and frame_num > 0:
                lost_segment_frames.append(frame_num)

            stream_raw = str(row.get("tcp.stream") or "").strip()
            if stream_raw:
                stream_key = f"stream:{stream_raw}"
            else:
                ep1 = f"{src_ip}:{src_port}"
                ep2 = f"{dst_ip}:{dst_port}"
                pair = tuple(sorted((ep1, ep2)))
                stream_key = f"{pair[0]}<->{pair[1]}"

            stream = streams.get(stream_key)
            if stream is None:
                stream = {
                    "stream_id": stream_raw or stream_key,
                    "initiator_ip": src_ip,
                    "initiator_port": src_port,
                    "responder_ip": dst_ip,
                    "responder_port": dst_port,
                    "packets": 0,
                    "bytes": 0,
                    "payload_bytes": 0,
                    "syn_packets": 0,
                    "syn_ack_packets": 0,
                    "ack_after_syn_ack": False,
                    "rst_packets": 0,
                    "fin_packets": 0,
                    "retransmissions": 0,
                    "duplicate_acks": 0,
                    "zero_windows": 0,
                    "start_epoch": epoch,
                    "end_epoch": epoch,
                    "first_frame": frame_num,
                }
                streams[stream_key] = stream

            stream["packets"] += 1
            stream["bytes"] += frame_len
            stream["payload_bytes"] += payload_len
            stream["end_epoch"] = max(stream["end_epoch"], epoch)
            if is_syn and not is_ack:
                stream["syn_packets"] += 1
            elif is_syn and is_ack:
                stream["syn_ack_packets"] += 1
            elif (
                is_ack
                and not is_rst
                and stream["syn_ack_packets"] > 0
                and src_ip == stream["initiator_ip"]
            ):
                stream["ack_after_syn_ack"] = True
            if is_rst:
                stream["rst_packets"] += 1
                # Track RSTs occurring when no established handshake/payload was observed
                if stream["syn_ack_packets"] == 0 and stream["payload_bytes"] == 0:
                    unexpected_rst_events.append(
                        {
                            "frame_number": frame_num,
                            "src_ip": src_ip,
                            "src_port": src_port,
                            "dst_ip": dst_ip,
                            "dst_port": dst_port,
                            "stream_id": stream["stream_id"],
                        }
                    )
            if is_fin:
                stream["fin_packets"] += 1
            if is_retrans:
                stream["retransmissions"] += 1
            if is_dup_ack:
                stream["duplicate_acks"] += 1
            if is_zero_win:
                stream["zero_windows"] += 1

        connections: list[dict[str, Any]] = []
        incomplete_handshakes: list[dict[str, Any]] = []

        for stream in streams.values():
            duration = max(0.0, stream["end_epoch"] - stream["start_epoch"])
            if (
                stream["syn_packets"] > 0
                and stream["syn_ack_packets"] > 0
                and (stream["ack_after_syn_ack"] or stream["payload_bytes"] > 0)
            ):
                state = "established"
            elif stream["syn_packets"] > 0 and stream["syn_ack_packets"] == 0:
                state = "incomplete_no_syn_ack"
            elif stream["syn_packets"] > 0 and stream["syn_ack_packets"] > 0:
                state = "incomplete_no_final_ack"
            elif stream["rst_packets"] > 0 and stream["syn_packets"] == 0:
                state = "unsolicited_or_midstream_rst"
            else:
                state = "midstream_or_partial"

            conn_record = {
                "stream_id": stream["stream_id"],
                "initiator": f"{stream['initiator_ip']}:{stream['initiator_port']}",
                "responder": f"{stream['responder_ip']}:{stream['responder_port']}",
                "initiator_ip": stream["initiator_ip"],
                "initiator_port": stream["initiator_port"],
                "responder_ip": stream["responder_ip"],
                "responder_port": stream["responder_port"],
                "packets": stream["packets"],
                "bytes": stream["bytes"],
                "payload_bytes": stream["payload_bytes"],
                "duration_seconds": round(duration, 6),
                "state": state,
                "syn_packets": stream["syn_packets"],
                "syn_ack_packets": stream["syn_ack_packets"],
                "rst_packets": stream["rst_packets"],
                "fin_packets": stream["fin_packets"],
                "retransmissions": stream["retransmissions"],
                "duplicate_acks": stream["duplicate_acks"],
                "zero_windows": stream["zero_windows"],
                "first_frame": stream["first_frame"],
            }
            connections.append(conn_record)
            if state.startswith("incomplete"):
                incomplete_handshakes.append(conn_record)
                syn_without_handshake_by_src[stream["initiator_ip"]].add(stream["responder_port"])

        connections.sort(key=lambda item: (item["bytes"], item["packets"]), reverse=True)

        findings: list[ThreatFinding] = []
        total_tcp = len(rows)

        # Finding 1: Retransmissions / Packet Loss
        if len(retransmission_frames) >= 3:
            retrans_rate = len(retransmission_frames) / max(1, total_tcp)
            affected_streams = [c for c in connections if c["retransmissions"] > 0]
            findings.append(
                ThreatFinding(
                    title="Elevated TCP Retransmissions Detected",
                    category="tcp_retransmissions",
                    what_observed=(
                        f"Observed {len(retransmission_frames)} TCP retransmission(s) across "
                        f"{len(affected_streams)} stream(s) ({retrans_rate:.1%} of "
                        f"{total_tcp} TCP packets)."
                    ),
                    why_suspicious=(
                        "Repeated TCP retransmissions indicate packet loss, path congestion, "
                        "dropped segments, or unstable network/endpoint links."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="TcpAnalyzer retransmission check",
                            packet_frame=retransmission_frames[0],
                            summary=(
                                f"Retransmissions observed in frames {retransmission_frames[:15]}."
                            ),
                            fields={
                                "retransmission_count": len(retransmission_frames),
                                "retransmission_frames": retransmission_frames[:25],
                                "retransmission_rate": round(retrans_rate, 4),
                            },
                        )
                    ],
                    rule_triggered="retransmission_count >= 3",
                    severity=Severity.MEDIUM if len(retransmission_frames) >= 10 else Severity.LOW,
                    confidence=Confidence.HIGH,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; "
                            "capture-point packet drops cannot always be separated from upstream "
                            "network loss."
                        ),
                    ],
                    recommendations=[
                        (
                            "Inspect RTT, duplicate ACKs, and intermediate firewall/switch drop "
                            "counters for affected flows."
                        ),
                    ],
                    source_ips=sorted(
                        {c["initiator_ip"] for c in affected_streams if c["initiator_ip"]}
                    )[:10],
                    destination_ips=sorted(
                        {c["responder_ip"] for c in affected_streams if c["responder_ip"]}
                    )[:10],
                    ports=sorted(
                        {c["responder_port"] for c in affected_streams if c["responder_port"]}
                    )[:10],
                    protocols=["tcp"],
                )
            )

        # Finding 2: Duplicate ACKs / Zero Window
        if len(dup_ack_frames) >= 3 or len(zero_window_frames) >= 1:
            findings.append(
                ThreatFinding(
                    title="TCP Flow-Control Stalls or Duplicate ACKs Observed",
                    category="tcp_flow_control_anomaly",
                    what_observed=(
                        f"Observed {len(dup_ack_frames)} duplicate ACK(s) and "
                        f"{len(zero_window_frames)} zero-window advertisement(s)."
                    ),
                    why_suspicious=(
                        "Duplicate ACKs suggest out-of-order delivery or missing segments; "
                        "zero-window signals indicate a receiver buffer is exhausted."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="TcpAnalyzer flow-control check",
                            packet_frame=(zero_window_frames or dup_ack_frames)[0],
                            summary=(
                                f"dup_acks={len(dup_ack_frames)}, "
                                f"zero_windows={len(zero_window_frames)}."
                            ),
                            fields={
                                "duplicate_ack_frames": dup_ack_frames[:20],
                                "zero_window_frames": zero_window_frames[:20],
                            },
                        )
                    ],
                    rule_triggered="duplicate_ack_count >= 3 OR zero_window_count >= 1",
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; receiver CPU "
                            "load or application stalls are inferred from TCP window behavior."
                        ),
                    ],
                    recommendations=[
                        (
                            "Check receiver application throughput and socket buffer sizing on "
                            "affected endpoints."
                        )
                    ],
                    protocols=["tcp"],
                )
            )

        # Finding 3: Incomplete Handshakes / Unexpected RST Flood
        if len(incomplete_handshakes) >= 5 or len(unexpected_rst_events) >= 5:
            affected_src = sorted(
                {c["initiator_ip"] for c in incomplete_handshakes if c["initiator_ip"]}
                | {ev["src_ip"] for ev in unexpected_rst_events if ev["src_ip"]}
            )[:10]
            affected_dst = sorted(
                {c["responder_ip"] for c in incomplete_handshakes if c["responder_ip"]}
                | {ev["dst_ip"] for ev in unexpected_rst_events if ev["dst_ip"]}
            )[:10]
            affected_ports = sorted(
                {c["responder_port"] for c in incomplete_handshakes if c["responder_port"]}
                | {ev["dst_port"] for ev in unexpected_rst_events if ev["dst_port"]}
            )[:20]
            sample_frame = (
                incomplete_handshakes[0]["first_frame"]
                if incomplete_handshakes
                else unexpected_rst_events[0]["frame_number"]
            )
            findings.append(
                ThreatFinding(
                    title="High Volume of Incomplete TCP Handshakes or Unexpected Resets",
                    category="tcp_handshake_reset_anomaly",
                    what_observed=(
                        f"Observed {len(incomplete_handshakes)} incomplete TCP handshake(s) and "
                        f"{len(unexpected_rst_events)} RST packet(s) without prior "
                        "established handshake/payload "
                        f"(total RST={rst_count})."
                    ),
                    why_suspicious=(
                        "Numerous failed handshakes or unsolicited RSTs frequently accompany TCP "
                        "port scanning, closed-service probing, or active session termination."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="TcpAnalyzer handshake/RST correlation",
                            packet_frame=sample_frame or None,
                            summary=(
                                f"incomplete_handshakes={len(incomplete_handshakes)}, "
                                f"unexpected_rsts={len(unexpected_rst_events)}, "
                                f"total_rst={rst_count}."
                            ),
                            fields={
                                "incomplete_handshake_count": len(incomplete_handshakes),
                                "unexpected_rst_count": len(unexpected_rst_events),
                                "total_rst_count": rst_count,
                                "sample_incomplete_streams": incomplete_handshakes[:10],
                                "sample_unexpected_rsts": unexpected_rst_events[:10],
                            },
                        )
                    ],
                    rule_triggered="incomplete_handshakes >= 5 OR unexpected_rst_events >= 5",
                    severity=Severity.MEDIUM if len(incomplete_handshakes) >= 15 else Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; closed "
                            "ports, firewall rejections, or asymmetric routing where SYN-ACKs "
                            "traverse another path can cause incomplete handshake states."
                        ),
                    ],
                    recommendations=[
                        (
                            "Run ThreatDetector.detect_port_scanning and detect_dos_patterns to "
                            "evaluate scan or flood intent."
                        ),
                    ],
                    source_ips=affected_src,
                    destination_ips=affected_dst,
                    ports=affected_ports,
                    protocols=["tcp"],
                )
            )

        limit = self._settings.max_packet_results
        list_truncated = truncated_read or len(connections) > limit

        evidence = [
            EvidenceItem(
                source="TcpAnalyzer summary",
                summary=(
                    f"Analyzed {total_tcp} TCP packets across {len(connections)} streams: "
                    f"SYN={syn_only_count}, SYN-ACK={syn_ack_count}, RST={rst_count}, "
                    f"FIN={fin_count}, retransmissions={len(retransmission_frames)}."
                ),
                fields={
                    "total_tcp_packets": total_tcp,
                    "stream_count": len(connections),
                    "syn_count": syn_only_count,
                    "syn_ack_count": syn_ack_count,
                    "rst_count": rst_count,
                    "fin_count": fin_count,
                    "retransmission_count": len(retransmission_frames),
                    "duplicate_ack_count": len(dup_ack_frames),
                    "zero_window_count": len(zero_window_frames),
                    "incomplete_handshake_count": len(incomplete_handshakes),
                },
            )
        ]

        return ToolResponse(
            source_file=target,
            summary={
                "total_tcp_packets": total_tcp,
                "stream_count": len(connections),
                "syn_count": syn_only_count,
                "syn_ack_count": syn_ack_count,
                "rst_count": rst_count,
                "fin_count": fin_count,
                "retransmission_count": len(retransmission_frames),
                "duplicate_ack_count": len(dup_ack_frames),
                "zero_window_count": len(zero_window_frames),
                "out_of_order_count": len(out_of_order_frames),
                "lost_segment_count": len(lost_segment_frames),
                "incomplete_handshake_count": len(incomplete_handshakes),
                "unexpected_rst_count": len(unexpected_rst_events),
                "finding_count": len(findings),
            },
            findings=findings,
            evidence=evidence,
            severity=Severity.highest([f.severity for f in findings]),
            confidence=Confidence.HIGH,
            limitations=[
                "TCP state inference depends on capturing both directions of each flow.",
                "TShark analysis flags are heuristic indicators of packet loss or reordering.",
            ],
            recommendations=[
                (
                    "Investigate incomplete handshakes and unexpected resets in context with "
                    "firewall policies."
                )
            ],
            truncated=list_truncated,
            data={
                "connections": connections[:limit],
                "incomplete_handshakes": incomplete_handshakes[:limit],
                "unexpected_rst_events": unexpected_rst_events[:limit],
                "retransmission_frames": retransmission_frames[:limit],
                "duplicate_ack_frames": dup_ack_frames[:limit],
                "zero_window_frames": zero_window_frames[:limit],
            },
        )
