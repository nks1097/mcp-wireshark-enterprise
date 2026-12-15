"""Cross-analyzer threat correlation, alert consolidation, and confidence calibration."""

from __future__ import annotations

import contextlib
from collections import defaultdict
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from mcp_wireshark_enterprise.analyzers import (
    AnomalyAnalyzer,
    CaptureAnalyzer,
    DnsAnalyzer,
    HttpAnalyzer,
    TcpAnalyzer,
    ThreatDetector,
    TlsAnalyzer,
)
from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.models.analysis import ToolResponse
from mcp_wireshark_enterprise.models.findings import (
    Confidence,
    EvidenceItem,
    Severity,
    ThreatFinding,
)
from mcp_wireshark_enterprise.services.evidence_service import (
    EvidenceService,
    highest_confidence,
)
from mcp_wireshark_enterprise.utils.exceptions import (
    McpWiresharkError,
    TSharkNotFoundError,
    TSharkTimeoutError,
    ValidationError,
)
from mcp_wireshark_enterprise.utils.tshark_runner import TSharkRunner

_TIME_PROXIMITY_SECONDS = 60.0

_CONFIDENCE_STEP_UP: dict[Confidence, Confidence] = {
    Confidence.LOW: Confidence.MEDIUM,
    Confidence.MEDIUM: Confidence.HIGH,
    Confidence.HIGH: Confidence.HIGH,
}

_SEVERITY_STEP_UP: dict[Severity, Severity] = {
    Severity.INFORMATIONAL: Severity.LOW,
    Severity.LOW: Severity.MEDIUM,
    Severity.MEDIUM: Severity.HIGH,
    Severity.HIGH: Severity.HIGH,
    Severity.CRITICAL: Severity.CRITICAL,
}


def _parse_timestamp_epoch(raw: str | None) -> float | None:
    """Parse an epoch string or ISO-8601 timestamp into float seconds."""
    if not raw:
        return None
    text = raw.strip()
    if not text:
        return None
    with contextlib.suppress(ValueError):
        return float(text)
    with contextlib.suppress(ValueError):
        return datetime.fromisoformat(text).timestamp()
    return None


def _finding_time_bounds(finding: ThreatFinding) -> tuple[float, float] | None:
    """Extract earliest and latest numeric timestamps from a finding or its evidence."""
    epochs: list[float] = []
    if finding.timestamp_range is not None:
        for val in finding.timestamp_range:
            parsed = _parse_timestamp_epoch(val)
            if parsed is not None:
                epochs.append(parsed)
    for item in finding.evidence:
        parsed = _parse_timestamp_epoch(item.timestamp)
        if parsed is not None:
            epochs.append(parsed)
    if not epochs:
        return None
    return (min(epochs), max(epochs))


def _windows_overlap(
    left: tuple[float, float] | None,
    right: tuple[float, float] | None,
    *,
    tolerance_seconds: float = _TIME_PROXIMITY_SECONDS,
) -> bool:
    """Return True if two time windows overlap within `tolerance_seconds`."""
    if left is None or right is None:
        return True
    return left[0] <= (right[1] + tolerance_seconds) and right[0] <= (left[1] + tolerance_seconds)


def _describe_chain_pattern(categories: set[str], shared_ips: list[str]) -> tuple[str, str]:
    """Classify a multi-signal cluster into a descriptive investigative chain title & rationale."""
    has_scan = any("scan" in cat for cat in categories)
    has_lateral = any("lateral" in cat for cat in categories)
    has_c2 = any("beacon" in cat or "c2" in cat for cat in categories)
    has_dns = any("dns" in cat for cat in categories)
    has_exfil = any("exfil" in cat for cat in categories)
    has_dos = any("dos" in cat or "flood" in cat for cat in categories)
    has_creds = any("credential" in cat or "cleartext" in cat for cat in categories)

    actor_label = shared_ips[0] if shared_ips else "shared network entities"

    if has_scan and has_lateral:
        return (
            f"Correlated Reconnaissance and Lateral Movement Signals ({actor_label})",
            (
                "Port scanning activity and multi-host administrative/lateral connection fan-out "
                "involve overlapping hosts within the capture window, consistent with sequential "
                "discovery and internal traversal."
            ),
        )
    if (has_c2 or has_dns) and has_exfil:
        return (
            f"Correlated Covert Channel / Beaconing and Exfiltration Signals ({actor_label})",
            (
                "Suspicious DNS or periodic beaconing patterns share hosts with high-volume "
                "outbound transfers, warranting combined investigation of potential command-and-"
                "control and data staging/egress."
            ),
        )
    if has_scan and has_dos:
        return (
            f"Correlated Aggressive Probing and High-Rate Burst Activity ({actor_label})",
            (
                "Port scanning and high-rate packet/SYN bursts involve overlapping endpoints or "
                "services, indicating potentially disruptive automated scanning or flooding."
            ),
        )
    if has_creds and len(categories) >= 2:
        return (
            f"Correlated Cleartext Credential Exposure and Secondary Anomaly ({actor_label})",
            (
                "Cleartext credential/session headers co-occur with additional transport or "
                "behavioral anomalies on overlapping hosts."
            ),
        )
    return (
        f"Correlated Multi-Signal Threat Indicators ({actor_label})",
        (
            "Multiple independent analyzers flagged distinct suspicious or anomalous behaviors "
            "sharing network entities and capture timeframe."
        ),
    )


class CorrelationService:
    """Runs multi-analyzer detection and correlates findings across entities and time."""

    def __init__(
        self,
        runner: TSharkRunner | None = None,
        settings: Settings | None = None,
        evidence_service: EvidenceService | None = None,
    ) -> None:
        self._settings = settings or (runner.settings if runner else get_settings())
        self._runner = runner or TSharkRunner(settings=self._settings)
        self._evidence = evidence_service or EvidenceService()

        self._capture_analyzer = CaptureAnalyzer(runner=self._runner, settings=self._settings)
        self._dns_analyzer = DnsAnalyzer(runner=self._runner, settings=self._settings)
        self._tcp_analyzer = TcpAnalyzer(runner=self._runner, settings=self._settings)
        self._tls_analyzer = TlsAnalyzer(runner=self._runner, settings=self._settings)
        self._http_analyzer = HttpAnalyzer(runner=self._runner, settings=self._settings)
        self._anomaly_analyzer = AnomalyAnalyzer(runner=self._runner, settings=self._settings)
        self._threat_detector = ThreatDetector(runner=self._runner, settings=self._settings)

    def correlate_network_threats(
        self,
        pcap_path: Path | str,
        *,
        correlation_id: str | None = None,
    ) -> ToolResponse:
        """Execute protocol, anomaly, and threat analyzers and correlate overlapping findings."""
        target = str(pcap_path)
        effective_corr_id = correlation_id or str(uuid4())

        # Capture overview runs first; invalid/corrupt captures fail cleanly here.
        capture_resp = self._capture_analyzer.analyze_capture(target)

        optional_steps: list[tuple[str, Callable[[str | Path], ToolResponse]]] = [
            ("dns", self._dns_analyzer.analyze_dns),
            ("tcp", self._tcp_analyzer.analyze_tcp),
            ("tls", self._tls_analyzer.analyze_tls),
            ("http", self._http_analyzer.analyze_http),
            ("anomalies", self._anomaly_analyzer.detect_network_anomalies),
            ("port_scanning", self._threat_detector.detect_port_scanning),
            ("c2_beaconing", self._threat_detector.detect_c2_beaconing),
            ("dns_tunneling", self._threat_detector.detect_dns_tunneling),
            ("data_exfiltration", self._threat_detector.detect_data_exfiltration),
            ("lateral_movement", self._threat_detector.detect_lateral_movement),
            ("dos_patterns", self._threat_detector.detect_dos_patterns),
        ]

        responses: dict[str, ToolResponse] = {"capture": capture_resp}
        analyzer_errors: dict[str, str] = {}
        extra_limitations: list[str] = []

        for step_name, fn in optional_steps:
            try:
                responses[step_name] = fn(target)
            except (TSharkNotFoundError, TSharkTimeoutError, ValidationError):
                raise
            except McpWiresharkError as exc:
                analyzer_errors[step_name] = exc.message
                extra_limitations.append(f"Analyzer '{step_name}' did not complete: {exc.message}")

        raw_findings: list[tuple[str, ThreatFinding]] = []
        all_evidence: list[EvidenceItem] = []
        all_limitations: list[str] = list(extra_limitations)
        all_recommendations: list[str] = []
        any_truncated = False

        for step_name, resp in responses.items():
            any_truncated = any_truncated or resp.truncated
            all_evidence.extend(resp.evidence)
            all_limitations.extend(resp.limitations)
            all_recommendations.extend(resp.recommendations)
            for finding in resp.findings:
                raw_findings.append((step_name, self._evidence.sanitize_finding(finding)))

        consolidated = self._evidence.deduplicate_findings([f for _, f in raw_findings])
        clusters, calibrated_findings, chain_findings = self._correlate_findings(consolidated)

        final_findings = self._evidence.deduplicate_findings(
            [*chain_findings, *calibrated_findings]
        )
        final_evidence = self._evidence.deduplicate_evidence(
            [
                *all_evidence,
                *(ev for finding in final_findings for ev in finding.evidence),
            ],
            max_items=150,
        )

        overall_severity = self._evidence.compute_overall_severity(final_findings)
        overall_confidence = (
            self._evidence.compute_overall_confidence(final_findings)
            if final_findings
            else Confidence.HIGH
        )

        all_limitations.extend(
            [
                (
                    "Correlation relies exclusively on observed packet/flow telemetry within the "
                    "capture; co-occurring heuristics raise analytical confidence but do not "
                    "constitute proof of compromise without host/endpoint verification."
                ),
                (
                    "No external threat intelligence feeds, IP reputation lookups, or TLS "
                    "payload decryption were performed."
                ),
            ]
        )

        if not final_findings:
            all_recommendations.append(
                "No threat or anomaly heuristics fired; retain baseline capture telemetry for "
                "historical comparison if needed."
            )
        else:
            all_recommendations.insert(
                0,
                "Prioritize correlated multi-signal clusters and high-severity findings for host "
                "triage and timeline validation.",
            )

        shared_entities = self._summarize_shared_entities(final_findings)
        analyzer_summaries = {name: resp.summary for name, resp in responses.items()}
        capture_data = capture_resp.data

        summary: dict[str, Any] = {
            "file_name": capture_resp.summary.get("file_name"),
            "sha256": capture_resp.summary.get("sha256"),
            "packet_count": capture_resp.summary.get("packet_count"),
            "data_size_bytes": capture_resp.summary.get("data_size_bytes"),
            "capture_duration_seconds": capture_resp.summary.get("capture_duration_seconds"),
            "leaf_protocols": capture_resp.summary.get("leaf_protocols", []),
            "analyzers_executed": list(responses.keys()),
            "analyzers_failed": analyzer_errors,
            "raw_finding_count": len(raw_findings),
            "consolidated_finding_count": len(calibrated_findings),
            "correlated_cluster_count": len(clusters),
            "total_finding_count": len(final_findings),
            "severity_breakdown": self._count_by_severity(final_findings),
        }

        response = ToolResponse(
            correlation_id=effective_corr_id,
            source_file=target,
            summary=summary,
            findings=final_findings,
            evidence=final_evidence,
            severity=overall_severity,
            confidence=overall_confidence,
            limitations=all_limitations,
            recommendations=all_recommendations,
            truncated=any_truncated,
            data={
                "file_info": capture_data.get("file_info", {}),
                "protocol_hierarchy": capture_data.get("protocol_hierarchy", []),
                "top_ip_talkers": capture_data.get("top_ip_talkers", []),
                "top_ports": capture_data.get("top_ports", []),
                "clusters": clusters,
                "shared_entities": shared_entities,
                "analyzer_summaries": analyzer_summaries,
            },
        )
        return self._evidence.normalize_response(response, max_evidence=150)

    def _correlate_findings(
        self,
        findings: list[ThreatFinding],
    ) -> tuple[list[dict[str, Any]], list[ThreatFinding], list[ThreatFinding]]:
        """Cluster findings by shared IPs, ports, protocols, and overlapping time windows."""
        if not findings:
            return [], [], []

        n = len(findings)
        parent = list(range(n))

        def find(idx: int) -> int:
            while parent[idx] != idx:
                parent[idx] = parent[parent[idx]]
                idx = parent[idx]
            return idx

        def union(a: int, b: int) -> None:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra

        ips_list: list[set[str]] = []
        ports_list: list[set[int]] = []
        protos_list: list[set[str]] = []
        windows: list[tuple[float, float] | None] = []

        for finding in findings:
            ips_list.append(set(finding.source_ips) | set(finding.destination_ips))
            ports_list.append(set(finding.ports))
            protos_list.append({p.lower() for p in finding.protocols})
            windows.append(_finding_time_bounds(finding))

        pair_reasons: dict[tuple[int, int], list[str]] = {}
        for i in range(n):
            for j in range(i + 1, n):
                shared_ips = sorted(ips_list[i] & ips_list[j])
                shared_ports = sorted(ports_list[i] & ports_list[j])
                shared_protos = sorted(protos_list[i] & protos_list[j])
                time_match = _windows_overlap(windows[i], windows[j])

                reasons: list[str] = []
                if shared_ips and time_match:
                    reasons.append("shared_ips")
                if (
                    shared_ports
                    and time_match
                    and (shared_ips or not (ips_list[i] and ips_list[j]))
                ):
                    reasons.append("shared_ports")
                # Allow capture-level findings without IPs to join a cluster on shared protocol
                if (
                    shared_protos
                    and time_match
                    and (not ips_list[i] or not ips_list[j])
                    and findings[i].category != findings[j].category
                ):
                    reasons.append("shared_protocol")

                if reasons:
                    union(i, j)
                    pair_reasons[(i, j)] = reasons

        components: defaultdict[int, list[int]] = defaultdict(list)
        for idx in range(n):
            components[find(idx)].append(idx)

        calibrated = list(findings)
        clusters: list[dict[str, Any]] = []
        chain_findings: list[ThreatFinding] = []

        for indices in components.values():
            cluster_findings = [findings[idx] for idx in indices]
            categories = {f.category for f in cluster_findings}
            if len(indices) < 2 or len(categories) < 2:
                continue

            shared_ip_counts: defaultdict[str, int] = defaultdict(int)
            shared_port_counts: defaultdict[int, int] = defaultdict(int)
            shared_proto_counts: defaultdict[str, int] = defaultdict(int)
            for idx in indices:
                for ip in ips_list[idx]:
                    shared_ip_counts[ip] += 1
                for port in ports_list[idx]:
                    shared_port_counts[port] += 1
                for proto in protos_list[idx]:
                    shared_proto_counts[proto] += 1

            common_ips = sorted(ip for ip, cnt in shared_ip_counts.items() if cnt >= 2)
            common_ports = sorted(p for p, cnt in shared_port_counts.items() if cnt >= 2)
            common_protos = sorted(p for p, cnt in shared_proto_counts.items() if cnt >= 2)

            # Raise confidence one tier on member findings corroborated by independent signals
            if common_ips:
                for idx in indices:
                    orig = calibrated[idx]
                    calibrated[idx] = orig.model_copy(
                        update={
                            "confidence": _CONFIDENCE_STEP_UP[orig.confidence],
                            "limitations": [
                                *orig.limitations,
                                (
                                    "Confidence calibrated upward because independent indicators "
                                    f"co-occur on shared IP(s): {', '.join(common_ips[:5])}."
                                ),
                            ],
                        }
                    )

            title, rationale = _describe_chain_pattern(categories, common_ips)
            all_src_ips = sorted({ip for f in cluster_findings for ip in f.source_ips})
            all_dst_ips = sorted({ip for f in cluster_findings for ip in f.destination_ips})
            all_ports = sorted({p for f in cluster_findings for p in f.ports})
            all_protos = sorted({p for f in cluster_findings for p in f.protocols})

            highest_sev = self._evidence.compute_overall_severity(cluster_findings)
            # Escalate severity conservatively when 3+ independent threat categories align on IPs
            chain_severity = (
                _SEVERITY_STEP_UP[highest_sev]
                if len(categories) >= 3 and common_ips
                else highest_sev
            )
            chain_confidence = (
                Confidence.HIGH
                if common_ips and len(categories) >= 2
                else highest_confidence([f.confidence for f in cluster_findings])
            )

            link_modes = sorted(
                {
                    reason
                    for i_idx in range(len(indices))
                    for j_idx in range(i_idx + 1, len(indices))
                    for reason in pair_reasons.get(
                        (min(indices[i_idx], indices[j_idx]), max(indices[i_idx], indices[j_idx])),
                        [],
                    )
                }
            )

            cluster_record = {
                "cluster_title": title,
                "categories": sorted(categories),
                "finding_ids": [f.finding_id for f in cluster_findings],
                "finding_titles": [f.title for f in cluster_findings],
                "shared_ips": common_ips,
                "shared_ports": common_ports,
                "shared_protocols": common_protos,
                "link_reasons": link_modes,
                "severity": str(chain_severity),
                "confidence": str(chain_confidence),
            }
            clusters.append(cluster_record)

            chain_evidence = [
                EvidenceItem(
                    source="CorrelationService multi-signal clustering",
                    summary=(
                        f"Linked {len(cluster_findings)} findings across categories "
                        f"{sorted(categories)} via {', '.join(link_modes) or 'entity overlap'}."
                    ),
                    fields={
                        "linked_categories": sorted(categories),
                        "shared_ips": common_ips,
                        "shared_ports": common_ports,
                        "shared_protocols": common_protos,
                        "member_rules": [f.rule_triggered for f in cluster_findings],
                    },
                )
            ]

            chain_findings.append(
                ThreatFinding(
                    title=title,
                    category="correlated_threat_chain",
                    what_observed=(
                        f"Observed {len(cluster_findings)} corroborating indicators across "
                        f"categories ({', '.join(sorted(categories))}) involving "
                        f"{', '.join(common_ips[:5]) if common_ips else 'overlapping endpoints'}."
                    ),
                    why_suspicious=rationale,
                    evidence=chain_evidence,
                    rule_triggered="multi_signal_entity_correlation (>=2 distinct categories)",
                    severity=chain_severity,
                    confidence=chain_confidence,
                    limitations=[
                        (
                            "Correlated cluster combines heuristic findings from capture traffic "
                            "only; verify against endpoint logs and authorized administrative "
                            "schedules before concluding malicious activity."
                        ),
                    ],
                    recommendations=[
                        item for f in cluster_findings for item in f.recommendations[:2]
                    ][:5],
                    source_ips=all_src_ips,
                    destination_ips=all_dst_ips,
                    ports=all_ports,
                    protocols=all_protos,
                )
            )

        return clusters, calibrated, chain_findings

    @staticmethod
    def _summarize_shared_entities(findings: list[ThreatFinding]) -> dict[str, Any]:
        """Identify IPs and ports appearing across multiple findings."""
        ip_categories: defaultdict[str, set[str]] = defaultdict(set)
        port_categories: defaultdict[int, set[str]] = defaultdict(set)
        for finding in findings:
            if finding.category == "correlated_threat_chain":
                continue
            for ip in set(finding.source_ips) | set(finding.destination_ips):
                ip_categories[ip].add(finding.category)
            for port in finding.ports:
                port_categories[port].add(finding.category)

        return {
            "multi_finding_ips": [
                {"ip": ip, "categories": sorted(cats)}
                for ip, cats in sorted(
                    ip_categories.items(), key=lambda kv: len(kv[1]), reverse=True
                )
                if len(cats) >= 2
            ],
            "multi_finding_ports": [
                {"port": port, "categories": sorted(cats)}
                for port, cats in sorted(
                    port_categories.items(), key=lambda kv: len(kv[1]), reverse=True
                )
                if len(cats) >= 2
            ],
        }

    @staticmethod
    def _count_by_severity(findings: list[ThreatFinding]) -> dict[str, int]:
        counts: dict[str, int] = {sev.value: 0 for sev in Severity}
        for finding in findings:
            counts[finding.severity.value] += 1
        return counts
