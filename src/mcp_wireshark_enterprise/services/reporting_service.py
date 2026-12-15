"""Technical DFIR reporting, executive risk summaries, and redacted JSON exports."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.models.analysis import ToolResponse
from mcp_wireshark_enterprise.models.findings import Severity, ThreatFinding
from mcp_wireshark_enterprise.models.reports import (
    ExecutiveReport,
    ExportResult,
    TechnicalReport,
)
from mcp_wireshark_enterprise.security.audit import AuditLogger
from mcp_wireshark_enterprise.security.path_validation import validate_output_path
from mcp_wireshark_enterprise.services.evidence_service import EvidenceService
from mcp_wireshark_enterprise.utils.exceptions import AccessControlError
from mcp_wireshark_enterprise.utils.logger import redact_dict


def _extract_packet_stats(response: ToolResponse) -> dict[str, Any]:
    """Collect available packet/volume statistics from summary and data."""
    summary = response.summary
    data = response.data
    raw_file_info = data.get("file_info")
    file_info: dict[str, Any] = raw_file_info if isinstance(raw_file_info, dict) else {}

    return {
        "file_name": summary.get("file_name") or file_info.get("file_name") or response.source_file,
        "sha256": summary.get("sha256") or file_info.get("sha256"),
        "packet_count": summary.get("packet_count") or file_info.get("packet_count"),
        "file_size_bytes": summary.get("file_size_bytes") or file_info.get("file_size_bytes"),
        "data_size_bytes": summary.get("data_size_bytes") or file_info.get("data_size_bytes"),
        "capture_duration_seconds": (
            summary.get("capture_duration_seconds") or file_info.get("capture_duration_seconds")
        ),
        "avg_packets_per_second": summary.get("avg_packets_per_second"),
        "avg_bits_per_second": summary.get("avg_bits_per_second"),
        "unique_ip_endpoints": summary.get("unique_ip_endpoints"),
    }


def _extract_protocol_breakdown(response: ToolResponse) -> list[dict[str, Any]]:
    """Extract protocol hierarchy or leaf protocols from response summary/data."""
    data = response.data
    hierarchy = data.get("protocol_hierarchy")
    if isinstance(hierarchy, list) and hierarchy:
        return [item for item in hierarchy[:30] if isinstance(item, dict)]

    leaf = response.summary.get("leaf_protocols")
    if isinstance(leaf, list) and leaf:
        return [{"protocol": str(proto)} for proto in leaf[:30]]

    protocols = response.summary.get("protocols")
    if isinstance(protocols, dict):
        return [{"protocol": str(k), "packets": v} for k, v in protocols.items()]

    return []


def _extract_key_indicators(response: ToolResponse) -> dict[str, Any]:
    """Aggregate normalized IOCs and entities observed across findings and evidence."""
    src_ips: set[str] = set()
    dst_ips: set[str] = set()
    ports: set[int] = set()
    protocols: set[str] = set()
    categories: set[str] = set()

    for finding in response.findings:
        src_ips.update(finding.source_ips)
        dst_ips.update(finding.destination_ips)
        ports.update(finding.ports)
        protocols.update(finding.protocols)
        categories.add(finding.category)

    return {
        "source_ips": sorted(src_ips),
        "destination_ips": sorted(dst_ips),
        "ports": sorted(ports),
        "protocols": sorted(protocols),
        "finding_categories": sorted(categories),
    }


def _build_timeline(response: ToolResponse) -> list[dict[str, Any]]:
    """Construct a chronological list of finding and evidence timestamps."""
    events: list[dict[str, Any]] = []

    for finding in response.findings:
        start_ts = finding.timestamp_range[0] if finding.timestamp_range else None
        if not start_ts and finding.evidence:
            start_ts = next((ev.timestamp for ev in finding.evidence if ev.timestamp), None)
        if start_ts:
            events.append(
                {
                    "timestamp": start_ts,
                    "type": "finding",
                    "severity": str(finding.severity),
                    "title": finding.title,
                    "category": finding.category,
                }
            )

    for ev in response.evidence[:40]:
        if ev.timestamp:
            events.append(
                {
                    "timestamp": ev.timestamp,
                    "type": "evidence",
                    "source": ev.source,
                    "packet_frame": ev.packet_frame,
                    "summary": ev.summary,
                }
            )

    events.sort(key=lambda item: str(item.get("timestamp") or ""))
    return events[:60]


def _severity_counts(findings: list[ThreatFinding]) -> dict[str, int]:
    counts: dict[str, int] = {sev.value: 0 for sev in Severity}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def _assess_business_impact(findings: list[ThreatFinding], severity: Severity) -> str:
    """Derive a factual operational/business impact statement grounded in observed categories."""
    if not findings:
        return (
            "No anomalous or threat-indicator heuristics fired on the analyzed capture. "
            "Operational risk based on this capture appears low, subject to capture scope limits."
        )

    categories = {f.category for f in findings}
    impacts: list[str] = []
    if any("exfil" in c for c in categories):
        impacts.append("potential unauthorized outbound data transfer or sensitive data exposure")
    if any("lateral" in c for c in categories):
        impacts.append(
            "potential internal host-to-host traversal over administrative services "
            "(SMB/RDP/WinRM/SSH)"
        )
    if any("beacon" in c or "c2" in c for c in categories):
        impacts.append("potential persistent automated command-and-control communication")
    if any("dns" in c for c in categories):
        impacts.append("potential covert DNS tunneling or anomalous name-resolution behavior")
    if any("credential" in c or "cleartext" in c for c in categories):
        impacts.append("cleartext credential/session token exposure to passive network observers")
    if any("dos" in c or "flood" in c for c in categories):
        impacts.append("potential service degradation or availability impact from traffic bursts")
    if any("scan" in c for c in categories):
        impacts.append("active internal or external service discovery / reconnaissance")
    if any("tls" in c for c in categories):
        impacts.append("use of deprecated cryptographic protocols increasing downgrade exposure")

    if not impacts:
        impacts.append("network transport or behavioral anomalies requiring analyst verification")

    return (
        f"Overall assessed risk is {severity.value.upper()}. Observed patterns indicate "
        f"{'; '.join(impacts)}. All indicators require corroboration with endpoint and identity "
        "telemetry before confirming security incident impact."
    )


def _render_technical_markdown(
    report: TechnicalReport,
    packet_stats: dict[str, Any],
    protocol_breakdown: list[dict[str, Any]],
    response: ToolResponse,
) -> str:
    """Render a structured Markdown technical DFIR/SOC report."""
    lines: list[str] = [
        f"# {report.title}",
        "",
        f"- **Report ID:** `{report.report_id}`",
        f"- **Generated (UTC):** {report.generated_at}",
        f"- **Analysis IDs:** {', '.join(report.analysis_ids) or 'N/A'}",
        f"- **Source Files:** {', '.join(report.source_files) or 'N/A'}",
        f"- **Overall Severity:** `{report.overall_severity.value.upper()}`",
        f"- **Overall Confidence:** `{report.overall_confidence.value.upper()}`",
        "",
        "## Executive Summary",
        report.executive_summary,
        "",
        "## Scope & Methodology",
        f"**Scope:** {report.scope}",
        "",
        f"**Methodology:** {report.methodology}",
        "",
        "## Capture & Packet Statistics",
    ]

    for key, label in (
        ("file_name", "File Name"),
        ("sha256", "SHA-256"),
        ("packet_count", "Packet Count"),
        ("file_size_bytes", "File Size (bytes)"),
        ("data_size_bytes", "Data Size (bytes)"),
        ("capture_duration_seconds", "Duration (seconds)"),
        ("avg_packets_per_second", "Average PPS"),
        ("avg_bits_per_second", "Average BPS"),
        ("unique_ip_endpoints", "Unique IP Endpoints"),
    ):
        val = packet_stats.get(key)
        if val is not None:
            lines.append(f"- **{label}:** {val}")

    lines.extend(["", "## Protocol Breakdown"])
    if protocol_breakdown:
        for entry in protocol_breakdown[:20]:
            proto = entry.get("protocol", "unknown")
            frames = entry.get("frames") or entry.get("packets")
            byte_cnt = entry.get("bytes")
            parts = [f"`{proto}`"]
            if frames is not None:
                parts.append(f"frames={frames}")
            if byte_cnt is not None:
                parts.append(f"bytes={byte_cnt}")
            lines.append(f"- {' | '.join(parts)}")
    else:
        lines.append("- No protocol hierarchy breakdown available in source response.")

    lines.extend(["", "## Findings"])
    if not report.findings:
        lines.append("No threat or anomaly findings were triggered in the analyzed telemetry.")
    else:
        for idx, finding in enumerate(report.findings, start=1):
            lines.extend(
                [
                    f"### {idx}. {finding.title}",
                    (
                        f"- **Severity:** `{finding.severity.value}` | "
                        f"**Confidence:** `{finding.confidence.value}` | "
                        f"**Category:** `{finding.category}`"
                    ),
                    f"- **Rule Triggered:** `{finding.rule_triggered}`",
                    f"- **What Observed:** {finding.what_observed}",
                    f"- **Why Suspicious:** {finding.why_suspicious}",
                ]
            )
            if finding.source_ips or finding.destination_ips:
                lines.append(
                    f"- **IPs:** src={finding.source_ips or ['N/A']}, "
                    f"dst={finding.destination_ips or ['N/A']}"
                )
            if finding.ports:
                lines.append(f"- **Ports:** {finding.ports}")
            if finding.protocols:
                lines.append(f"- **Protocols:** {finding.protocols}")
            if finding.evidence:
                lines.append("- **Supporting Evidence:**")
                for ev in finding.evidence[:5]:
                    frame_tag = f" [frame {ev.packet_frame}]" if ev.packet_frame else ""
                    lines.append(f"  - ({ev.source}){frame_tag}: {ev.summary}")
            if finding.limitations:
                lines.append(f"- **Caveats:** {'; '.join(finding.limitations)}")
            if finding.recommendations:
                lines.append(f"- **Recommendations:** {'; '.join(finding.recommendations)}")
            lines.append("")

    lines.extend(["## Evidence Highlights"])
    if response.evidence:
        for ev in response.evidence[:20]:
            frame_tag = f"frame {ev.packet_frame}, " if ev.packet_frame else ""
            lines.append(f"- **{ev.source}** ({frame_tag}{ev.timestamp or 'n/a'}): {ev.summary}")
    else:
        lines.append("- No standalone evidence items recorded.")

    lines.extend(["", "## Limitations"])
    for item in report.limitations:
        lines.append(f"- {item}")

    lines.extend(["", "## Recommendations"])
    for item in report.recommendations:
        lines.append(f"- {item}")

    return "\n".join(lines).strip() + "\n"


def _render_executive_markdown(report: ExecutiveReport) -> str:
    """Render a concise Markdown executive risk report."""
    lines: list[str] = [
        f"# {report.title}",
        "",
        f"- **Report ID:** `{report.report_id}`",
        f"- **Generated (UTC):** {report.generated_at}",
        f"- **Overall Risk Rating:** `{report.overall_risk_rating.value.upper()}`",
        f"- **Assessment Confidence:** `{report.confidence.value.upper()}`",
        "",
        "## Executive Overview",
        report.summary,
        "",
        "## Business & Operational Impact",
        report.business_impact,
        "",
        "## Findings by Severity",
    ]
    for sev, count in report.findings_count_by_severity.items():
        lines.append(f"- **{sev.upper()}:** {count}")

    lines.extend(["", "## Key Risks Identified"])
    if report.key_risks:
        for risk in report.key_risks:
            lines.append(f"- {risk}")
    else:
        lines.append("- No high-priority risks detected within the inspected capture.")

    lines.extend(["", "## Prioritized Defensive Actions"])
    for idx, action in enumerate(report.prioritized_actions, start=1):
        lines.append(f"{idx}. {action}")

    lines.extend(["", "## Analytical Limitations"])
    for lim in report.limitations:
        lines.append(f"- {lim}")

    return "\n".join(lines).strip() + "\n"


class ReportingService:
    """Synthesizes technical/executive reports and exports redacted JSON artifacts."""

    def __init__(
        self,
        settings: Settings | None = None,
        audit_logger: AuditLogger | None = None,
        evidence_service: EvidenceService | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._audit = audit_logger or AuditLogger()
        self._evidence = evidence_service or EvidenceService()

    def generate_network_report(
        self,
        source_response: ToolResponse,
        *,
        title: str | None = None,
    ) -> ToolResponse:
        """Generate a structured `TechnicalReport` and Markdown narrative from an analysis."""
        clean = self._evidence.normalize_response(source_response)
        packet_stats = _extract_packet_stats(clean)
        protocol_breakdown = _extract_protocol_breakdown(clean)
        key_indicators = _extract_key_indicators(clean)
        timeline = _build_timeline(clean)

        source_name = packet_stats.get("file_name") or clean.source_file or "capture"
        report_title = (title or "").strip() or f"Technical Network Forensic Report: {source_name}"

        finding_count = len(clean.findings)
        severity_counts = _severity_counts(clean.findings)
        exec_summary = (
            f"Automated passive inspection of '{source_name}' evaluated "
            f"{packet_stats.get('packet_count', 'unknown')} packets and identified "
            f"{finding_count} finding(s) with an overall severity of "
            f"{clean.severity.value.upper()} and confidence {clean.confidence.value.upper()}."
        )

        limitations = list(clean.limitations)
        if not limitations:
            limitations.append(
                "Findings reflect passive observation of the capture file only; no external "
                "threat intelligence or TLS decryption was performed."
            )

        recommendations = list(clean.recommendations)
        if not recommendations:
            recommendations.append(
                "Correlate observed network indicators with endpoint, DNS, and firewall logs."
            )

        report = TechnicalReport(
            title=report_title,
            analysis_ids=[clean.analysis_id],
            source_files=[clean.source_file] if clean.source_file else [],
            scope=(
                f"Read-only forensic inspection of capture '{source_name}' "
                f"(analysis_id={clean.analysis_id})."
            ),
            methodology=(
                "TShark protocol dissection, statistical baselining, and heuristic threat "
                "detection with automatic credential/session redaction."
            ),
            executive_summary=exec_summary,
            overall_severity=clean.severity,
            overall_confidence=clean.confidence,
            findings=clean.findings,
            key_indicators=key_indicators,
            timeline=timeline,
            limitations=limitations,
            recommendations=recommendations,
        )
        markdown = _render_technical_markdown(report, packet_stats, protocol_breakdown, clean)
        report = report.model_copy(update={"markdown_content": markdown})

        return ToolResponse(
            correlation_id=clean.correlation_id,
            capture_id=clean.capture_id,
            source_file=clean.source_file,
            summary={
                "report_id": report.report_id,
                "report_type": "technical",
                "title": report.title,
                "source_analysis_id": clean.analysis_id,
                "finding_count": finding_count,
                "severity_counts": severity_counts,
                "packet_stats": packet_stats,
                "protocol_count": len(protocol_breakdown),
            },
            findings=clean.findings,
            evidence=clean.evidence,
            severity=clean.severity,
            confidence=clean.confidence,
            limitations=limitations,
            recommendations=recommendations,
            truncated=clean.truncated,
            data={
                "report": report.model_dump(mode="json"),
                "packet_stats": packet_stats,
                "protocol_breakdown": protocol_breakdown,
                "markdown": markdown,
            },
        )

    def generate_executive_report(
        self,
        source_response: ToolResponse,
        *,
        title: str | None = None,
    ) -> ToolResponse:
        """Generate a leadership-focused `ExecutiveReport` from an analysis response."""
        clean = self._evidence.normalize_response(source_response)
        packet_stats = _extract_packet_stats(clean)
        source_name = packet_stats.get("file_name") or clean.source_file or "capture"
        report_title = (title or "").strip() or f"Executive Network Risk Summary: {source_name}"

        sev_counts = _severity_counts(clean.findings)
        top_findings = clean.findings[:5]
        key_risks = [
            f"[{f.severity.value.upper()}] {f.title}: {f.what_observed}" for f in top_findings
        ]

        business_impact = _assess_business_impact(clean.findings, clean.severity)
        prioritized_actions = list(clean.recommendations[:8])
        if not prioritized_actions:
            prioritized_actions = [
                "Maintain baseline network telemetry monitoring and review anomalous spikes."
            ]

        summary_text = (
            f"Analysis of '{source_name}' ({packet_stats.get('packet_count', 'unknown')} packets) "
            f"resulted in an overall risk rating of {clean.severity.value.upper()} "
            f"(confidence: {clean.confidence.value.upper()}) across {len(clean.findings)} "
            "identified finding(s)."
        )

        limitations = list(clean.limitations)
        if not limitations:
            limitations.append(
                "Assessment is scoped strictly to observed packets in the analyzed capture."
            )

        exec_report = ExecutiveReport(
            title=report_title,
            analysis_ids=[clean.analysis_id],
            overall_risk_rating=clean.severity,
            confidence=clean.confidence,
            summary=summary_text,
            key_risks=key_risks,
            business_impact=business_impact,
            prioritized_actions=prioritized_actions,
            findings_count_by_severity=sev_counts,
            limitations=limitations,
        )
        markdown = _render_executive_markdown(exec_report)
        exec_report = exec_report.model_copy(update={"markdown_content": markdown})

        return ToolResponse(
            correlation_id=clean.correlation_id,
            capture_id=clean.capture_id,
            source_file=clean.source_file,
            summary={
                "report_id": exec_report.report_id,
                "report_type": "executive",
                "title": exec_report.title,
                "source_analysis_id": clean.analysis_id,
                "overall_risk_rating": exec_report.overall_risk_rating.value,
                "findings_count_by_severity": sev_counts,
            },
            findings=top_findings,
            evidence=clean.evidence[:20],
            severity=clean.severity,
            confidence=clean.confidence,
            limitations=limitations,
            recommendations=prioritized_actions,
            truncated=clean.truncated,
            data={
                "report": exec_report.model_dump(mode="json"),
                "markdown": markdown,
            },
        )

    def export_analysis_json(
        self,
        source_response: ToolResponse,
        filename: str | Path,
        *,
        overwrite: bool = False,
    ) -> ToolResponse:
        """Validate destination path, redact response payload, and write JSON safely to disk."""
        output_dir = self._settings.resolved_output_directory()
        if output_dir.exists() and output_dir.is_symlink():
            raise AccessControlError("Configured OUTPUT_ALLOWED_DIRECTORY must not be a symlink.")

        output_path = validate_output_path(
            filename,
            self._settings,
            allowed_extensions=(".json",),
            overwrite=overwrite,
        )
        output_path.parent.mkdir(parents=True, exist_ok=True)

        normalized = self._evidence.normalize_response(source_response)
        redacted_payload = redact_dict(normalized.model_dump(mode="json"))
        serialized = json.dumps(redacted_payload, indent=2, ensure_ascii=False, default=str) + "\n"
        encoded = serialized.encode("utf-8")

        output_path.write_bytes(encoded)
        bytes_written = len(encoded)
        sha256 = hashlib.sha256(encoded).hexdigest()

        export_result = ExportResult(
            success=True,
            format="json",
            output_path=str(output_path),
            bytes_written=bytes_written,
            sha256=sha256,
            redacted=True,
        )

        self._audit.log_export_created(
            str(output_path),
            "json",
            correlation_id=normalized.correlation_id,
            details={
                "export_id": export_result.export_id,
                "source_analysis_id": normalized.analysis_id,
                "bytes_written": bytes_written,
                "sha256": sha256,
            },
        )

        return ToolResponse(
            correlation_id=normalized.correlation_id,
            capture_id=normalized.capture_id,
            source_file=normalized.source_file,
            summary={
                "export_id": export_result.export_id,
                "format": "json",
                "output_path": str(output_path),
                "bytes_written": bytes_written,
                "sha256": sha256,
                "redacted": True,
                "source_analysis_id": normalized.analysis_id,
            },
            findings=normalized.findings,
            evidence=normalized.evidence[:20],
            severity=normalized.severity,
            confidence=normalized.confidence,
            limitations=normalized.limitations,
            recommendations=[f"Exported redacted JSON artifact to '{output_path.name}'."],
            data={
                "export": export_result.model_dump(mode="json"),
            },
        )
