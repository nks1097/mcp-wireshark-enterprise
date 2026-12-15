"""Evidence normalization, sensitive-data redaction, deduplication, and scoring."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import PurePosixPath
from typing import Any, cast

from mcp_wireshark_enterprise.models.analysis import ToolResponse
from mcp_wireshark_enterprise.models.findings import (
    Confidence,
    EvidenceItem,
    Severity,
    ThreatFinding,
)
from mcp_wireshark_enterprise.utils.exceptions import McpWiresharkError
from mcp_wireshark_enterprise.utils.logger import redact_dict, redact_sensitive_data
from mcp_wireshark_enterprise.utils.subprocess_manager import sanitize_error_message

_FORBIDDEN_EVIDENCE_KEYS: frozenset[str] = frozenset(
    {
        "raw_payload",
        "packet_payload",
        "packet_bytes",
        "raw_bytes",
        "hex_dump",
        "payload_hex",
        "http_body",
    }
)

_CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.LOW: 0,
    Confidence.MEDIUM: 1,
    Confidence.HIGH: 2,
}

# Patterns for redacting host-specific home/user filesystem prefixes in error messages
_WIN_PATH_RE = re.compile(r"(?i)[a-z]:\\(?:[^\s\"'<>|*?]+\\)+([^\s\"'<>|*?\\]+)")
_POSIX_HOME_PATH_RE = re.compile(
    r"/(?:home|Users|var|etc|tmp|opt|srv)/(?:[^\s\"'<>]+/)*([^\s\"'<>]+)"
)


def _strip_forbidden_payload_fields(data: Any) -> Any:
    """Recursively omit raw packet payload keys before applying redaction."""
    if isinstance(data, dict):
        cleaned: dict[Any, Any] = {}
        for key, value in data.items():
            if str(key).strip().lower() in _FORBIDDEN_EVIDENCE_KEYS:
                cleaned[key] = "[OMITTED_PAYLOAD]"
            else:
                cleaned[key] = _strip_forbidden_payload_fields(value)
        return cleaned
    if isinstance(data, list):
        return [_strip_forbidden_payload_fields(item) for item in data]
    if isinstance(data, tuple):
        return tuple(_strip_forbidden_payload_fields(item) for item in data)
    return data


def _sanitize_value(data: Any) -> Any:
    """Strip forbidden raw payload keys and redact secrets/credentials recursively."""
    return redact_dict(_strip_forbidden_payload_fields(data))


def _sanitize_error_text(text: str) -> str:
    """Sanitize an error string to remove secrets and full host directory prefixes."""
    cleaned = sanitize_error_message(redact_sensitive_data(text))
    cleaned = _WIN_PATH_RE.sub(r"<path>/\1", cleaned)
    return _POSIX_HOME_PATH_RE.sub(r"<path>/\1", cleaned)


def _dedupe_str_list(values: Sequence[str]) -> list[str]:
    """Deduplicate non-empty strings while preserving order."""
    seen: set[str] = set()
    result: list[str] = []
    for item in values:
        cleaned = redact_sensitive_data(str(item).strip())
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def _merge_timestamp_ranges(
    left: tuple[str, str] | None,
    right: tuple[str, str] | None,
) -> tuple[str, str] | None:
    """Combine two optional (start, end) timestamp ranges into an enclosing range."""
    if left is None:
        return right
    if right is None:
        return left
    candidates = [left[0], left[1], right[0], right[1]]
    non_empty = [item for item in candidates if item]
    if not non_empty:
        return None
    return (min(non_empty), max(non_empty))


def highest_confidence(
    confidences: Sequence[Confidence],
    default: Confidence = Confidence.MEDIUM,
) -> Confidence:
    """Return the highest Confidence value from a sequence, or `default` if empty."""
    if not confidences:
        return default
    return max(confidences, key=lambda conf: _CONFIDENCE_RANK[conf])


class EvidenceService:
    """Normalizes, redacts, deduplicates, and scores capture findings and evidence."""

    def sanitize_evidence_item(self, item: EvidenceItem) -> EvidenceItem:
        """Return a redacted copy of an `EvidenceItem` with raw payload fields stripped."""
        sanitized_fields = _sanitize_value(item.fields)
        fields_dict = (
            cast(dict[str, Any], sanitized_fields) if isinstance(sanitized_fields, dict) else {}
        )
        return item.model_copy(
            update={
                "source": redact_sensitive_data(item.source),
                "timestamp": redact_sensitive_data(item.timestamp) if item.timestamp else None,
                "summary": redact_sensitive_data(item.summary),
                "fields": fields_dict,
            }
        )

    def deduplicate_evidence(
        self,
        items: Sequence[EvidenceItem],
        *,
        max_items: int | None = None,
    ) -> list[EvidenceItem]:
        """Sanitize and deduplicate `EvidenceItem` records while preserving order."""
        deduped: list[EvidenceItem] = []
        seen: set[tuple[str, int | None, str, str]] = set()

        for raw_item in items:
            clean_item = self.sanitize_evidence_item(raw_item)
            fields_key = json.dumps(clean_item.fields, sort_keys=True, default=str)
            fingerprint = (
                clean_item.source,
                clean_item.packet_frame,
                clean_item.summary,
                fields_key,
            )
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            deduped.append(clean_item)
            if max_items is not None and len(deduped) >= max_items:
                break
        return deduped

    def sanitize_finding(self, finding: ThreatFinding) -> ThreatFinding:
        """Return a redacted, normalized copy of a `ThreatFinding`."""
        clean_evidence = self.deduplicate_evidence(finding.evidence)
        return finding.model_copy(
            update={
                "title": redact_sensitive_data(finding.title),
                "category": finding.category.strip().lower(),
                "what_observed": redact_sensitive_data(finding.what_observed),
                "why_suspicious": redact_sensitive_data(finding.why_suspicious),
                "evidence": clean_evidence,
                "rule_triggered": redact_sensitive_data(finding.rule_triggered),
                "limitations": _dedupe_str_list(finding.limitations),
                "recommendations": _dedupe_str_list(finding.recommendations),
                "source_ips": _dedupe_str_list(finding.source_ips),
                "destination_ips": _dedupe_str_list(finding.destination_ips),
                "ports": sorted({p for p in finding.ports if isinstance(p, int) and p > 0}),
                "protocols": _dedupe_str_list([p.lower() for p in finding.protocols]),
            }
        )

    def deduplicate_findings(self, findings: Sequence[ThreatFinding]) -> list[ThreatFinding]:
        """Sanitize, consolidate duplicate alerts, and sort findings by severity."""
        merged_by_key: dict[tuple[str, str, tuple[str, ...], tuple[str, ...]], ThreatFinding] = {}

        for raw_finding in findings:
            clean = self.sanitize_finding(raw_finding)
            dedup_key = (
                clean.category,
                clean.rule_triggered,
                tuple(sorted(clean.source_ips)),
                tuple(sorted(clean.destination_ips)),
            )
            existing = merged_by_key.get(dedup_key)
            if existing is None:
                merged_by_key[dedup_key] = clean
                continue

            combined_evidence = self.deduplicate_evidence([*existing.evidence, *clean.evidence])
            combined_severity = Severity.highest([existing.severity, clean.severity])
            combined_confidence = highest_confidence([existing.confidence, clean.confidence])
            merged_by_key[dedup_key] = existing.model_copy(
                update={
                    "evidence": combined_evidence,
                    "severity": combined_severity,
                    "confidence": combined_confidence,
                    "limitations": _dedupe_str_list([*existing.limitations, *clean.limitations]),
                    "recommendations": _dedupe_str_list(
                        [*existing.recommendations, *clean.recommendations]
                    ),
                    "mitre_technique": existing.mitre_technique or clean.mitre_technique,
                    "source_ips": _dedupe_str_list([*existing.source_ips, *clean.source_ips]),
                    "destination_ips": _dedupe_str_list(
                        [*existing.destination_ips, *clean.destination_ips]
                    ),
                    "ports": sorted(set(existing.ports) | set(clean.ports)),
                    "protocols": _dedupe_str_list([*existing.protocols, *clean.protocols]),
                    "timestamp_range": _merge_timestamp_ranges(
                        existing.timestamp_range, clean.timestamp_range
                    ),
                }
            )

        return sorted(
            merged_by_key.values(),
            key=lambda item: (
                item.severity.rank,
                _CONFIDENCE_RANK[item.confidence],
                item.title,
            ),
            reverse=True,
        )

    def compute_overall_severity(
        self,
        findings: Sequence[ThreatFinding],
        *,
        default: Severity = Severity.INFORMATIONAL,
    ) -> Severity:
        """Compute the highest `Severity` across findings."""
        if not findings:
            return default
        return Severity.highest([finding.severity for finding in findings])

    def compute_overall_confidence(
        self,
        findings: Sequence[ThreatFinding],
        *,
        default: Confidence = Confidence.MEDIUM,
    ) -> Confidence:
        """Compute overall `Confidence` anchored on the highest-severity findings."""
        if not findings:
            return default
        top_severity = self.compute_overall_severity(findings)
        top_findings = [f for f in findings if f.severity == top_severity]
        return highest_confidence([f.confidence for f in top_findings], default=default)

    def normalize_response(
        self,
        response: ToolResponse,
        *,
        max_evidence: int = 100,
    ) -> ToolResponse:
        """Redact and deduplicate all findings, evidence, summary, and data on a ToolResponse."""
        clean_findings = self.deduplicate_findings(response.findings)
        clean_evidence = self.deduplicate_evidence(response.evidence, max_items=max_evidence)
        clean_summary = _sanitize_value(response.summary)
        clean_data = _sanitize_value(response.data)

        computed_severity = self.compute_overall_severity(clean_findings, default=response.severity)
        effective_severity = Severity.highest([response.severity, computed_severity])
        effective_confidence = (
            self.compute_overall_confidence(clean_findings, default=response.confidence)
            if clean_findings
            else response.confidence
        )

        return response.model_copy(
            update={
                "summary": clean_summary if isinstance(clean_summary, dict) else {},
                "findings": clean_findings,
                "evidence": clean_evidence,
                "severity": effective_severity,
                "confidence": effective_confidence,
                "limitations": _dedupe_str_list(response.limitations),
                "recommendations": _dedupe_str_list(response.recommendations),
                "data": clean_data if isinstance(clean_data, dict) else {},
            }
        )

    def build_error_response(
        self,
        error: Exception | str,
        *,
        analysis_id: str | None = None,
        correlation_id: str | None = None,
        capture_id: str | None = None,
        source_file: str | None = None,
        tool_name: str | None = None,
    ) -> ToolResponse:
        """Build a clean, sanitized error `ToolResponse` without leaking paths or payloads."""
        if isinstance(error, McpWiresharkError):
            error_dict = error.to_dict()
            error_payload: dict[str, Any] = {
                "error_type": str(error_dict.get("error_type", type(error).__name__)),
                "code": str(error_dict.get("code", error.code)),
                "message": _sanitize_error_text(str(error_dict.get("message", error.message))),
            }
            if isinstance(error_dict.get("details"), dict) and error_dict["details"]:
                sanitized_details = _sanitize_value(error_dict["details"])
                if isinstance(sanitized_details, dict):
                    # Redact full host paths inside error detail values
                    error_payload["details"] = {
                        k: _sanitize_error_text(v) if isinstance(v, str) else v
                        for k, v in sanitized_details.items()
                    }
        elif isinstance(error, Exception):
            error_payload = {
                "error_type": type(error).__name__,
                "code": "INTERNAL_ERROR",
                "message": _sanitize_error_text(str(error) or type(error).__name__),
            }
        else:
            error_payload = {
                "error_type": "Error",
                "code": "ERROR",
                "message": _sanitize_error_text(str(error)),
            }

        safe_source: str | None = None
        if source_file:
            normalized_source = source_file.replace("\\", "/").strip()
            safe_source = PurePosixPath(normalized_source).name or _sanitize_error_text(source_file)

        summary: dict[str, Any] = {"status": "failed"}
        if tool_name:
            summary["tool_name"] = tool_name

        kwargs: dict[str, Any] = {
            "success": False,
            "capture_id": capture_id,
            "source_file": safe_source,
            "summary": summary,
            "severity": Severity.INFORMATIONAL,
            "confidence": Confidence.LOW,
            "limitations": [
                "Analysis did not complete due to an input, policy, or execution error."
            ],
            "recommendations": [
                "Review the error code and message, verify allowed paths/filters, and retry."
            ],
            "error": error_payload,
        }
        if analysis_id is not None:
            kwargs["analysis_id"] = analysis_id
        if correlation_id is not None:
            kwargs["correlation_id"] = correlation_id
        return ToolResponse(**kwargs)
