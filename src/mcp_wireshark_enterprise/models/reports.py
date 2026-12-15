"""Pydantic models for technical reports, executive reports, and file exports."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field

from mcp_wireshark_enterprise.models.findings import Confidence, Severity, ThreatFinding


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class TechnicalReport(BaseModel):
    """Detailed DFIR/SOC technical report synthesized from capture analyses."""

    report_id: str = Field(default_factory=lambda: str(uuid4()))
    generated_at: str = Field(default_factory=_utc_now_iso)
    title: str
    analysis_ids: list[str] = Field(default_factory=list)
    source_files: list[str] = Field(default_factory=list)
    scope: str
    methodology: str
    executive_summary: str
    overall_severity: Severity = Severity.INFORMATIONAL
    overall_confidence: Confidence = Confidence.MEDIUM
    findings: list[ThreatFinding] = Field(default_factory=list)
    key_indicators: dict[str, Any] = Field(default_factory=dict)
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    markdown_content: str = ""


class ExecutiveReport(BaseModel):
    """Concise risk-oriented executive summary for leadership stakeholders."""

    report_id: str = Field(default_factory=lambda: str(uuid4()))
    generated_at: str = Field(default_factory=_utc_now_iso)
    title: str
    analysis_ids: list[str] = Field(default_factory=list)
    overall_risk_rating: Severity = Severity.INFORMATIONAL
    confidence: Confidence = Confidence.MEDIUM
    summary: str
    key_risks: list[str] = Field(default_factory=list)
    business_impact: str
    prioritized_actions: list[str] = Field(default_factory=list)
    findings_count_by_severity: dict[str, int] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)
    markdown_content: str = ""


class ExportResult(BaseModel):
    """Result metadata when exporting analysis findings or reports to disk."""

    success: bool = True
    export_id: str = Field(default_factory=lambda: str(uuid4()))
    format: Literal["json", "markdown", "csv", "txt"] | str
    output_path: str
    bytes_written: int = Field(..., ge=0)
    sha256: str | None = None
    created_at: str = Field(default_factory=_utc_now_iso)
    redacted: bool = True
