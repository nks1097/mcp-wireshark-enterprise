"""Pydantic models for standardized MCP tool responses and stored analysis records."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from mcp_wireshark_enterprise.models.findings import (
    Confidence,
    EvidenceItem,
    Severity,
    ThreatFinding,
)


def _utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(UTC).isoformat()


class ToolResponse(BaseModel):
    """Standardized response envelope returned by MCP analysis and capture tools."""

    success: bool = True
    analysis_id: str = Field(default_factory=lambda: str(uuid4()))
    correlation_id: str = Field(default_factory=lambda: str(uuid4()))
    capture_id: str | None = None
    timestamp: str = Field(default_factory=_utc_now_iso)
    source_file: str | None = None
    summary: dict[str, Any] = Field(default_factory=dict)
    findings: list[ThreatFinding] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    severity: Severity = Severity.INFORMATIONAL
    confidence: Confidence = Confidence.MEDIUM
    limitations: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    truncated: bool = False
    error: dict[str, Any] | str | None = None
    data: dict[str, Any] = Field(default_factory=dict)


class AnalysisRecord(BaseModel):
    """Persisted in-memory/audit record of an executed analysis."""

    analysis_id: str
    correlation_id: str
    tool_name: str
    created_at: str = Field(default_factory=_utc_now_iso)
    source_file: str | None = None
    capture_id: str | None = None
    parameters: dict[str, Any] = Field(default_factory=dict)
    response: ToolResponse
