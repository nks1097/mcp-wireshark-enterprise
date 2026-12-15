"""Pydantic models for threat findings, evidence items, and severity scoring."""

from __future__ import annotations

from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class Severity(StrEnum):
    """Normalized severity levels for findings and overall responses."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"

    @property
    def rank(self) -> int:
        """Numeric rank for comparing severities (higher is more severe)."""
        order = {
            Severity.INFORMATIONAL: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]

    @classmethod
    def highest(cls, severities: list[Severity]) -> Severity:
        """Return the highest severity in a list, defaulting to INFORMATIONAL."""
        if not severities:
            return cls.INFORMATIONAL
        return max(severities, key=lambda sev: sev.rank)


class Confidence(StrEnum):
    """Assessment confidence levels reflecting evidence completeness."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class EvidenceItem(BaseModel):
    """Atomic piece of observed packet or flow evidence supporting a finding or summary."""

    evidence_id: str = Field(default_factory=lambda: str(uuid4()))
    source: str = Field(
        ...,
        description="Analytical source or TShark view that produced this evidence.",
    )
    packet_frame: int | None = Field(
        default=None,
        ge=1,
        description="1-based packet frame number if tied to a specific frame.",
    )
    timestamp: str | None = Field(
        default=None,
        description="ISO-8601 or capture-relative timestamp of the observed event.",
    )
    summary: str = Field(..., description="Human-readable summary of the observed artifact.")
    fields: dict[str, Any] = Field(
        default_factory=dict,
        description="Structured redacted protocol fields extracted from the packet or flow.",
    )


class ThreatFinding(BaseModel):
    """Structured security or anomaly finding with explainable evidence and caveats."""

    finding_id: str = Field(default_factory=lambda: str(uuid4()))
    title: str = Field(..., description="Short descriptive title of the finding.")
    category: str = Field(
        ...,
        description="Normalized detection category (e.g., port_scan, dns_tunneling).",
    )
    what_observed: str = Field(
        ...,
        description="Factual description of packet/flow behaviors directly observed.",
    )
    why_suspicious: str = Field(
        ...,
        description="Security rationale explaining why the observed pattern warrants attention.",
    )
    evidence: list[EvidenceItem] = Field(
        default_factory=list,
        description="Supporting evidence items grounded in capture data.",
    )
    rule_triggered: str = Field(
        ...,
        description="Identifier or name of the heuristic/rule that fired.",
    )
    severity: Severity
    confidence: Confidence
    limitations: list[str] = Field(
        default_factory=list,
        description="Explicit analytical blind spots, assumptions, or benign alternatives.",
    )
    recommendations: list[str] = Field(
        default_factory=list,
        description="Actionable verification or containment steps for analysts.",
    )
    mitre_technique: str | None = Field(
        default=None,
        description="Optional MITRE ATT&CK technique ID when clearly applicable; never fabricated.",
    )
    source_ips: list[str] = Field(default_factory=list)
    destination_ips: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)
    protocols: list[str] = Field(default_factory=list)
    timestamp_range: tuple[str, str] | None = Field(
        default=None,
        description="Optional (start, end) timestamp tuple covering observed activity.",
    )
