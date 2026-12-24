"""Provider- and storage-independent contracts for incident investigations."""
from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def utcnow() -> datetime:
    return datetime.now(UTC)


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    DIAGNOSED = "diagnosed"
    UNDETERMINED = "undetermined"
    CLOSED = "closed"


class EvidenceCategory(StrEnum):
    DETECTOR_SIGNAL = "detector_signal"
    PIPELINE_HISTORY = "pipeline_history"
    LOGS = "logs"
    DATA_FRESHNESS = "data_freshness"
    CONFIGURATION = "configuration"
    LINEAGE = "lineage"
    HISTORICAL_INCIDENTS = "historical_incidents"
    METRICS = "metrics"


class HypothesisStatus(StrEnum):
    PROPOSED = "proposed"
    INVESTIGATING = "investigating"
    SUPPORTED = "supported"
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"


class InvestigationStatus(StrEnum):
    READY = "ready"
    RUNNING = "running"
    COMPLETE = "complete"
    UNDETERMINED = "undetermined"
    BUDGET_EXHAUSTED = "budget_exhausted"
    FAILED = "failed"


class DetectorSignal(Contract):
    id: UUID = Field(default_factory=uuid4)
    detector: str = Field(min_length=1, max_length=120)
    kind: str = Field(min_length=1, max_length=120)
    observed_at: datetime = Field(default_factory=utcnow)
    severity: Severity
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    entity: str = Field(min_length=1, max_length=250)
    summary: str = Field(min_length=1, max_length=2000)
    dimensions: dict[str, str] = Field(default_factory=dict)
    incident_key: str | None = Field(default=None, max_length=250)
    platform_since: datetime | None = None
    platform_facts: list[str] = Field(default_factory=list)
    platform_tables: list[str] = Field(default_factory=list)


class Incident(Contract):
    id: UUID = Field(default_factory=uuid4)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    status: IncidentStatus = IncidentStatus.OPEN
    severity: Severity = Severity.MEDIUM
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    title: str = Field(min_length=1, max_length=250)
    incident_key: str | None = Field(default=None, max_length=250)
    summary: str = Field(default="", max_length=4000)
    signals: list[DetectorSignal] = Field(min_length=1)
    service: str = "unknown"


class Evidence(Contract):
    id: UUID = Field(default_factory=uuid4)
    collected_at: datetime = Field(default_factory=utcnow)
    category: EvidenceCategory
    source: str = Field(min_length=1, max_length=250)
    summary: str = Field(min_length=1, max_length=4000)
    content: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    incident_id: UUID | None = None
    untrusted_text: bool = True


class Hypothesis(Contract):
    id: UUID = Field(default_factory=uuid4)
    created_at: datetime = Field(default_factory=utcnow)
    statement: str = Field(min_length=1, max_length=2000)
    rationale: str = Field(default="", max_length=4000)
    status: HypothesisStatus = HypothesisStatus.PROPOSED
    confidence: float = Field(default=0.25, ge=0.0, le=1.0)
    supporting_evidence_ids: list[UUID] = Field(default_factory=list)
    contradicting_evidence_ids: list[UUID] = Field(default_factory=list)

    @model_validator(mode="after")
    def evidence_sets_are_disjoint_and_unique(self) -> Hypothesis:
        if len(self.supporting_evidence_ids) != len(set(self.supporting_evidence_ids)):
            raise ValueError("supporting evidence IDs must be unique")
        if len(self.contradicting_evidence_ids) != len(set(self.contradicting_evidence_ids)):
            raise ValueError("contradicting evidence IDs must be unique")
        if set(self.supporting_evidence_ids) & set(self.contradicting_evidence_ids):
            raise ValueError("evidence cannot both support and contradict a hypothesis")
        return self


class InvestigationState(Contract):
    id: UUID = Field(default_factory=uuid4)
    incident_id: UUID
    status: InvestigationStatus = InvestigationStatus.READY
    evidence_ids: list[UUID] = Field(default_factory=list)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    supporting_evidence_ids: list[UUID] = Field(default_factory=list)
    contradicting_evidence_ids: list[UUID] = Field(default_factory=list)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    steps: list[str] = Field(default_factory=list)
    completed_checks: list[EvidenceCategory] = Field(default_factory=list)
    tool_calls: int = Field(default=0, ge=0)
    rounds: int = Field(default=0, ge=0)
    budget_total: int = Field(default=12, ge=0, le=1000)
    budget_used: int = Field(default=0, ge=0)
    updated_at: datetime = Field(default_factory=utcnow)
    diagnosis: str | None = None

    @property
    def budget_remaining(self) -> int:
        return max(0, self.budget_total - self.budget_used)


class InvestigationResult(Contract):
    incident_id: UUID
    status: InvestigationStatus
    diagnosis: str
    root_cause: str | None = None
    confidence: float = Field(ge=0.0, le=1.0)
    supporting_evidence_ids: list[UUID] = Field(default_factory=list)
    contradicting_evidence_ids: list[UUID] = Field(default_factory=list)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    steps: list[str] = Field(default_factory=list)
    budget_used: int = Field(ge=0)
    rounds: int = Field(default=0, ge=0)
    tool_calls: int = Field(default=0, ge=0)


class IncidentReport(Contract):
    id: UUID = Field(default_factory=uuid4)
    incident_id: UUID
    generated_at: datetime = Field(default_factory=utcnow)
    status: IncidentStatus
    severity: Severity
    title: str
    what_happened: str = ""
    affected: str = "unknown"
    started_at: datetime | None = None
    causal_chain: list[str] = Field(default_factory=list)
    root_cause: str | None = None
    diagnosis: str
    confidence: float = Field(ge=0.0, le=1.0)
    severity_reason: str = ""
    blast_radius: str = "unknown"
    supporting_evidence_ids: list[UUID] = Field(default_factory=list)
    contradicting_evidence_ids: list[UUID] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    observed_fact_ids: list[UUID] = Field(default_factory=list)
    inference: str = ""
    confirmed_root_cause: bool = False
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    rejected_alternatives: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    human_next_steps: list[str] = Field(default_factory=list)
    investigation_steps: list[str] = Field(default_factory=list)

    @field_validator("supporting_evidence_ids", "contradicting_evidence_ids", "observed_fact_ids")
    @classmethod
    def unique_ids(cls, value: list[UUID]) -> list[UUID]:
        if len(value) != len(set(value)):
            raise ValueError("evidence ID references must be unique")
        return value
