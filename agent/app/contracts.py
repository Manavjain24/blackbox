"""Provider- and storage-independent contracts for incident investigations."""
from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def utcnow() -> datetime:
    """Return the current time with an explicit UTC timezone."""
    return datetime.now(UTC)


class Contract(BaseModel):
    """Base for every contract: unknown fields are rejected and assignments are re-validated."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class Severity(StrEnum):
    """How serious an incident is, from least to most."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentStatus(StrEnum):
    """Where an incident is in its life."""

    OPEN = "open"
    INVESTIGATING = "investigating"
    DIAGNOSED = "diagnosed"
    UNDETERMINED = "undetermined"
    CLOSED = "closed"


class EvidenceCategory(StrEnum):
    """The fixed menu of evidence. All but the detector signal are checks the agent may run."""

    DETECTOR_SIGNAL = "detector_signal"
    PIPELINE_HISTORY = "pipeline_history"
    LOGS = "logs"
    DATA_FRESHNESS = "data_freshness"
    CONFIGURATION = "configuration"
    LINEAGE = "lineage"
    HISTORICAL_INCIDENTS = "historical_incidents"
    METRICS = "metrics"


class HypothesisStatus(StrEnum):
    """What the evidence says about one proposed cause."""

    PROPOSED = "proposed"
    INVESTIGATING = "investigating"
    SUPPORTED = "supported"
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"


class InvestigationStatus(StrEnum):
    """How an investigation is going, or how it ended."""

    READY = "ready"
    RUNNING = "running"
    COMPLETE = "complete"
    UNDETERMINED = "undetermined"
    BUDGET_EXHAUSTED = "budget_exhausted"
    FAILED = "failed"


class RiskLevel(StrEnum):
    """How serious a remediation risk is."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ApprovalStatus(StrEnum):
    """The only two ways the agent can finish. Neither one means that a fix was applied."""

    PENDING_HUMAN_APPROVAL = "pending_human_approval"
    NO_CHANGE_PROPOSED = "no_change_proposed"


class DetectorSignal(Contract):
    """One anomaly reported by a detector."""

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
    """One or more related signals, investigated together."""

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
    """One fact collected by a check. Reports cite it by ID, and its text is never trusted."""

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
    """A proposed cause, with the evidence for and against it."""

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
        """Stop one item from being counted twice or used on both sides."""
        if len(self.supporting_evidence_ids) != len(set(self.supporting_evidence_ids)):
            raise ValueError("supporting evidence IDs must be unique")
        if len(self.contradicting_evidence_ids) != len(set(self.contradicting_evidence_ids)):
            raise ValueError("contradicting evidence IDs must be unique")
        if set(self.supporting_evidence_ids) & set(self.contradicting_evidence_ids):
            raise ValueError("evidence cannot both support and contradict a hypothesis")
        return self


class InvestigationState(Contract):
    """Progress so far, saved after each step."""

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
        """How many evidence checks are still allowed."""
        return max(0, self.budget_total - self.budget_used)


class InvestigationResult(Contract):
    """The outcome. root_cause is set only when the cause was confirmed."""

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


class RemediationOption(Contract):
    """One way to fix the confirmed cause; built in Python, never written by a model."""

    id: str = Field(min_length=1, max_length=60)
    summary: str = Field(min_length=1, max_length=500)
    trade_off: str = Field(min_length=1, max_length=500)


class RemediationStep(Contract):
    """An instruction for a human. The command is text to review; the agent cannot run it."""

    instruction: str = Field(min_length=1, max_length=1000)
    command: str | None = Field(default=None, max_length=1000)


class RemediationRisk(Contract):
    """Something that could go wrong with the fix, and how to reduce it."""

    risk: str = Field(min_length=1, max_length=1000)
    level: RiskLevel
    mitigation: str = Field(min_length=1, max_length=1000)


class ValidationCheck(Contract):
    """How a human can tell that the fix worked."""

    check: str = Field(min_length=1, max_length=1000)
    expected: str = Field(min_length=1, max_length=1000)
    query: str | None = Field(default=None, max_length=2000)


class RemediationPlan(Contract):
    """A proposed fix. It describes work for a human and carries no way to perform it."""

    summary: str = Field(min_length=1, max_length=1000)
    target: str = Field(min_length=1, max_length=250)
    current_value: str
    proposed_value: str
    selected_option: str
    selected_by: Literal["model", "default"]
    selection_reason: str = Field(default="", max_length=1000)
    options: list[RemediationOption] = Field(min_length=1)
    preconditions: list[RemediationStep] = Field(min_length=1)
    steps: list[RemediationStep] = Field(min_length=1)
    risks: list[RemediationRisk] = Field(min_length=1)
    impact: list[str] = Field(min_length=1)
    validation: list[ValidationCheck] = Field(min_length=1)
    rollback_triggers: list[str] = Field(min_length=1)
    rollback_steps: list[RemediationStep] = Field(min_length=1)
    evidence_ids: list[UUID] = Field(min_length=1)

    @model_validator(mode="after")
    def selected_option_was_offered(self) -> RemediationPlan:
        """Reject a selection that Python did not offer."""
        if self.selected_option not in {item.id for item in self.options}:
            raise ValueError("selected remediation option was not offered")
        return self


class ApprovalGate(Contract):
    """Where the agent stops. No value of this contract can say that a change was made."""

    status: ApprovalStatus = ApprovalStatus.NO_CHANGE_PROPOSED
    reason: str = "No remediation has been prepared."
    changes_applied: Literal[False] = False
    # Left empty by the agent. Only a human fills these in, outside the agent.
    decision: None = None
    decided_by: None = None
    decided_at: None = None


class IncidentReport(Contract):
    """The final output: the diagnosis, its evidence and the approval package."""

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
    remediation: RemediationPlan | None = None
    approval: ApprovalGate = Field(default_factory=ApprovalGate)

    @model_validator(mode="after")
    def gate_matches_remediation(self) -> IncidentReport:
        """Allow a fix only for a confirmed cause, and only with the gate pending."""
        pending = self.approval.status == ApprovalStatus.PENDING_HUMAN_APPROVAL
        if pending != (self.remediation is not None):
            raise ValueError("approval gate must be pending exactly when a fix is proposed")
        if self.remediation is not None and not self.confirmed_root_cause:
            raise ValueError("a fix can only be proposed for a confirmed root cause")
        return self

    @field_validator("supporting_evidence_ids", "contradicting_evidence_ids", "observed_fact_ids")
    @classmethod
    def unique_ids(cls, value: list[UUID]) -> list[UUID]:
        """Reject repeated citations."""
        if len(value) != len(set(value)):
            raise ValueError("evidence ID references must be unique")
        return value
