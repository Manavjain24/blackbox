"""Build and validate machine-readable incident reports."""
from __future__ import annotations

from typing import Any, Protocol, TypeVar

from pydantic import BaseModel

from app.casefile.store import CaseFile
from app.contracts import (
    HypothesisStatus,
    IncidentReport,
    IncidentStatus,
    InvestigationResult,
)
from app.investigator import EvidenceReferenceError
from app.models.gateway import ModelProviderError, ModelRole
from app.reporting.validation import validate_report_evidence

T = TypeVar("T", bound=BaseModel)


class ReporterModel(Protocol):
    """Anything that can draft a report."""

    def generate(self, role: ModelRole, payload: dict[str, Any], response_type: type[T]) -> T: ...


def baseline_report(case: CaseFile, result: InvestigationResult) -> IncidentReport:
    """Build the full report in Python, using only the case file and the result."""
    confirmed = result.root_cause is not None
    rejected = [item.statement for item in result.hypotheses
                if item.status == HypothesisStatus.REFUTED]
    missing = (
        [
            "A successful recovery run confirming the affected job recovered.",
            "A current downstream watermark confirming data freshness recovered.",
        ]
        if confirmed
        else ["Causal evidence linking the observed symptoms to a specific change or dependency."]
    )
    return IncidentReport(
        incident_id=case.incident.id,
        status=IncidentStatus.DIAGNOSED if confirmed else IncidentStatus.UNDETERMINED,
        severity=case.incident.severity,
        title=case.incident.title,
        what_happened=case.incident.summary or result.diagnosis,
        affected=case.incident.service,
        started_at=min(
            (signal.platform_since or signal.observed_at for signal in case.incident.signals),
            default=None,
        ),
        causal_chain=_causal_chain(case, set(result.supporting_evidence_ids)) if confirmed else [],
        root_cause=result.root_cause,
        diagnosis=result.diagnosis,
        confidence=result.confidence,
        severity_reason=f"Detector classified the incident as {case.incident.severity.value}.",
        blast_radius=case.incident.service,
        supporting_evidence_ids=result.supporting_evidence_ids,
        contradicting_evidence_ids=result.contradicting_evidence_ids,
        evidence=list(case.evidence),
        observed_fact_ids=[item.id for item in case.evidence],
        inference=("Root cause confirmed by corroborating evidence." if confirmed
                   else "A stale-data symptom is observed; the cause remains unresolved."),
        confirmed_root_cause=confirmed,
        hypotheses=list(result.hypotheses),
        rejected_alternatives=rejected,
        missing_evidence=missing,
        human_next_steps=(
            ["Review the cited change and confirm its intended state.",
             "Verify recovery with a successful affected job and current downstream data."]
            if confirmed else
            ["Inspect upstream job and service logs around the first stale watermark.",
             "Check configuration and permission audit records for the affected time window."]
        ),
        investigation_steps=list(result.steps),
    )


def _causal_chain(case: CaseFile, supporting_ids: set) -> list[str]:
    """Describe, in order, how the change led to the symptom."""
    evidence = [item for item in case.evidence if item.id in supporting_ids]
    configs = [item for item in evidence if item.category.value == "configuration"]
    pipelines = [item for item in evidence if item.category.value == "pipeline_history"]
    freshness = [item for item in evidence if item.category.value == "data_freshness"]
    chain = []
    if configs:
        config = configs[0]
        setting = config.content.get("setting", "A setting")
        chain.append(
            f"{setting} changed from {config.content.get('before')} "
            f"to {config.content.get('after')} before the related execution."
        )
    failed = {
        str(item.content.get("job")): item.content.get("failure_reason") for item in pipelines
        if item.content.get("job") and item.content.get("status") == "failed"
    }
    if configs and failed:
        chain.extend(f"Job {job} then failed: {reason or 'no reason recorded'}."
                     for job, reason in sorted(failed.items()))
    elif len(pipelines) > 1 and len(failed) > 1:
        upstream, downstream = pipelines[0], pipelines[1]
        chain.append(
            f"The {upstream.content.get('job', 'upstream')} execution failed before the "
            f"dependent {downstream.content.get('job', 'downstream')} execution."
        )
    elif pipelines:
        pipeline = pipelines[0]
        chain.append(
            f"The {pipeline.content.get('job', 'affected')} execution was recorded as "
            f"{pipeline.content.get('status', 'failed')}."
        )
    if freshness:
        lag = freshness[0].content.get("watermark_lag_minutes", "unknown")
        chain.append(f"The related output watermark was {lag} minutes behind its interval.")
    return chain


def generate_report(case: CaseFile, result: InvestigationResult,
                    model: ReporterModel | None = None) -> IncidentReport:
    """Generate a report, retry one bad citation, and fail closed if still invalid."""
    baseline = baseline_report(case, result)
    available = {item.id for item in case.evidence}
    if model is None:
        validate_report_evidence(baseline, available)
        return baseline
    report_input = baseline.model_dump(mode="json")
    # Evidence objects always resolve from the case file after the model response.
    report_input["evidence"] = []
    payload = {
        "report": report_input,
        "available_evidence_ids": [str(item) for item in available],
        "evidence": [item.model_dump(mode="json") for item in case.evidence],
    }
    for attempt in range(2):
        try:
            report = model.generate(ModelRole.REPORTER, payload, IncidentReport)
            validate_report_evidence(report, available)
            # Resolve report evidence from the case file; model-provided text is never canonical.
            report.evidence = list(case.evidence)
            report.title = baseline.title
            report.status = baseline.status
            report.severity = baseline.severity
            report.affected = baseline.affected
            report.started_at = baseline.started_at
            report.blast_radius = baseline.blast_radius
            report.severity_reason = baseline.severity_reason
            report.root_cause = result.root_cause
            report.diagnosis = result.diagnosis
            report.confidence = result.confidence
            report.confirmed_root_cause = baseline.confirmed_root_cause
            report.supporting_evidence_ids = list(result.supporting_evidence_ids)
            report.contradicting_evidence_ids = list(result.contradicting_evidence_ids)
            report.observed_fact_ids = list(baseline.observed_fact_ids)
            report.hypotheses = list(result.hypotheses)
            report.causal_chain = list(baseline.causal_chain)
            report.what_happened = baseline.what_happened
            report.inference = baseline.inference
            report.rejected_alternatives = list(baseline.rejected_alternatives)
            report.missing_evidence = list(baseline.missing_evidence)
            report.human_next_steps = list(baseline.human_next_steps)
            report.investigation_steps = list(baseline.investigation_steps)
            return report
        except ModelProviderError:
            # Provider outages do not imply invalid evidence. The deterministic
            # baseline already resolves every reference against the case file.
            validate_report_evidence(baseline, available)
            return baseline
        except (EvidenceReferenceError, ValueError):
            if attempt == 0:
                payload["validation_error"] = (
                    "Prior response cited unavailable evidence; cite only supplied IDs."
                )
    # Strip unsupported citations and fail closed after repeated invalid output.
    fallback = baseline.model_copy(update={
        "status": IncidentStatus.UNDETERMINED,
        "diagnosis": "Undetermined: generated report failed evidence-reference validation.",
        "root_cause": None,
        "causal_chain": [],
        "confirmed_root_cause": False,
        "confidence": 0.0,
        "supporting_evidence_ids": [],
        "contradicting_evidence_ids": [],
        "hypotheses": [],
        "rejected_alternatives": [],
        "inference": "Cause remains undetermined because report evidence validation failed.",
        "missing_evidence": baseline.missing_evidence + ["A valid evidence-linked report."],
    })
    validate_report_evidence(fallback, available)
    return fallback
