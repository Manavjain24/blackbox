"""Evidence reference validation for model-generated report fields."""
from __future__ import annotations

from uuid import UUID

from app.contracts import IncidentReport
from app.investigator import EvidenceReferenceError


def validate_report_evidence(report: IncidentReport, available_ids: set[UUID]) -> None:
    """Reject any report citation that does not resolve to case-file evidence."""
    refs = set(report.supporting_evidence_ids + report.contradicting_evidence_ids
               + report.observed_fact_ids)
    refs.update(item.id for item in report.evidence)
    if report.remediation is not None:
        refs.update(report.remediation.evidence_ids)
    for hypothesis in report.hypotheses:
        refs.update(hypothesis.supporting_evidence_ids)
        refs.update(hypothesis.contradicting_evidence_ids)
    unknown = refs - available_ids
    if unknown:
        raise EvidenceReferenceError(
            f"report cited unknown evidence IDs: {sorted(map(str, unknown))}"
        )
