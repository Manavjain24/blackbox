"""Turn a confirmed cause into an approval package, then stop.

This package only writes text for a human. It is given evidence and a model, never a database
connection, so there is nothing here that could carry out the fix it recommends.
"""
from __future__ import annotations

from typing import Any, Protocol, TypeVar

from pydantic import BaseModel, Field

from app.casefile.store import CaseFile
from app.contracts import (
    ApprovalGate,
    ApprovalStatus,
    Evidence,
    HypothesisStatus,
    IncidentReport,
    RemediationPlan,
)
from app.evidence_validation import EvidenceRelevanceValidator
from app.models.gateway import ModelProviderError, ModelRole
from app.remediation.playbooks import Playbook, change_in_force, playbook_for, same_value
from app.reporting.validation import validate_report_evidence

T = TypeVar("T", bound=BaseModel)

PENDING_REASON = (
    "The agent has stopped here. A fix is proposed below, nothing has been changed, and nothing "
    "will change until a human approves it and carries it out."
)


class PlannerModel(Protocol):
    """Anything that can choose between the offered options."""

    def generate(self, role: ModelRole, payload: dict[str, Any], response_type: type[T]) -> T: ...


class OptionSelection(BaseModel):
    """The model's whole say in the fix: one option and a reason."""

    option: str
    reason: str = Field(default="", max_length=1000)


class RemediationPlanner:
    """Python builds every option from evidence; the model only picks one of them."""

    def __init__(self, model: PlannerModel, validator: EvidenceRelevanceValidator) -> None:
        """Use the same validator as the diagnosis, so both agree on the cause."""
        self.model, self.validator = model, validator

    def prepare(self, case: CaseFile, report: IncidentReport) -> IncidentReport:
        """Return the report with its approval package. Never raises for a model failure."""
        plan, reason = self._plan(case, report)
        fields: dict[str, Any] = {
            "remediation": plan,
            "approval": ApprovalGate(
                status=(ApprovalStatus.PENDING_HUMAN_APPROVAL if plan
                        else ApprovalStatus.NO_CHANGE_PROPOSED),
                reason=reason,
            ),
        }
        if plan:
            fields["human_next_steps"] = [
                "Read the proposed fix, its risks and its rollback, then approve or reject it.",
                "If approved, a platform administrator carries out the steps by hand.",
                "Run the validation checks afterwards and roll back if a trigger is met.",
            ]
        packaged = IncidentReport.model_validate(
            {name: getattr(report, name) for name in IncidentReport.model_fields} | fields
        )
        validate_report_evidence(packaged, {item.id for item in case.evidence})
        return packaged

    def _plan(
        self, case: CaseFile, report: IncidentReport
    ) -> tuple[RemediationPlan | None, str]:
        """Return a plan, or None, with the reason shown to the human either way."""
        if not report.confirmed_root_cause:
            return None, ("No fix is proposed because the root cause is not confirmed. A human "
                          "needs to continue the investigation.")
        change = self._confirmed_change(case, report)
        if change is None:
            return None, ("No fix is proposed because the confirmed cause is not a recorded "
                          "change that can be reversed. A human needs to repair it.")
        latest = change_in_force(change, case.evidence)
        if same_value(latest.content.get("after"), change.content.get("before")):
            return None, (f"No fix is proposed because {change.content.get('setting')} was "
                          f"already returned to {change.content.get('before')} at "
                          f"{latest.content.get('changed_at')}. Confirm that service recovered.")
        playbook = playbook_for(change, latest, case)
        if playbook is None:
            return None, ("No fix is proposed because there is no reviewed playbook for this "
                          "kind of change. A human needs to plan the repair.")
        selected, reason, selected_by = self._select(case, report, playbook)
        return playbook.build(selected, reason, selected_by), PENDING_REASON

    def _confirmed_change(self, case: CaseFile, report: IncidentReport) -> Evidence | None:
        """Re-check the confirmed cause and return the one change that it blames."""
        for hypothesis in report.hypotheses:
            if (hypothesis.status == HypothesisStatus.CONFIRMED
                    and hypothesis.statement == report.root_cause):
                accused = self.validator.assess(hypothesis, case.evidence).accused_id
                return next((item for item in case.evidence if item.id == accused), None)
        return None

    def _select(
        self, case: CaseFile, report: IncidentReport, playbook: Playbook
    ) -> tuple[str, str, str]:
        """Return the chosen option, the reason, and whether the model or a default chose it."""
        options = [item.option for item in playbook.choices]
        default = options[0].id
        if len(options) == 1:
            return default, "It is the only reviewed option for this change.", "default"
        supporting = set(playbook.evidence_ids)
        payload = {
            "incident": {"id": str(case.incident.id), "service": case.incident.service,
                         "severity": case.incident.severity.value,
                         "signals": [signal.model_dump(mode="json")
                                     for signal in case.incident.signals]},
            "evidence": [{"id": str(item.id), "category": item.category.value,
                          "summary": item.summary, "content": item.content}
                         for item in case.evidence if item.id in supporting],
            "root_cause": report.root_cause,
            "options": [item.model_dump(mode="json") for item in options],
        }
        try:
            answer = self.model.generate(ModelRole.REMEDIATION_PLANNER, payload, OptionSelection)
        except (ModelProviderError, ValueError):
            return default, ("The model gave no usable answer, so the standard option for this "
                             "kind of change was used."), "default"
        if answer.option not in {item.id for item in options}:
            return default, ("The model named an option that was not offered, so the standard "
                             "option for this kind of change was used."), "default"
        return answer.option, answer.reason.strip(), "model"
