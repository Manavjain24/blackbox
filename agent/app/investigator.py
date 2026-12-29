"""Bounded multi-round investigation with Python-enforced evidence permissions."""
from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any, Protocol, TypeVar

from pydantic import BaseModel, Field

from app.casefile.store import CaseFile, CaseFileStore
from app.contracts import (
    EvidenceCategory,
    Hypothesis,
    HypothesisStatus,
    Incident,
    InvestigationResult,
    InvestigationState,
    InvestigationStatus,
)
from app.evidence_validation import EvidenceReferenceError, EvidenceRelevanceValidator
from app.models.gateway import ModelProviderError, ModelRole
from app.toolbox.toolbox import EvidenceToolbox, ToolExecutionError, ToolRequest

T = TypeVar("T", bound=BaseModel)


class ModelClient(Protocol):
    """Anything that can answer a role with a validated response: the gateway or the mock."""

    def generate(self, role: ModelRole, payload: dict[str, Any], response_type: type[T]) -> T: ...


class HypothesisResponse(BaseModel):
    """The model's answer when asked what caused the incident."""

    hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=12)


class CheckSelection(BaseModel):
    """The model's answer when asked which check to run next. None means no check would help."""

    category: EvidenceCategory | None = None
    reason: str = Field(default="", max_length=1000)


class Investigator:
    """Collect evidence, ask for a cause, test it, and repeat within fixed limits."""

    def __init__(self, toolbox: EvidenceToolbox, model: ModelClient, *, max_rounds: int = 4,
                 max_tool_calls: int = 6, min_confidence: float = 0.85,
                 minimum_support_categories: int = 2, store: CaseFileStore | None = None,
                 initial_checks: tuple[EvidenceCategory, ...] = (
                     EvidenceCategory.PIPELINE_HISTORY, EvidenceCategory.DATA_FRESHNESS,
                 )) -> None:
        """Set the limits and the confidence that a confirmed cause must reach."""
        if max_rounds < 0 or max_tool_calls < 0:
            raise ValueError("investigation limits cannot be negative")
        if not 0 <= min_confidence <= 1 or minimum_support_categories < 1:
            raise ValueError("invalid confidence policy")
        self.initial_checks = initial_checks
        self.toolbox, self.model, self.max_rounds = toolbox, model, max_rounds
        self.max_tool_calls, self.min_confidence = max_tool_calls, min_confidence
        self.minimum_support_categories, self.store = minimum_support_categories, store
        self.evidence_validator = EvidenceRelevanceValidator(minimum_support_categories)

    def investigate(
        self, incident: Incident, case: CaseFile | None = None
    ) -> tuple[InvestigationResult, CaseFile]:
        """Investigate one incident and return the result with its case file.

        The loop ends when a cause is confirmed, no useful check is left, or a limit is
        reached. A model or database failure ends it safely, without a diagnosis.
        """
        if case is None:
            state = InvestigationState(incident_id=incident.id, status=InvestigationStatus.RUNNING,
                                       budget_total=self.max_tool_calls)
            case = CaseFile(incident=incident, state=state)
        elif case.incident.id != incident.id:
            raise ValueError("case file incident does not match requested incident")
        else:
            state = case.state
            state.status = InvestigationStatus.RUNNING
            state.budget_total = self.max_tool_calls
        case.state = state
        try:
            self._collect_initial(case)
            self._evaluate(case)
            remaining_rounds = max(0, self.max_rounds - state.rounds)
            for _ in range(remaining_rounds):
                if self._is_confirmed(case.state.hypotheses):
                    break
                if state.tool_calls >= self.max_tool_calls:
                    break
                remaining = [category for category in EvidenceCategory
                             if category in self.toolbox.allowed
                             and category not in state.completed_checks]
                if not remaining:
                    break
                selection = self.model.generate(ModelRole.CHECK_SELECTOR,
                    self._model_payload(case)
                    | {"permitted_checks": [item.value for item in remaining]},
                    CheckSelection)
                if selection.category is None:
                    state.steps.append("Check selector found no useful permitted check.")
                    break
                if selection.category not in remaining:
                    # Keep tool permissions in Python and recover from a local model repeating
                    # an already completed check. Pick the next useful category deterministically.
                    priority = (
                        EvidenceCategory.CONFIGURATION,
                        EvidenceCategory.METRICS,
                        EvidenceCategory.LOGS,
                        EvidenceCategory.LINEAGE,
                        EvidenceCategory.HISTORICAL_INCIDENTS,
                        EvidenceCategory.PIPELINE_HISTORY,
                        EvidenceCategory.DATA_FRESHNESS,
                    )
                    selected = next(item for item in priority if item in remaining)
                    state.steps.append(
                        "Check selector returned an unavailable category; "
                        f"continued with permitted check: {selected.value}."
                    )
                    selection.category = selected
                self._collect(case, selection.category)
                state.rounds += 1
                self._evaluate(case)
                self._save(case)
        except (ModelProviderError, ToolExecutionError, EvidenceReferenceError, ValueError) as exc:
            # Keep only safe details, such as the SQLSTATE. Raw errors can hold private data.
            message = str(exc)
            sqlstate = re.search(r"\bSQLSTATE ([0-9A-Z]{5}|unknown)\b", message)
            driver_error = re.search(
                r"\bdriver_error=([A-Za-z][A-Za-z0-9_]{0,63})\b", message
            )
            timeout = re.search(r"evidence check timed out: ([a-z_]+)", message)
            failed_check = re.search(r"evidence check failed: ([a-z_]+):", message)
            if sqlstate:
                error_class = f", database error {driver_error.group(1)}" if driver_error else ""
                detail = f" (SQLSTATE {sqlstate.group(1)}{error_class})"
            elif timeout:
                detail = f" ({timeout.group(1)} check timed out)"
            elif failed_check:
                detail = f" ({failed_check.group(1)} check failed; provider details hidden)"
            else:
                detail = ""
            state.steps.append(
                f"Investigation stopped safely: {type(exc).__name__}{detail}."
            )
            state.status = InvestigationStatus.FAILED
        best = max(state.hypotheses, key=lambda item: item.confidence, default=None)
        confirmed = best is not None and best.status == HypothesisStatus.CONFIRMED
        if confirmed and best:
            diagnosis = best.statement
            root_cause = best.statement
            status = InvestigationStatus.COMPLETE
            confidence = best.confidence
        else:
            diagnosis = "Undetermined: available evidence does not establish a root cause."
            root_cause = None
            status = (
                InvestigationStatus.FAILED
                if state.status == InvestigationStatus.FAILED
                else InvestigationStatus.BUDGET_EXHAUSTED
                if state.tool_calls >= self.max_tool_calls
                else InvestigationStatus.UNDETERMINED
            )
            # An unproven cause is never reported as more likely than not.
            confidence = min(best.confidence, 0.49) if best else 0.0
        state.status, state.diagnosis, state.confidence = status, diagnosis, confidence
        state.updated_at = datetime.now(UTC)
        support = best.supporting_evidence_ids if best else []
        contradict = best.contradicting_evidence_ids if best else []
        result = InvestigationResult(incident_id=incident.id, status=status, diagnosis=diagnosis,
            root_cause=root_cause, confidence=confidence, supporting_evidence_ids=support,
            contradicting_evidence_ids=contradict, hypotheses=state.hypotheses,
            steps=state.steps, budget_used=state.tool_calls, rounds=state.rounds,
            tool_calls=state.tool_calls)
        case.result = result
        self._save(case)
        return result, case

    def _collect_initial(self, case: CaseFile) -> None:
        """Run the opening checks, skipping any that a resumed case already has."""
        for category in self.initial_checks:
            if (
                category in case.state.completed_checks
                or case.state.tool_calls >= self.max_tool_calls
            ):
                continue
            self._collect(case, category)

    def _collect(self, case: CaseFile, category: EvidenceCategory) -> None:
        """Run one permitted check and add its results to the case."""
        state = case.state
        if category not in self.toolbox.allowed:
            raise ValueError("check category is not allowlisted")
        if category in state.completed_checks:
            raise ValueError("duplicate evidence check is not permitted")
        if state.tool_calls >= self.max_tool_calls:
            raise ToolExecutionError("maximum tool call budget exhausted")
        # Count the call before making it, so that a failed check also uses the budget.
        state.tool_calls += 1
        state.budget_used = state.tool_calls
        state.completed_checks.append(category)
        state.steps.append(f"Executed permitted evidence check: {category.value}.")
        self._save(case)
        items = self.toolbox.collect(ToolRequest(category=category, limit=5), case.incident)
        existing_ids = {item.id for item in case.evidence}
        for item in items:
            if item.id in existing_ids:
                raise EvidenceReferenceError(
                    f"duplicate evidence ID returned by provider: {item.id}"
                )
            item.incident_id = case.incident.id
            existing_ids.add(item.id)
            case.evidence.append(item)
        case.state.evidence_ids = [item.id for item in case.evidence]
        self._save(case)

    def _evaluate(self, case: CaseFile) -> None:
        """Ask the model for causes, then let the validator decide the status of each one."""
        response = self.model.generate(
            ModelRole.INVESTIGATOR, self._model_payload(case), HypothesisResponse
        )
        assessments = [
            self.evidence_validator.assess(hypothesis, case.evidence)
            for hypothesis in response.hypotheses
        ]
        case.state.hypotheses = response.hypotheses
        for hypothesis, assessment in zip(case.state.hypotheses, assessments, strict=True):
            hypothesis.supporting_evidence_ids = assessment.supporting_ids
            hypothesis.contradicting_evidence_ids = assessment.contradicting_ids
            if assessment.conflicting:
                hypothesis.status = HypothesisStatus.INCONCLUSIVE
                hypothesis.confidence = min(hypothesis.confidence, 0.49)
            elif assessment.causal_chain_valid and hypothesis.confidence >= self.min_confidence:
                hypothesis.status = HypothesisStatus.CONFIRMED
                # Report what the evidence proves, not how the model phrased it.
                hypothesis.statement = assessment.verified_statement or hypothesis.statement
            elif assessment.causal_chain_valid:
                hypothesis.status = HypothesisStatus.SUPPORTED
            else:
                hypothesis.status = HypothesisStatus.INCONCLUSIVE
                hypothesis.confidence = min(hypothesis.confidence, 0.49)
            if assessment.reasons:
                hypothesis.rationale = (
                    hypothesis.rationale + " " + " ".join(assessment.reasons)
                ).strip()
        best = max(case.state.hypotheses, key=lambda item: item.confidence, default=None)
        if best:
            case.state.supporting_evidence_ids = list(best.supporting_evidence_ids)
            case.state.contradicting_evidence_ids = list(best.contradicting_evidence_ids)
            case.state.confidence = best.confidence
            case.state.diagnosis = best.statement
        self._save(case)

    @staticmethod
    def _is_confirmed(hypotheses: list[Hypothesis]) -> bool:
        """Whether any cause has been proven."""
        return any(item.status == HypothesisStatus.CONFIRMED for item in hypotheses)

    @staticmethod
    def _model_payload(case: CaseFile) -> dict[str, Any]:
        """Build the view of the case that the model is given."""
        return {
            "incident": {"id": str(case.incident.id), "service": case.incident.service,
                         "severity": case.incident.severity.value,
                         "signals": [
                             signal.model_dump(mode="json")
                             for signal in case.incident.signals
                         ]},
            "evidence": [{"id": str(item.id), "category": item.category.value,
                          "summary": item.summary, "content": item.content}
                         for item in case.evidence],
            "hypotheses": [item.model_dump(mode="json") for item in case.state.hypotheses],
        }

    def _save(self, case: CaseFile) -> None:
        """Save progress, if a store was provided."""
        case.state.updated_at = datetime.now(UTC)
        if self.store:
            self.store.save(case)
