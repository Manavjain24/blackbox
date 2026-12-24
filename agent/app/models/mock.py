"""Deterministic role-based model provider used by the CLI and tests only."""
from __future__ import annotations

from typing import Any, TypeVar

from pydantic import BaseModel

from app.contracts import EvidenceCategory
from app.models.gateway import ModelRole

T = TypeVar("T", bound=BaseModel)


class DeterministicMockModel:
    """Return structured hypotheses, check selections, and reports without a live LLM."""
    name = "deterministic-mock"

    def complete_json(self, role: ModelRole, payload: dict[str, Any]) -> dict[str, Any]:
        if role == ModelRole.INVESTIGATOR:
            return self._investigate(payload)
        if role == ModelRole.CHECK_SELECTOR:
            return self._select(payload)
        if role == ModelRole.REPORTER:
            return self._report(payload)
        raise ValueError(f"unsupported model role: {role}")

    def generate(self, role: ModelRole, payload: dict[str, Any], response_type: type[T]) -> T:
        """Mock gateway-compatible call, deliberately bypassing the HTTP gateway."""
        return response_type.model_validate(self.complete_json(role, payload))

    @staticmethod
    def _investigate(payload: dict[str, Any]) -> dict[str, Any]:
        evidence = payload.get("evidence", [])
        rows = {item.get("category"): item for item in evidence if isinstance(item, dict)}
        config = rows.get(EvidenceCategory.CONFIGURATION.value)
        pipeline = rows.get(EvidenceCategory.PIPELINE_HISTORY.value)
        support = []
        if isinstance(config, dict) and config.get("content", {}).get("changed_before_failure"):
            support.append(config["id"])
            if pipeline and pipeline.get("content", {}).get("status") == "failed":
                support.append(pipeline["id"])
            statement = "A request-timeout configuration reduction caused the pipeline failures."
            confidence = 0.91 if pipeline else 0.78
            rationale = (
                "The audit records a timeout reduction before failed runs; "
                "both are directly evidenced."
            )
        else:
            freshness = rows.get(EvidenceCategory.DATA_FRESHNESS.value)
            if freshness and freshness.get("content", {}).get("watermark_lag_minutes"):
                support.append(freshness["id"])
            statement = (
                "The cause of the stale pipeline data is undetermined from available evidence."
            )
            confidence = 0.2
            rationale = (
                "Freshness is observed, but no causal evidence identifies a failure source."
            )
        return {"hypotheses": [{
            "statement": statement, "rationale": rationale, "confidence": confidence,
            "supporting_evidence_ids": support, "contradicting_evidence_ids": [],
        }]}

    @staticmethod
    def _select(payload: dict[str, Any]) -> dict[str, Any]:
        available = payload.get("permitted_checks", [])
        evidence = payload.get("evidence", [])
        completed = {item.get("category") for item in evidence if isinstance(item, dict)}
        candidates = (
            "configuration", "logs", "pipeline_history", "lineage", "historical_incidents"
        )
        for candidate in candidates:
            if candidate in available and candidate not in completed:
                return {
                    "category": candidate,
                    "reason": "This check can test a missing causal link.",
                }
        return {"category": None, "reason": "No useful permitted check remains."}

    @staticmethod
    def _report(payload: dict[str, Any]) -> dict[str, Any]:
        return dict(payload.get("report", {}))
