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
        """Answer a role with fixed rules."""
        if role == ModelRole.INVESTIGATOR:
            return self._investigate(payload)
        if role == ModelRole.CHECK_SELECTOR:
            return self._select(payload)
        if role == ModelRole.REPORTER:
            return self._report(payload)
        if role == ModelRole.REMEDIATION_PLANNER:
            return {"option": payload["options"][0]["id"],
                    "reason": "It returns the setting to its last known good value."}
        raise ValueError(f"unsupported model role: {role}")

    def generate(self, role: ModelRole, payload: dict[str, Any], response_type: type[T]) -> T:
        """Mock gateway-compatible call, deliberately bypassing the HTTP gateway."""
        return response_type.model_validate(self.complete_json(role, payload))

    @staticmethod
    def _investigate(payload: dict[str, Any]) -> dict[str, Any]:
        """Propose a cause by matching known patterns. The validator still has to agree."""
        evidence = payload.get("evidence", [])
        configuration_items = [
            item for item in evidence
            if isinstance(item, dict) and item.get("category") == "configuration"
        ]
        metric_items = [
            item for item in evidence
            if isinstance(item, dict) and item.get("category") == "metrics"
        ]
        lineage_items = [
            item for item in evidence
            if isinstance(item, dict) and item.get("category") == "lineage"
        ]
        denied_runs = [
            item for item in evidence
            if isinstance(item, dict) and item.get("category") == "pipeline_history"
            and "permission denied" in str(item.get("content", {}).get("failure_reason")).lower()
        ]
        for change in configuration_items:
            content = change.get("content", {})
            if content.get("permission_change") is True and content.get("after") == "none":
                if denied_runs:
                    return {"hypotheses": [{
                        "statement": (
                            f"Revoking permission on {content.get('resource_table')} caused "
                            "the pipeline jobs to fail."
                        ),
                        "rationale": "Runs were denied access after the audited permission change.",
                        "confidence": 0.91,
                        "supporting_evidence_ids": [
                            change["id"], *(item["id"] for item in denied_runs)
                        ],
                        "contradicting_evidence_ids": [],
                    }]}
                continue
            before, after = content.get("before"), content.get("after")
            setting = content.get("setting")
            if (not isinstance(before, (int, float)) or isinstance(before, bool)
                    or not isinstance(after, (int, float)) or isinstance(after, bool)
                    or after >= before or not isinstance(setting, str)):
                continue
            for metric in metric_items:
                observed = metric.get("content", {})
                current = observed.get("scans_last_minute")
                baseline = observed.get("baseline_scans_last_minute")
                hub = observed.get("hub", "the affected hub")
                if (isinstance(current, (int, float)) and not isinstance(current, bool)
                        and isinstance(baseline, (int, float)) and not isinstance(baseline, bool)
                        and baseline > 0 and current <= baseline * 0.8):
                    supporting = [change.get("id"), metric.get("id")]
                    supporting.extend(item.get("id") for item in lineage_items)
                    return {"hypotheses": [{
                        "statement": (
                            f"Reducing {setting} from {before} to {after} caused "
                            f"scans per minute at {hub} to drop."
                        ),
                        "rationale": (
                            f"The structured audit records {setting} decreasing from {before} "
                            f"to {after}; measured scans were {current} against a baseline of "
                            f"{baseline}. The validator will check timing and lineage."
                        ),
                        "confidence": 0.91,
                        "supporting_evidence_ids": [item for item in supporting if item],
                        "contradicting_evidence_ids": [],
                    }]}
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
        """Pick the first useful check that has not been run."""
        available = payload.get("permitted_checks", [])
        evidence = payload.get("evidence", [])
        completed = {item.get("category") for item in evidence if isinstance(item, dict)}
        candidates = (
            "configuration", "metrics", "logs", "pipeline_history", "lineage",
            "historical_incidents"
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
        """Return the report unchanged."""
        return dict(payload.get("report", {}))
