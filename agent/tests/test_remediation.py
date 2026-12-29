"""Level 2: the recommendation, the approval package, and the gate where the agent stops."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.casefile.store import JsonCaseFileStore
from app.contracts import (
    ApprovalGate,
    ApprovalStatus,
    DetectorSignal,
    Evidence,
    EvidenceCategory,
    IncidentReport,
    Severity,
)
from app.detector_client import StaticDetectorClient
from app.investigator import Investigator
from app.models.gateway import (
    ModelProviderError,
    ModelRole,
    _local_prompt,
    _local_schema,
    hosted_safe_payload,
)
from app.models.mock import DeterministicMockModel
from app.orchestrator import IncidentOrchestrator
from app.reporting.renderer import render_html, render_json
from app.toolbox.toolbox import EvidenceToolbox

START = datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
CHECKS = (EvidenceCategory.PIPELINE_HISTORY, EvidenceCategory.CONFIGURATION,
          EvidenceCategory.METRICS, EvidenceCategory.LINEAGE)


def at(minute: int) -> str:
    return (START + timedelta(minutes=minute)).isoformat()


def batch(minute: int, before: object, after: object, setting: str = "ingest.batch_size") -> dict:
    return {"setting": setting, "before": before, "after": after, "job": "ingest_scans",
            "changed_at": at(minute), "changed_by": "admin", "source_table": "ops.changes"}


def permission(minute: int, before: str = "read", after: str = "none",
               table: str = "logistics.package_scans") -> dict:
    return {"setting": f"permission:{table}", "permission_change": True, "before": before,
            "after": after, "resource_table": table, "grantee": "pipeline",
            "changed_at": at(minute), "changed_by": "admin", "source_table": "ops.changes"}


def denied(job: str) -> dict:
    return {"job": job, "service": job, "status": "failed", "finished_at": at(2),
            "failure_reason": "permission denied for table package_scans"}


SCANS = {"hub": "BOM", "job": "publish_metrics", "scans_last_minute": 11,
         "baseline_scans_last_minute": 100.0, "observed_at": at(2),
         "source_table": "logistics.hub_metrics"}
LINEAGE = [{"component": "job:publish_metrics", "reads_from": "job:build_eta"},
           {"component": "job:build_eta", "reads_from": "job:ingest_scans"},
           {"component": "job:publish_metrics", "reads_from": "job:ingest_scans"}]


class Provider:
    def __init__(self, changes: list[dict], runs: list[dict] | None = None) -> None:
        self.rows = {EvidenceCategory.CONFIGURATION: changes,
                     EvidenceCategory.PIPELINE_HISTORY: runs or [],
                     EvidenceCategory.METRICS: [SCANS], EvidenceCategory.LINEAGE: LINEAGE}

    def collect(self, category, incident, limit, timeout_seconds) -> list[Evidence]:
        return [Evidence(category=category, source="test", summary=category.value, content=row)
                for row in self.rows.get(category, [])]


class Model(DeterministicMockModel):
    """The mock model, with a chosen answer to the remediation question."""

    def __init__(self, answer: dict | Exception | None = None) -> None:
        self.answer, self.asked = answer, []

    def generate(self, role, payload, response_type):
        if role == ModelRole.REMEDIATION_PLANNER:
            self.asked.append(payload)
            if isinstance(self.answer, Exception):
                raise self.answer
            if self.answer is not None:
                return response_type.model_validate(self.answer)
        return super().generate(role, payload, response_type)


def run(tmp_path: Path, provider: Provider, model: Model | None = None) -> IncidentReport:
    signal = DetectorSignal(detector="platform-detector", kind="platform_anomaly",
                            severity=Severity.MEDIUM, entity="logistics.hub_metrics",
                            incident_key="INC-1", summary="BOM shows 11 scans",
                            observed_at=START + timedelta(minutes=3))
    return IncidentOrchestrator(
        StaticDetectorClient([signal]),
        Investigator(EvidenceToolbox(provider), model or Model(), initial_checks=CHECKS),
        JsonCaseFileStore(tmp_path), use_reporter_model=False,
    ).run()[0]


def test_setting_change_produces_a_complete_package_and_stops(tmp_path: Path) -> None:
    report = run(tmp_path, Provider([batch(1, 500, 5)]))
    plan = report.remediation
    assert report.approval.status == ApprovalStatus.PENDING_HUMAN_APPROVAL
    assert report.approval.changes_applied is False and report.approval.decision is None
    assert (plan.current_value, plan.proposed_value) == ("5", "500")
    assert plan.steps[0].command == (
        "UPDATE ops.config SET value = '500' WHERE key = 'ingest.batch_size' AND value = '5';")
    assert plan.rollback_steps[0].command == (
        "UPDATE ops.config SET value = '5' WHERE key = 'ingest.batch_size' AND value = '500';")
    assert plan.risks and plan.preconditions and plan.rollback_triggers
    assert "BOM at least 80 (usually 100)" in plan.validation[0].expected
    assert any("build_eta, publish_metrics" in item for item in plan.impact)
    assert set(plan.evidence_ids) <= {item.id for item in report.evidence}
    assert JsonCaseFileStore(tmp_path).load(report.incident_id).report == report


def test_revoked_permission_is_restored_with_nothing_wider(tmp_path: Path) -> None:
    plan = run(tmp_path, Provider([permission(1)], [denied("build_eta")])).remediation
    assert plan.steps[0].command == "GRANT SELECT ON logistics.package_scans TO pipeline;"
    assert plan.rollback_steps[0].command == (
        "REVOKE SELECT ON logistics.package_scans FROM pipeline;")
    assert plan.risks[0].level == "high"


def test_undetermined_cause_gets_no_fix(tmp_path: Path) -> None:
    model = Model()
    report = run(tmp_path, Provider([]), model)
    assert report.remediation is None and not model.asked
    assert report.approval.status == ApprovalStatus.NO_CHANGE_PROPOSED
    page = render_html(report)
    assert "No change proposed" in page and "Waiting for human approval" not in page


def test_change_that_was_already_repaired_gets_no_fix(tmp_path: Path) -> None:
    report = run(tmp_path, Provider([batch(5, 5, 500), batch(1, 500, 5)]))
    assert report.confirmed_root_cause and report.remediation is None
    assert "already returned to 500" in report.approval.reason


def test_an_earlier_cycle_of_the_change_is_not_mistaken_for_its_repair(tmp_path: Path) -> None:
    report = run(tmp_path, Provider([batch(1, 500, 5), batch(-5, 5, 500), batch(-9, 500, 5)]))
    assert report.remediation.proposed_value == "500"


def test_model_may_choose_another_offered_option(tmp_path: Path) -> None:
    model = Model({"option": "restore_in_two_stages", "reason": "A smaller burst is safer."})
    plan = run(tmp_path, Provider([batch(1, 500, 5)]), model).remediation
    assert len(model.asked) == 1
    assert plan.selected_by == "model" and plan.proposed_value == "252, then 500"
    assert "value = '252'" in plan.steps[0].command
    assert "AND value = '252'" in plan.steps[2].command


@pytest.mark.parametrize("answer", [
    ModelProviderError("offline"), {"option": "drop_all_tables", "reason": "x"},
])
def test_unusable_model_answer_falls_back_to_the_standard_option(tmp_path, answer) -> None:
    plan = run(tmp_path, Provider([batch(1, 500, 5)]), Model(answer)).remediation
    assert plan.selected_by == "default" and plan.selected_option == "restore_previous_value"
    assert "drop_all_tables" not in plan.model_dump_json()


def test_untrusted_names_never_reach_a_command(tmp_path: Path) -> None:
    change = batch(1, 500, 5, setting="ingest.batch_size' OR '1'='1")
    plan = run(tmp_path, Provider([change])).remediation
    steps = [*plan.preconditions, *plan.steps, *plan.rollback_steps]
    assert not any(item.command for item in steps)


def test_html_shows_every_part_and_escapes_model_text(tmp_path: Path) -> None:
    model = Model({"option": "restore_previous_value", "reason": "<script>alert(1)</script>"})
    report = run(tmp_path, Provider([batch(1, 500, 5)]), model)
    page = render_html(report)
    for heading in ("Waiting for human approval", "Changes applied by the agent: none",
                    "Recommended fix", "Risks", "Impact", "Validation", "Rollback",
                    "Approval decision"):
        assert heading in page
    assert "<script>" not in page
    assert '"changes_applied": false' in render_json(report)


def test_contracts_cannot_record_an_applied_change_or_an_ungated_fix(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        ApprovalGate(changes_applied=True)
    with pytest.raises(ValidationError):
        ApprovalGate(decision="approved")
    report = run(tmp_path, Provider([batch(1, 500, 5)]))
    with pytest.raises(ValidationError):
        IncidentReport.model_validate(report.model_dump() | {"approval": ApprovalGate()})


def test_local_model_is_asked_one_closed_question(tmp_path: Path) -> None:
    model = Model()
    run(tmp_path, Provider([batch(1, 500, 5)]), model)
    payload = model.asked[0]
    prompt, names = _local_prompt(ModelRole.REMEDIATION_PLANNER, payload)
    schema = _local_schema(ModelRole.REMEDIATION_PLANNER, payload, names)
    assert schema["properties"]["option"]["enum"] == [
        "restore_previous_value", "restore_in_two_stages"]
    assert "Root cause: Changing ingest.batch_size from 500 to 5" in prompt
    assert hosted_safe_payload(payload)["options"] == [
        {"id": "restore_previous_value"}, {"id": "restore_in_two_stages"}]
