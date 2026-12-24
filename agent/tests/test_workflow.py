"""Behavior tests for the mock-driven Level 1 incident workflow."""
from pathlib import Path
from typing import Protocol
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.casefile.store import CaseFile, JsonCaseFileStore
from app.config import Settings
from app.contracts import (
    DetectorSignal,
    Evidence,
    EvidenceCategory,
    Hypothesis,
    HypothesisStatus,
    Incident,
    IncidentStatus,
    InvestigationState,
    InvestigationStatus,
    Severity,
)
from app.detector_client import DetectorClient, StaticDetectorClient, group_signals
from app.evidence_validation import EvidenceRelevanceValidator
from app.investigator import EvidenceReferenceError, Investigator
from app.models.gateway import (
    ModelGateway,
    ModelProviderError,
    ModelRole,
    OllamaProvider,
    hosted_safe_payload,
)
from app.models.mock import DeterministicMockModel
from app.orchestrator import IncidentOrchestrator
from app.reporting.builder import baseline_report, generate_report
from app.reporting.renderer import render_html, render_json
from app.reporting.validation import validate_report_evidence
from app.toolbox import EvidenceToolbox, MockEvidenceProvider, ToolRequest
from app.toolbox.postgres import _mask_value


def signal(scenario: str = "scenario-a") -> DetectorSignal:
    cause = scenario in {"scenario-a", "demo-scenario-a"}
    return DetectorSignal(
        detector="test-monitor",
        kind="pipeline_failure" if cause else "data_staleness",
        entity="orders_ingest" if cause else "inventory_daily",
        incident_key=scenario,
        severity=Severity.HIGH if cause else Severity.MEDIUM,
        summary="Pipeline failed after a configuration change." if cause else "Watermark is stale.",
    )


def make_case(scenario: str = "scenario-a") -> CaseFile:
    incident = Incident(
        title=f"Test {scenario}", service="test-service", signals=[signal(scenario)]
    )
    return CaseFile(incident=incident, state=InvestigationState(incident_id=incident.id))


def test_contract_validation_rejects_invalid_confidence() -> None:
    with pytest.raises(ValidationError):
        DetectorSignal(detector="d", kind="k", severity=Severity.HIGH, entity="x",
                       summary="bad", confidence=1.2)


def test_detector_protocol_imports_and_signals_keep_service_separate_from_group_key() -> None:
    assert issubclass(DetectorClient, Protocol)
    detected = signal("demo-scenario-a")
    incident = group_signals([detected, signal("demo-scenario-a")])[0]
    assert incident.incident_key == "demo-scenario-a"
    assert incident.signals[0].incident_key == "demo-scenario-a"
    assert incident.service == "orders_ingest"
    assert len(incident.signals) == 2


def test_grouping_cooccurring_signals_and_unique_evidence_ids() -> None:
    incident = group_signals([signal(), signal()])[0]
    assert len(incident.signals) == 2
    evidence = Evidence(category=EvidenceCategory.LOGS, source="mock", summary="log",
                        incident_id=incident.id)
    with pytest.raises(ValidationError):
        CaseFile(incident=incident, evidence=[evidence, evidence],
                 state=InvestigationState(incident_id=incident.id))


def test_case_file_persists_and_reloads(tmp_path: Path) -> None:
    store = JsonCaseFileStore(tmp_path)
    case = make_case()
    store.save(case)
    loaded = store.load(case.incident.id)
    assert loaded.incident.id == case.incident.id
    assert loaded.state.incident_id == case.incident.id
    assert store.list_ids() == [case.incident.id]


def test_toolbox_allowlist_argument_validation_and_masking() -> None:
    with pytest.raises(ValidationError):
        ToolRequest.model_validate({"category": "run_sql", "limit": 1})
    with pytest.raises(ValidationError):
        ToolRequest.model_validate({"category": EvidenceCategory.LOGS, "limit": 51})
    with pytest.raises(ValidationError):
        ToolRequest.model_validate({"category": EvidenceCategory.LOGS, "sql": "SELECT 1"})
    with pytest.raises(ValueError, match="not allowlisted"):
        EvidenceToolbox(MockEvidenceProvider()).collect(
            ToolRequest(category=EvidenceCategory.DETECTOR_SIGNAL), make_case().incident
        )
    assert _mask_value("s3cr3t", "api_key") == "[REDACTED]"
    assert _mask_value("contact admin@example.com") == "contact [REDACTED_EMAIL]"


def test_investigation_enforces_tool_budget_and_updates_hypothesis_status() -> None:
    case = make_case()
    investigator = Investigator(EvidenceToolbox(MockEvidenceProvider()), DeterministicMockModel(),
                                max_tool_calls=2, max_rounds=4)
    result, completed = investigator.investigate(case.incident, case)
    assert result.tool_calls == 2
    assert completed.state.status == InvestigationStatus.BUDGET_EXHAUSTED
    assert completed.state.hypotheses[0].status == HypothesisStatus.INCONCLUSIVE


def test_unknown_model_evidence_reference_is_rejected() -> None:
    class InventingModel(DeterministicMockModel):
        def _investigate(self, payload):
            return {"hypotheses": [{"statement": "invented", "confidence": 0.9,
                "supporting_evidence_ids": [str(uuid4())]}]}

    case = make_case()
    investigator = Investigator(EvidenceToolbox(MockEvidenceProvider()), InventingModel(),
                                max_tool_calls=2)
    with pytest.raises(EvidenceReferenceError):
        investigator._evaluate(case)




_CAUSAL_CLAIM = "The request timeout configuration reduction caused the pipeline failure."


def causal_evidence(*, changed_at: str = "2026-12-24T08:00:00Z") -> list[Evidence]:
    return [
        Evidence(
            category=EvidenceCategory.CONFIGURATION,
            source="change-audit",
            summary="Request timeout configuration changed before the pipeline failure.",
            content={
                "setting": "request_timeout_seconds",
                "before": 60,
                "after": 20,
                "changed_at": changed_at,
                "service": "orders_ingest",
            },
        ),
        Evidence(
            category=EvidenceCategory.PIPELINE_HISTORY,
            source="job-runner",
            summary="Pipeline execution failed after a request timeout.",
            content={
                "run_id": "run-1",
                "job": "daily_ingest",
                "service": "orders_ingest",
                "status": "failed",
                "failure_reason": "upstream request timeout",
                "started_at": "2026-12-24T08:14:00Z",
            },
        ),
    ]


def test_two_existing_but_irrelevant_evidence_references_are_rejected() -> None:
    evidence = [
        Evidence(category=EvidenceCategory.LINEAGE, source="lineage", summary="Other dataset.",
                 content={"dataset": "billing", "upstream": ["ledger"]}),
        Evidence(
            category=EvidenceCategory.DATA_FRESHNESS,
            source="freshness",
            summary="Normal lag.",
            content={"watermark_lag_minutes": 2, "expected_interval_minutes": 60},
        ),
    ]
    hypothesis = Hypothesis(statement=_CAUSAL_CLAIM, confidence=0.99,
                            supporting_evidence_ids=[item.id for item in evidence])
    assessment = EvidenceRelevanceValidator().assess(hypothesis, evidence)
    assert not assessment.supporting_ids
    assert not assessment.causal_chain_valid

    class CitingModel:
        def generate(self, role, payload, response_type):
            response = {"hypotheses": [hypothesis.model_dump(mode="json")]}
            return response_type.model_validate(response)

    case = make_case()
    case.evidence = evidence
    case.state.evidence_ids = [item.id for item in evidence]
    investigator = Investigator(EvidenceToolbox(MockEvidenceProvider()), CitingModel())
    investigator._evaluate(case)
    assert case.state.hypotheses[0].status == HypothesisStatus.INCONCLUSIVE
    assert not case.state.hypotheses[0].supporting_evidence_ids


def test_conflicting_execution_evidence_prevents_confirmation() -> None:
    evidence = causal_evidence()
    evidence.append(Evidence(
        category=EvidenceCategory.PIPELINE_HISTORY,
        source="job-runner",
        summary="The same execution completed successfully.",
        content={"run_id": "run-1", "service": "orders_ingest", "status": "succeeded",
                 "started_at": "2026-12-24T08:14:00Z"},
    ))
    hypothesis = Hypothesis(statement=_CAUSAL_CLAIM, confidence=0.99,
                            supporting_evidence_ids=[evidence[0].id, evidence[1].id])
    assessment = EvidenceRelevanceValidator().assess(hypothesis, evidence)
    assert assessment.conflicting
    assert evidence[2].id in assessment.contradicting_ids
    assert not assessment.causal_chain_valid


def test_relevant_configuration_change_preceding_detailed_failure_validates() -> None:
    evidence = causal_evidence()
    hypothesis = Hypothesis(statement=_CAUSAL_CLAIM, confidence=0.99,
                            supporting_evidence_ids=[item.id for item in evidence])
    assessment = EvidenceRelevanceValidator().assess(hypothesis, evidence)
    assert assessment.causal_chain_valid
    assert set(assessment.supporting_ids) == {item.id for item in evidence}


def test_missing_configuration_timestamp_keeps_cause_unresolved() -> None:
    evidence = causal_evidence(changed_at="not-a-timestamp")
    hypothesis = Hypothesis(statement=_CAUSAL_CLAIM, confidence=0.99,
                            supporting_evidence_ids=[item.id for item in evidence])
    assessment = EvidenceRelevanceValidator().assess(hypothesis, evidence)
    assert not assessment.causal_chain_valid
    assert evidence[0].id not in assessment.supporting_ids


def test_report_validation_rejects_unknown_ids() -> None:
    case = make_case()
    report = baseline_report(case, investigator_result(case))
    report.supporting_evidence_ids = [uuid4()]
    with pytest.raises(EvidenceReferenceError):
        validate_report_evidence(report, set())


def investigator_result(case: CaseFile):
    from app.contracts import InvestigationResult

    return InvestigationResult(
        incident_id=case.incident.id,
        status=InvestigationStatus.UNDETERMINED,
        diagnosis="Undetermined",
        confidence=0.1,
        budget_used=0,
    )


def test_scenario_a_confirms_config_root_cause_and_renders_report(tmp_path: Path) -> None:
    case_store = JsonCaseFileStore(tmp_path / "cases")
    orchestrator = IncidentOrchestrator(
        StaticDetectorClient([signal("scenario-a")]),
        Investigator(EvidenceToolbox(MockEvidenceProvider("configuration_change")),
                     DeterministicMockModel()),
        case_store,
    )
    report = orchestrator.run()[0]
    assert report.status == IncidentStatus.DIAGNOSED
    assert report.confirmed_root_cause
    signal_evidence = next(
        item for item in report.evidence if item.category == EvidenceCategory.DETECTOR_SIGNAL
    )
    assert signal_evidence.id == report.evidence[0].id
    assert signal_evidence.content["incident_key"] == "scenario-a"
    assert "timeout" in (report.root_cause or "")
    assert len(report.supporting_evidence_ids) >= 2
    assert set(report.supporting_evidence_ids) <= {item.id for item in report.evidence}
    saved = case_store.load(report.incident_id)
    assert saved.report == report
    assert saved.state.hypotheses[0].status == HypothesisStatus.CONFIRMED
    assert len({item.id for item in report.evidence}) == len(report.evidence)
    assert '"root_cause"' in render_json(report)
    assert "Causal chain" in render_html(report)


def test_scenario_b_returns_undetermined(tmp_path: Path) -> None:
    orchestrator = IncidentOrchestrator(
        StaticDetectorClient([signal("scenario-b")]),
        Investigator(EvidenceToolbox(MockEvidenceProvider("insufficient")),
                     DeterministicMockModel(), max_rounds=4, max_tool_calls=6),
        JsonCaseFileStore(tmp_path),
    )
    report = orchestrator.run()[0]
    assert report.status == IncidentStatus.UNDETERMINED
    assert report.root_cause is None
    assert not report.confirmed_root_cause
    assert set(report.supporting_evidence_ids) <= {item.id for item in report.evidence}
    assert report.missing_evidence
    saved = orchestrator.store.load(report.incident_id)
    assert saved.state.hypotheses[0].status == HypothesisStatus.INCONCLUSIVE


def test_gateway_failure_is_reported_without_unconfigured_fallback() -> None:
    class BrokenProvider:
        name = "broken"

        def complete_json(self, role, payload):
            raise ModelProviderError("service unavailable")

    gateway = ModelGateway(BrokenProvider())

    class Response:
        value: str

    with pytest.raises(ModelProviderError, match="fallback is disabled"):
        gateway.generate(ModelRole.REPORTER, {}, Response)


def test_ollama_receives_response_model_json_schema(monkeypatch) -> None:
    from pydantic import BaseModel

    class Response(BaseModel):
        status: str

    received = {}

    class HttpResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {"message": {"content": '{"status":"ok"}'}}

    def fake_post(endpoint, *, json, timeout):
        received.update(json)
        return HttpResponse()

    monkeypatch.setattr("app.models.gateway.httpx.post", fake_post)
    gateway = ModelGateway(OllamaProvider("http://localhost:11434", "qwen2.5:7b"))
    assert gateway.generate(ModelRole.REPORTER, {}, Response).status == "ok"
    assert received["format"]["properties"]["status"]["type"] == "string"
    assert received["options"]["temperature"] == 0


def test_repeated_local_check_selection_falls_back_to_permitted_check() -> None:
    class RepeatingCheckModel:
        def generate(self, role, payload, response_type):
            if role == ModelRole.CHECK_SELECTOR:
                return response_type.model_validate({"category": "pipeline_history"})
            return response_type.model_validate({"hypotheses": []})

    investigator = Investigator(
        EvidenceToolbox(MockEvidenceProvider("insufficient")), RepeatingCheckModel(),
        max_rounds=1,
    )
    result, _ = investigator.investigate(make_case().incident)
    assert result.status == InvestigationStatus.UNDETERMINED
    assert any("unavailable category" in step for step in result.steps)
    assert result.steps[-1] == "Executed permitted evidence check: configuration."


def test_reporter_with_invalid_ids_is_retried_once_then_failed_closed() -> None:
    class InvalidReporter:
        calls = 0

        def generate(self, role, payload, response_type):
            self.calls += 1
            report = response_type.model_validate(payload["report"])
            report.supporting_evidence_ids = [uuid4()]
            return report

    case = make_case()
    result = investigator_result(case)
    reporter = InvalidReporter()
    report = generate_report(case, result, reporter)
    assert reporter.calls == 2
    assert report.status == IncidentStatus.UNDETERMINED
    assert not report.supporting_evidence_ids


def test_hosted_payload_omits_raw_log_text_and_secrets() -> None:
    payload = hosted_safe_payload({
        "evidence": [
            {"id": "e1", "category": "logs", "summary": "password=hunter2"},
            {"id": "e2", "category": "configuration",
             "content": {"api_key": "sk-secret", "watermark_lag_minutes": 22}},
        ],
        "permitted_checks": ["logs", "configuration"],
    })
    serialized = str(payload)
    assert "hunter2" not in serialized
    assert "sk-secret" not in serialized
    assert "watermark_lag_minutes" not in serialized
    assert payload["permitted_checks"] == ["logs", "configuration"]


def test_hosted_fallback_requires_explicit_configuration() -> None:
    settings = Settings(hosted_model_url="https://hosted.example/v1",
                        hosted_model_name="hosted-model", hosted_fallback_enabled=False)
    assert ModelGateway.from_settings(settings).hosted is None
    with pytest.raises(ValueError, match="requires HOSTED_MODEL_URL"):
        ModelGateway.from_settings(Settings(hosted_fallback_enabled=True))


def test_configured_hosted_fallback_receives_only_sanitized_data() -> None:
    from pydantic import BaseModel

    class Result(BaseModel):
        answer: str

    class FailingLocal:
        name = "local"

        def complete_json(self, role, payload):
            raise ModelProviderError("local unavailable")

    class Hosted:
        name = "hosted"
        received = None

        def complete_json(self, role, payload):
            self.received = payload
            return {"answer": "fallback response"}

    hosted = Hosted()
    gateway = ModelGateway(FailingLocal(), hosted)
    result = gateway.generate(
        ModelRole.INVESTIGATOR,
        {"summary": "customer@example.com", "evidence": [
            {"id": "safe-id", "category": "logs", "content": {"message": "private log"}},
        ]},
        Result,
    )
    assert result.answer == "fallback response"
    assert "customer@example.com" not in str(hosted.received)
    assert "private log" not in str(hosted.received)


def test_hosted_payload_keeps_approved_structured_evidence_only() -> None:
    evidence_id = str(uuid4())
    payload = hosted_safe_payload({
        "evidence": [{
            "id": evidence_id,
            "category": "pipeline_history",
            "summary": "Private worker log: customer@example.com timed out",
            "content": {
                "service": "orders_ingest",
                "job": "daily_ingest",
                "run_id": "run-17",
                "status": "failed",
                "started_at": "2026-12-24T08:14:00Z",
                "error_code": "E_TIMEOUT_17",
                "failure_reason": "raw failure text must not be forwarded",
                "api_key": "sk-secret",
                "unapproved_field": "private value",
            },
        }, {
            "id": str(uuid4()),
            "category": "configuration",
            "content": {
                "setting": "request_timeout_seconds",
                "before": 60,
                "after": 20,
                "changed_at": "2026-12-24T08:00:00Z",
                "service": "orders_ingest",
                "admin_email": "operator@example.com",
            },
        }],
    })
    evidence = payload["evidence"][0]
    assert evidence["id"] == evidence_id
    assert evidence["structured"]["status"] == "failed"
    assert evidence["structured"]["error_code"] == "E_TIMEOUT_17"
    assert evidence["structured"]["started_at"] == "2026-12-24T08:14:00+00:00"
    assert hosted_safe_payload(payload)["evidence"][0]["structured"] == evidence["structured"]
    config = payload["evidence"][1]["structured"]
    assert config["before"] == 60
    assert config["after"] == 20
    serialized = str(payload)
    for forbidden in (
        "customer@example.com", "raw failure text", "sk-secret", "unapproved_field",
        "admin_email", "operator@example.com",
    ):
        assert forbidden not in serialized


def test_hosted_payload_drops_before_after_values_for_secret_setting() -> None:
    payload = hosted_safe_payload({
        "evidence": [{
            "id": str(uuid4()),
            "category": "configuration",
            "content": {
                "setting": "api_key",
                "before": "old-secret-value",
                "after": "new-secret-value",
                "changed_at": "2026-12-24T08:00:00Z",
            },
        }],
    })
    serialized = str(payload)
    assert "old-secret-value" not in serialized
    assert "new-secret-value" not in serialized
    assert "api_key" not in serialized


def test_claimed_configuration_direction_must_match_before_after_values() -> None:
    evidence = causal_evidence()
    hypothesis = Hypothesis(
        statement="The request timeout increased from 60 to 20 and caused pipeline failure.",
        confidence=0.99,
        supporting_evidence_ids=[item.id for item in evidence],
    )
    assessment = EvidenceRelevanceValidator().assess(hypothesis, evidence)
    assert not assessment.causal_chain_valid


def _hypothesis_for(statement: str, evidence: list[Evidence]) -> Hypothesis:
    return Hypothesis(
        statement=statement, confidence=0.99,
        supporting_evidence_ids=[item.id for item in evidence],
    )


def test_supported_upstream_outage_chain_validates() -> None:
    evidence = [
        Evidence(
            category=EvidenceCategory.PIPELINE_HISTORY, source="runner",
            summary="catalog failed",
            content={"service": "catalog_api", "status": "failed",
                     "failure_reason": "service unavailable",
                     "finished_at": "2026-12-24T08:00:00Z"},
        ),
        Evidence(
            category=EvidenceCategory.PIPELINE_HISTORY, source="runner",
            summary="orders failed",
            content={"service": "orders_ingest", "upstream_service": "catalog_api",
                     "status": "failed", "failure_reason": "upstream service unavailable",
                     "started_at": "2026-12-24T08:10:00Z"},
        ),
    ]
    hypothesis = _hypothesis_for(
        "The catalog_api outage caused the orders_ingest pipeline failure.", evidence)
    assessment = EvidenceRelevanceValidator().assess(hypothesis, evidence)
    assert assessment.causal_chain_valid
    assert assessment.strategy == "upstream_failure_to_downstream_pipeline_failure"


def test_supported_permission_failure_chain_validates() -> None:
    evidence = [
        Evidence(
            category=EvidenceCategory.CONFIGURATION, source="audit",
            summary="permission changed",
            content={"permission_change": True, "change_type": "permission",
                     "before": "read", "after": "none", "principal": "etl_role",
                     "resource": "orders_ingest", "changed_at": "2026-12-24T08:00:00Z"},
        ),
        Evidence(
            category=EvidenceCategory.PIPELINE_HISTORY, source="runner",
            summary="access denied",
            content={"service": "orders_ingest", "principal": "etl_role",
                     "resource": "orders_ingest", "status": "failed",
                     "failure_type": "access_denied", "error_code": "403",
                     "failed_at": "2026-12-24T08:10:00Z"},
        ),
    ]
    hypothesis = _hypothesis_for(
        "The permission change caused an access denied pipeline failure.", evidence)
    assessment = EvidenceRelevanceValidator().assess(hypothesis, evidence)
    assert assessment.causal_chain_valid
    assert assessment.strategy == "permission_change_to_access_denied_failure"


def test_freshness_anomaly_requires_related_upstream_execution() -> None:
    evidence = [
        Evidence(
            category=EvidenceCategory.DATA_FRESHNESS, source="watermark",
            summary="late watermark",
            content={"dataset": "orders_daily", "watermark_lag_minutes": 50,
                     "expected_interval_minutes": 15,
                     "observed_at": "2026-12-24T09:00:00Z"},
        ),
        Evidence(
            category=EvidenceCategory.PIPELINE_HISTORY, source="runner",
            summary="upstream failed",
            content={"dataset": "orders_daily", "service": "orders_ingest",
                     "status": "failed", "failure_reason": "source unavailable",
                     "finished_at": "2026-12-24T08:30:00Z"},
        ),
    ]
    hypothesis = _hypothesis_for(
        "The orders_daily upstream execution failure caused stale data.", evidence
    )
    assessment = EvidenceRelevanceValidator().assess(hypothesis, evidence)
    assert assessment.causal_chain_valid
    assert assessment.strategy == "freshness_anomaly_with_upstream_execution"


def test_unrelated_evidence_cannot_validate_upstream_cause() -> None:
    evidence = [
        Evidence(
            category=EvidenceCategory.PIPELINE_HISTORY, source="runner",
            summary="service failed",
            content={"service": "billing_api", "status": "failed",
                     "failure_reason": "unavailable",
                     "finished_at": "2026-12-24T08:00:00Z"},
        ),
        Evidence(category=EvidenceCategory.PIPELINE_HISTORY, source="runner", summary="job failed",
                 content={"service": "orders_ingest", "upstream_service": "catalog_api",
                          "status": "failed", "failure_reason": "bad input",
                          "started_at": "2026-12-24T08:10:00Z"}),
    ]
    hypothesis = _hypothesis_for(
        "The catalog_api outage caused orders_ingest failure.", evidence
    )
    assert not EvidenceRelevanceValidator().assess(hypothesis, evidence).causal_chain_valid


def test_missing_upstream_timestamp_prevents_confirmation() -> None:
    evidence = [
        Evidence(
            category=EvidenceCategory.PIPELINE_HISTORY, source="runner",
            summary="catalog failed",
            content={"service": "catalog_api", "status": "failed",
                     "failure_reason": "service unavailable"},
        ),
        Evidence(
            category=EvidenceCategory.PIPELINE_HISTORY, source="runner",
            summary="orders failed",
            content={"service": "orders_ingest", "upstream_service": "catalog_api",
                     "status": "failed", "failure_reason": "upstream service unavailable",
                     "started_at": "2026-12-24T08:10:00Z"},
        ),
    ]
    hypothesis = _hypothesis_for(
        "The catalog_api outage caused orders_ingest failure.", evidence
    )
    assert not EvidenceRelevanceValidator().assess(hypothesis, evidence).causal_chain_valid


def test_contradictory_permission_evidence_prevents_confirmation() -> None:
    evidence = [
        Evidence(
            category=EvidenceCategory.CONFIGURATION, source="audit",
            summary="permission changed",
            content={"permission_change": True, "change_type": "permission",
                     "before": "read", "after": "none", "principal": "etl_role",
                     "resource": "orders_ingest", "changed_at": "2026-12-24T08:00:00Z"},
        ),
        Evidence(
            category=EvidenceCategory.PIPELINE_HISTORY, source="runner",
            summary="access denied",
            content={"service": "orders_ingest", "principal": "etl_role",
                     "resource": "orders_ingest", "status": "failed",
                     "failure_type": "access_denied",
                     "failed_at": "2026-12-24T08:10:00Z"},
        ),
        Evidence(
            category=EvidenceCategory.CONFIGURATION, source="audit",
            summary="permission was restored",
            content={"permission_change": True, "change_type": "permission",
                     "before": "read", "after": "admin", "principal": "etl_role",
                     "resource": "orders_ingest", "changed_at": "2026-12-24T08:05:00Z"},
        ),
    ]
    hypothesis = _hypothesis_for(
        "The permission change caused an access denied pipeline failure.", evidence
    )
    assessment = EvidenceRelevanceValidator().assess(hypothesis, evidence)
    assert assessment.conflicting
    assert not assessment.causal_chain_valid


class _FakeRows:
    def __init__(self, rows):
        self.rows = rows

    def mappings(self):
        return self

    def fetchmany(self, limit):
        return self.rows[:limit]


class _FakeTransaction:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False


class _FakeConnection:
    def __init__(self, rows):
        self.rows = rows
        self.statements = []
        self.params = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def begin(self):
        return _FakeTransaction()

    def exec_driver_sql(self, statement):
        self.statements.append(statement)

    def execute(self, statement, params):
        self.statements.append(str(statement))
        self.params.append(params)
        if "set_config" in str(statement):
            return _FakeRows([])
        return _FakeRows(self.rows)


class _FakeEngine:
    def __init__(self, rows=(), error=None):
        self.connection = _FakeConnection(list(rows))
        self.error = error

    def connect(self):
        if self.error:
            raise self.error
        return self.connection


def test_platform_postgres_provider_collects_masked_stable_evidence() -> None:
    from app.toolbox.postgres import PostgresEvidenceProvider

    incident = make_case().incident
    engine = _FakeEngine([{
        "record_id": 17, "job": "ingest_scans", "service": "ingest_scans",
        "status": "failed", "started_at": "2026-12-24T08:00:00Z",
        "finished_at": "2026-12-24T08:00:01Z",
        "failure_reason": "password=hunter2 phone +1 901 555 0123",
        "duration_seconds": 1, "source_table": "ops.job_runs",
    }])
    provider = PostgresEvidenceProvider(engine)
    evidence = provider.collect(EvidenceCategory.PIPELINE_HISTORY, incident, 5, 2.0)
    repeated = provider.collect(EvidenceCategory.PIPELINE_HISTORY, incident, 5, 2.0)
    assert len(evidence) == 1
    assert evidence[0].id == repeated[0].id
    assert evidence[0].source == "ops.job_runs"
    assert evidence[0].content["record_id"] == 17
    assert "hunter2" not in str(evidence[0].content)
    assert "+1 901 555 0123" not in str(evidence[0].content)
    assert "SET TRANSACTION READ ONLY" in engine.connection.statements
    assert engine.connection.params[-1]["limit"] == 5
    assert "ops.job_runs" in engine.connection.statements[-1]


def test_platform_postgres_provider_handles_empty_results() -> None:
    from app.toolbox.postgres import PostgresEvidenceProvider

    provider = PostgresEvidenceProvider(_FakeEngine())
    assert provider.collect(EvidenceCategory.LOGS, make_case().incident, 5, 1.0) == []


def test_platform_postgres_provider_hides_connection_failure_details() -> None:
    from app.toolbox.postgres import PostgresEvidenceProvider

    provider = PostgresEvidenceProvider(_FakeEngine(error=RuntimeError(
        "connect failed: postgresql://agent_ro:private-password@db/logistics"
    )))
    with pytest.raises(RuntimeError, match="PostgreSQL evidence query failed") as error:
        provider.collect(EvidenceCategory.LOGS, make_case().incident, 5, 1.0)
    assert "private-password" not in str(error.value)
    assert "agent_ro@" not in str(error.value)


def test_platform_postgres_provider_reports_safe_sqlstate() -> None:
    from app.toolbox.postgres import PostgresEvidenceProvider

    class PermissionError(RuntimeError):
        sqlstate = "42501"

    provider = PostgresEvidenceProvider(_FakeEngine(error=PermissionError(
        "private connection details must not escape"
    )))
    with pytest.raises(RuntimeError, match="SQLSTATE 42501") as error:
        provider.collect(EvidenceCategory.CONFIGURATION, make_case().incident, 5, 1.0)
    assert "private connection details" not in str(error.value)
    assert "driver_error=PermissionError" in str(error.value)


def test_configuration_query_has_bounded_pre_incident_lookback() -> None:
    from sqlalchemy import text
    from sqlalchemy.dialects import postgresql

    from app.toolbox.postgres import PostgresEvidenceProvider

    engine = _FakeEngine([{
        "record_id": "change-1", "setting": "ingest.batch_size", "before": "500",
        "after": "5", "job": "ingest_scans", "changed_at": "2026-12-24T14:37:50Z",
        "source_table": "ops.changes",
    }])
    provider = PostgresEvidenceProvider(engine)
    provider.collect(EvidenceCategory.CONFIGURATION, make_case().incident, 5, 1.0)
    query = engine.connection.statements[-1]
    parameters = engine.connection.params[-1]
    assert ":since - INTERVAL '30 minutes'" in query
    assert ":detected_at + INTERVAL '5 minutes'" in query
    assert "detected_at" in parameters
    compiled = text(query).compile(dialect=postgresql.dialect())
    assert set(compiled.params) == {"since", "detected_at", "limit"}


def test_metrics_query_returns_structured_platform_measurements() -> None:
    from app.toolbox.postgres import PostgresEvidenceProvider

    provider = PostgresEvidenceProvider(_FakeEngine([{
        "record_id": "BOM-1", "hub": "BOM", "job": "publish_metrics",
        "service": "publish_metrics", "scans_last_minute": 20,
        "baseline_scans_last_minute": 114, "late_percent": 5,
        "baseline_late_percent": 8, "observed_at": "2026-12-24T14:38:37Z",
        "source_table": "logistics.hub_metrics",
    }]))
    evidence = provider.collect(EvidenceCategory.METRICS, make_case().incident, 5, 1.0)
    assert evidence[0].content["hub"] == "BOM"
    assert evidence[0].content["scans_last_minute"] == 20
    assert evidence[0].content["baseline_scans_last_minute"] == 114
    assert evidence[0].source == "logistics.hub_metrics"


def test_postgres_provider_deduplicates_repeated_lineage_evidence_ids() -> None:
    from app.toolbox.postgres import PostgresEvidenceProvider

    row = {"record_id": "same-edge", "component": "job:publish_metrics",
           "reads_from": "job:ingest_scans", "source_table": "ops.lineage"}
    engine = _FakeEngine([row, row])
    provider = PostgresEvidenceProvider(engine)
    evidence = provider.collect(EvidenceCategory.LINEAGE, make_case().incident, 5, 1.0)
    assert len(evidence) == 1
    assert "DISTINCT ON (component, reads_from)" in engine.connection.statements[-1]


def test_database_evidence_ids_resolve_in_case_validation() -> None:
    from app.toolbox.postgres import PostgresEvidenceProvider

    evidence_row = {
        "record_id": 23, "job": "ingest_scans", "service": "ingest_scans",
        "status": "failed", "started_at": "2026-12-24T08:00:00Z",
        "finished_at": "2026-12-24T08:00:01Z", "failure_reason": "bad source field",
        "source_table": "ops.job_runs",
    }
    evidence = PostgresEvidenceProvider(_FakeEngine([evidence_row])).collect(
        EvidenceCategory.PIPELINE_HISTORY, make_case().incident, 5, 2.0
    )
    hypothesis = Hypothesis(
        statement="The ingest_scans pipeline failed due to a bad source field.",
        supporting_evidence_ids=[evidence[0].id],
    )
    assessment = EvidenceRelevanceValidator().assess(hypothesis, evidence)
    assert assessment.supporting_ids == [evidence[0].id]


def test_investigation_step_surfaces_only_safe_postgres_sqlstate() -> None:
    from app.models.mock import DeterministicMockModel
    from app.toolbox.toolbox import EvidenceToolbox

    class FailingConfigurationProvider:
        def collect(self, category, incident, limit, timeout_seconds):
            del incident, limit, timeout_seconds
            if category == EvidenceCategory.CONFIGURATION:
                raise RuntimeError(
                    "database detail password=secret-value (SQLSTATE 42501)"
                )
            return []

    result, _ = Investigator(
        EvidenceToolbox(FailingConfigurationProvider()), DeterministicMockModel(),
        max_rounds=4, max_tool_calls=6,
    ).investigate(make_case().incident)
    stopped = next(step for step in result.steps if "stopped safely" in step)
    assert "SQLSTATE 42501" in stopped
    assert "secret-value" not in stopped


def test_investigation_step_distinguishes_evidence_timeout() -> None:
    import time

    from app.models.mock import DeterministicMockModel
    from app.toolbox.toolbox import EvidenceToolbox

    class TimingOutConfigurationProvider:
        def collect(self, category, incident, limit, timeout_seconds):
            del incident, limit
            if category == EvidenceCategory.CONFIGURATION:
                time.sleep(timeout_seconds * 3)
            return []

    result, _ = Investigator(
        EvidenceToolbox(TimingOutConfigurationProvider(), timeout_seconds=0.01),
        DeterministicMockModel(),
        max_rounds=4, max_tool_calls=6,
    ).investigate(make_case().incident)
    stopped = next(step for step in result.steps if "stopped safely" in step)
    assert "configuration check timed out" in stopped


def test_platform_signal_file_contract_maps_to_agent_signal(tmp_path: Path) -> None:
    import json

    from app.detector_client import PlatformSignalFileDetectorClient

    (tmp_path / "INC-1.json").write_text(json.dumps({
        "incident_id": "INC-1", "detected_at": "2026-12-24T11:02:33+00:00",
        "since": "2026-12-24T11:02:03+00:00",
        "text": "password=demo-secret-123", "facts": ["a@example.com seen"],
        "tables": ["ops.job_runs", "ops.logs"],
    }), encoding="utf-8")
    signals = PlatformSignalFileDetectorClient(tmp_path).get_signals()
    assert len(signals) == 1
    signal = signals[0]
    assert signal.incident_key == "INC-1"
    assert signal.platform_tables == ["ops.job_runs", "ops.logs"]
    assert signal.platform_since.isoformat() == "2026-12-24T11:02:03+00:00"
    assert "demo-secret-123" not in signal.summary
    assert "a@example.com" not in signal.platform_facts[0]


def test_platform_lineage_can_validate_an_upstream_job_relationship() -> None:
    evidence = [
        Evidence(
            category=EvidenceCategory.PIPELINE_HISTORY, source="ops.job_runs",
            summary="ingest failed",
            content={"job": "ingest_scans", "service": "ingest_scans", "status": "failed",
                     "failure_reason": "source unavailable",
                     "finished_at": "2026-12-24T08:00:00Z"},
        ),
        Evidence(
            category=EvidenceCategory.PIPELINE_HISTORY, source="ops.job_runs",
            summary="ETA failed",
            content={"job": "build_eta", "service": "build_eta", "status": "failed",
                     "failure_reason": "input table unavailable",
                     "started_at": "2026-12-24T08:10:00Z"},
        ),
        Evidence(
            category=EvidenceCategory.LINEAGE, source="ops.lineage", summary="job lineage",
            content={"component": "job:build_eta", "reads_from": "logistics.package_scans"},
        ),
        Evidence(
            category=EvidenceCategory.LINEAGE, source="ops.lineage", summary="job lineage",
            content={"component": "logistics.package_scans", "reads_from": "job:ingest_scans"},
        ),
    ]
    hypothesis = _hypothesis_for(
        "The ingest_scans outage caused the build_eta pipeline failure.", evidence
    )
    assessment = EvidenceRelevanceValidator().assess(hypothesis, evidence)
    assert assessment.causal_chain_valid
    assert assessment.strategy == "upstream_failure_to_downstream_pipeline_failure"


def test_configuration_change_and_metric_drop_validate_throughput_cause() -> None:
    evidence = [
        Evidence(category=EvidenceCategory.CONFIGURATION, source="ops.changes",
                 summary="ingest batch size reduced", content={
                     "setting": "ingest.batch_size", "before": 500, "after": 5,
                     "changed_at": "2026-12-24T14:37:50Z", "job": "ingest_scans",
                 }),
        Evidence(category=EvidenceCategory.METRICS, source="logistics.hub_metrics",
                 summary="BOM scans dropped", content={
                     "hub": "BOM", "job": "publish_metrics",
                     "scans_last_minute": 20, "baseline_scans_last_minute": 114,
                     "observed_at": "2026-12-24T14:38:37Z",
                 }),
        Evidence(category=EvidenceCategory.LINEAGE, source="ops.lineage",
                 summary="dashboard metric lineage", content={
                     "component": "job:publish_metrics", "reads_from": "logistics.package_scans",
                 }),
        Evidence(category=EvidenceCategory.LINEAGE, source="ops.lineage",
                 summary="scan lineage", content={
                     "component": "logistics.package_scans", "reads_from": "job:ingest_scans",
                 }),
    ]
    hypothesis = _hypothesis_for(
        "Reducing ingest.batch_size from 500 to 5 caused scans per minute to drop.", evidence
    )
    assessment = EvidenceRelevanceValidator().assess(hypothesis, evidence)
    assert assessment.causal_chain_valid
    assert assessment.strategy == "configuration_change_to_metric_regression"


def test_configuration_metric_cause_requires_temporal_order_and_no_conflict() -> None:
    evidence = [
        Evidence(category=EvidenceCategory.CONFIGURATION, source="ops.changes",
                 summary="ingest batch size reduced", content={
                     "setting": "ingest.batch_size", "before": 500, "after": 5,
                     "changed_at": "2026-12-24T14:39:00Z", "job": "ingest_scans",
                 }),
        Evidence(category=EvidenceCategory.METRICS, source="logistics.hub_metrics",
                 summary="BOM scans dropped", content={
                     "hub": "BOM", "job": "publish_metrics",
                     "scans_last_minute": 20, "baseline_scans_last_minute": 114,
                     "observed_at": "2026-12-24T14:38:37Z",
                 }),
        Evidence(category=EvidenceCategory.METRICS, source="logistics.hub_metrics",
                 summary="BOM scans normal in another measurement", content={
                     "hub": "BOM", "job": "publish_metrics",
                     "scans_last_minute": 110, "baseline_scans_last_minute": 114,
                     "observed_at": "2026-12-24T14:38:37Z",
                 }),
        Evidence(category=EvidenceCategory.LINEAGE, source="ops.lineage",
                 summary="dashboard metric lineage", content={
                     "component": "job:publish_metrics", "reads_from": "job:ingest_scans",
                 }),
    ]
    hypothesis = _hypothesis_for(
        "Reducing ingest.batch_size from 500 to 5 caused scans per minute to drop.", evidence
    )
    assessment = EvidenceRelevanceValidator().assess(hypothesis, evidence)
    assert not assessment.causal_chain_valid
    assert assessment.conflicting
    assert "Contradictory evidence" in " ".join(assessment.reasons)


def test_configuration_metric_cause_rejects_missing_timestamps() -> None:
    evidence = [
        Evidence(category=EvidenceCategory.CONFIGURATION, source="ops.changes",
                 summary="ingest batch size reduced", content={
                     "setting": "ingest.batch_size", "before": 500, "after": 5,
                     "job": "ingest_scans",
                 }),
        Evidence(category=EvidenceCategory.METRICS, source="logistics.hub_metrics",
                 summary="BOM scans dropped", content={
                     "hub": "BOM", "job": "publish_metrics",
                     "scans_last_minute": 20, "baseline_scans_last_minute": 114,
                 }),
        Evidence(category=EvidenceCategory.LINEAGE, source="ops.lineage",
                 summary="dashboard metric lineage", content={
                     "component": "job:publish_metrics", "reads_from": "job:ingest_scans",
                 }),
    ]
    hypothesis = _hypothesis_for(
        "Reducing ingest.batch_size from 500 to 5 caused scans per minute to drop.", evidence
    )
    assessment = EvidenceRelevanceValidator().assess(hypothesis, evidence)
    assert not assessment.causal_chain_valid
    assert assessment.strategy is None


def test_deterministic_model_proposes_structured_metric_regression() -> None:
    from app.models.gateway import ModelRole
    from app.models.mock import DeterministicMockModel

    change_id, metric_id, lineage_id = str(uuid4()), str(uuid4()), str(uuid4())
    response = DeterministicMockModel().complete_json(ModelRole.INVESTIGATOR, {
        "evidence": [
            {"id": change_id, "category": "configuration", "content": {
                "setting": "ingest.batch_size", "before": 500, "after": 5,
            }},
            {"id": metric_id, "category": "metrics", "content": {
                "hub": "BOM", "scans_last_minute": 20,
                "baseline_scans_last_minute": 114,
            }},
            {"id": lineage_id, "category": "lineage", "content": {
                "component": "job:publish_metrics", "reads_from": "job:ingest_scans",
            }},
        ],
    })
    hypothesis = response["hypotheses"][0]
    assert "ingest.batch_size" in hypothesis["statement"]
    assert set(hypothesis["supporting_evidence_ids"]) == {
        change_id, metric_id, lineage_id
    }


def test_hosted_payload_keeps_platform_signal_structure_but_not_signal_text() -> None:
    payload = hosted_safe_payload({
        "evidence": [{
            "id": str(uuid4()),
            "category": "detector_signal",
            "summary": "password=do-not-send",
            "content": {
                "incident_key": "INC-1",
                "detected_at": "2026-12-24T11:02:33Z",
                "since": "2026-12-24T11:02:03Z",
                "facts": ["private free text"],
                "tables": ["ops.job_runs"],
            },
        }],
    })
    serialized = str(payload)
    assert "do-not-send" not in serialized
    assert "private free text" not in serialized
    assert payload["evidence"][0]["structured"]["tables"] == ["ops.job_runs"]


def test_hosted_payload_keeps_approved_metric_and_lineage_fields() -> None:
    payload = hosted_safe_payload({
        "evidence": [
            {"id": str(uuid4()), "category": "metrics", "summary": "free text excluded",
             "content": {"hub": "BOM", "job": "publish_metrics",
                         "scans_last_minute": 20,
                         "baseline_scans_last_minute": 114,
                         "late_percent": 7.0, "baseline_late_percent": 8.0,
                         "message": "private arbitrary text"}},
            {"id": str(uuid4()), "category": "lineage", "summary": "excluded",
             "content": {"component": "job:publish_metrics",
                         "reads_from": "job:ingest_scans",
                         "note": "unapproved"}},
        ],
    })
    safe_evidence = payload["evidence"]
    assert safe_evidence[0]["structured"]["scans_last_minute"] == 20
    assert safe_evidence[0]["structured"]["baseline_scans_last_minute"] == 114
    assert safe_evidence[1]["structured"] == {
        "component": "job:publish_metrics", "reads_from": "job:ingest_scans"
    }
    assert "private arbitrary text" not in str(payload)


def test_platform_configuration_change_values_are_typed_and_secret_values_masked() -> None:
    from app.toolbox.postgres import PostgresEvidenceProvider

    provider = PostgresEvidenceProvider(_FakeEngine([
        {"record_id": "change-1", "setting": "ingest.batch_size",
         "before": "500", "after": "5", "job": "ingest_scans",
         "changed_at": "2026-12-24T08:00:00Z", "source_table": "ops.changes"},
    ]))
    item = provider.collect(EvidenceCategory.CONFIGURATION, make_case().incident, 5, 1.0)[0]
    assert item.content["before"] == 500
    assert item.content["after"] == 5
    assert item.content["service"] == "ingest_scans"
    secret_provider = PostgresEvidenceProvider(_FakeEngine([
        {"record_id": "change-2", "setting": "api_key",
         "before": "old-secret", "after": "new-secret",
         "source_table": "ops.changes"},
    ]))
    secret = secret_provider.collect(
        EvidenceCategory.CONFIGURATION, make_case().incident, 5, 1.0
    )[0]
    assert secret.content["before"] == "[REDACTED]"
    assert secret.content["after"] == "[REDACTED]"
    assert "old-secret" not in secret.summary


def test_phone_masking_preserves_incident_ids_and_decimal_metrics() -> None:
    from app.detector_client import mask_signal_text
    from app.toolbox.postgres import _mask

    value = "INC-20261224-143837 watermark lag 0.048592716 minutes phone +1 901 555 0123"
    masked_signal = mask_signal_text(value)
    masked_evidence = _mask(value)
    for masked in (masked_signal, masked_evidence):
        assert "INC-20261224-143837" in masked
        assert "0.048592716" in masked
        assert "+1 901 555 0123" not in masked
        assert "[REDACTED_PHONE]" in masked


def test_reporter_provider_failure_uses_validated_baseline() -> None:
    case = make_case()
    result = investigator_result(case)

    class OfflineReporter:
        calls = 0

        def generate(self, role, payload, response_type):
            self.calls += 1
            raise ModelProviderError("Ollama connection refused")

    reporter = OfflineReporter()
    report = generate_report(case, result, reporter)
    assert reporter.calls == 1
    assert report.status == IncidentStatus.UNDETERMINED
    assert report.diagnosis == result.diagnosis
    assert "evidence-reference validation" not in report.diagnosis
