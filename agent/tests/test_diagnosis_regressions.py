"""Regressions found by breaking the live platform on purpose."""
import json

from app.contracts import Evidence, EvidenceCategory, Hypothesis
from app.evidence_validation import EvidenceRelevanceValidator
from app.investigator import HypothesisResponse
from app.models.gateway import ModelGateway, ModelRole, OllamaProvider
from app.toolbox.postgres import _summary

DENIED = "permission denied for table package_scans"


def run(job: str, minute: int, status: str = "failed", reason: str | None = DENIED) -> Evidence:
    return Evidence(
        category=EvidenceCategory.PIPELINE_HISTORY, source="ops.job_runs",
        summary=f"{job} {status}",
        content={"job": job, "service": job, "status": status, "failure_reason": reason,
                 "finished_at": f"2026-12-25T09:{minute:02}:00Z"},
    )


def permission(minute: int, before: str = "read", after: str = "none",
               table: str = "logistics.package_scans") -> Evidence:
    return Evidence(
        category=EvidenceCategory.CONFIGURATION, source="ops.changes", summary="permission",
        content={"setting": f"permission:{table}", "permission_change": True, "before": before,
                 "after": after, "resource_table": table, "grantee": "pipeline",
                 "changed_at": f"2026-12-25T09:{minute:02}:00Z"},
    )


def batch(minute: int, before: int, after: int) -> Evidence:
    return Evidence(
        category=EvidenceCategory.CONFIGURATION, source="ops.changes", summary="batch size",
        content={"setting": "ingest.batch_size", "before": before, "after": after,
                 "job": "ingest_scans", "changed_at": f"2026-12-25T09:{minute:02}:00Z"},
    )


def scans(minute: int) -> Evidence:
    return Evidence(
        category=EvidenceCategory.METRICS, source="logistics.hub_metrics", summary="BOM scans",
        content={"hub": "BOM", "job": "publish_metrics", "scans_last_minute": 11,
                 "baseline_scans_last_minute": 97.2,
                 "observed_at": f"2026-12-25T09:{minute:02}:00Z"},
    )


def lineage(component: str, reads_from: str) -> Evidence:
    return Evidence(category=EvidenceCategory.LINEAGE, source="ops.lineage", summary="lineage",
                    content={"component": component, "reads_from": reads_from})


ETA_LINEAGE = lineage("job:publish_metrics", "job:build_eta")
INGEST_LINEAGE = lineage("job:publish_metrics", "job:ingest_scans")
BATCH_CLAIM = "Reducing ingest.batch_size from 500 to 5 caused scans at BOM to drop."


def assess(statement: str, cited: list[Evidence], evidence: list[Evidence] | None = None):
    claim = Hypothesis(statement=statement, confidence=0.95,
                       supporting_evidence_ids=[item.id for item in cited])
    return EvidenceRelevanceValidator().assess(claim, evidence or cited)


def test_invented_cause_is_not_confirmed_by_two_failing_jobs() -> None:
    evidence = [run("build_eta", 1), run("publish_metrics", 2), ETA_LINEAGE]
    claim = "A solar flare corrupted build_eta and then broke publish_metrics."
    assert not assess(claim, evidence).causal_chain_valid


def test_invented_cause_is_rejected_even_when_a_failure_really_propagated() -> None:
    evidence = [run("build_eta", 1, reason="disk full"),
                run("publish_metrics", 2, reason="input unavailable"), ETA_LINEAGE]
    assert assess("The build_eta failure caused publish_metrics to fail.",
                  evidence).causal_chain_valid
    for claim in ("A solar flare corrupted build_eta and then broke publish_metrics.",
                  "Hackers took down build_eta, which broke publish_metrics."):
        assert not assess(claim, evidence).causal_chain_valid


def test_jobs_failing_with_one_shared_error_did_not_cause_each_other() -> None:
    evidence = [run("build_eta", 1), run("publish_metrics", 2), ETA_LINEAGE]
    assert not assess("The build_eta failure caused publish_metrics to fail.",
                      evidence).causal_chain_valid


def test_confirmed_statement_comes_from_evidence_not_from_the_model() -> None:
    evidence = [batch(1, 500, 5), scans(2), INGEST_LINEAGE]
    result = assess("Goblins cut the batch size to 5 and scan volume dropped.", evidence)
    assert result.causal_chain_valid
    assert result.verified_statement == (
        "Changing ingest.batch_size from 500 to 5 caused scans per minute at BOM to drop "
        "from about 97 to 11."
    )


def test_revoked_table_explains_every_job_that_was_denied_it() -> None:
    evidence = [permission(0), run("build_eta", 1), run("publish_metrics", 2)]
    result = assess("Revoking permission on package_scans made the jobs fail.", evidence)
    assert result.causal_chain_valid
    assert result.strategy == "permission_change_to_access_denied_failure"
    assert "build_eta and publish_metrics" in result.verified_statement
    assert "logistics.package_scans" in result.verified_statement


def test_revoking_a_different_table_does_not_explain_the_failure() -> None:
    evidence = [permission(0, table="logistics.shipments"), run("build_eta", 1)]
    assert not assess("Revoking permission made build_eta fail.", evidence).causal_chain_valid


def test_repair_after_the_symptom_does_not_hide_the_cause() -> None:
    cut, metric, repair = batch(1, 500, 5), scans(2), batch(4, 5, 500)
    for cited in ([cut, metric], [cut, metric, repair]):
        result = assess(BATCH_CLAIM, cited, [cut, metric, repair, INGEST_LINEAGE])
        assert result.causal_chain_valid and not result.conflicting
    revoke, failed, grant = permission(0), run("build_eta", 1), permission(4, "none", "read")
    assert assess("Revoking permission made build_eta fail.", [revoke, failed],
                  [revoke, failed, grant]).causal_chain_valid


def test_change_undone_before_the_symptom_is_still_contradicted() -> None:
    evidence = [batch(1, 500, 5), batch(2, 5, 500), scans(4), INGEST_LINEAGE]
    result = assess(BATCH_CLAIM, evidence)
    assert result.conflicting and not result.causal_chain_valid


def test_earlier_cycles_of_the_same_change_do_not_contradict_the_latest() -> None:
    evidence = [batch(1, 500, 5), batch(2, 5, 500), batch(3, 500, 5), scans(4), INGEST_LINEAGE]
    assert assess(BATCH_CLAIM, evidence).causal_chain_valid


def test_metric_summary_shows_the_numbers() -> None:
    text = _summary(EvidenceCategory.METRICS, {
        "hub": "BOM", "scans_last_minute": 11, "baseline_scans_last_minute": 97.197,
        "late_percent": 12.5, "baseline_late_percent": None,
    })
    assert text == "BOM: 11 scans in the last minute (usually 97), 12% late (usually unknown%)"


def test_local_model_sees_short_names_and_real_ids_are_restored(monkeypatch) -> None:
    cut, metric = batch(1, 500, 5), scans(2)
    sent = {}

    class Response:
        def raise_for_status(self) -> None: ...

        def json(self) -> dict:
            return {"message": {"content": json.dumps({"hypotheses": [{
                "statement": "x", "rationale": "y", "confidence": 0.9,
                "supporting_evidence_ids": ["E1", "E2", "E1"],
                "contradicting_evidence_ids": ["E2"],
            }]})}}

    def post(endpoint, *, json, timeout):
        sent.update(json)
        return Response()

    monkeypatch.setattr("app.models.gateway.httpx.post", post)
    payload = {"evidence": [{"id": str(item.id), "category": item.category.value,
                             "summary": item.summary, "content": item.content}
                            for item in (cut, metric)]}
    result = ModelGateway(OllamaProvider("http://localhost:11434", "qwen3:4b")).generate(
        ModelRole.INVESTIGATOR, payload, HypothesisResponse)
    assert result.hypotheses[0].supporting_evidence_ids == [cut.id, metric.id]
    assert result.hypotheses[0].contradicting_evidence_ids == []
    assert sent["think"] is False
    assert str(cut.id) not in json.dumps(sent)


def test_local_prompt_leaves_out_changes_made_after_detection() -> None:
    from app.models.gateway import _local_prompt

    cut, repair = batch(1, 500, 5), batch(4, 5, 500)
    payload = {
        "incident": {"signals": [{"observed_at": "2026-12-25T09:03:00+00:00"}]},
        "evidence": [{"id": str(item.id), "category": item.category.value,
                      "summary": item.summary, "content": item.content}
                     for item in (repair, cut)],
    }
    _, names = _local_prompt(ModelRole.INVESTIGATOR, payload)
    assert names == {"E1": str(cut.id)}
