"""Evidence source interface and deterministic, clearly labeled mock data."""
from __future__ import annotations

from typing import Protocol

from app.contracts import Evidence, EvidenceCategory, Incident


class EvidenceProvider(Protocol):
    """Anything that can supply evidence for one category."""

    def collect(self, category: EvidenceCategory, incident: Incident, limit: int,
                timeout_seconds: float) -> list[Evidence]: ...


class MockEvidenceProvider:
    """Synthetic operational evidence for local development; no real schema assumed."""

    def __init__(self, scenario: str = "configuration_change") -> None:
        """Choose which synthetic story to tell."""
        self.scenario = scenario

    def collect(self, category: EvidenceCategory, incident: Incident, limit: int,
                timeout_seconds: float) -> list[Evidence]:
        """Return one labelled synthetic item for the category."""
        del timeout_seconds  # Mock calls are synchronous and return immediately.
        service = incident.service
        common = {
            EvidenceCategory.PIPELINE_HISTORY: (
                "job-runner", "A pipeline run failed shortly after its previous successful run.",
                {"job": "daily_ingest", "service": service, "run_id": "orders-run-1",
                 "status": "failed", "failure_reason": "upstream request timeout",
                 "started_at": "2026-12-24T08:14:00Z"},
            ),
            EvidenceCategory.DATA_FRESHNESS: (
                "freshness-monitor",
                "The data watermark is 47 minutes behind its expected schedule.",
                {"watermark_lag_minutes": 47, "expected_interval_minutes": 15},
            ),
            EvidenceCategory.CONFIGURATION: (
                "change-audit",
                "The request timeout was reduced from 60 to 20 seconds before failures.",
                {"setting": "request_timeout_seconds", "before": 60, "after": 20,
                 "changed_at": "2026-12-24T08:00:00Z", "service": service,
                 "changed_before_failure": True, "permission_change": False, "actor": "user-***"},
            ),
            EvidenceCategory.LOGS: (
                "log-index",
                "WARNING: retries increased; worker errors report requests exceeding the deadline.",
                {"level": "error", "component": "ingest-worker", "message": "request timed out"},
            ),
            EvidenceCategory.LINEAGE: (
                "lineage-catalog", "The affected dataset depends on the upstream orders API.",
                {"dataset": "orders_daily", "upstream": ["orders_api", "ingest_worker"]},
            ),
            EvidenceCategory.HISTORICAL_INCIDENTS: (
                "incident-archive", "A previous timeout event affected a different pipeline.",
                {"prior_incident": "INC-***", "resolution": "restore stable timeout"},
            ),
            EvidenceCategory.METRICS: (
                "mock-metrics", "Pipeline throughput is below its historical baseline.",
                {"hub": "BOM", "job": "publish_metrics", "service": "publish_metrics",
                 "scans_last_minute": 20, "baseline_scans_last_minute": 114,
                 "late_percent": 8, "baseline_late_percent": 8,
                 "observed_at": "2026-12-24T08:20:00Z"},
            ),
        }
        if self.scenario not in {"configuration_change", "insufficient"}:
            raise ValueError("mock evidence scenario must be configuration_change or insufficient")
        source, summary, content = common[category]
        if self.scenario == "insufficient" and category in {
            EvidenceCategory.CONFIGURATION, EvidenceCategory.LOGS,
            EvidenceCategory.LINEAGE, EvidenceCategory.HISTORICAL_INCIDENTS,
            EvidenceCategory.METRICS,
        }:
            source = "mock-unavailable"
            summary = (
                f"No {category.value.replace('_', ' ')} records were available for this incident."
            )
            content = {"available": False}
        elif self.scenario == "insufficient" and category == EvidenceCategory.PIPELINE_HISTORY:
            content = {"job": "daily_ingest", "status": "no_recent_failure", "available": True}
        return [Evidence(category=category, source=source, summary=f"{service}: {summary}",
                         content=content, incident_id=incident.id)][:limit]
