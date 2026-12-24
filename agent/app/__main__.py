"""Run either deterministic, fully offline Level 1 demonstration scenario."""
from __future__ import annotations

import argparse
from pathlib import Path

from app.casefile.store import JsonCaseFileStore
from app.contracts import DetectorSignal, Severity
from app.detector_client import StaticDetectorClient
from app.investigator import Investigator
from app.models.mock import DeterministicMockModel
from app.orchestrator import IncidentOrchestrator
from app.reporting.renderer import render_html, render_json
from app.toolbox import EvidenceToolbox, MockEvidenceProvider


def _signal(scenario: str) -> DetectorSignal:
    if scenario == "scenario-a":
        return DetectorSignal(
            detector="mock-pipeline-monitor", kind="pipeline_failure", severity=Severity.HIGH,
            entity="orders_ingest", incident_key="demo-scenario-a",
            summary="Orders pipeline failed after a recent configuration change.",
        )
    return DetectorSignal(
        detector="mock-freshness-monitor", kind="data_staleness", severity=Severity.MEDIUM,
        entity="inventory_daily", incident_key="demo-scenario-b",
        summary="Inventory data watermark is stale; no causal detail is available.",
    )


def run_scenario(scenario: str, output_dir: Path, cases_dir: Path) -> str:
    provider_scenario = "configuration_change" if scenario == "scenario-a" else "insufficient"
    model = DeterministicMockModel()
    investigator = Investigator(EvidenceToolbox(MockEvidenceProvider(provider_scenario)), model,
                                max_rounds=4, max_tool_calls=6)
    orchestrator = IncidentOrchestrator(StaticDetectorClient([_signal(scenario)]), investigator,
                                        JsonCaseFileStore(cases_dir))
    report = orchestrator.run()[0]
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / f"{scenario}.json").write_text(render_json(report), encoding="utf-8")
    (output_dir / f"{scenario}.html").write_text(render_html(report), encoding="utf-8")
    return render_json(report)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=("scenario-a", "scenario-b"))
    parser.add_argument("--output-dir", type=Path, default=Path("reports"))
    parser.add_argument("--cases-dir", type=Path, default=Path("cases"))
    args = parser.parse_args()
    print(run_scenario(args.scenario, args.output_dir, args.cases_dir))


if __name__ == "__main__":
    main()
