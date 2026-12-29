"""Run deterministic demos or investigate platform detector signals."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from app.casefile.store import JsonCaseFileStore
from app.config import load_settings
from app.contracts import DetectorSignal, EvidenceCategory, IncidentReport, Severity
from app.detector_client import (
    PlatformSignalFileDetectorClient,
    StaticDetectorClient,
)
from app.investigator import Investigator
from app.models.gateway import ModelGateway
from app.models.mock import DeterministicMockModel
from app.orchestrator import IncidentOrchestrator
from app.reporting.renderer import render_html, render_json
from app.toolbox import EvidenceToolbox, MockEvidenceProvider
from app.toolbox.postgres import PostgresEvidenceProvider


def _signal(scenario: str) -> DetectorSignal:
    """Build the synthetic signal for an offline scenario: A has a provable cause, B does not."""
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
    """Run one offline scenario end to end. Needs no Docker, database or model."""
    provider_scenario = "configuration_change" if scenario == "scenario-a" else "insufficient"
    investigator = Investigator(
        EvidenceToolbox(MockEvidenceProvider(provider_scenario)), DeterministicMockModel(),
        max_rounds=4, max_tool_calls=6,
    )
    orchestrator = IncidentOrchestrator(
        StaticDetectorClient([_signal(scenario)]), investigator, JsonCaseFileStore(cases_dir)
    )
    report = orchestrator.run()[0]
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / f"{scenario}.json").write_text(render_json(report), encoding="utf-8")
    (output_dir / f"{scenario}.html").write_text(render_html(report), encoding="utf-8")
    _announce_gate(report, output_dir / f"{scenario}.html")
    return render_json(report)


def _announce_gate(report: IncidentReport, page: Path) -> None:
    """Say where the agent stopped. Uses stderr so that stdout stays valid JSON."""
    lines = [f"\n{report.title}", f"  Root cause: {report.root_cause or 'undetermined'}"]
    if report.remediation:
        lines += [f"  Proposed fix: {report.remediation.summary}",
                  "  WAITING FOR HUMAN APPROVAL. Changes applied by the agent: none."]
    else:
        lines.append(f"  {report.approval.reason}")
    print("\n".join([*lines, f"  Approval package: {page}"]), file=sys.stderr)


def run_platform_investigation(
    signal_dir: Path, output_dir: Path, cases_dir: Path,
    evidence_provider: str, model_provider: str, latest_only: bool = False,
) -> str:
    """Investigate detector signal files, write JSON and HTML reports, and return the JSON."""
    settings = load_settings()
    if evidence_provider == "postgresql":
        provider = PostgresEvidenceProvider.from_url(settings.evidence_database_url)
    else:
        # Generic platform signals must not inherit the scenario-A synthetic cause.
        provider = MockEvidenceProvider("insufficient")
    model = (
        ModelGateway.from_settings(settings)
        if model_provider == "local"
        else DeterministicMockModel()
    )
    signals = PlatformSignalFileDetectorClient(signal_dir).get_signals()
    if not signals:
        raise ValueError(f"no platform signal JSON files found in {signal_dir}")
    if latest_only:
        signals = [max(signals, key=lambda item: item.observed_at)]
    # Database checks take milliseconds and local model calls take minutes on a CPU, so
    # gather the usual evidence first instead of asking the model for it one check at a time.
    options = {"initial_checks": (
        EvidenceCategory.PIPELINE_HISTORY, EvidenceCategory.CONFIGURATION,
        EvidenceCategory.METRICS, EvidenceCategory.LINEAGE,
    )} if model_provider == "local" else {}
    orchestrator = IncidentOrchestrator(
        StaticDetectorClient(signals),
        Investigator(EvidenceToolbox(provider), model, max_rounds=4, max_tool_calls=6, **options),
        JsonCaseFileStore(cases_dir),
        use_reporter_model=model_provider != "local",
    )
    reports = orchestrator.run()
    output_dir.mkdir(parents=True, exist_ok=True)
    store = orchestrator.store
    for report in reports:
        case = store.load(report.incident_id)
        incident_key = case.incident.incident_key or str(report.incident_id)
        stem = re.sub(r"[^A-Za-z0-9_.-]", "_", incident_key)[:100]
        (output_dir / f"{stem}.json").write_text(render_json(report), encoding="utf-8")
        (output_dir / f"{stem}.html").write_text(render_html(report), encoding="utf-8")
        _announce_gate(report, output_dir / f"{stem}.html")
    return "\n".join(render_json(report) for report in reports)


def main() -> None:
    """Parse the command line and run the chosen command."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("scenario-a", "scenario-b", "investigate"))
    parser.add_argument("--output-dir", type=Path, default=Path("reports"))
    parser.add_argument("--cases-dir", type=Path, default=Path("cases"))
    parser.add_argument("--signal-dir", type=Path, default=Path("../signals"))
    parser.add_argument(
        "--evidence-provider", choices=("postgresql", "mock"), default="postgresql",
        help="Use the platform agent_ro database connection or the synthetic provider.",
    )
    parser.add_argument(
        "--model-provider", choices=("local", "mock"), default="local",
        help="Use configured Ollama/hosted gateway routing or deterministic mock inference.",
    )
    parser.add_argument(
        "--latest", action="store_true", help="Investigate only the newest signal file.",
    )
    args = parser.parse_args()
    if args.command in {"scenario-a", "scenario-b"}:
        print(run_scenario(args.command, args.output_dir, args.cases_dir))
        return
    print(run_platform_investigation(
        args.signal_dir, args.output_dir, args.cases_dir,
        args.evidence_provider, args.model_provider, args.latest,
    ))


if __name__ == "__main__":
    main()
