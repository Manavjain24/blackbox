"""Custom Python orchestration for investigation, diagnosis and the approval package."""
from __future__ import annotations

from app.casefile.store import CaseFileStore
from app.contracts import Evidence, EvidenceCategory, IncidentReport, IncidentStatus
from app.detector_client import DetectorClient, group_signals, mask_signal_text
from app.investigator import Investigator
from app.remediation import RemediationPlanner
from app.reporting.builder import generate_report


class IncidentOrchestrator:
    """Take each incident from signal to approval package, resuming from its case file."""

    def __init__(self, detector: DetectorClient, investigator: Investigator,
                 store: CaseFileStore, *, use_reporter_model: bool = True) -> None:
        """Connect the parts. The planner shares the investigator's model and validator."""
        self.detector, self.investigator, self.store = detector, investigator, store
        self.investigator.store = store
        self.planner = RemediationPlanner(investigator.model, investigator.evidence_validator)
        # The report is built from the case file and every field a reporter model returns is
        # replaced by it, so slow local models skip that call.
        self.use_reporter_model = use_reporter_model

    def run(self) -> list[IncidentReport]:
        """Process every incident and return its report. Finished cases are not run again."""
        reports: list[IncidentReport] = []
        for detected in group_signals(self.detector.get_signals()):
            key = next(
                (signal.incident_key for signal in detected.signals if signal.incident_key), None
            )
            case = self.store.find_by_signal_key(key) if key else None
            # A new incident: open a case with the signal itself as the first evidence.
            if case is None:
                from app.casefile.store import CaseFile
                from app.contracts import InvestigationState, InvestigationStatus

                signal = detected.signals[0]
                signal_facts = [
                    fact for item in detected.signals
                    for fact in (item.platform_facts or [item.summary])
                ]
                signal_tables = sorted({
                    table for item in detected.signals for table in item.platform_tables
                })
                signal_evidence = Evidence(
                    id=signal.id,
                    category=EvidenceCategory.DETECTOR_SIGNAL,
                    source="platform-detector" if signal.platform_tables else signal.detector,
                    summary=mask_signal_text(detected.summary),
                    content={
                        "incident_key": mask_signal_text(detected.incident_key or ""),
                        "detected_at": max(
                            item.observed_at for item in detected.signals
                        ).isoformat(),
                        "since": (min(
                            item.platform_since for item in detected.signals
                            if item.platform_since
                        ) if any(item.platform_since for item in detected.signals) else min(
                            item.observed_at for item in detected.signals
                        )).isoformat(),
                        "facts": [mask_signal_text(fact) for fact in signal_facts],
                        "tables": signal_tables,
                    },
                    incident_id=detected.id,
                )
                state = InvestigationState(
                    incident_id=detected.id,
                    status=InvestigationStatus.READY,
                    evidence_ids=[signal_evidence.id],
                    budget_total=self.investigator.max_tool_calls,
                )
                case = CaseFile(incident=detected, evidence=[signal_evidence], state=state)
                self.store.save(case)
            # Already finished in an earlier run.
            if case.report is not None:
                reports.append(case.report)
                continue
            if case.result is None:
                result, case = self.investigator.investigate(case.incident, case)
            else:
                result = case.result
            report = generate_report(
                case, result, self.investigator.model if self.use_reporter_model else None
            )
            # The last thing the agent does. It ends at the approval gate: there is no later
            # step, and nothing here can write to the platform.
            case.report = report = self.planner.prepare(case, report)
            case.incident.status = (IncidentStatus.DIAGNOSED if report.confirmed_root_cause
                                    else IncidentStatus.UNDETERMINED)
            case.incident.updated_at = report.generated_at
            self.store.save(case)
            reports.append(report)
        return reports
