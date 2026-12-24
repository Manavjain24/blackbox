"""Custom Python orchestration for end-to-end Level 1 investigations."""
from __future__ import annotations

from app.casefile.store import CaseFileStore
from app.contracts import IncidentReport, IncidentStatus
from app.detector_client import DetectorClient, group_signals
from app.investigator import Investigator
from app.reporting.builder import generate_report


class IncidentOrchestrator:
    def __init__(self, detector: DetectorClient, investigator: Investigator,
                 store: CaseFileStore) -> None:
        self.detector, self.investigator, self.store = detector, investigator, store
        self.investigator.store = store

    def run(self) -> list[IncidentReport]:
        reports: list[IncidentReport] = []
        for detected in group_signals(self.detector.get_signals()):
            key = next(
                (signal.incident_key for signal in detected.signals if signal.incident_key), None
            )
            case = self.store.find_by_signal_key(key) if key else None
            if case is None:
                from app.casefile.store import CaseFile
                from app.contracts import InvestigationState, InvestigationStatus

                case = CaseFile(incident=detected, state=InvestigationState(
                    incident_id=detected.id, status=InvestigationStatus.READY,
                    budget_total=self.investigator.max_tool_calls))
                self.store.save(case)
            if case.report is not None:
                reports.append(case.report)
                continue
            if case.result is None:
                result, case = self.investigator.investigate(case.incident, case)
            else:
                result = case.result
            report = generate_report(case, result, self.investigator.model)
            case.report = report
            case.incident.status = (IncidentStatus.DIAGNOSED if report.confirmed_root_cause
                                    else IncidentStatus.UNDETERMINED)
            case.incident.updated_at = report.generated_at
            self.store.save(case)
            reports.append(report)
        return reports
