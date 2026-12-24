"""Custom Python orchestration for end-to-end Level 1 investigations."""
from __future__ import annotations

from app.casefile.store import CaseFileStore
from app.contracts import Evidence, EvidenceCategory, IncidentReport, IncidentStatus
from app.detector_client import DetectorClient, group_signals, mask_signal_text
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
