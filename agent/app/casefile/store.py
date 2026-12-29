"""Atomic JSON case-file persistence; each case is the investigation source of truth."""
from __future__ import annotations

from pathlib import Path
from typing import Protocol
from uuid import UUID

from pydantic import BaseModel, Field, model_validator

from app.contracts import (
    Evidence,
    Incident,
    IncidentReport,
    InvestigationResult,
    InvestigationState,
)


class CaseFile(BaseModel):
    """Everything known about one incident: evidence, investigation state, result and report."""

    incident: Incident
    evidence: list[Evidence] = Field(default_factory=list)
    state: InvestigationState
    result: InvestigationResult | None = None
    report: IncidentReport | None = None

    @model_validator(mode="after")
    def evidence_ids_are_unique(self) -> CaseFile:
        """Reject parts from another incident, and citations of evidence the case lacks."""
        if self.state.incident_id != self.incident.id:
            raise ValueError("case state belongs to a different incident")
        if self.result is not None and self.result.incident_id != self.incident.id:
            raise ValueError("case result belongs to a different incident")
        if self.report is not None and self.report.incident_id != self.incident.id:
            raise ValueError("case report belongs to a different incident")
        ids = [item.id for item in self.evidence]
        if len(ids) != len(set(ids)):
            raise ValueError("case file evidence IDs must be unique")
        if any(item.incident_id not in (None, self.incident.id) for item in self.evidence):
            raise ValueError("case file contains evidence for another incident")
        # Collect every citation in the case and check that each one resolves.
        known = set(ids)
        references = set(self.state.evidence_ids + self.state.supporting_evidence_ids
                         + self.state.contradicting_evidence_ids)
        for hypothesis in self.state.hypotheses:
            references.update(hypothesis.supporting_evidence_ids)
            references.update(hypothesis.contradicting_evidence_ids)
        if self.result is not None:
            references.update(self.result.supporting_evidence_ids)
            references.update(self.result.contradicting_evidence_ids)
            for hypothesis in self.result.hypotheses:
                references.update(hypothesis.supporting_evidence_ids)
                references.update(hypothesis.contradicting_evidence_ids)
        if self.report is not None:
            evidence_by_id = {item.id: item for item in self.evidence}
            if any(evidence_by_id.get(item.id) != item for item in self.report.evidence):
                raise ValueError("report evidence must resolve to canonical case-file evidence")
            references.update(self.report.supporting_evidence_ids)
            references.update(self.report.contradicting_evidence_ids)
            references.update(self.report.observed_fact_ids)
            if self.report.remediation is not None:
                references.update(self.report.remediation.evidence_ids)
            for hypothesis in self.report.hypotheses:
                references.update(hypothesis.supporting_evidence_ids)
                references.update(hypothesis.contradicting_evidence_ids)
        if references - known:
            raise ValueError("case file contains unresolved evidence references")
        return self


class CaseFileStore(Protocol):
    """Storage interface, so JSON files could be swapped for a database."""

    def save(self, case: CaseFile) -> None: ...
    def load(self, incident_id: UUID) -> CaseFile: ...
    def list_ids(self) -> list[UUID]: ...
    def find_by_signal_key(self, key: str) -> CaseFile | None: ...


class JsonCaseFileStore:
    """Keep one JSON file per incident in a local directory."""

    def __init__(self, directory: str | Path) -> None:
        """Use this directory, creating it if needed."""
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)

    def _path(self, incident_id: UUID) -> Path:
        """Return the file that holds this incident."""
        return self.directory / f"{incident_id}.json"

    def save(self, case: CaseFile) -> None:
        """Write to a temporary file, then rename it, so a crash never leaves half a case."""
        path = self._path(case.incident.id)
        temporary = path.with_suffix(".json.tmp")
        temporary.write_text(case.model_dump_json(indent=2), encoding="utf-8")
        temporary.replace(path)

    def load(self, incident_id: UUID) -> CaseFile:
        """Read a case back, re-running every consistency check."""
        return CaseFile.model_validate_json(self._path(incident_id).read_text(encoding="utf-8"))

    def list_ids(self) -> list[UUID]:
        """List the incidents that have a case file."""
        return [UUID(path.stem) for path in self.directory.glob("*.json")]

    def find_by_signal_key(self, key: str) -> CaseFile | None:
        """Find the case already opened for a detector incident, or None."""
        for incident_id in self.list_ids():
            case = self.load(incident_id)
            if any(signal.incident_key == key for signal in case.incident.signals):
                return case
        return None
