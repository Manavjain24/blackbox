"""Replaceable detector integration and deterministic signal grouping."""
from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol

from app.contracts import DetectorSignal, Incident, Severity


class DetectorClient(Protocol):
    def get_signals(self) -> list[DetectorSignal]: ...

class StaticDetectorClient:
    """Accept precomputed structured signals; anomaly detection happens upstream."""
    def __init__(self, signals: Iterable[DetectorSignal] = ()) -> None:
        self._signals = list(signals)

    def get_signals(self) -> list[DetectorSignal]:
        return list(self._signals)

    def submit(self, signal: DetectorSignal) -> None:
        self._signals.append(signal)

def group_signals(signals: Iterable[DetectorSignal]) -> list[Incident]:
    """Group co-occurring signals by explicit incident key, otherwise entity."""
    groups: dict[str, list[DetectorSignal]] = {}
    for signal in signals:
        groups.setdefault(signal.incident_key or signal.entity, []).append(signal)
    incidents = []
    rank = {severity: index for index, severity in enumerate(Severity)}
    for key, group in groups.items():
        severity = max((s.severity for s in group), key=rank.__getitem__)
        incidents.append(Incident(
            title=f"Incident: {key}",
            incident_key=key,
            service=group[0].dimensions.get("service", group[0].entity),
            summary="; ".join(signal.summary for signal in group)[:4000],
            severity=severity,
            confidence=max(signal.confidence for signal in group),
            signals=group,
        ))
    return incidents
