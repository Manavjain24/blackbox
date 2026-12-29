"""Replaceable detector integration and deterministic signal grouping."""
from __future__ import annotations

import json
import re
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Protocol
from uuid import NAMESPACE_URL, uuid5

from app.contracts import DetectorSignal, Incident, Severity

_PHONE_PATTERN = (
    r"(?<![\w.-])(?:\+\d[\d ()-]{8,}\d|\(?\d{3}\)?[ -]\d{3}[ -]\d{4}|\d{10})"
    r"(?![\w.-])"
)


class DetectorClient(Protocol):
    """Anything that can supply signals."""

    def get_signals(self) -> list[DetectorSignal]: ...

class StaticDetectorClient:
    """Accept precomputed structured signals; anomaly detection happens upstream."""
    def __init__(self, signals: Iterable[DetectorSignal] = ()) -> None:
        """Hold a fixed list of signals."""
        self._signals = list(signals)

    def get_signals(self) -> list[DetectorSignal]:
        """Return a copy of the held signals."""
        return list(self._signals)

    def submit(self, signal: DetectorSignal) -> None:
        """Add one more signal."""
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


class PlatformSignalFileDetectorClient:
    """Read the platform's documented one-JSON-file-per-incident signal contract."""

    def __init__(self, directory: str | Path = "../signals") -> None:
        """Read from the directory that the detector writes to."""
        self.directory = Path(directory)

    def get_signals(self) -> list[DetectorSignal]:
        """Load every signal file, stopping at the first one that breaks the contract."""
        signals = []
        for path in sorted(self.directory.glob("*.json")):
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("signal root must be a JSON object")
                incident_id = _required_text(payload, "incident_id")
                detected_at = _parse_time(payload.get("detected_at"))
                since = _parse_time(payload.get("since"))
                facts = _string_list(payload.get("facts"), "facts")
                tables = _string_list(payload.get("tables"), "tables")
                summary = _required_text(payload, "text")
            except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
                raise ValueError(f"invalid platform signal file: {path.name}") from exc
            entity = tables[0] if tables else "platform"
            signals.append(DetectorSignal(
                id=uuid5(NAMESPACE_URL, f"shaastra-platform-signal:{incident_id}"),
                detector="platform-detector",
                kind="platform_anomaly",
                observed_at=detected_at,
                severity=Severity.MEDIUM,
                entity=entity,
                summary=mask_signal_text(summary),
                incident_key=incident_id,
                platform_since=since,
                platform_facts=[mask_signal_text(item) for item in facts],
                platform_tables=tables,
            ))
        return signals


def _required_text(payload: dict, key: str) -> str:
    """Return a field that must be non-empty text."""
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"signal field {key} must be non-empty text")
    return value.strip()


def _string_list(value: object, name: str) -> list[str]:
    """Return a field that must be a list of text, without blank items."""
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError(f"signal field {name} must be a list of text")
    return [item.strip() for item in value if item.strip()]


def _parse_time(value: object) -> datetime:
    """Parse an ISO timestamp, insisting on a timezone."""
    if not isinstance(value, str):
        raise ValueError("signal timestamp must be text")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("signal timestamp must include a timezone")
    return parsed


def mask_signal_text(value: str) -> str:
    """Hide emails, phone numbers and credentials, and limit the length."""
    value = re.sub(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", "[REDACTED_EMAIL]", value)
    value = re.sub(_PHONE_PATTERN, "[REDACTED_PHONE]", value)
    value = re.sub(
        r"(?i)(token|password|secret|api[_-]?key)(\s*[=:]\s*)[^\s,;]+",
        r"\1\2[REDACTED]", value,
    )
    value = re.sub(
        r"(?i)(authorization\s*[:=]\s*bearer\s+|\bbearer\s+)[^\s,;]+",
        r"\1[REDACTED]", value,
    )
    value = re.sub(r"\b(?:sk|pk)-[A-Za-z0-9_-]{12,}\b", "[REDACTED_KEY]", value)
    return value[:2000]
