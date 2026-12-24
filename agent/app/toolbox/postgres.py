"""Optional read-only PostgreSQL adapter without an assumed platform schema."""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from sqlalchemy import Engine, text

from app.contracts import Evidence, EvidenceCategory, Incident
from app.toolbox.providers import EvidenceProvider


class PostgresEvidenceProvider(EvidenceProvider):
    """Use only integrator-reviewed static SQL with bound parameters."""

    def __init__(
        self,
        engine: Engine,
        queries: Mapping[EvidenceCategory, str],
        statement_timeout_ms: int = 3000,
        max_rows: int = 50,
    ) -> None:
        if statement_timeout_ms < 1 or max_rows < 1:
            raise ValueError("timeout and row limit must be positive")
        for category, query in queries.items():
            normalized = query.strip().lower()
            if not normalized.startswith("select ") or ";" in normalized:
                raise ValueError(f"query for {category.value} must be one SELECT statement")
            if not re.search(r"\blimit\s+:limit\b", normalized):
                raise ValueError(
                    f"query for {category.value} must include LIMIT :limit"
                )
        self.engine = engine
        self.queries = dict(queries)
        self.statement_timeout_ms = statement_timeout_ms
        self.max_rows = max_rows

    def collect(
        self,
        category: EvidenceCategory,
        incident: Incident,
        limit: int,
        timeout_seconds: float,
    ) -> list[Evidence]:
        if not isinstance(category, EvidenceCategory):
            raise ValueError("evidence category is not allowlisted")
        if not 1 <= limit <= self.max_rows:
            raise ValueError("result limit is outside configured bounds")
        query = self.queries.get(category)
        if query is None:
            return []
        timeout_ms = min(self.statement_timeout_ms, max(1, int(timeout_seconds * 1000)))
        with self.engine.connect() as connection:
            with connection.begin():
                connection.exec_driver_sql("SET TRANSACTION READ ONLY")
                connection.execute(
                    text("SELECT set_config('statement_timeout', :timeout, true)"),
                    {"timeout": f"{timeout_ms}ms"},
                )
                rows = connection.execute(
                    text(query),
                    {
                        "service": incident.service,
                        "incident_id": str(incident.id),
                        "limit": min(limit, self.max_rows),
                    },
                ).mappings().fetchmany(min(limit, self.max_rows))
        return [
            Evidence(
                category=category,
                source="postgresql",
                summary=_mask(str(dict(row))),
                content={str(key): _mask_value(value, str(key)) for key, value in row.items()},
                incident_id=incident.id,
            )
            for row in rows
        ]


def _mask(value: str) -> str:
    value = re.sub(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", "[REDACTED_EMAIL]", value)
    value = re.sub(
        r"(?i)(token|password|secret|api[_-]?key)(\s*[=:]\s*)[^\s,;]+",
        r"\1\2[REDACTED]",
        value,
    )
    return value[:4000]


def _mask_value(value: Any, key: str = "") -> Any:
    if re.search(r"(?i)(token|password|secret|api[_-]?key|authorization)", key):
        return "[REDACTED]"
    if isinstance(value, str):
        return _mask(value)
    if isinstance(value, dict):
        return {str(child_key): _mask_value(child_value, str(child_key))
                for child_key, child_value in value.items()}
    if isinstance(value, list):
        return [_mask_value(item, key) for item in value]
    return value
