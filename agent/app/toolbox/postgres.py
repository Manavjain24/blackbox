"""Read-only PostgreSQL evidence adapter for the shared logistics platform."""
from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from sqlalchemy import Engine, create_engine, text

from app.contracts import Evidence, EvidenceCategory, Incident
from app.toolbox.providers import EvidenceProvider

_PHONE_PATTERN = (
    r"(?<![\w.-])(?:\+\d[\d ()-]{8,}\d|\(?\d{3}\)?[ -]\d{3}[ -]\d{4}|\d{10})"
    r"(?![\w.-])"
)
LOGGER = logging.getLogger(__name__)

# Every query the agent can run. A model picks a category and never sees or writes SQL.
PLATFORM_EVIDENCE_QUERIES: dict[EvidenceCategory, str] = {
    EvidenceCategory.PIPELINE_HISTORY: """
        SELECT id AS record_id, job, job AS service, status, started_at, finished_at,
               error AS failure_reason,
               EXTRACT(EPOCH FROM (finished_at - started_at))::integer AS duration_seconds,
               'ops.job_runs' AS source_table
        FROM ops.job_runs
        WHERE started_at >= :since AND started_at <= :detected_at
        ORDER BY started_at DESC
        LIMIT :limit
    """,
    EvidenceCategory.LOGS: """
        SELECT id AS record_id, job, job AS service, level AS log_level,
               message, ts AS logged_at, 'ops.logs' AS source_table
        FROM ops.logs
        WHERE ts >= :since AND ts <= :detected_at
        ORDER BY ts DESC
        LIMIT :limit
    """,
    EvidenceCategory.CONFIGURATION: """
        WITH changes AS (
            SELECT ts, actor, what
            FROM ops.changes
            WHERE ts >= :since - INTERVAL '30 minutes'
              AND ts <= :detected_at + INTERVAL '5 minutes'
              AND (what ~ '^config .+ changed from .* to .*$'
                   OR what ~* ('^(GRANT SELECT ON logistics[.][A-Za-z_]+ TO|'
                               || 'REVOKE SELECT ON logistics[.][A-Za-z_]+ FROM) pipeline$'))
        )
        SELECT md5(ts::text || ':' || coalesce(actor, '') || ':' || what) AS record_id,
               ts AS changed_at, actor AS changed_by,
               CASE WHEN what ~ '^config '
                    THEN (regexp_match(what, '^config (.+) changed from (.*) to (.*)$'))[1]
                    ELSE 'permission:' || (regexp_match(
                        what, '(GRANT|REVOKE) SELECT ON (logistics[.][A-Za-z_]+)'))[2]
               END AS setting,
               CASE WHEN what ~ '^config '
                    THEN (regexp_match(what, '^config (.+) changed from (.*) to (.*)$'))[2]
                    WHEN what ~* '^REVOKE '
                    THEN 'read' ELSE 'none' END AS before,
               CASE WHEN what ~ '^config '
                    THEN (regexp_match(what, '^config (.+) changed from (.*) to (.*)$'))[3]
                    WHEN what ~* '^REVOKE '
                    THEN 'none' ELSE 'read' END AS after,
               CASE WHEN what ~ '^config '
                    THEN CASE split_part((regexp_match(
                        what, '^config (.+) changed from (.*) to (.*)$'))[1], '.', 1)
                        WHEN 'ingest' THEN 'ingest_scans'
                        WHEN 'eta' THEN 'build_eta'
                        ELSE NULL END
                    ELSE NULL
               END AS job,
               CASE WHEN what ~ '^config ' THEN false ELSE true END AS permission_change,
               CASE WHEN what ~ '^config ' THEN NULL
                    ELSE 'pipeline'
               END AS grantee,
               CASE WHEN what ~ '^config ' THEN NULL
                    ELSE (regexp_match(
                        what, '(GRANT|REVOKE) SELECT ON (logistics[.][A-Za-z_]+)'))[2]
               END AS resource_table,
               'ops.changes' AS source_table
        FROM changes
        ORDER BY ts DESC
        LIMIT :limit
    """,
    EvidenceCategory.METRICS: """
        WITH baseline AS (
            SELECT hub,
                   avg(scans_last_minute)::numeric AS baseline_scans_last_minute,
                   avg(late_percent)::numeric AS baseline_late_percent
            FROM logistics.hub_metrics
            WHERE ts >= :since - INTERVAL '30 minutes' AND ts < :since
            GROUP BY hub
        ), observed AS (
            SELECT DISTINCT ON (m.hub)
                   m.ts, m.hub, m.scans_last_minute, m.late_percent,
                   b.baseline_scans_last_minute, b.baseline_late_percent
            FROM logistics.hub_metrics AS m
            JOIN baseline AS b USING (hub)
            WHERE m.ts >= :since AND m.ts <= :detected_at + INTERVAL '5 minutes'
            ORDER BY m.hub,
                     abs(EXTRACT(EPOCH FROM (m.ts - :detected_at))), m.ts DESC
        )
        SELECT md5(hub || ':' || ts::text) AS record_id,
               hub, 'publish_metrics' AS job, 'publish_metrics' AS service,
               scans_last_minute, baseline_scans_last_minute,
               late_percent, baseline_late_percent,
               ts AS observed_at, 'logistics.hub_metrics' AS source_table
        FROM observed
        ORDER BY hub
        LIMIT :limit
    """,
    EvidenceCategory.DATA_FRESHNESS: """
        SELECT dataset AS pipeline_name, dataset, actual_watermark,
               now() AS checked_at, now() AS observed_at,
               EXTRACT(EPOCH FROM (now() - actual_watermark)) / 60.0
                   AS watermark_lag_minutes,
               0.5::numeric AS expected_interval_minutes,
               '30-second platform freshness threshold' AS freshness_basis,
               source_table
        FROM (
            SELECT 'ingest_scans' AS dataset, max(received_at) AS actual_watermark,
                   'landing.scan_feed' AS source_table FROM landing.scan_feed
            UNION ALL
            SELECT 'ingest_scans', max(loaded_at), 'logistics.package_scans'
            FROM logistics.package_scans
            UNION ALL
            SELECT 'build_eta', max(updated_at), 'logistics.shipment_eta'
            FROM logistics.shipment_eta
            UNION ALL
            SELECT 'publish_metrics', max(ts), 'logistics.hub_metrics'
            FROM logistics.hub_metrics
        ) AS freshness
        WHERE actual_watermark IS NOT NULL
        ORDER BY actual_watermark ASC
        LIMIT :limit
    """,
    EvidenceCategory.LINEAGE: """
        WITH RECURSIVE paths AS (
            SELECT component, reads_from, 1 AS depth,
                   ARRAY[component, reads_from]::text[] AS visited
            FROM ops.lineage
            UNION ALL
            SELECT paths.component, edge.reads_from, paths.depth + 1,
                   paths.visited || edge.reads_from
            FROM paths
            JOIN ops.lineage AS edge ON edge.component = paths.reads_from
            WHERE paths.depth < 8 AND NOT edge.reads_from = ANY(paths.visited)
        ), unique_paths AS (
            SELECT DISTINCT ON (component, reads_from) component, reads_from, depth
            FROM paths
            ORDER BY component, reads_from, depth
        )
        SELECT md5(component || ':' || reads_from) AS record_id,
               component, reads_from, 'ops.lineage' AS source_table
        FROM unique_paths
        ORDER BY CASE WHEN component LIKE 'job:%' AND reads_from LIKE 'job:%'
                      THEN 0 ELSE 1 END, depth, component, reads_from
        LIMIT :limit
    """,
    EvidenceCategory.HISTORICAL_INCIDENTS: """
        SELECT md5(happened_on::text || ':' || summary || ':' || cause) AS record_id,
               happened_on, summary, cause, 'ops.past_incidents' AS source_table
        FROM ops.past_incidents
        ORDER BY happened_on DESC
        LIMIT :limit
    """,
}


class PostgresEvidenceProvider(EvidenceProvider):
    """Use fixed parameterized platform queries in a read-only transaction."""

    def __init__(
        self,
        engine: Engine,
        queries: Mapping[EvidenceCategory, str] = PLATFORM_EVIDENCE_QUERIES,
        statement_timeout_ms: int = 3000,
        max_rows: int = 50,
    ) -> None:
        """Refuse to start with a query that is not one bounded read."""
        if statement_timeout_ms < 1 or max_rows < 1:
            raise ValueError("timeout and row limit must be positive")
        for category, query in queries.items():
            normalized = query.strip().lower()
            if not normalized.startswith(("select ", "with ")) or ";" in normalized:
                raise ValueError(f"query for {category.value} must be one read-only statement")
            if not re.search(r"\blimit\s+:limit\b", normalized):
                raise ValueError(f"query for {category.value} must include LIMIT :limit")
        self.engine = engine
        self.queries = dict(queries)
        self.statement_timeout_ms = statement_timeout_ms
        self.max_rows = max_rows

    @classmethod
    def from_url(
        cls,
        database_url: str,
        *,
        statement_timeout_ms: int = 3000,
        max_rows: int = 50,
    ) -> PostgresEvidenceProvider:
        """Build an engine for EVIDENCE_DATABASE_URL without logging the URL."""
        if not database_url:
            raise ValueError("EVIDENCE_DATABASE_URL must be configured")
        engine = create_engine(
            database_url,
            connect_args={"options": "-c default_transaction_read_only=on"},
            pool_pre_ping=True,
            hide_parameters=True,
        )
        return cls(engine, statement_timeout_ms=statement_timeout_ms, max_rows=max_rows)

    def collect(
        self,
        category: EvidenceCategory,
        incident: Incident,
        limit: int,
        timeout_seconds: float,
    ) -> list[Evidence]:
        """Run the fixed query for one category and return masked evidence."""
        if not isinstance(category, EvidenceCategory):
            raise ValueError("evidence category is not allowlisted")
        if not 1 <= limit <= self.max_rows:
            raise ValueError("result limit is outside configured bounds")
        query = self.queries.get(category)
        if query is None:
            return []
        timeout_ms = min(self.statement_timeout_ms, max(1, int(timeout_seconds * 1000)))
        since_values = [signal.platform_since for signal in incident.signals
                        if signal.platform_since is not None]
        since_value = min(since_values, default=incident.created_at)
        if since_value.tzinfo is None:
            since_value = since_value.replace(tzinfo=UTC)
        detected_at = max((signal.observed_at for signal in incident.signals),
                          default=incident.created_at)
        if detected_at.tzinfo is None:
            detected_at = detected_at.replace(tzinfo=UTC)

        try:
            with self.engine.connect() as connection:
                with connection.begin():
                    # A second lock on writing: the agent_ro login is already read-only.
                    connection.exec_driver_sql("SET TRANSACTION READ ONLY")
                    connection.execute(
                        text("SELECT set_config('statement_timeout', :timeout, true)"),
                        {"timeout": f"{timeout_ms}ms"},
                    )
                    parameters = {"limit": min(limit, self.max_rows)}
                    if ":since" in query:
                        parameters["since"] = since_value
                    if ":detected_at" in query:
                        parameters["detected_at"] = detected_at
                    rows = connection.execute(
                        text(query), parameters
                    ).mappings().fetchmany(min(limit, self.max_rows))
        except Exception as exc:
            # Driver exceptions can include connection details. Keep them out of
            # logs, case files, and incident reports; callers receive only category.
            original = getattr(exc, "orig", exc)
            sqlstate = getattr(original, "sqlstate", None)
            if not (isinstance(sqlstate, str) and re.fullmatch(r"[0-9A-Z]{5}", sqlstate)):
                sqlstate = "unknown"
            driver_error = type(original).__name__
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", driver_error):
                driver_error = "unknown"
            LOGGER.warning(
                "PostgreSQL evidence query failed category=%s sqlstate=%s driver_error=%s",
                category.value, sqlstate, driver_error,
            )
            raise RuntimeError(
                f"PostgreSQL evidence query failed for {category.value} "
                f"(SQLSTATE {sqlstate}; driver_error={driver_error})"
            ) from None

        result = []
        seen_ids = set()
        for row in rows:
            content = _mask_row(category, dict(row))
            record_id = str(content.get("record_id") or hashlib.sha256(
                repr(sorted(content.items())).encode("utf-8")
            ).hexdigest())
            stable_id = uuid5(NAMESPACE_URL, f"shaastra-platform:{category.value}:{record_id}")
            if stable_id in seen_ids:
                continue
            seen_ids.add(stable_id)
            source_table = str(content.get("source_table") or "platform-postgresql")
            result.append(Evidence(
                id=stable_id,
                category=category,
                source=source_table,
                summary=_summary(category, content),
                content=content,
                incident_id=incident.id,
            ))
        return result


def _mask_row(category: EvidenceCategory, row: dict[str, Any]) -> dict[str, Any]:
    """Mask one row and tidy its values for the validator."""
    setting = str(row.get("setting", ""))
    safe = {}
    for key, value in row.items():
        if key in {"before", "after"} and re.search(
            r"(?i)(password|secret|token|credential|api[_-]?key)", setting
        ):
            safe[key] = "[REDACTED]"
        else:
            safe[key] = _mask_value(value, key)
    # Record identity is retained in content as source metadata; the Evidence.id
    # is a stable UUID derived from the source category and record identity.
    safe["source_category"] = category.value
    if category in {EvidenceCategory.CONFIGURATION, EvidenceCategory.DATA_FRESHNESS}:
        target = safe.get("job") or safe.get("dataset")
        if target:
            safe["service"] = target
    if category == EvidenceCategory.CONFIGURATION:
        for key in ("before", "after"):
            value = safe.get(key)
            if isinstance(value, str) and re.fullmatch(r"-?\d+", value):
                safe[key] = int(value)
            elif isinstance(value, str) and re.fullmatch(r"-?\d+\.\d+", value):
                safe[key] = float(value)
    return safe


def _summary(category: EvidenceCategory, content: dict[str, Any]) -> str:
    """Describe one row in a sentence."""
    if category == EvidenceCategory.PIPELINE_HISTORY:
        return _mask(
            f"Job {content.get('job')} status={content.get('status')} "
            f"failure={content.get('failure_reason') or 'none'}"
        )
    if category == EvidenceCategory.LOGS:
        return _mask(
            f"Log {content.get('log_level')} for {content.get('job')}: "
            f"{content.get('message', '')}"
        )
    if category == EvidenceCategory.CONFIGURATION:
        return _mask(
            f"Configuration {content.get('setting')} changed from "
            f"{content.get('before')} to {content.get('after')}"
        )
    if category == EvidenceCategory.DATA_FRESHNESS:
        return _mask(
            f"{content.get('dataset')} watermark lag is "
            f"{content.get('watermark_lag_minutes')} minutes"
        )
    if category == EvidenceCategory.METRICS:
        return _mask(
            f"{content.get('hub')}: {_rounded(content.get('scans_last_minute'))} scans in the "
            f"last minute (usually {_rounded(content.get('baseline_scans_last_minute'))}), "
            f"{_rounded(content.get('late_percent'))}% late "
            f"(usually {_rounded(content.get('baseline_late_percent'))}%)"
        )
    if category == EvidenceCategory.LINEAGE:
        return _mask(f"{content.get('component')} reads from {content.get('reads_from')}")
    return _mask(f"Historical incident: {content.get('summary', '')}")


def _rounded(value: Any) -> str:
    """Format a number for a summary."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return f"{value:.0f}"
    return "unknown"


def _mask(value: str) -> str:
    """Hide emails, phone numbers and credentials, and limit the length."""
    value = re.sub(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", "[REDACTED_EMAIL]", value)
    value = re.sub(_PHONE_PATTERN, "[REDACTED_PHONE]", value)
    value = re.sub(
        r"(?i)(token|password|secret|api[_-]?key)(\s*[=:]\s*)[^\s,;]+",
        r"\1\2[REDACTED]",
        value,
    )
    value = re.sub(
        r"(?i)(authorization\s*[:=]\s*bearer\s+|\bbearer\s+)[^\s,;]+",
        r"\1[REDACTED]",
        value,
    )
    value = re.sub(r"\b(?:sk|pk)-[A-Za-z0-9_-]{12,}\b", "[REDACTED_KEY]", value)
    return value[:4000]


def _mask_value(value: Any, key: str = "") -> Any:
    """Mask any value, including nested ones, and convert database types to plain ones."""
    if re.search(r"(?i)(token|password|secret|api[_-]?key|authorization)", key):
        return "[REDACTED]"
    if isinstance(value, str):
        return _mask(value)
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, dict):
        return {str(child_key): _mask_value(child_value, str(child_key))
                for child_key, child_value in value.items()}
    if isinstance(value, list):
        return [_mask_value(item, key) for item in value]
    return value
