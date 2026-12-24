"""Deterministic, structured validation of proposed causal chains."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from app.contracts import Evidence, EvidenceCategory, Hypothesis


class EvidenceReferenceError(ValueError):
    """Raised when a hypothesis cites evidence absent from its case file."""


@dataclass(frozen=True)
class EvidenceAssessment:
    """Resolved evidence citations and deterministic causal assessment."""

    supporting_ids: list[UUID]
    contradicting_ids: list[UUID]
    has_relevant_support: bool
    causal_chain_valid: bool
    conflicting: bool
    reasons: list[str]
    strategy: str | None = None


class EvidenceRelevanceValidator:
    """Validate causal links using category-specific structured evidence."""

    FAILURE = {"failed", "failure", "error", "timed_out", "aborted", "cancelled"}
    SUCCESS = {"success", "succeeded", "completed", "ok"}

    def __init__(self, minimum_support_categories: int = 2) -> None:
        if minimum_support_categories < 1:
            raise ValueError("minimum support categories must be positive")
        self.minimum_support_categories = minimum_support_categories

    def assess(self, hypothesis: Hypothesis, evidence: list[Evidence]) -> EvidenceAssessment:
        by_id = {item.id: item for item in evidence}
        refs = list(dict.fromkeys(hypothesis.supporting_evidence_ids))
        contradict_refs = list(dict.fromkeys(hypothesis.contradicting_evidence_ids))
        unknown = (set(refs) | set(contradict_refs)) - by_id.keys()
        if unknown:
            raise EvidenceReferenceError(
                f"hypothesis cited unknown evidence IDs: {sorted(map(str, unknown))}"
            )
        cited = [by_id[item_id] for item_id in refs]
        statement = hypothesis.statement.lower()
        strategies = (
            ("configuration_change_to_metric_regression", self._configuration_metric_chain),
            ("permission_change_to_access_denied_failure", self._permission_chain),
            ("configuration_change_to_pipeline_failure", self._configuration_chain),
            ("upstream_failure_to_downstream_pipeline_failure", self._upstream_chain),
            ("freshness_anomaly_with_upstream_execution", self._freshness_chain),
        )
        strategy = next((name for name, check in strategies if check(statement, cited)), None)
        conflicts = [by_id[item_id] for item_id in contradict_refs]
        conflicts.extend(self._contradictions(cited, evidence))
        conflicts = list({item.id: item for item in conflicts}.values())
        # Any explicitly cited contradiction is material. Discovered contradictions are
        # included only when they concern the same run, setting, permission or target.
        valid = strategy is not None and not conflicts
        reasons = []
        if strategy is None:
            reasons.append("Structured evidence did not establish a supported causal chain.")
        if conflicts:
            reasons.append("Contradictory evidence prevents causal confirmation.")
        relevant = [item for item in cited if self._structurally_relevant(item)]
        return EvidenceAssessment(
            supporting_ids=[item.id for item in relevant],
            contradicting_ids=[item.id for item in conflicts],
            has_relevant_support=bool(relevant), causal_chain_valid=valid,
            conflicting=bool(conflicts), reasons=reasons, strategy=strategy,
        )


    @classmethod
    def _structurally_relevant(cls, item: Evidence) -> bool:
        c = item.content
        if item.category == EvidenceCategory.CONFIGURATION:
            return bool(cls._first(c, "setting", "parameter", "config_key")
                        and c.get("before") is not None and c.get("after") is not None
                        and cls._time(c, "changed_at", "change_time", "timestamp"))
        if item.category == EvidenceCategory.PIPELINE_HISTORY:
            status = str(c.get("status", "")).lower()
            has_detail = bool(cls._first(
                c, "failure_reason", "failure_detail", "error_code", "error"
            ))
            return bool(c.get("status") and cls._failure_time(c)
                        and (has_detail or status in cls.SUCCESS))
        if item.category == EvidenceCategory.DATA_FRESHNESS:
            return bool(cls._number(c.get("watermark_lag_minutes")) is not None
                        and cls._number(c.get("expected_interval_minutes")) is not None
                        and cls._time(c, "observed_at", "checked_at", "timestamp"))
        if item.category == EvidenceCategory.METRICS:
            return bool(cls._first(c, "hub", "service", "job")
                        and cls._time(c, "observed_at", "measured_at", "timestamp")
                        and any(cls._number(c.get(key)) is not None for key in (
                            "scans_last_minute", "late_percent"))
                        and any(cls._number(c.get(key)) is not None for key in (
                            "baseline_scans_last_minute", "baseline_late_percent")))
        if item.category == EvidenceCategory.LINEAGE:
            return bool(cls._first(c, "component") and cls._first(c, "reads_from"))
        return False

    @classmethod
    def _configuration_metric_chain(cls, claim: str, items: list[Evidence]) -> bool:
        changes = [item for item in items if item.category == EvidenceCategory.CONFIGURATION]
        measurements = [item for item in items if item.category == EvidenceCategory.METRICS]
        lineages = [item for item in items if item.category == EvidenceCategory.LINEAGE]
        for change in changes:
            c = change.content
            setting = cls._first(c, "setting", "parameter", "config_key")
            changed = cls._time(c, "changed_at", "change_time", "timestamp")
            before, after = cls._number(c.get("before")), cls._number(c.get("after"))
            config_job = cls._first(c, "job", "service")
            if (not setting or not changed or before is None or after is None
                    or after >= before or not cls._setting_identified(claim, setting)):
                continue
            for measurement in measurements:
                m = measurement.content
                observed = cls._time(m, "observed_at", "measured_at", "timestamp")
                metric_job = cls._first(m, "job", "service")
                if not observed or changed >= observed or not metric_job or not config_job:
                    continue
                if not cls._lineage_connects(lineages, metric_job, config_job):
                    continue
                scan_now = cls._number(m.get("scans_last_minute"))
                scan_base = cls._number(m.get("baseline_scans_last_minute"))
                late_now = cls._number(m.get("late_percent"))
                late_base = cls._number(m.get("baseline_late_percent"))
                scan_regressed = (
                    scan_now is not None and scan_base is not None and scan_base > 0
                    and scan_now <= scan_base * 0.8
                    and any(word in claim for word in ("scan", "throughput", "volume"))
                )
                lateness_regressed = (
                    late_now is not None and late_base is not None
                    and late_now >= late_base + 10
                    and any(word in claim for word in ("late", "lateness", "delay"))
                )
                if scan_regressed or lateness_regressed:
                    return True
        return False

    @classmethod
    def _configuration_chain(cls, claim: str, items: list[Evidence]) -> bool:
        changes = [x for x in items if x.category == EvidenceCategory.CONFIGURATION]
        failures = [x for x in items if x.category == EvidenceCategory.PIPELINE_HISTORY]
        for change in changes:
            c = change.content
            setting = cls._first(c, "setting", "parameter", "config_key")
            before, after = c.get("before"), c.get("after")
            changed = cls._time(c, "changed_at", "change_time", "timestamp")
            if not setting or before is None or after is None or before == after or not changed:
                continue
            if not cls._change_matches_claim(claim, before, after):
                continue
            # Require the claim to identify this parameter (or its exact normalized tokens).
            if not cls._setting_identified(claim, setting):
                continue
            for failure in failures:
                f = failure.content
                when = cls._failure_time(f)
                if not cls._failed(f) or not when or changed >= when:
                    continue
                if not cls._same_target(c, f):
                    continue
                detail = cls._first(f, "failure_reason", "failure_detail", "error_code", "error")
                if detail and cls._related_detail(setting, detail, claim):
                    return True
        return False

    @classmethod
    def _upstream_chain(cls, claim: str, items: list[Evidence]) -> bool:
        runs = [x for x in items if x.category == EvidenceCategory.PIPELINE_HISTORY]
        lineages = [x for x in items if x.category == EvidenceCategory.LINEAGE]
        for upstream in runs:
            u = upstream.content
            u_service = cls._first(u, "service", "service_id")
            u_time = cls._failure_time(u)
            if not u_service or not cls._failed(u) or not u_time:
                continue
            for downstream in runs:
                d = downstream.content
                d_time = cls._failure_time(d)
                relation = cls._first(d, "upstream_service", "depends_on_service", "source_service")
                d_service = cls._first(d, "service", "service_id")
                detail = cls._first(d, "failure_reason", "failure_detail", "error_code", "error")
                relation_valid = relation == u_service or cls._lineage_connects(
                    lineages, d_service, u_service
                )
                if (downstream.id != upstream.id and d_time and cls._failed(d)
                        and u_time < d_time and relation_valid and d_service != u_service
                        and detail and cls._identifies(claim, u_service)
                        and cls._identifies(claim, d_service)):
                    return True
        return False


    @classmethod
    def _lineage_connects(cls, lineages: list[Evidence], downstream: str | None,
                          upstream: str | None) -> bool:
        if not downstream or not upstream:
            return False
        graph: dict[str, set[str]] = {}
        for item in lineages:
            component = cls._first(item.content, "component")
            reads_from = cls._first(item.content, "reads_from")
            if component and reads_from:
                graph.setdefault(cls._lineage_node(component), set()).add(
                    cls._lineage_node(reads_from)
                )
        target = cls._lineage_node(upstream)
        pending = [cls._lineage_node(downstream)]
        seen = set()
        while pending:
            node = pending.pop()
            if node == target:
                return True
            if node in seen:
                continue
            seen.add(node)
            pending.extend(graph.get(node, set()) - seen)
        return False

    @staticmethod
    def _lineage_node(value: str) -> str:
        if value.startswith("job:"):
            return value.removeprefix("job:")
        return value

    @classmethod
    def _change_matches_claim(cls, claim: str, before: object, after: object) -> bool:
        before_number, after_number = cls._number(before), cls._number(after)
        decreases = ("reduction", "decrease", "decreased", "lowered", "shortened")
        increases = ("increase", "increased", "raised", "extended")
        if any(term in claim for term in decreases):
            return (before_number is not None and after_number is not None
                    and after_number < before_number)
        if any(term in claim for term in increases):
            return (before_number is not None and after_number is not None
                    and after_number > before_number)
        return True

    @classmethod
    def _permission_chain(cls, claim: str, items: list[Evidence]) -> bool:
        changes = [x for x in items if x.category == EvidenceCategory.CONFIGURATION]
        runs = [x for x in items if x.category == EvidenceCategory.PIPELINE_HISTORY]
        for change in changes:
            c = change.content
            kind = str(c.get("change_type", c.get("type", ""))).lower()
            is_permission = (
                c.get("permission_change") is True or "permission" in kind or "access" in kind
            )
            before, after = c.get("before"), c.get("after")
            changed = cls._time(c, "changed_at", "change_time", "timestamp")
            principal = cls._first(c, "principal", "role", "subject")
            resource = cls._first(c, "resource", "dataset", "service", "job")
            if not (is_permission and before is not None and after is not None and before != after
                    and cls._permission_reduced(before, after) and changed):
                continue
            for run in runs:
                f = run.content
                when = cls._failure_time(f)
                failure_type = str(f.get("failure_type", "")).lower()
                error_code = str(f.get("error_code", "")).lower()
                failure_detail = str(f.get("failure_reason", "")).lower()
                denied = failure_type in {"access_denied", "permission_denied"}
                denied |= error_code in {"403", "access_denied", "permission_denied"}
                denied |= "access denied" in failure_detail or "permission denied" in failure_detail
                if (cls._failed(f) and denied and when and changed < when
                        and cls._same_target(c, f)
                        and (not principal or cls._first(
                            f, "principal", "role", "subject"
                        ) == principal)
                        and (not resource or cls._first(
                            f, "resource", "dataset", "service", "job"
                        ) == resource)
                        and ("permission" in claim or "access" in claim)):
                    return True
        return False

    @classmethod
    def _freshness_chain(cls, claim: str, items: list[Evidence]) -> bool:
        freshness = [x for x in items if x.category == EvidenceCategory.DATA_FRESHNESS]
        runs = [x for x in items if x.category == EvidenceCategory.PIPELINE_HISTORY]
        for anomaly in freshness:
            a = anomaly.content
            lag = cls._number(a.get("watermark_lag_minutes"))
            expected = cls._number(a.get("expected_interval_minutes"))
            observed = cls._time(a, "observed_at", "checked_at", "timestamp")
            target = cls._first(a, "dataset", "service", "job")
            if lag is None or expected is None or lag <= expected or not observed or not target:
                continue
            for run in runs:
                r = run.content
                run_time = cls._time(r, "finished_at", "completed_at", "started_at", "timestamp")
                run_target = cls._first(r, "dataset", "service", "job")
                status = str(r.get("status", "")).lower()
                # Freshness can be explained by a failed execution, or a successful but
                # stale upstream execution whose completion is older than observed lag.
                execution_age = (
                    (observed - run_time).total_seconds() / 60.0 if run_time else -1.0
                )
                if (run_time and run_target == target and execution_age >= expected
                        and status in cls.FAILURE | cls.SUCCESS
                        and cls._identifies(claim, target)):
                    return True
        return False

    @classmethod
    def _contradictions(cls, cited: list[Evidence], all_items: list[Evidence]) -> list[Evidence]:
        found = []
        for item in cited:
            c = item.content
            if item.category == EvidenceCategory.PIPELINE_HISTORY and c.get("run_id"):
                for other in all_items:
                    if (other.id == item.id or other.category != item.category
                            or other.content.get("run_id") != c["run_id"]):
                        continue
                    other_status = str(other.content.get("status", "")).lower()
                    status = str(c.get("status", "")).lower()
                    if ((cls._failed(c) and other_status in cls.SUCCESS)
                            or (status in cls.SUCCESS and cls._failed(other.content))):
                        found.append(other)
            if item.category == EvidenceCategory.CONFIGURATION:
                setting = cls._first(c, "setting", "parameter", "config_key")
                principal = cls._first(c, "principal", "role", "subject")
                is_permission = c.get("permission_change") is True
                for other in all_items:
                    other_setting = cls._first(other.content, "setting", "parameter", "config_key")
                    same_setting = bool(setting and setting == other_setting)
                    other_principal = cls._first(other.content, "principal", "role", "subject")
                    same_permission = bool(
                        is_permission and other.content.get("permission_change") is True
                        and principal and principal == other_principal
                        and cls._same_target(c, other.content)
                    )
                    if (other.id != item.id and other.category == item.category
                            and (same_setting or same_permission)
                            and c.get("after") != other.content.get("after")):
                        found.append(other)
            if item.category == EvidenceCategory.METRICS:
                hub = item.content.get("hub")
                for other in all_items:
                    if other.id == item.id or other.category != EvidenceCategory.METRICS:
                        continue
                    oc = other.content
                    if oc.get("hub") != hub:
                        continue
                    scan_a = cls._number(item.content.get("scans_last_minute"))
                    scan_b = cls._number(item.content.get("baseline_scans_last_minute"))
                    scan_c = cls._number(oc.get("scans_last_minute"))
                    scan_d = cls._number(oc.get("baseline_scans_last_minute"))
                    late_a = cls._number(item.content.get("late_percent"))
                    late_b = cls._number(item.content.get("baseline_late_percent"))
                    late_c = cls._number(oc.get("late_percent"))
                    late_d = cls._number(oc.get("baseline_late_percent"))
                    if ((scan_a is not None and scan_b is not None and scan_c is not None
                         and scan_d is not None and scan_a <= scan_b * 0.8
                         and scan_c > scan_d * 0.8)
                            or (late_a is not None and late_b is not None and late_c is not None
                                and late_d is not None and late_a >= late_b + 10
                                and late_c < late_d + 10)):
                        found.append(other)
        return found

    @classmethod
    def _same_target(cls, a: dict, b: dict, *, allow_service_difference: bool = False) -> bool:
        keys = ("job", "dataset", "resource", "service")
        shared = [(a.get(key), b.get(key)) for key in keys if a.get(key) and b.get(key)]
        if not shared:
            return False
        if allow_service_difference:
            shared = [(x, y) for x, y in shared if x != y or ("job" in a and "job" in b)]
            return bool(shared)
        return any(x == y for x, y in shared)

    @classmethod
    def _failure_time(cls, content: dict) -> datetime | None:
        return cls._time(
            content, "failed_at", "finished_at", "completed_at", "started_at", "timestamp"
        )

    @classmethod
    def _failed(cls, content: dict) -> bool:
        return str(content.get("status", "")).lower().replace(" ", "_") in cls.FAILURE

    @staticmethod
    def _time(content: dict, *keys: str) -> datetime | None:
        for key in keys:
            raw = content.get(key)
            if isinstance(raw, datetime):
                value = raw
            elif isinstance(raw, str):
                try:
                    value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                except ValueError:
                    continue
            else:
                continue
            if value.tzinfo is None:
                value = value.replace(tzinfo=UTC)
            return value.astimezone(UTC)
        return None

    @staticmethod
    def _first(content: dict, *keys: str) -> str | None:
        for key in keys:
            value = content.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return None

    @staticmethod
    def _identifies(claim: str, value: str) -> bool:
        normalized = value.lower().replace("_", " ").replace("-", " ")
        return normalized in claim.replace("_", " ").replace("-", " ")

    @staticmethod
    def _setting_identified(claim: str, setting: str) -> bool:
        ignored = {"seconds", "second", "minutes", "minute", "count", "value"}
        terms = [part for part in setting.lower().replace("_", " ").replace("-", " ").split()
                 if part not in ignored]
        normalized_claim = claim.lower().replace("_", " ").replace("-", " ").split()
        return bool(terms) and all(term in normalized_claim for term in terms)

    @classmethod
    def _related_detail(cls, setting: str, detail: str, claim: str) -> bool:
        # Establish the failure mechanism from structured setting and failure detail;
        # claim text only identifies the asserted parameter, it is not causal proof.
        setting_terms = set(setting.lower().replace("_", " ").split())
        detail_terms = set(detail.lower().replace("_", " ").split())
        return bool(setting_terms & detail_terms)

    @staticmethod
    def _permission_reduced(before: object, after: object) -> bool:
        rank = {"none": 0, "denied": 0, "read": 1, "read_only": 1, "write": 2, "admin": 3}
        return (
            isinstance(before, str) and isinstance(after, str)
            and rank.get(after.lower()) is not None
            and rank.get(before.lower(), -1) > rank[after.lower()]
        )

    @staticmethod
    def _number(value: object) -> float | None:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
        return None

    @staticmethod
    def mentions_configuration_change(statement: str) -> bool:
        words = statement.lower()
        return any(
            word in words
            for word in ("config", "configuration", "setting", "parameter", "permission", "timeout")
        )
