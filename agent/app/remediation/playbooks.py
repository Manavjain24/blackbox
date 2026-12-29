"""Reviewed fixes for each kind of recorded change, filled in from the evidence.

A playbook is chosen by the kind of change (a setting or a permission), never by a particular
incident. Commands are text for a human to read and run.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from app.casefile.store import CaseFile
from app.contracts import (
    Evidence,
    EvidenceCategory,
    RemediationOption,
    RemediationPlan,
    RemediationRisk,
    RemediationStep,
    RiskLevel,
    ValidationCheck,
)

# Evidence is untrusted text. Only plain names and values are ever placed in a command.
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
_VALUE = re.compile(r"[A-Za-z0-9_.%-]{1,64}")
RECOVERY_SHARE = 0.8  # the share of normal volume that diagnosis also treats as healthy
RECOVERY_POINTS = 10  # and the allowed rise in late parcels, in percentage points

JOB_QUERY = ("SELECT job, status, error, started_at FROM ops.job_runs "
             "WHERE started_at > now() - interval '1 minute' ORDER BY started_at DESC;")
METRIC_QUERY = ("SELECT DISTINCT ON (hub) hub, scans_last_minute, late_percent, ts "
                "FROM logistics.hub_metrics ORDER BY hub, ts DESC;")
AUDIT_QUERY = "SELECT ts, actor, what FROM ops.changes ORDER BY ts DESC LIMIT 5;"


@dataclass(frozen=True)
class Choice:
    """One way to carry out a fix, with the steps and risks that belong only to it."""

    option: RemediationOption
    summary: str
    proposed_value: str
    steps: list[RemediationStep]
    risks: list[RemediationRisk]


@dataclass(frozen=True)
class Playbook:
    """Everything a plan needs except the choice between its options."""

    target: str
    current_value: str
    choices: list[Choice]  # the first one is the standard choice
    preconditions: list[RemediationStep]
    risks: list[RemediationRisk]
    impact: list[str]
    validation: list[ValidationCheck]
    rollback_triggers: list[str]
    rollback_steps: list[RemediationStep]
    evidence_ids: list[UUID]

    def build(self, selected: str, reason: str, selected_by: str) -> RemediationPlan:
        """Combine the shared parts with the selected option."""
        choice = next(item for item in self.choices if item.option.id == selected)
        return RemediationPlan(
            summary=choice.summary, target=self.target, current_value=self.current_value,
            proposed_value=choice.proposed_value, selected_option=selected,
            selected_by=selected_by, selection_reason=reason,
            options=[item.option for item in self.choices], preconditions=self.preconditions,
            steps=choice.steps, risks=[*choice.risks, *self.risks], impact=self.impact,
            validation=self.validation, rollback_triggers=self.rollback_triggers,
            rollback_steps=self.rollback_steps, evidence_ids=self.evidence_ids,
        )


def same_value(first: object, second: object) -> bool:
    """Whether two recorded values match, ignoring type and case. A missing value never does."""
    return first is not None and str(first).lower() == str(second).lower()


def change_in_force(change: Evidence, evidence: list[Evidence]) -> Evidence:
    """The newest recorded change to the same setting, which may be a later repair."""
    def when(item: Evidence) -> float:
        value = item.content.get("changed_at")
        try:
            moment = value if isinstance(value, datetime) else datetime.fromisoformat(
                str(value).replace("Z", "+00:00"))
        except ValueError:
            return float("-inf")
        return moment.timestamp()

    return max((item for item in evidence if item.category == EvidenceCategory.CONFIGURATION
                and item.content.get("setting") == change.content.get("setting")
                and item.content.get("grantee") == change.content.get("grantee")
                and when(item) >= when(change)), key=when, default=change)


def playbook_for(change: Evidence, latest: Evidence, case: CaseFile) -> Playbook | None:
    """Pick the playbook for this kind of change, or None if the evidence is incomplete."""
    content = change.content
    if content.get("before") is None or latest.content.get("after") is None:
        return None
    build: Callable[[Evidence, Evidence, CaseFile], Playbook | None] = (
        _permission_playbook if content.get("permission_change") is True else _setting_playbook
    )
    return build(change, latest, case)


def _setting_playbook(change: Evidence, latest: Evidence, case: CaseFile) -> Playbook:
    """Fix a changed setting by returning it to the last value that worked."""
    content = change.content
    setting, good = str(content["setting"]), content["before"]
    current = latest.content["after"]
    job = content.get("job") or content.get("service") or "the affected job"
    live = _from_platform(change)

    def update(old: object, new: object) -> str | None:
        if not live or not _NAME.fullmatch(setting) or not all(
                _VALUE.fullmatch(str(item)) for item in (old, new)):
            return None
        # Matching the old value makes this a no-op if somebody changed the setting meanwhile.
        return (f"UPDATE ops.config SET value = '{new}' "
                f"WHERE key = '{setting}' AND value = '{old}';")

    restore = Choice(
        option=RemediationOption(
            id="restore_previous_value",
            summary=f"Set {setting} back to {good} in one change.",
            trade_off="Fastest recovery, to a value that worked before. Any queued work is "
                      "processed in one burst.",
        ),
        summary=f"Set {setting} back from {current} to its last known good value, {good}.",
        proposed_value=str(good),
        steps=[RemediationStep(
            instruction=f"Set {setting} to {good}. Expect exactly one updated row; if none was "
                        "updated, stop, because the setting is no longer what this package saw.",
            command=update(current, good),
        )],
        risks=[_risk(
            f"Work that queued up while {setting} was {current} is processed in a burst, so "
            f"{job} runs longer and volumes may briefly exceed normal.", RiskLevel.MEDIUM,
            "Make the change in a quiet period if possible and watch run duration for the first "
            "few minutes. A short spike above normal is expected.",
        )],
    )
    choices = [restore]
    if _whole(good) and _whole(current) and abs(good - current) >= 2:
        middle = (good + current) // 2
        choices.append(Choice(
            option=RemediationOption(
                id="restore_in_two_stages",
                summary=f"Set {setting} to {middle}, check, then set it to {good}.",
                trade_off="Smaller burst of queued work, but slower recovery and two changes to "
                          f"supervise. The value {middle} has not been used before.",
            ),
            summary=f"Return {setting} from {current} to {good} in two stages, through {middle}.",
            proposed_value=f"{middle}, then {good}",
            steps=[
                RemediationStep(
                    instruction=f"Set {setting} to {middle}. Expect exactly one updated row; if "
                                "none was updated, stop.", command=update(current, middle)),
                RemediationStep(
                    instruction="Wait two minutes and confirm that runs succeed and volume is "
                                "rising. If not, follow the rollback plan."),
                RemediationStep(
                    instruction=f"Set {setting} to {good}. Expect exactly one updated row.",
                    command=update(middle, good)),
            ],
            risks=[_risk(
                f"The intermediate value {middle} is untested, and service stays degraded for "
                "longer.", RiskLevel.MEDIUM,
                "Keep the first stage short and do not leave the setting at that value.",
            )],
        ))
    query = f"SELECT value FROM ops.config WHERE key = '{setting}';"
    return Playbook(
        target=setting, current_value=str(current), choices=choices,
        preconditions=[
            _ask_owner(latest),
            RemediationStep(
                instruction=f"Confirm that {setting} is still {current}. If it is not, reject "
                            "this package and investigate again.",
                command=query if live and _NAME.fullmatch(setting) else None),
            RemediationStep(
                instruction=f"Confirm whether {job} reads {setting} on every run or needs a "
                            "restart to pick it up."),
        ],
        risks=[
            _risk(f"The change to {current} may have been deliberate, and undoing it could bring "
                  "back whatever it was meant to solve.", RiskLevel.MEDIUM,
                  "Ask whoever made the change before approving."),
            _incomplete_diagnosis(),
        ],
        impact=[
            f"Changes one shared setting, {setting}, for every later run of {job}. No business "
            "data is edited or deleted.",
            *_downstream([str(job)], case),
            *_expected_recovery(case),
            f"If nothing is done, {setting} stays at {current} and the symptom continues: "
            f"{case.incident.summary}",
        ],
        validation=[
            *_metric_checks(case),
            ValidationCheck(check=f"Recent runs of {job} and the jobs that depend on it.",
                            expected="Every run in the last minute succeeded.",
                            query=JOB_QUERY if live else None),
            *_closing_checks(live),
        ],
        rollback_triggers=[
            f"Runs of {job} start failing, or keep getting slower for more than five minutes.",
            "The validation checks have not passed ten minutes after the change.",
            "Any hub or job that was healthy before the change becomes abnormal.",
        ],
        rollback_steps=[
            RemediationStep(
                instruction=f"Set {setting} back to {current}, the value it had before this fix. "
                            "This also brings the original symptom back, so use it only if the "
                            "fix made things worse.", command=update(good, current)),
            RemediationStep(
                instruction="Confirm the value, then escalate to the owner of the setting, "
                            "because the incident is still open.",
                command=query if live and _NAME.fullmatch(setting) else None),
        ],
        evidence_ids=_cited(change, latest, case),
    )


def _permission_playbook(change: Evidence, latest: Evidence, case: CaseFile) -> Playbook | None:
    """Fix lost access by restoring read on one table, and nothing more."""
    content = change.content
    table, role = content.get("resource_table"), content.get("grantee")
    # The audit query only recognises read access to one table, so that is all this can restore.
    if (not table or not role or content.get("before") != "read"
            or latest.content.get("after") != "none"):
        return None
    table, role = str(table), str(role)
    safe = bool(_from_platform(change) and _NAME.fullmatch(table) and _NAME.fullmatch(role))
    grant = f"GRANT SELECT ON {table} TO {role};" if safe else None
    revoke = f"REVOKE SELECT ON {table} FROM {role};" if safe else None
    query = f"SELECT has_table_privilege('{role}', '{table}', 'SELECT');" if safe else None
    denied = sorted({
        str(item.content["job"]) for item in case.evidence
        if item.category == EvidenceCategory.PIPELINE_HISTORY and item.content.get("job")
        and item.content.get("status") == "failed"
    })
    jobs = " and ".join(denied) or "the affected jobs"
    restore = RemediationStep(
        instruction=f"Give {role} read access to {table} again, and nothing more.", command=grant)
    return Playbook(
        target=f"read access to {table} for {role}", current_value="none",
        choices=[
            Choice(
                option=RemediationOption(
                    id="restore_access",
                    summary=f"Give {role} read access to {table} again.",
                    trade_off="Fastest lasting recovery. It undoes a permission change that may "
                              "have been made for security reasons.",
                ),
                summary=f"Restore read access to {table} for {role}, as it was before the change.",
                proposed_value="read", steps=[restore], risks=[],
            ),
            Choice(
                option=RemediationOption(
                    id="restore_access_until_review",
                    summary=f"Give {role} read access to {table} until a set review date.",
                    trade_off="Same recovery, and the permission is looked at again. If the "
                              "review is forgotten, the access simply stays.",
                ),
                summary=f"Restore read access to {table} for {role} until an agreed review date.",
                proposed_value="read, until the review date",
                steps=[
                    RemediationStep(instruction="Agree a review date and a named reviewer with "
                                                "the owner of the permission."),
                    restore,
                    RemediationStep(instruction="At the review, either keep the access or remove "
                                                f"it after {jobs} no longer need it."),
                ],
                risks=[_risk("Removing the access at the review without changing the jobs would "
                             "cause this incident again.", RiskLevel.MEDIUM,
                             f"Have the reviewer confirm that {jobs} no longer read {table}.")],
            ),
        ],
        preconditions=[
            _ask_owner(latest),
            RemediationStep(
                instruction=f"Confirm that {role} still has no read access. If it already does, "
                            "reject this package and check for recovery instead.", command=query),
        ],
        risks=[
            _risk("The access may have been removed on purpose, for security or compliance, and "
                  "restoring it would undo that.", RiskLevel.HIGH,
                  "Get agreement from whoever removed it before approving."),
            _risk("Restoring access does not rerun the runs that failed. Data that arrived during "
                  "the outage may still be missing from downstream tables.", RiskLevel.MEDIUM,
                  "Compare row counts for the outage window and plan a backfill if they differ."),
            _incomplete_diagnosis(),
        ],
        impact=[
            f"Lets {role} read one table, {table}. It gives no write access and edits no data.",
            f"Unblocks {jobs}, which failed with permission denied.",
            *_downstream(denied, case),
            f"If nothing is done, {jobs} keep failing and the symptom continues: "
            f"{case.incident.summary}",
        ],
        validation=[
            ValidationCheck(check=f"{role} can read {table}.", expected="The result is true.",
                            query=query),
            ValidationCheck(check=f"Recent runs of {jobs}.",
                            expected="Every run in the last minute succeeded, with no permission "
                                     "errors.", query=JOB_QUERY if safe else None),
            ValidationCheck(check="New rows reach the hub dashboard.",
                            expected="Every hub has a row less than 30 seconds old.",
                            query=METRIC_QUERY if safe else None),
            *_closing_checks(safe),
        ],
        rollback_triggers=[
            "The owner of the permission says that the access must stay removed.",
            f"{role} reads data from {table} that it should not.",
            "The validation checks have not passed ten minutes after the change.",
        ],
        rollback_steps=[
            RemediationStep(
                instruction=f"Remove the read access again. {jobs} will go back to failing, so "
                            "agree another way to give them the data first.", command=revoke),
            RemediationStep(instruction="Confirm that the access is gone, then escalate, because "
                                        "the incident is still open.", command=query),
        ],
        evidence_ids=_cited(change, latest, case),
    )


def _risk(risk: str, level: RiskLevel, mitigation: str) -> RemediationRisk:
    """Shorthand for one risk."""
    return RemediationRisk(risk=risk, level=level, mitigation=mitigation)


def _incomplete_diagnosis() -> RemediationRisk:
    """The risk that every plan carries: there may be a second cause."""
    return _risk("The confirmed cause may not be the only one, so the fix may only partly help.",
                 RiskLevel.LOW, "Run every validation check, and roll back or investigate again "
                                "if one fails.")


def _ask_owner(change: Evidence) -> RemediationStep:
    """A step to ask whoever made the change, because it may have been intended."""
    who = change.content.get("changed_by") or change.content.get("actor")
    return RemediationStep(
        instruction=f"Ask who made the change at {change.content.get('changed_at')}"
                    f"{f' (recorded as {who})' if who else ''} whether it was intended.")


def _closing_checks(live: bool) -> list[ValidationCheck]:
    """The checks that end every plan: a clean audit trail and a quiet detector."""
    return [
        ValidationCheck(check="The fix is in the audit trail.",
                        expected="The approved change appears, made by the person who carried it "
                                 "out, and no other change appears after it.",
                        query=AUDIT_QUERY if live else None),
        ValidationCheck(check="The detector stays quiet.",
                        expected="No new signal for ten minutes after the change."),
    ]


def _metric_checks(case: CaseFile) -> list[ValidationCheck]:
    """Set a recovery target for each hub that the incident affected."""
    volumes, lateness, live = [], [], False
    for item, now, usual in _metric_pairs(case, "scans_last_minute"):
        if usual > 0 and now <= usual * RECOVERY_SHARE:
            volumes.append(f"{item.content.get('hub')} at least {usual * RECOVERY_SHARE:.0f} "
                           f"(usually {usual:.0f})")
            live = live or _from_platform(item)
    for item, now, usual in _metric_pairs(case, "late_percent"):
        if now >= usual + RECOVERY_POINTS:
            lateness.append(f"{item.content.get('hub')} below {usual + RECOVERY_POINTS:.0f}% "
                            f"(usually {usual:.0f}%)")
            live = live or _from_platform(item)
    checks = []
    for name, limits in (("Scans per minute", volumes), ("Late parcels", lateness)):
        if limits:
            checks.append(ValidationCheck(
                check=f"{name} at each affected hub, two minutes after the change.",
                expected="; ".join(limits) + ".", query=METRIC_QUERY if live else None))
    return checks


def _expected_recovery(case: CaseFile) -> list[str]:
    """Describe the recovery to expect, from each hub's usual level."""
    low = [f"{item.content.get('hub')} from {now:.0f} to about {usual:.0f}"
           for item, now, usual in _metric_pairs(case, "scans_last_minute")
           if usual > 0 and now <= usual * RECOVERY_SHARE]
    return [f"Expected recovery in scans per minute: {'; '.join(low)}."] if low else []


def _metric_pairs(case: CaseFile, name: str) -> list[tuple[Evidence, float, float]]:
    """Return each metric reading with its current and usual values."""
    pairs = []
    for item in case.evidence:
        now, usual = item.content.get(name), item.content.get(f"baseline_{name}")
        if (item.category == EvidenceCategory.METRICS
                and all(isinstance(value, (int, float)) and not isinstance(value, bool)
                        for value in (now, usual))):
            pairs.append((item, float(now), float(usual)))
    return pairs


def _downstream(jobs: list[str], case: CaseFile) -> list[str]:
    """What the collected lineage says depends on these jobs."""
    edges = [
        (str(item.content["component"]), str(item.content["reads_from"]))
        for item in case.evidence if item.category == EvidenceCategory.LINEAGE
        and item.content.get("component") and item.content.get("reads_from")
    ]
    start = {f"job:{job}" for job in jobs}
    reached = set(start)
    while found := {component for component, source in edges if source in reached} - reached:
        reached |= found
    names = sorted(name.removeprefix("job:") for name in reached - start)
    return [f"Also affects what depends on it: {', '.join(names)}."] if names else []


def _cited(change: Evidence, latest: Evidence, case: CaseFile) -> list[UUID]:
    """List the evidence behind the plan, without repeats."""
    supporting = case.result.supporting_evidence_ids if case.result else []
    return list(dict.fromkeys([change.id, latest.id, *supporting]))


def _from_platform(item: Evidence) -> bool:
    """Commands are written for the platform's own tables, not for mock evidence."""
    return item.content.get("source_table") in {"ops.changes", "logistics.hub_metrics"}


def _whole(value: object) -> bool:
    """Whether a value is a whole number. True and False do not count."""
    return isinstance(value, int) and not isinstance(value, bool)
