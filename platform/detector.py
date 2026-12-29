"""Plain rules that notice trouble. No AI here, so it is fast, free and repeatable.

Three ideas matter more than the rules themselves:
  1. every hub is compared with its own recent history, never with a number we typed in;
  2. a problem must be seen three checks in a row before it counts;
  3. everything abnormal at the same moment becomes one incident, not many.
"""
from collections import Counter
from datetime import datetime, timezone

# Settings, not answers: which tables must keep filling, and how old they may get (seconds).
MUST_BE_FRESH = [("landing.scan_feed", "received_at", 30),
                 ("logistics.package_scans", "loaded_at", 30),
                 ("logistics.shipment_eta", "updated_at", 30),
                 ("logistics.hub_metrics", "ts", 30)]
CHECKS_IN_A_ROW = 3        # a problem must be seen this many times, so short blips are ignored
QUIET_HUB = 0.4            # a hub below this share of its own normal volume is abnormal
LATE_JUMP = 40             # percentage points above its own normal lateness

def look(reader):
    """Everything abnormal right now, as {short key: plain sentence}."""
    found = {}

    for table, column, limit in MUST_BE_FRESH:
        age = reader.rows(f"SELECT extract(epoch FROM now() - max({column}))::int AS age FROM {table}")[0]["age"]
        if age is not None and age > limit:
            found[f"stale:{table}"] = f"{table} has had no new rows for {age} seconds (limit {limit})"

    for row in reader.rows("""SELECT job, count(*) AS runs FROM ops.job_runs
                              WHERE started_at > now() - interval '30 seconds'
                              GROUP BY job HAVING count(*) >= 3 AND bool_and(status = 'failed')"""):
        found[f"failing:{row['job']}"] = f"job {row['job']} failed on its last {row['runs']} runs"

    # Each hub's own normal: its median over the last 20 minutes. The latest two minutes are
    # left out so that a fault in progress does not become part of the normal.
    usual = {}
    for row in reader.rows("""SELECT hub,
                                     percentile_cont(0.5) WITHIN GROUP (ORDER BY scans_last_minute) AS scans,
                                     percentile_cont(0.5) WITHIN GROUP (ORDER BY late_percent) AS late
                              FROM logistics.hub_metrics
                              WHERE ts BETWEEN now() - interval '20 minutes' AND now() - interval '2 minutes'
                              GROUP BY hub HAVING count(*) >= 12"""):
        usual[row["hub"]] = row

    for row in reader.rows("""SELECT DISTINCT ON (hub) hub, scans_last_minute AS scans, late_percent AS late
                              FROM logistics.hub_metrics WHERE ts > now() - interval '30 seconds'
                              ORDER BY hub, ts DESC"""):
        normal = usual.get(row["hub"])
        # Without enough history there is no normal to compare with, so stay quiet.
        if not normal or not normal["scans"]:
            continue
        if row["scans"] < QUIET_HUB * normal["scans"]:
            found[f"volume:{row['hub']}"] = (f"hub dashboard: {row['hub']} shows {row['scans']} scans in the "
                                             f"last minute, usually about {normal['scans']:.0f}")
        if row["late"] is not None and float(row["late"]) > (normal["late"] or 0) + LATE_JUMP:
            found[f"late:{row['hub']}"] = (f"hub dashboard: {row['hub']} shows {row['late']}% of parcels late, "
                                           f"usually about {normal['late'] or 0:.0f}%")
    return found

def tables_behind(key):
    """Which table a finding was seen in, so the investigation knows where to start."""
    kind, _, rest = key.partition(":")
    if kind == "stale":
        return [rest]
    if kind == "failing":
        return ["ops.job_runs", "ops.logs"]
    return ["logistics.hub_metrics"]

class Detector:
    """Call step() on a clock. It returns a signal, or None, and nothing else."""

    def __init__(self):
        """Start with no memory: nothing seen, nothing reported."""
        self.seen = Counter()      # how many checks in a row each finding has survived
        self.first_seen = {}       # when each finding was first noticed
        self.reported = set()      # findings already handed over, so we do not repeat ourselves

    def step(self, reader):
        """Run one check. Return a signal the moment a new problem is confirmed, else None."""
        now_findings = look(reader)
        moment = datetime.now(timezone.utc)

        # Rebuilding from the current findings resets the count of anything that recovered.
        self.seen = Counter({key: self.seen[key] + 1 for key in now_findings})
        self.first_seen = {key: self.first_seen.get(key, moment) for key in now_findings}
        self.reported &= set(now_findings)          # forget problems that went away

        ready = [k for k in now_findings if self.seen[k] >= CHECKS_IN_A_ROW and k not in self.reported]
        if not ready:
            return None

        self.reported |= set(now_findings)          # one incident covers everything abnormal now
        started = min(self.first_seen[k] for k in now_findings)
        tables = sorted({t for k in now_findings for t in tables_behind(k)})
        facts = [now_findings[k] for k in now_findings]
        return {"incident_id": f"INC-{moment:%Y%m%d-%H%M%S}",
                "detected_at": moment.isoformat(timespec="seconds"),
                "since": started.isoformat(timespec="seconds"),
                "text": facts[0] if len(facts) == 1 else facts[0] + f" (and {len(facts) - 1} more)",
                "facts": facts,
                "tables": tables}
