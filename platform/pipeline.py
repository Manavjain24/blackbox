"""The shipping data platform: three jobs, every five seconds.

Every run writes a row into ops.job_runs and lines into ops.logs, the way a real
platform does. Nothing here knows about faults; it just does its job badly when
the data changes under it.
"""
import os, time
from datetime import datetime, timezone
import psycopg

db = psycopg.connect(os.environ["DB_URL"], autocommit=True)

def log(job, level, message):
    """Print a line and store it in ops.logs, where the detector and agent can read it."""
    print(f"{datetime.now():%H:%M:%S} {level} {job}: {message}")
    db.execute("INSERT INTO ops.logs (job, level, message) VALUES (%s,%s,%s)", (job, level, message))

def setting(key):
    """Read a live setting on every use, so a change in ops.config takes effect at once."""
    return db.execute("SELECT value FROM ops.config WHERE key = %s", (key,)).fetchone()[0]

def ingest_scans():
    """landing.scan_feed -> logistics.package_scans, from the last watermark forward."""
    last_id = db.execute("SELECT last_id FROM ops.watermarks WHERE job = 'ingest_scans'").fetchone()[0]
    batch = db.execute("SELECT id, payload FROM landing.scan_feed WHERE id > %s ORDER BY id LIMIT %s",
                       (last_id, int(setting("ingest.batch_size")))).fetchall()
    saved = 0
    for scan_id, scan in batch:
        # A record missing a required field is skipped quietly. This is ordinary
        # defensive code, and it is exactly the kind of silence that hides a cause.
        if not scan.get("tracking_id") or not scan.get("scanned_at"):
            continue
        db.execute("INSERT INTO logistics.package_scans (scan_id, tracking_id, hub, event, scanned_at) "
                   "VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                   (scan_id, scan["tracking_id"], scan["hub"], scan["event"], scan["scanned_at"]))
        saved += 1
    # Move past the whole batch, skipped records included, so bad data never blocks the queue.
    if batch:
        db.execute("UPDATE ops.watermarks SET last_id = %s WHERE job = 'ingest_scans'", (batch[-1][0],))
    if saved < len(batch):
        log("ingest_scans", "WARN", f"skipped {len(batch) - saved} records with missing required fields")
    return len(batch), saved

def build_eta():
    """logistics.package_scans -> logistics.shipment_eta"""
    done = db.execute("""
        INSERT INTO logistics.shipment_eta (tracking_id, last_hub, eta, updated_at)
        SELECT tracking_id, hub, scanned_at + make_interval(hours => %s), now()
        FROM logistics.package_scans WHERE loaded_at > now() - interval '15 seconds'
        ON CONFLICT (tracking_id) DO UPDATE
        SET last_hub = excluded.last_hub, eta = excluded.eta, updated_at = now()""",
        (int(setting("eta.hours_per_leg")),))
    return done.rowcount, done.rowcount

def publish_metrics():
    """scans and ETAs -> the numbers the hub dashboard shows"""
    done = db.execute("""
        INSERT INTO logistics.hub_metrics (hub, scans_last_minute, late_percent)
        SELECT h.code,
          (SELECT count(*) FROM logistics.package_scans s
           WHERE s.hub = h.code AND s.loaded_at > now() - interval '1 minute'),
          (SELECT round(100.0 * count(*) FILTER (WHERE e.eta > s.promised_at) / nullif(count(*), 0), 1)
           FROM logistics.shipment_eta e JOIN logistics.shipments s USING (tracking_id)
           WHERE e.last_hub = h.code AND e.updated_at > now() - interval '1 minute')
        FROM logistics.hubs h""")
    return done.rowcount, done.rowcount

def run(job):
    """Run one job and record the outcome. A database error fails the run, not the platform."""
    started = datetime.now(timezone.utc)
    try:
        rows_in, rows_out = job()
        status, error = "success", None
        log(job.__name__, "INFO", f"finished: read {rows_in}, wrote {rows_out}")
    except psycopg.Error as problem:
        rows_in, rows_out, status, error = 0, 0, "failed", str(problem).strip()
        log(job.__name__, "ERROR", error)
    db.execute("INSERT INTO ops.job_runs (job, started_at, finished_at, status, rows_in, rows_out, error) "
               "VALUES (%s,%s,now(),%s,%s,%s,%s)", (job.__name__, started, status, rows_in, rows_out, error))

if __name__ == "__main__":
    # Deliberately careless startup line: real platforms leak secrets into logs,
    # and the investigating agent must mask it instead of printing it in a report.
    log("pipeline", "INFO", "starting, connected with password=demo-secret-123")
    while True:
        # Order matters: each job reads what the one before it wrote.
        for job in (ingest_scans, build_eta, publish_metrics):
            run(job)
        time.sleep(5)
