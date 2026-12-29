"""Pretends to be the parcel scanners in five hubs. About ten scans a second.

Each hub sends whatever its own firmware sends. That is why the raw table stores
the message untouched: when one hub's firmware changes, the difference is visible.
"""
import json, os, random, time
from datetime import datetime, timedelta, timezone
import psycopg

HUBS = ["MEM", "IND", "DEL", "BOM", "DXB"]
EVENTS = ["ARRIVED", "IN_TRANSIT", "OUT_FOR_DELIVERY", "DELIVERED"]

def new_scan(db, switches):
    """Create one parcel and send its scan, applying whichever fault switches are active."""
    now = datetime.now(timezone.utc)
    hub = random.choice(HUBS)
    tracking_id = f"FX{random.randrange(10**9, 10**10)}"
    db.execute("INSERT INTO logistics.shipments VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
               (tracking_id, hub, random.choice(HUBS), f"+91 98{random.randrange(10**7, 10**8)}",
                now, now + timedelta(hours=random.choice([18, 24, 24, 24, 24, 24, 24, 24]))))
    scan = {"tracking_id": tracking_id, "hub": hub, "event": random.choice(EVENTS),
            "firmware": "4.1.7", "scanned_at": now.isoformat()}

    # Fault 1: one hub's firmware was updated and now calls the time field something else.
    if switches["rename_field"] and hub == "MEM":
        scan["firmware"] = "4.2.0"
        scan["scan_time"] = scan.pop("scanned_at")

    # Fault 2: one hub's clock is six hours ahead after a maintenance window.
    if switches["wrong_clock"] and hub == "DEL":
        scan["scanned_at"] = (now + timedelta(hours=6)).isoformat()

    db.execute("INSERT INTO landing.scan_feed (payload) VALUES (%s)", (json.dumps(scan),))

with psycopg.connect(os.environ["DB_URL"], autocommit=True) as db:
    print("simulator started: five hubs, ten scans a second")
    while True:
        # Read the switches every second, so an injected fault takes effect at once.
        switches = dict(db.execute("SELECT name, active FROM sim.switches").fetchall())
        for _ in range(10):
            new_scan(db, switches)
        time.sleep(1)
