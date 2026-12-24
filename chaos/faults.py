"""Breaks the platform on purpose, for the demo. Runs with the admin login.

The investigating agent has no access to this file, to the sim schema, or to this
container. If it could read the switches it would be reading the answer sheet.

Usage: faults.py rename_field | wrong_clock | lost_permission | tiny_batch | reset
"""
import os, sys
import psycopg

FAULTS = {
    # One hub's firmware update renames the time field. Ingest skips those records silently.
    "rename_field":    ["UPDATE sim.switches SET active = true WHERE name = 'rename_field'"],
    # One hub's clock runs six hours ahead, so its parcels look massively late.
    "wrong_clock":     ["UPDATE sim.switches SET active = true WHERE name = 'wrong_clock'"],
    # Somebody tightened permissions and took one table away from the pipeline.
    "lost_permission": ["REVOKE SELECT ON logistics.package_scans FROM pipeline"],
    # Somebody changed a setting from 500 to 5 while debugging and left it there.
    "tiny_batch":      ["UPDATE ops.config SET value = '5' WHERE key = 'ingest.batch_size'"],
    "reset":           ["UPDATE sim.switches SET active = false",
                        "GRANT SELECT ON logistics.package_scans TO pipeline",
                        "UPDATE ops.config SET value = '500' WHERE key = 'ingest.batch_size'"],
}

if len(sys.argv) != 2 or sys.argv[1] not in FAULTS:
    sys.exit(__doc__)
with psycopg.connect(os.environ["DB_URL"], autocommit=True) as db:
    for statement in FAULTS[sys.argv[1]]:
        db.execute(statement)
print("done:", sys.argv[1])
