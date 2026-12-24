# Parcel platform — the system that breaks

This is the first half of our SHAASTRA 2027 self-healing platform entry: a small but real
parcel-delivery data platform, the faults we can inject into it on demand, and the rule-based
detector that notices when something is wrong. The second half, the investigating agent, reads
from here through the shapes written down in `docs/contracts.md`.

## What is inside

| Folder | What it is |
| --- | --- |
| `db/` | The schema and the two logins. One may write, one may only read. |
| `platform/simulator.py` | Five hubs sending about ten parcel scans a second. |
| `platform/pipeline.py` | Three jobs every five seconds: ingest, build ETAs, publish metrics. |
| `platform/detector.py` | Plain rules that notice trouble. No AI. |
| `platform/reader.py` | The read-only database access used by the detector. |
| `chaos/faults.py` | Breaks the platform on purpose, for the demo. |
| `signals/` | One JSON file per detected incident. |

## Running it

```
cp .env.example .env          # then change the three passwords
docker compose up -d          # database, simulator, pipeline, detector
docker compose logs -f detector
```

Give it five minutes before injecting a fault. The detector compares every hub with its own
recent history, so it needs a few minutes of history to know what normal looks like.

## Breaking it on purpose

```
docker compose run --rm chaos rename_field      # one hub's firmware renames a field
docker compose run --rm chaos wrong_clock       # one hub's clock is six hours ahead
docker compose run --rm chaos lost_permission   # the pipeline loses a table
docker compose run --rm chaos tiny_batch        # a setting changed from 500 to 5
docker compose run --rm chaos reset             # put everything back
```

Each one shows up in the detector within about a minute.

## What makes this safe

- The investigating account is granted the right to read three schemas and nothing else.
  Its sessions are read-only, so the server itself refuses a write.
- It has a five second statement limit, a one second lock limit and a five second idle
  transaction limit, so it can never slow the platform down or block a schema change.
- It cannot see the `sim` schema or the chaos container, so it cannot read the answer sheet.
- `ops.changes` is written by database triggers, not by the application, so a settings change
  or a revoked permission is recorded even when a human does it by hand.

## Things that are deliberate, not bugs

- The ingest job skips records missing a required field and only logs a count. That silence is
  the realistic root cause the agent has to discover.
- The pipeline logs a fake password on startup, and shipments carry phone numbers. Both exist
  so the agent has something to mask.

## Known limits

- Thresholds assume a platform whose normal is minutes, not days.
- Two unrelated problems at the same moment are reported as one incident.
- Everything runs on one machine, which is fine for the demo; in production the detector would
  read from a replica, with no change to the code.

## Credits

PostgreSQL 17, Docker Compose and the `psycopg` driver. Everything in this repository was
written by us during the hackathon.
