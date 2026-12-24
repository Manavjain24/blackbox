# Shaastra FedEx SMART Center self-healing platform and incident agent

This repository combines the logistics platform, deterministic detector, simulator,
manual chaos scenarios, and Level 1 incident investigation agent. The platform is the
source of the database schema and detector signal contract; the agent keeps its own
Pydantic contracts, bounded investigation engine, evidence validation, model gateway,
case files, and reports under `agent/`.

## Platform-agent contract

The detector writes one JSON signal per incident to `signals/`, as defined in
[`docs/contracts.md`](docs/contracts.md). The agent reads those files through
`PlatformSignalFileDetectorClient`, preserves incident ID, detected/start times, facts,
and affected tables. The signal is retained as evidence E0 in the case file, while the
other checks use the platform's existing PostgreSQL database. It connects as `agent_ro`;
it does not create a second database or use the pipeline/admin account.

Evidence checks use fixed parameterized SQL against the teammate's schema:

- Pipeline execution and logs: `ops.job_runs`, `ops.logs`.
- Configuration and permission audits: structured config trigger entries and matching
  GRANT/REVOKE entries in `ops.changes`.
- Freshness: latest write timestamps from `landing.scan_feed` and the three
  `logistics` output tables, compared with the platform's 30-second freshness rule.
- Lineage and historical incidents: `ops.lineage` and `ops.past_incidents`.

The database role is read-only, each transaction is marked read-only, statements have a
3-second timeout, and results are limited to 50 rows per check. Secrets and personal
information are masked before evidence is stored. Retrieved log and audit text remains
untrusted data. The validator only confirms causal links supported by structured fields;
otherwise the report remains undetermined.

## Start the local platform

Python 3.11+ is required for the agent. Docker Compose runs PostgreSQL on
`127.0.0.1:5433` and the platform services. Create local passwords from the placeholder
file; do not commit `.env`:

```bash
cp .env.example .env
# Edit ADMIN_PASSWORD, PIPELINE_PASSWORD, and AGENT_PASSWORD in .env.
docker compose up --build -d
```

The detector writes signal files to `signals/`. Trigger a simulator fault when ready:

```bash
docker compose --profile manual run --rm chaos tiny_batch
```

Other available scenarios are `rename_field`, `wrong_clock`, and `lost_permission`.
Use `reset` to undo supported scenario changes.

## Install and run the agent

```bash
cd agent
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -e '.[dev]'
```

Set the read-only URL using the same `AGENT_PASSWORD` value from the repository-root
`.env`. The URL targets the platform's existing `logistics` database:

```bash
set -a
. ../.env
set +a
export EVIDENCE_DATABASE_URL="postgresql+psycopg://agent_ro:${AGENT_PASSWORD}@127.0.0.1:5433/logistics"
```

If the chosen password contains URL-reserved characters, percent-encode it in the URL.

For configured local inference, run Ollama and set `LOCAL_MODEL_URL` and
`LOCAL_MODEL_NAME` as needed. Then investigate detector files with PostgreSQL evidence:

```bash
python -m app investigate --evidence-provider postgresql --model-provider local \
  --signal-dir ../signals
```

Reports are written under `agent/reports/`; persistent case files are written under
`agent/cases/`. Both paths are ignored by Git. `HOSTED_FALLBACK_ENABLED` remains false
unless explicitly enabled and configured.

To test the platform signal path without a database or model, select both deterministic
mocks. This mock path intentionally returns an undetermined result because it has no
platform-specific causal records:

```bash
python -m app investigate --evidence-provider mock --model-provider mock \
  --signal-dir ../signals
```

The original offline demonstrations remain unchanged and need no PostgreSQL or model:

```bash
python -m app scenario-a
python -m app scenario-b
```

## Tests and lint

```bash
cd agent
python -m pytest -q
ruff check .
```

The PostgreSQL provider tests use a mocked SQLAlchemy connection. They verify evidence
mapping, empty results, read-only transaction setup, masked connection errors, and
case-file evidence reference resolution. This suite does not certify a live database
connection. Verify the live path against the Compose database before claiming production
integration; the agent has not assumed a live database is reachable during development.

## Integration gaps

- The detector schema has no stable primary key on `ops.changes`, `ops.lineage`, or
  `ops.past_incidents`; the provider derives stable evidence IDs from row contents.
- Configuration-to-job and freshness-to-job mappings are explicit adapters for the
  current schema. New config namespaces or tables need a reviewed mapping.
- Root cause confirmation still depends on structured, temporally consistent evidence;
  simulator scenarios without a sufficient causal chain intentionally remain unresolved.
