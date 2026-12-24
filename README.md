# Parcel platform and incident investigation agent

This repository is the SHAASTRA 2027 self-healing platform entry. It contains a small,
real parcel-delivery data platform, faults that can be injected on demand, a rule-based
detector, and a Level 1 incident investigation agent. The platform produces the signals;
the agent reads those signals, gathers allowed evidence, and writes evidence-backed
incident reports.

## What is inside

| Folder or file | What it is |
| --- | --- |
| `db/` | PostgreSQL schema, audit triggers, and database roles. |
| `platform/simulator.py` | Five hubs sending about ten parcel scans per second. |
| `platform/pipeline.py` | Three jobs that ingest scans, build ETAs, and publish metrics every five seconds. |
| `platform/detector.py` | Plain rules that notice abnormal metrics. No AI. |
| `platform/reader.py` | The detector's read-only database access. |
| `chaos/faults.py` | Manual faults for repeatable demonstrations. |
| `signals/` | One JSON file per detected incident. |
| `agent/app/` | Signal ingestion, evidence toolbox, investigator, model gateway, validation, and reporting. |
| `agent/tests/` | Workflow and provider tests. |
| `docs/contracts.md` | The signal, evidence, and check contracts shared by platform and agent. |
| `agent/PROJECT_MASTER_CONTEXT.md` | Detailed project handoff and current implementation status. |
| `agent/DEMO_RUNBOOK.md` | Copyable commands for a platform-backed and offline recording. |

## How the two halves work together

The detector writes incident JSON files into `signals/`. The agent reads those files,
stores the signal as its first evidence item, and investigates through a fixed menu of
checks against the existing PostgreSQL database. The signal shape and integration details
are documented in [`docs/contracts.md`](docs/contracts.md).

The agent uses Python orchestration and Pydantic contracts. A model may propose a cause
or a permitted follow-up check. Python enforces the check allowlist, time and tool budgets,
evidence references, and causal validation. The model cannot send SQL or directly call a
database tool. If the structured evidence does not support a cause, the report remains
undetermined.

The agent's fixed PostgreSQL checks cover:

- Pipeline runs and logs in `ops.job_runs` and `ops.logs`.
- Configuration and permission audit events in `ops.changes`.
- Data freshness across the landing feed and logistics outputs.
- Hub scan and lateness metrics compared with a pre-incident baseline.
- Data lineage and historical incidents in `ops.lineage` and `ops.past_incidents`.

For the tiny-batch fault, a confirmed diagnosis requires corroboration: the audited
`ingest.batch_size` change, a measured scan regression, correct event ordering, and
supporting pipeline lineage. The report cites the evidence behind the diagnosis.

## Start the platform

Python 3.11+ is required for the agent. Docker Compose runs PostgreSQL on
`127.0.0.1:5433` along with the simulator, pipeline, and detector. For a first setup,
create `.env` and change its three passwords. Keep `.env` private and out of Git.

```bash
cp .env.example .env
# Edit ADMIN_PASSWORD, PIPELINE_PASSWORD, and AGENT_PASSWORD in .env.
docker compose up --build -d
docker compose ps
docker compose logs -f detector
```

Give the platform about five minutes to establish its recent baseline before injecting a
fault. Each fault should appear in the detector within about a minute:

```bash
docker compose --profile manual run --rm chaos rename_field
docker compose --profile manual run --rm chaos wrong_clock
docker compose --profile manual run --rm chaos lost_permission
docker compose --profile manual run --rm chaos tiny_batch
docker compose --profile manual run --rm chaos reset
```

Run one fault at a time. `reset` restores the switches, permissions, and batch size used
by the supported scenarios.

## What makes the investigation safe

- The investigating account is `agent_ro`. It can read the `landing`, `logistics`, and
  `ops` schemas and has no access to the `sim` schema or chaos container.
- Database sessions are read-only, so PostgreSQL refuses writes. The role has a five
  second statement limit, one second lock limit, and five second idle transaction limit;
  the agent also applies a three second timeout to its evidence statements.
- The agent runs fixed parameterized queries and limits result counts. The model never
  supplies SQL.
- `ops.changes` audit entries are written by database triggers when configuration or
  permissions change.
- Secrets and personal information are masked before evidence is saved. Retrieved text
  is treated as untrusted data and cannot change agent instructions.

## What is deliberate

- The ingest job skips records missing a required field and logs a count. This makes the
  renamed-field fault a realistic issue for the agent to investigate.
- The pipeline logs a fake password on startup, and shipments carry phone numbers, so
  masking can be demonstrated.
- The detector uses rules, not AI. The investigating agent can use either the deterministic
  mock model or a configured local Ollama model.
- A diagnosis remains undetermined when the available evidence cannot validate a causal
  chain. The agent does not confirm a cause from detector wording alone.

## Run the agent

Install the agent dependencies:

```bash
cd agent
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -e '.[dev]'
```

Set the agent's read-only URL with the same `AGENT_PASSWORD` used in the root `.env`:

```bash
set -a
. ../.env
set +a
export EVIDENCE_DATABASE_URL="postgresql+psycopg://agent_ro:${AGENT_PASSWORD}@127.0.0.1:5433/logistics"
```

If the password contains URL-reserved characters, percent-encode it in the URL.

### Recommended video command: PostgreSQL evidence with deterministic mock inference

This uses the live platform database for evidence but makes no Ollama request. It is the
recommended path when local model generation is slow:

```bash
python -m app investigate \
  --evidence-provider postgresql \
  --model-provider mock \
  --signal-dir ../signals
```

Use `agent/DEMO_RUNBOOK.md` to trigger a fresh fault and run only its newest signal in a
clean temporary directory.

### Local Ollama inference

Start Ollama separately and configure `LOCAL_MODEL_URL`, `LOCAL_MODEL_NAME`, and
`MODEL_TIMEOUT_SECONDS` if needed. Then run:

```bash
python -m app investigate \
  --evidence-provider postgresql \
  --model-provider local \
  --signal-dir ../signals
```

The local gateway requests the Pydantic response schema from Ollama. Local model output
can still be slow or invalid; invalid output fails closed to a validated Python-built
report. Hosted fallback is disabled unless explicitly enabled and configured.

### Offline deterministic scenarios

These scenarios need no Docker, signal files, database, or model service:

```bash
python -m app scenario-a
python -m app scenario-b
```

`scenario-a` demonstrates a confirmed cause with synthetic evidence. `scenario-b`
demonstrates an undetermined result when evidence is insufficient. These are useful for a
reliable recording or a quick smoke demonstration.

Reports are written under `agent/reports/` and persistent case files under `agent/cases/`.
Both directories are ignored by Git. Reports are available in JSON and HTML.

## Tests and current status

From `agent/`:

```bash
python -m pytest -q
ruff check .
```

The current suite has 54 passing tests. PostgreSQL provider tests use mocked SQLAlchemy
connections; a passing suite does not certify a live database connection. The deterministic
mock-model run against the platform database has confirmed the historical
`INC-20261224-143837` tiny-batch cause from matching config, metric, and lineage evidence.
Other incidents stay undetermined when their evidence does not support a cause.

The current Ollama integration has not yet been rechecked against a live local model after
adding schema-constrained responses. See the [master context](agent/PROJECT_MASTER_CONTEXT.md)
for implementation details and the [demo runbook](agent/DEMO_RUNBOOK.md) for recording
commands.

## Known limits

- Detector thresholds assume a platform whose normal operating history is measured in
  minutes, not days. Allow time to establish a baseline.
- Two unrelated problems happening together may be reported as one incident.
- Everything runs on one machine for the demo. In production, the detector and agent
  would read through a replica without changing the evidence contract.
- Some source tables do not have stable primary keys; the evidence provider derives stable
  IDs from returned row contents.
- Evidence adapters map the current platform schema. New schemas, settings, or service
  mappings need reviewed fixed queries and validation rules.

## Credits

PostgreSQL 17, Docker Compose, and the `psycopg` driver. Everything in this repository was
written by us during the hackathon.
