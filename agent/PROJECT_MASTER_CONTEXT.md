# Project master context

Updated: 2026-12-24

This file is the handoff summary for the Level 1 incident investigation agent and its
integration with the local Shaastra FedEx SMART Center logistics platform.

## Project goal

The agent consumes detector signal JSON files, collects evidence through a fixed toolbox,
evaluates possible causes, validates causal claims in Python, and writes JSON and HTML
incident reports. Python owns orchestration, tool permissions, validation, persistence,
and report construction. A model can propose hypotheses and evidence checks, but it cannot
execute arbitrary SQL or bypass evidence validation.

The repository is `/home/prasad/blackbox`; the agent is `/home/prasad/blackbox/agent`.
The platform writes signals to `/home/prasad/blackbox/signals`.

## Current architecture

- `app/detector_client.py` reads and validates platform signal JSON files.
- `app/contracts.py` defines incidents, evidence, hypotheses, investigations, and reports
  with Pydantic.
- `app/toolbox/toolbox.py` exposes a fixed set of evidence categories and enforces the
  allowlist and per-investigation tool budget.
- `app/toolbox/postgres.py` uses fixed, parameterized, transaction-read-only PostgreSQL
  queries against the existing `logistics` database. The agent uses `agent_ro` and does
  not create or write to another database.
- `app/toolbox/providers.py` provides deterministic synthetic evidence for tests and
  offline scenarios.
- `app/investigator.py` gathers initial pipeline-history and freshness evidence, asks the
  model for hypotheses and permitted follow-up checks, validates claims, and stops within
  configured round and tool-call bounds.
- `app/evidence_validation.py` checks that cause claims match structured, relevant,
  temporally consistent evidence. Confirmation requires corroboration and lineage where
  the strategy needs it.
- `app/models/gateway.py` routes role-specific model requests. Ollama is the local
  provider; hosted fallback is opt-in and disabled by default. Hosted prompts receive a
  reviewed structured allowlist rather than raw evidence text.
- `app/models/mock.py` is a deterministic model provider for repeatable demos and tests.
- `app/casefile/store.py` persists investigation state and evidence as JSON case files.
- `app/reporting/` validates report citations and renders JSON and HTML.
- `app/__main__.py` exposes `scenario-a`, `scenario-b`, and `investigate` CLI commands.

## Implemented platform evidence checks

The PostgreSQL provider currently supports pipeline history, freshness, configuration and
permission changes, metrics, logs, lineage, and historical incidents. SQL is fixed in
Python and parameterized; model-generated SQL is never accepted.

Specific integration work in the current checkout:

1. Configuration and permission changes are searched across a bounded window from 30
   minutes before incident start through five minutes after detection. This catches the
   `ingest.batch_size` change at 14:37:50 before the 14:38:17 incident start.
2. Metrics evidence includes hub scan volume and lateness with a 30-minute pre-incident
   baseline.
3. A configuration-to-metric regression validator checks the numeric before/after values,
   setting named in the claim, change-before-observation ordering, metric regression, and
   a supporting upstream lineage relationship.
4. Repeated lineage rows are deduplicated, and provider evidence IDs are deduplicated.
5. PostgreSQL failure reporting exposes safe category/SQLSTATE/driver-class information
   and masks raw driver details.
6. Ollama receives each role's Pydantic response JSON schema and runs at temperature zero.
   If the check selector repeats a completed or unavailable check, Python chooses the next
   permitted category instead of ending with `ValueError`.

## What has been demonstrated

The deterministic mock-model run against PostgreSQL successfully diagnosed the historical
incident `INC-20261224-143837`: the audit evidence showed `ingest.batch_size` changing from
500 to 5, metrics showed BOM scans below baseline, and lineage connected the ingest job to
the affected downstream output. The report marked that cause confirmed and cited its
supporting evidence.

Other incidents in the signal directory were correctly left undetermined when their
available evidence did not establish a matching causal chain. This is expected: the
validator must not turn correlation or a detector text alone into a confirmed root cause.

The recent local Ollama/Qwen run showed slow generation and repeated invalid report
objects (invented/missing fields, evidence objects returned as reports, or invalid enum
values). The structured-schema request and deterministic check-selection fallback are
implemented now, but a live rerun against the user's Ollama server is still needed to
measure latency and verify Qwen behavior. If Ollama still returns invalid data, report
generation fails closed to a Python-built validated report; use the mock provider for a
reliable recording.

## Verification status

At the time of this handoff:

- `PYTHONPYCACHEPREFIX=/tmp/blackbox-pycache .venv/bin/python -m pytest -q` passed with
  **54 tests**.
- `RUFF_CACHE_DIR=/tmp/blackbox-ruff-cache .venv/bin/ruff check app tests` passed.
- `git diff --check` passed.
- Tests use mocked database/model integrations. A green suite does not certify a live
  database or live Ollama connection.
- Work in the agent repository is currently uncommitted. Review `git status --short`
  before committing or making a clean handoff.

## Configuration and secrets

The platform `.env` is at the repository root, not in `agent/`. It supplies Docker
passwords. The agent needs `EVIDENCE_DATABASE_URL` for the read-only account, usually:

```bash
postgresql+psycopg://agent_ro:<AGENT_PASSWORD>@127.0.0.1:5433/logistics
```

Do not paste, log, or commit actual passwords. If the password contains URL-reserved
characters, percent-encode it in the URL. Local model settings are `LOCAL_MODEL_URL`,
`LOCAL_MODEL_NAME`, and `MODEL_TIMEOUT_SECONDS`; defaults are the local Ollama endpoint,
`qwen2.5:7b`, and 20 seconds. Hosted fallback is disabled unless explicitly configured.

## Main commands

From repository root, start the platform:

```bash
docker compose up --build -d
```

From `agent/`, run the reliable deterministic scenario:

```bash
python -m app scenario-a
```

Run signal-file investigations with deterministic model behavior and real PostgreSQL
evidence (after exporting `EVIDENCE_DATABASE_URL`):

```bash
python -m app investigate --evidence-provider postgresql --model-provider mock \
  --signal-dir ../signals
```

For a complete recording procedure, use [`DEMO_RUNBOOK.md`](DEMO_RUNBOOK.md).

## Known limitations and next work

- Run the updated Ollama integration against the user's local server and compare response
  time and report validity with the previous run.
- The current evidence adapters target the platform's present schema. New schemas,
  settings, or service mappings require reviewed fixed-query and validator changes.
- Some platform tables lack stable primary keys; the provider derives stable evidence IDs
  from row content.
- A mock model is deterministic, but a PostgreSQL evidence run still depends on the
  current platform state and available incident history. For a database-independent
  recording, use `scenario-a` / `scenario-b`.
- Review model output and cited evidence in reports; a confirmed diagnosis is only as
  broad as the structured validation strategy and underlying evidence allow.
