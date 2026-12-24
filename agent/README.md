# IITM Shaastra FedEx SMART Center Incident Intelligence Agent

A mock-driven Level 1 incident intelligence system for detection signal grouping and root-cause diagnosis. It uses Python orchestration, Pydantic v2 contracts, a fixed evidence toolbox, JSON case files, and Jinja2 reporting. It does not use LangChain or LangGraph and does not perform remediation.

## Workflow and trust boundaries

`DetectorSignal → Evidence Collection → Hypothesis Generation → Investigation → Diagnosis → Evidence Validation → IncidentReport`

- Detectors identify anomalies and submit structured signals. Multiple signals with the same `incident_key` are grouped into one incident.
- The toolbox exposes only the six `EvidenceCategory` checks. Python validates arguments, check selection, duplicate checks, timeouts, evidence ownership, unique IDs, rounds, and tool-call budgets. Model output never becomes SQL.
- The default demo uses synthetic mock evidence and a separate deterministic mock model. No PostgreSQL, hosted credentials, or running local model is needed.
- Each JSON case file is the source of truth and is atomically updated as evidence and state change.
- Model confidence cannot establish a root cause. The deterministic evidence validator confirms only supported structured causal chains: configuration changes before related failures, upstream failures before dependent failures, permission reductions before access-denied failures, or freshness anomalies tied to upstream executions. It checks timestamps, target relationships, structured failure details, and contradictory evidence. Claims without a validated chain remain unresolved and reports say undetermined.
- The model gateway uses one model instance with role-specific prompts for investigator, check selector, and reporter. Ollama is local-first. Hosted fallback requires `HOSTED_FALLBACK_ENABLED=true`, `HOSTED_MODEL_URL`, and `HOSTED_MODEL_NAME`. Hosted requests omit free text and raw logs. A category-specific allowlist permits only sanitized statuses, timestamps, error codes, configuration values, watermark metrics, and approved identifiers; secret-like configuration settings are excluded.
- The PostgreSQL adapter has no assumed platform schema. It only runs reviewed, static, parameterized `SELECT` statements provided by a platform integrator, with read-only transactions, statement timeouts, bound row limits, and masking.

## Setup

Requires Python 3.11+.

```bash
cd agent
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -e '.[dev]'
```

Configuration is read from environment variables. Copy `.env.example` and export the values in your shell; `.env` is not loaded automatically. Hosted fallback is disabled by default.

## Run the offline demos

Scenario A has a pipeline failure after a request-timeout configuration change. The evidence is corroborating, so the report identifies the likely cause:

```bash
python -m app scenario-a
```

Scenario B has stale data but no causal configuration or log evidence. The report remains undetermined:

```bash
python -m app scenario-b
```

Both commands print JSON and write JSON and HTML reports under `reports/`, with persistent case files under `cases/`. Override locations with `--output-dir` and `--cases-dir`.

## Tests and lint

```bash
python -m pytest
ruff check .
```

## Platform integration points

A platform teammate must provide the actual detector signal transport and a reviewed category-to-query mapping for the confirmed schema. `PostgresEvidenceProvider` intentionally includes no invented table names. The static detector and evidence provider can be replaced behind their current interfaces.
