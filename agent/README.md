# Level 1 incident investigation agent

The agent consumes the platform's signal JSON files and performs bounded, evidence-backed
incident diagnosis. For repository setup, Docker platform operation, and the shared
interface, see the [root README](../README.md) and [`docs/contracts.md`](../docs/contracts.md).

The existing Level 1 architecture remains provider-independent: Python orchestration,
Pydantic contracts, a fixed evidence toolbox, case-file persistence, provider-independent
model gateway, deterministic mock provider, evidence validation, and JSON/HTML reporting.

## PostgreSQL evidence integration

`PostgresEvidenceProvider` uses only fixed parameterized queries against the platform
schema. It connects only with `EVIDENCE_DATABASE_URL`, expected to use the `agent_ro`
role on the existing `logistics` database. Each query is transaction-read-only, has a
3-second statement timeout, and is limited to 50 results. It never accepts model-generated
SQL. The source schema has no dedicated lineage or incident ID columns for some tables;
stable evidence IDs are derived from the returned source row content.

Configuration and permission audit evidence includes a bounded 30-minute lookback before
the signal start and five minutes after detection, so a change just before symptoms is
not silently excluded. PostgreSQL errors expose only the category and SQLSTATE. The
`metrics` check reads `logistics.hub_metrics` around the detector's time window and compares
scan volume and lateness with a 30-minute pre-incident baseline. A configuration-to-metric
cause is confirmable only when the actual before/after setting, event order, metric change,
and upstream lineage agree; otherwise the case remains undetermined.

Exact live investigation command (after setting `EVIDENCE_DATABASE_URL` and configuring
Ollama) is:

```bash
python -m app investigate --evidence-provider postgresql --model-provider local \
  --signal-dir ../signals
```

Select `--evidence-provider mock` or `--model-provider mock` for deterministic local
checks. The original `python -m app scenario-a` and `python -m app scenario-b` commands
remain offline mock demonstrations.
