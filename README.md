# Self-Healing Platform

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](docker-compose.yml)
[![PostgreSQL 17](https://img.shields.io/badge/PostgreSQL-17-4169E1?logo=postgresql&logoColor=white)](db/)
[![Ollama qwen3:4b](https://img.shields.io/badge/Ollama-qwen3%3A4b-000000?logo=ollama&logoColor=white)](https://ollama.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)

**An AI agent that finds what broke in a data platform, proves the cause, recommends a fix, and
then stops for a human.** Built for the SHAASTRA 2027 hackathon, Level 1 and Level 2.

The repository contains a small parcel-delivery data platform, faults you can inject on
demand, a rule-based detector, and the agent that investigates. Everything runs on one laptop.
The AI model is `qwen3:4b`, served locally by Ollama.

## Results

Live runs on 29 December 2026, with `qwen3:4b` on a laptop CPU:

| Injected fault | Time to detect | Agent run | Total | Root cause found | Confidence |
| --- | --- | --- | --- | --- | --- |
| `tiny_batch` | 67 s | 125 s | 3 min 12 s | `ingest.batch_size` changed from 500 to 5 | 90% |
| `lost_permission` | 55 s | 94 s | 2 min 29 s | Read access to `logistics.package_scans` removed | 95% |

These are single runs, so expect the times to vary. The reports they produced are in
[`docs/sample-reports/`](docs/sample-reports/). Download one and open it in a browser.

The other two faults show the limits:

- `rename_field` is detected, but the agent reports the cause as **undetermined** and proposes
  no fix. It does not yet have a check that looks inside the raw scans.
- `wrong_clock` can be injected, but it has not been retested with the current agent.

## What the human sees

The agent finishes with one page like this, from the live `tiny_batch` run. It gives the
diagnosis first:

![Approval package showing the confirmed root cause at 90% confidence](docs/screenshots/tiny-batch-diagnosis.png)

Then it recommends a fix, with the options, checks and exact command for a person to review:

![Recommended fix with two options, checks before approving and the command to run](docs/screenshots/tiny-batch-fix.png)

<details>
<summary>The same pages for <code>lost_permission</code></summary>

![Approval package for the lost permission incident at 95% confidence](docs/screenshots/lost-permission-diagnosis.png)

![Recommended fix that restores read access to one table](docs/screenshots/lost-permission-fix.png)

</details>

## How it works

```mermaid
flowchart LR
    subgraph Platform["Live platform (Docker)"]
        SIM[Simulator<br/>5 hubs] --> DB[(PostgreSQL)]
        PIPE[Pipeline<br/>3 jobs] <--> DB
        CHAOS[Chaos<br/>fault injector] -.-> DB
    end
    DB -->|read-only| DET[Detector<br/>rules, no AI]
    DET -->|signal JSON| AGENT[Agent]
    DB -->|fixed read-only checks| AGENT
    AGENT <-->|narrow questions| LLM[qwen3:4b<br/>Ollama]
    AGENT --> PKG[Report and<br/>approval package]
    PKG --> HUMAN{Human decides}
```

1. **Detect.** Every 10 seconds, plain rules compare each hub with its own recent normal. A
   problem must appear in three checks in a row, and everything abnormal at that moment becomes
   one incident.
2. **Investigate.** The agent collects evidence from a fixed menu of read-only checks: job
   history, logs, setting and permission changes, metrics, freshness, lineage and past
   incidents. It is limited to six checks per incident.
3. **Diagnose.** The model proposes a cause. Python confirms it only if the evidence proves it:
   the change came before the symptom, it is connected to it, and nothing contradicts it.
4. **Recommend.** For a confirmed cause, Python builds the fix options from a reviewed playbook.
   The model picks one and gives a reason.
5. **Stop.** The agent writes an approval package. A human decides, and carries out any change.

### Level 1: find the root cause

- Reports the root cause, causal chain, confidence and cited evidence, as JSON and HTML
- Rejects any citation that does not match evidence in the case file
- Says "undetermined" when it cannot prove a cause
- Saves progress in a case file, so a finished incident is not investigated again

### Level 2: recommend a fix, then wait

- Fix options with trade-offs, risks, impact, validation checks and rollback steps
- Playbooks for two kinds of change: a setting and a read permission
- No fix is proposed if the cause is unproven or was already repaired
- The report format can only record `changes_applied: false`

## Quick start

You need [Docker](https://docs.docker.com/get-docker/) with Compose, Python 3.11 or newer, and
[Ollama](https://ollama.com/download).

### Try it offline first

This needs only Python. It uses synthetic evidence and a scripted stand-in for the model.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r agent/requirements.txt

cd agent
python -m app scenario-a         # a cause that can be proven
python -m app scenario-b         # a cause that cannot
```

### Run the live demo on Windows

From the repository root, with the packages above installed in `.venv` and both Docker Desktop
and Ollama running:

```powershell
Copy-Item .env.example .env      # then change the passwords in .env
ollama pull qwen3:4b
powershell -ExecutionPolicy Bypass -File agent\scripts\live_demo.ps1 -Fault tiny_batch
```

The script starts the platform, waits for a normal baseline, injects the fault, waits for the
detector, runs the agent and opens the approval package. It also checks that the affected
setting and permission are the same before and after the agent ran. The first run needs about
five extra minutes to build the baseline. Use `-Fault lost_permission` for the second scenario,
or `-Model mock` to run without Ollama.

### Run each step yourself

**1. Start the platform.** Then wait about five minutes, so the detector can learn what is normal.

```bash
cp .env.example .env             # then change the passwords in .env
docker compose up --build -d
docker compose logs -f detector
```

**2. Inject one fault.** The detector should report it in about a minute.

```bash
docker compose --profile manual run --rm chaos tiny_batch
```

| Fault | What it does |
| --- | --- |
| `tiny_batch` | Cuts the ingest batch size from 500 to 5 |
| `lost_permission` | Removes the pipeline's read access to one table |
| `rename_field` | One hub starts sending a field under a new name |
| `wrong_clock` | One hub's clock runs six hours ahead |

**3. Run the agent** from `agent/`, using the `AGENT_PASSWORD` you set in `.env`.

```bash
cd agent
export EVIDENCE_DATABASE_URL="postgresql+psycopg://agent_ro:YOUR_AGENT_PASSWORD@127.0.0.1:5433/logistics"
python -m app investigate --latest
```

In PowerShell, set the variable with `$env:EVIDENCE_DATABASE_URL = "..."`. If the password has
special characters, percent-encode them. Reports are written to `agent/reports/`.

**4. Put the platform back.**

```bash
docker compose --profile manual run --rm chaos reset
```

The [demo runbook](agent/DEMO_RUNBOOK.md) has a longer walkthrough and troubleshooting.

## Safety

- **Read-only access.** The agent logs in as `agent_ro`, and PostgreSQL refuses its writes.
- **No SQL from the model.** It can only name a check. The queries are fixed in the code.
- **No answer sheet.** The agent's login cannot read the switches that control the demo faults.
- **Masking.** Emails, phone numbers and credentials are hidden before evidence is saved.
- **Untrusted text.** Logs and messages are treated as data, never as instructions.
- **Local by default.** A hosted model is used only if you turn it on, and it receives a
  reviewed set of fields without free text.

The pipeline logs a fake password on purpose, so that masking can be demonstrated.

## Project structure

```text
.
├── agent/
│   ├── app/
│   │   ├── __main__.py              Command line
│   │   ├── orchestrator.py          Signal to approval package, step by step
│   │   ├── investigator.py          The bounded investigation loop
│   │   ├── evidence_validation.py   Decides whether a cause is proven
│   │   ├── contracts.py             Data shapes shared by every part
│   │   ├── detector_client.py       Reads and masks detector signals
│   │   ├── casefile/                Saved progress for each incident
│   │   ├── models/                  Ollama, optional hosted model, and mock
│   │   ├── remediation/             Playbooks and the approval gate (Level 2)
│   │   ├── reporting/               JSON and HTML reports
│   │   └── toolbox/                 The fixed menu of read-only checks
│   ├── scripts/live_demo.ps1        One-command demo for Windows
│   └── tests/
├── chaos/faults.py                  Injects and resets faults
├── db/                              Schema, roles and audit triggers
├── docs/                            Contracts, sample reports and screenshots
├── platform/                        Simulator, pipeline and detector
├── signals/                         Detector output, one file per incident
├── docker-compose.yml
└── LICENSE
```

## Tests

```bash
cd agent
python -m pytest -q
ruff check app tests
```

All 78 tests pass. They use mocked database and model connections, so they do not replace a
live run.

## Known limits

- The detector learns "normal" from the last 20 minutes, so it needs a few minutes of history.
- Two unrelated faults at the same time may be reported as one incident.
- The checks and playbooks fit this platform's tables. A new schema needs new reviewed ones.

## More documentation

- [Agent details](agent/README.md)
- [Contracts between the platform and the agent](docs/contracts.md)
- [Design document (PDF)](Design%20document%20incident%20intelligence%20agent.pdf)
- [Presentation (PowerPoint)](self-healing-platform-level-1-and-2.pptx)

Built with PostgreSQL 17, Docker Compose, Python, Pydantic, SQLAlchemy and Ollama.

## License

Released under the [MIT License](LICENSE).
