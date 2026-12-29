# Demo runbook

## Level 1 + Level 2 live demo on Windows

Docker Desktop and Ollama must be running. From the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File agent\scripts\live_demo.ps1 -Fault tiny_batch
```

Use `-Fault lost_permission` for the second scenario. The script starts the platform, waits for
a healthy baseline, injects the fault, waits for the detector, runs the agent, and opens the
approval package. It then compares the platform's setting and permission before and after the
agent ran. Start the platform at least five minutes early to skip the baseline wait. Add
`-Model mock` if Ollama is unavailable.

In the HTML page, show the approval banner, root cause, recommended fix, risks, impact,
validation, rollback, and the empty decision form. Reset the platform afterwards with the
command that the script prints.

## Manual walkthrough

This runbook provides a platform-backed demo using the deterministic mock model and a
database-independent fallback. Run the first section from `/home/prasad/blackbox`.

## 1. Prepare and start Docker

If `.env` does not exist yet, create it and set the three passwords before starting the
stack:

```bash
cd ~/blackbox
cp .env.example .env
${EDITOR:-nano} .env
```

Do not replace an existing working `.env`. Start PostgreSQL, simulator, pipeline, and
detector:

```bash
cd ~/blackbox
docker compose up --build -d
docker compose ps
```

Wait for the database health check and confirm the detector is running:

```bash
docker compose logs --tail=30 db detector
```

The detector writes signal JSON files into `~/blackbox/signals` through the Compose
volume. To watch signal generation live, use a second terminal:

```bash
cd ~/blackbox
docker compose logs -f detector
```

## 2. Trigger a fresh tiny-batch incident

This uses the platform's manual chaos profile. Reset to the known baseline, give the
pipeline time to publish normal data, then lower the ingest batch size:

```bash
cd ~/blackbox
docker compose --profile manual run --rm chaos reset
sleep 40
docker compose --profile manual run --rm chaos tiny_batch
```

Keep the detector log terminal open. It checks on an interval and requires repeated
abnormal observations before writing a signal. Wait until a new `SIGNAL INC-...` message
appears. The signal file should then be visible here:

```bash
ls -lt ~/blackbox/signals | head
```

Leave the tiny-batch fault active while collecting investigation evidence. The reset
command can be run after recording to restore the platform:

```bash
cd ~/blackbox
docker compose --profile manual run --rm chaos reset
```

## 3. Run the investigator with PostgreSQL evidence and mock inference

In a third terminal, from `~/blackbox/agent`, export the root `.env` values and construct
the read-only evidence URL. This keeps the password out of the command history:

```bash
cd ~/blackbox/agent
set -a
. ../.env
set +a
export EVIDENCE_DATABASE_URL="postgresql+psycopg://agent_ro:${AGENT_PASSWORD}@127.0.0.1:5433/logistics"
```

Create a temporary run directory. Copy the newest signal into a clean directory so the
recording focuses on the just-triggered incident instead of replaying old signal files:

```bash
RUN_DIR="$(mktemp -d)"
mkdir -p "$RUN_DIR/signals"
LATEST_SIGNAL="$(find ../signals -maxdepth 1 -type f -name '*.json' -printf '%T@ %p\n' \
  | sort -nr | head -n 1 | cut -d' ' -f2-)"
test -n "$LATEST_SIGNAL" || { echo 'No detector signal found'; exit 1; }
cp "$LATEST_SIGNAL" "$RUN_DIR/signals/"
echo "Run directory: $RUN_DIR"
echo "Signal: $LATEST_SIGNAL"
```

Run the investigation. `--model-provider mock` is deterministic and does not call Ollama;
`--evidence-provider postgresql` still reads actual platform evidence:

```bash
python3 -m app investigate \
  --evidence-provider postgresql \
  --model-provider mock \
  --signal-dir "$RUN_DIR/signals" \
  --cases-dir "$RUN_DIR/cases" \
  --output-dir "$RUN_DIR/reports"
```

The JSON report is printed to the terminal. To show the generated report files:

```bash
ls -lh "$RUN_DIR/reports"
```

Each incident produces both `.json` and `.html` reports. Open the HTML file in a browser
for the visual report. The diagnosis may remain undetermined if the current evidence does
not establish a validated causal chain.

## 4. Database-independent fallback for recording

If the live platform or signal generation is not ready, use the built-in deterministic
scenario. It needs no Docker, signal directory, database, or Ollama. From `agent/`:

```bash
cd ~/blackbox/agent
RUN_DIR="$(mktemp -d)"
python3 -m app scenario-a \
  --cases-dir "$RUN_DIR/cases" \
  --output-dir "$RUN_DIR/reports"
ls -lh "$RUN_DIR/reports"
```

`scenario-a` demonstrates a confirmed cause using synthetic configuration and pipeline
evidence. `scenario-b` demonstrates a safely undetermined incident:

```bash
python3 -m app scenario-b \
  --cases-dir "$RUN_DIR/cases" \
  --output-dir "$RUN_DIR/reports"
```

## 5. Short screen-recording sequence

1. Show Docker services running with `docker compose ps`.
2. Show the detector terminal and wait for a signal after `tiny_batch`.
3. Show the clean signal copy and run the PostgreSQL + mock investigation.
4. Scroll to `root_cause`, `supporting_evidence_ids`, `confirmed_root_cause`, and
   `investigation_steps` in the report.
5. Open the matching HTML report.
6. If the live signal does not produce a confirmed diagnosis, show `scenario-a` as the
   deterministic confirmed-cause demonstration and describe the live report according to
   its actual status.

## Troubleshooting

- Docker says required environment variables are missing: create/fill the root `.env`.
- PostgreSQL connection fails: check `docker compose ps`, the DB health log, and that
  `EVIDENCE_DATABASE_URL` points at `127.0.0.1:5433/logistics` with the `agent_ro` user.
- No signal arrives: confirm the detector log is active, keep the fault active, and allow
  several detector checks. The rule requires consecutive abnormal observations.
- The copied signal is old: check the detector's newest `SIGNAL` line and rerun the
  `LATEST_SIGNAL` copy command.
- The local model is slow or malformed: the runbook intentionally uses `--model-provider
  mock`; no Ollama request is made in that command.
- Signal timestamps come from old incidents: `scenario-a` is the fastest reliable
  recording fallback because it runs entirely offline with synthetic evidence.
