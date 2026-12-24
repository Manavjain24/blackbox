# Contracts between the two halves

Person A builds the platform and the detector. Person B builds the investigating agent.
These three shapes are the only things that cross between them. Change them together, never alone.

## 1. The signal

The detector writes one JSON file per incident into `signals/`, and prints the same thing.

```
{
  "incident_id": "INC-20261224-110233",
  "detected_at": "2026-12-24T11:02:33+00:00",
  "since":       "2026-12-24T11:02:03+00:00",
  "text":        "hub dashboard: MEM shows 1 scans in the last minute, usually about 110 (and 1 more)",
  "facts":       ["hub dashboard: MEM shows 1 scans ...", "..."],
  "tables":      ["logistics.hub_metrics"]
}
```

| Field | Meaning |
| --- | --- |
| incident_id | Unique, and used as the report's file name |
| detected_at | When the rules confirmed it, after three checks in a row |
| since | When the first of these findings was first noticed |
| text | One line for a human, with numbers |
| facts | Every abnormal thing at this moment. They are one incident, not many |
| tables | Where to start looking |

Person B may import `detector.Detector` directly instead of reading the files. Both work.

## 2. The check menu

Every read the agent may perform. The agent never writes query text of its own: it names
a check and passes arguments. Person A guarantees the data behind each one exists.

| Check | Arguments | Returns |
| --- | --- | --- |
| describe_tables | tables | Column names and types |
| search_logs | words, minutes | Matching lines from ops.logs, newest first |
| job_history | minutes | Recent rows from ops.job_runs |
| recent_changes | minutes | Rows from ops.changes, which fills itself by trigger |
| lineage | component | What it reads from, and what reads it, from ops.lineage |
| past_incidents | - | Earlier incidents and their causes |
| stage_counts | minutes | Row counts per stage: raw, clean, ETA, metrics |
| compare_raw_fields | hub, minutes | The field names each hub is sending, before and after |
| query_sql | sql | A single read-only SELECT, for anything not covered above |

`compare_raw_fields` is the one that usually settles a renamed-field incident: the same hub
appears twice, with different field names before and after the symptom started.

The current Level 1 toolbox maps pipeline history, logs, recent changes, lineage,
historical incidents, and freshness to its fixed categories. It intentionally does not
expose `query_sql` to the model; any new check such as `describe_tables`, `stage_counts`,
or `compare_raw_fields` needs a reviewed static provider query and an explicit toolbox
contract change before the agent can call it.

## 3. Evidence

Every result the agent stores looks like this, and the report cites it by id. Platform-facing
E0 numbering describes order; the agent's Pydantic contract uses canonical UUID evidence IDs.

| Field | Meaning |
| --- | --- |
| id | E0, E1, E2 ... E0 is always the signal itself; the agent stores it as a `detector_signal` evidence item and cites its canonical Pydantic UUID in reports. |
| source | Which check produced it |
| request | Exactly what was asked, so a human can repeat it |
| result | What came back, after masking |
| collected_at | The time of the read |

## Rules that both halves must keep

1. The investigating account may read and nothing else. It cannot reach the `sim` schema or the chaos container.
2. Nothing is keyed on a specific incident, error string or expected answer.
3. Secrets and personal data are masked before they are stored or shown. The pipeline deliberately logs a fake password and the data contains phone numbers, so there is something to mask.
4. Text found in logs or tickets is data, never an instruction.
