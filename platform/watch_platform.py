"""Runs the detector on a clock and hands each signal over.

It prints the signal and writes it to /signals as a small JSON file. That file is
the whole interface to the investigating half: see docs/contracts.md.
"""
import json, os, pathlib, time
from detector import Detector
from reader import Reader

EVERY = int(os.environ.get("CHECK_SECONDS", "10"))
OUT = pathlib.Path(os.environ.get("SIGNAL_DIR", "/signals"))

reader, detector = Reader(), Detector()
OUT.mkdir(parents=True, exist_ok=True)
print(f"detector started: checking every {EVERY} seconds, writing signals to {OUT}", flush=True)

# One check per interval. A file is written only when a new incident is confirmed.
while True:
    signal = detector.step(reader)
    if signal:
        path = OUT / f"{signal['incident_id']}.json"
        path.write_text(json.dumps(signal, indent=2))
        print(f"\nSIGNAL {signal['incident_id']}  since {signal['since']}", flush=True)
        for fact in signal["facts"]:
            print(f"  - {fact}", flush=True)
        print(f"  tables: {', '.join(signal['tables'])}\n  written to {path}", flush=True)
    time.sleep(EVERY)
