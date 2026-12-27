"""Replay synthetic cases in a disposable database. No network access."""

import json
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from time import perf_counter

from app.database import Database
from app.detection import DetectionEngine
from app.models import LogEventCreate

# Labels describe the simulated context, independent of the detector's decision.
CASES = [
    ("Password guessing", True, "login_failed", 6, 15, {}),
    ("Shared workstation after password change", False, "login_failed", 5, 20, {}),
    ("Routine retry", False, "login_failed", 2, 20, {}),
    ("Policy violation below alert threshold", True, "login_failed", 4, 20, {}),
    ("Unscheduled service discovery", True, "network_connection", 12, 4, {}),
    ("Approved asset inventory", False, "network_connection", 10, 4, {}),
    ("Normal application", False, "process_start", 1, 1, {}),
    ("Unapproved script", True, "process_start", 1, 1, {"command_line": "-EncodedCommand"}),
    ("Confirmed web incident", True, "firewall_block", 1, 1, {"waf": "xss"}),
    ("Unclassified firewall event", False, "firewall_block", 1, 1, {}),
]


def replay():
    with tempfile.TemporaryDirectory() as work:
        db = Database(Path(work) / "lab.db")
        db.initialize()
        engine = DetectionEngine(db)
        rows = []
        start = perf_counter()
        for i, (title, label, kind, n, step, meta) in enumerate(CASES, 1):
            events = []
            for j in range(n):
                event = LogEventCreate(
                    timestamp=datetime(2025, 1, 1, 9, i, tzinfo=UTC) + timedelta(seconds=j * step),
                    event_type=kind,
                    source_ip=f"192.0.2.{i}",
                    destination_port=8000 + j if kind == "network_connection" else None,
                    metadata=meta,
                )
                alerts = engine.evaluate(db.insert_event(event))
                events.append(
                    dict(event=event.model_dump(mode="json"), alerts=[a.rule_id for a in alerts])
                )
            hit = any(e["alerts"] for e in events)
            rows.append(
                dict(
                    case=i,
                    title=title,
                    incident=label,
                    events=events,
                    verdict=("T" if hit == label else "F") + ("P" if hit else "N"),
                )
            )
        return rows, perf_counter() - start


if __name__ == "__main__":
    data, seconds = replay()
    print(json.dumps(data, indent=2))
    import sys

    print(f"{sum(len(r['events']) for r in data)} events in {seconds:.4f}s", file=sys.stderr)
