"""JSONL tracing: one JSON line per agent event (LLM reply, tool call, denial, verdict, error).

This is the audit trail: it shows why the agent decided something and proves that
no destructive tool ran without approval. No secrets are logged, because the tools
and the LLM endpoint don't use any credentials.
"""
import json
import time
from pathlib import Path


class Tracer:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)   # make sure output/ exists
        self.path.write_text("")                               # start with an empty file each run

    def log(self, alert_id: str, step: int, event: str, **data):
        """Append one event. Extra keyword arguments become extra fields in the JSON line."""
        record = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "alert_id": alert_id,
            "step": step,
            "event": event,
            **data,
        }
        with self.path.open("a", encoding="utf-8") as f:       # append mode
            f.write(json.dumps(record) + "\n")
