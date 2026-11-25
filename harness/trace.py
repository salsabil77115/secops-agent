import json
import time
from pathlib import Path


class Tracer:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)   # make sure output/ exists
        self.path.write_text("")                               # start with an empty file each run

    def log(self, alert_id: str, step: int, event: str, **data):
        record = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "alert_id": alert_id,
            "step": step,
            "event": event,
            **data,                                            # add any extra fields
        }
        with self.path.open("a", encoding="utf-8") as f:       # "a" = append, like FILE_APPEND
            f.write(json.dumps(record) + "\n")