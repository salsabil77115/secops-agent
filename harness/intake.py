from jsonschema import Draft202012Validator
import json
from pathlib import Path
from typing import Literal                   # for source/severity fields, as in Lesson 3
from jsonschema import Draft202012Validator  # the schema check
from pydantic import BaseModel, ValidationError
from harness.models import NormalizedAlert
import re 

ROOT = Path(__file__).parent.parent
ALERTS_FILE = ROOT / "intake" / "alerts.json"
SCHEMA_FILE = ROOT / "intake" / "alert.schema.json"

# built ONCE, when the file loads
schema = json.loads(SCHEMA_FILE.read_text())
item_schema = schema["properties"]["alerts"]["items"]
validator = Draft202012Validator(item_schema)


def load_batch(path: Path) -> list[dict]:
    data = json.loads(path.read_text())
    return data['alerts']                     # blank 2: the key that holds the list


def validate_alert(alert: dict) -> list[str]:
    return [e.message for e in validator.iter_errors(alert)]


def extract_entities(alert: dict) -> dict:
    raw = alert["raw"]
    source = alert["source"]
    result = {"user": None, "host": None, "ip": None}   # default: unknown

    if isinstance(raw, str):                          # ← replaces the old "return result" check
        if source == "core_banking":
            fields = parse_pipe(raw)                  # ← Part 1 used here
            result["user"] = fields.get("user")
            result["host"] = fields.get("terminal")
        elif source == "email_gateway":
            match = re.search(r"suser=(\S+)", raw)
            if match:
                result["user"] = match.group(1)# CEF / pipe strings: handle later

    elif source == "siem":
        result["user"] = raw.get("user")
        result["host"] = raw.get("dest")                  # blank 1
        result["ip"] = raw.get("src_ip")                    # blank 2
    elif source == "idp":
        result["user"] = raw.get("userPrincipalName")                  # blank 3
        result["ip"] = raw.get("ipAddress")                   # blank 4
    elif source == "edr":
        device = raw.get("device", {})
        result["user"] = device.get("logged_on_user")            # blank 5
        result["host"] = device.get("hostname")            # blank 6
    elif source == "dlp":
        result["host"] = raw.get("src_host")                  # blank 7
        result["ip"] = raw.get("src_ip")                    # blank 8
    elif source == "firewall":
        result["ip"] = raw.get("dst_ip")
        # blank 9
    if result["user"]:                                # ← Part 3, just before return
        result["user"] = result["user"].split("@")[0]

    return result    

def parse_pipe(text: str) -> dict:
    fields = {}
    for part in text.split("|"):              # blank 1: the separator
        if "=" in part:                         # skip "AUDIT", "CBS-PROD", the date
            key, value = part.split("=", 1)     # 1 = split only at the FIRST "="
            fields[key] = value
    return fields

def normalize_alert(alert: dict) -> NormalizedAlert:
    entities = extract_entities(alert)
    return NormalizedAlert(
        alert_id=alert.get("alert_id"),
        source=alert.get("source"),
        type=alert.get("type"),
        received_at=alert.get("received_at"),
        severity=alert.get("severity"),           # blank 1: old name → new name, like priority_hint
        correlation_key=alert.get("correlation_key"),
        user=entities["user"],                # blanks 2–4
        host=entities["host"],
        ip=entities["ip"],
        raw=alert.get("raw"),
    )
def run_intake(path: Path) -> tuple[list, list, dict]:
    alerts = []      # NormalizedAlert objects, ready for the agent
    errors = []      # {"alert_id": ..., "error": ...}
    seen = {}        # correlation_key -> first alert_id
    duplicates = {}  # duplicate alert_id -> the original alert_id

    for alert in load_batch(path):
        aid = alert.get("alert_id")

        problems = validate_alert(alert)
        if problems:
            errors.append({"alert_id": aid, "error": "; ".join(problems)})
            continue

        try:
            normalized = normalize_alert(alert)                     # blank 5
        except ValidationError as e:
            errors.append({"alert_id": aid, "error": str(e)})
            continue

        key = normalized.correlation_key
        if key and key in seen:
            duplicates[aid] = seen[key]                  # ALR-1008 -> ALR-1001
            continue                                     # don't send it to the agent twice
        if key:
            seen[key] = aid

        alerts.append(normalized)

    return alerts, errors, duplicates
if __name__ == "__main__":
    alerts, errors, duplicates = run_intake(ALERTS_FILE)
    print("ok:", [a.alert_id for a in alerts])
    print("errors:", errors)
    print("duplicates:", duplicates)