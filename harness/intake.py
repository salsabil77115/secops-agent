"""Intake: load the alert batch, validate each alert, normalize it, and find duplicates.
"""
from jsonschema import Draft202012Validator
import json
from pathlib import Path
from typing import Literal
from jsonschema import Draft202012Validator
from pydantic import BaseModel, ValidationError
from harness.models import NormalizedAlert
import re

ROOT = Path(__file__).parent.parent
ALERTS_FILE = ROOT / "intake" / "alerts.json"
SCHEMA_FILE = ROOT / "intake" / "alert.schema.json"

# Load alert Schema .
# We validate each alert on its own (the "items" part of the schema), so one bad
schema = json.loads(SCHEMA_FILE.read_text())
item_schema = schema["properties"]["alerts"]["items"]
validator = Draft202012Validator(item_schema)


def load_batch(path: Path) -> list[dict]:
    data = json.loads(path.read_text())
    return data['alerts']


def validate_alert(alert: dict) -> list[str]:
    """Check one alert against the JSON schema. Returns all problems ([] = valid)."""
    return [e.message for e in validator.iter_errors(alert)]


def extract_entities(alert: dict) -> dict:
    """Find the user, host and ip in an alert's raw payload."""
    raw = alert["raw"]
    source = alert["source"]
    result = {"user": None, "host": None, "ip": None}

    if isinstance(raw, str):
        if source == "core_banking":
            # "date|AUDIT|CBS-PROD|user=h.nabil|terminal=BR-ALX-07-PC3|..."
            fields = parse_pipe(raw)
            result["user"] = fields.get("user")
            result["host"] = fields.get("terminal")
        elif source == "email_gateway":
            # CEF values can contain spaces, so we only pull out the field we need.
            match = re.search(r"suser=(\S+)", raw)
            if match:
                result["user"] = match.group(1)

    elif source == "siem":
        result["user"] = raw.get("user")
        result["host"] = raw.get("dest")
        result["ip"] = raw.get("src_ip")
    elif source == "idp":
        result["user"] = raw.get("userPrincipalName")
        result["ip"] = raw.get("ipAddress")
    elif source == "edr":
        device = raw.get("device", {})
        result["user"] = device.get("logged_on_user")
        result["host"] = device.get("hostname")
    elif source == "dlp":
        result["host"] = raw.get("src_host")
        result["ip"] = raw.get("src_ip")
    elif source == "firewall":
        result["ip"] = raw.get("dst_ip")

    # One user format everywhere ("m.hassan@demo-bank.example" -> "m.hassan"),
    # matching the keys in mock_data/identities.json.
    if result["user"]:
        result["user"] = result["user"].split("@")[0]

    return result

def parse_pipe(text: str) -> dict:
    """Turn 'a|b|key=value|key2=value2' into {'key': 'value', 'key2': 'value2'}."""
    fields = {}
    for part in text.split("|"):
        if "=" in part:                         # skip parts like "AUDIT" or the timestamp
            key, value = part.split("=", 1)     # split at the first "=" only
            fields[key] = value
    return fields

def normalize_alert(alert: dict) -> NormalizedAlert:
    """Build the NormalizedAlert for one raw alert. Pydantic raises ValidationError if it doesn't fit."""
    entities = extract_entities(alert)
    return NormalizedAlert(
        alert_id=alert.get("alert_id"),
        source=alert.get("source"),
        type=alert.get("type"),
        received_at=alert.get("received_at"),
        severity=alert.get("severity_hint"),
        correlation_key=alert.get("correlation_key"),
        user=entities["user"],
        host=entities["host"],
        ip=entities["ip"],
        raw=alert.get("raw"),               # kept so the agent can read the original details
    )
def run_intake(path: Path) -> tuple[list, list, dict]:
    """Run the whole intake step on one batch file.

    Returns (alerts, errors, duplicates):
      alerts      NormalizedAlert objects, ready for the agent
      errors      [{"alert_id": ..., "error": ...}] for alerts that failed validation
      duplicates  {duplicate alert_id: original alert_id}, matched by correlation_key
    """
    alerts = []
    errors = []
    seen = {}        # correlation_key -> first alert_id that used it
    duplicates = {}

    for alert in load_batch(path):
        aid = alert.get("alert_id")

        problems = validate_alert(alert)
        if problems:
            errors.append({"alert_id": aid, "error": "; ".join(problems)})
            continue                                     # skip this alert, keep the batch going

        try:
            normalized = normalize_alert(alert)
        except ValidationError as e:
            errors.append({"alert_id": aid, "error": str(e)})
            continue

        key = normalized.correlation_key
        if key and key in seen:
            duplicates[aid] = seen[key]                  # e.g. ALR-1008 -> ALR-1001
            continue                                     # investigate each incident only once
        if key:
            seen[key] = aid

        alerts.append(normalized)

    return alerts, errors, duplicates
if __name__ == "__main__":
    alerts, errors, duplicates = run_intake(ALERTS_FILE)
    print("ok:", [a.alert_id for a in alerts])
    print("errors:", errors)
    print("duplicates:", duplicates)