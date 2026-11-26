"""Pydantic models shared by the whole harness."""
from typing import Literal
from pydantic import BaseModel


class NormalizedAlert(BaseModel):
    """One alert in a single, source-independent shape. Built by intake.py."""
    alert_id: str
    source: Literal["idp", "edr", "email_gateway", "dlp", "siem", "firewall", "core_banking", "other"]
    type: str
    received_at: str
    severity: Literal["high", "medium", "critical", "low", "info"] | None = None
    correlation_key: str | None = None
    # The entities the agent investigates; None when the source doesn't provide them.
    user: str | None = None
    host: str | None = None
    ip: str | None = None
    raw: dict | str               # the original payload, kept for the agent

class Verdict(BaseModel):
    """The agent's final answer. The LLM's last message must parse into this model."""
    alert_id: str
    verdict: Literal["malicious", "suspicious", "benign"]
    confidence: Literal["low", "medium", "high"]
    summary: str
    evidence: list[str]
    recommended_actions: list[str] = []
