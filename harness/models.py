from typing import Literal
from pydantic import BaseModel


class NormalizedAlert(BaseModel):
    alert_id: str
    source: Literal["idp", "edr", "email_gateway", "dlp", "siem", "firewall", "core_banking", "other"]         
    type: str
    received_at: str
    severity: Literal["high", "medium", "critical", "low", "info"] | None = None
    correlation_key: str | None = None
    user: str | None = None
    host: str | None = None
    ip: str | None = None
    raw: dict | str               # keep the original for the agent
    
class Verdict(BaseModel):
    alert_id: str
    verdict: Literal["malicious", "suspicious", "benign"]
    confidence: Literal["low", "medium", "high"]
    summary: str
    evidence: list[str]
    recommended_actions: list[str] = []