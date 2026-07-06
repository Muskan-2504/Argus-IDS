"""Schemas for detection-intelligence endpoints."""

from pydantic import BaseModel


class MitreCoverage(BaseModel):
    """How a single MITRE ATT&CK technique is covered by the deployed rules."""

    technique: str
    name: str | None = None
    tactic: str | None = None
    rule_count: int  # enabled rules mapped to this technique
    alert_count: int  # alerts raised for this technique so far


class RuleTuning(BaseModel):
    """False-positive tuning stats for a single detection rule."""

    rule_key: str
    name: str
    alerts: int  # total alerts this rule has raised
    false_positives: int  # of those, marked false_positive by an analyst
    false_positive_rate: float  # false_positives / alerts (0.0 when none)
    suppressed_ips: int  # distinct source IPs now suppressed for this rule
    suggestion: str  # human-readable tuning hint
