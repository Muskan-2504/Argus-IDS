"""Schemas for reading and triaging alerts."""

from datetime import datetime
from typing import Self

from pydantic import BaseModel, ConfigDict, model_validator

from app.detection.mitre import lookup as lookup_technique
from app.models.enums import AlertStatus, Severity


class EnrichmentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    country: str | None = None
    city: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    abuse_score: int | None = None
    is_tor: bool | None = None  # None = unknown


class AlertRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_id: int | None
    rule_id: int | None
    source_ip: str | None
    title: str
    description: str | None
    severity: Severity
    mitre_technique: str | None
    technique_name: str | None = None  # resolved from the MITRE catalog
    tactic: str | None = None
    score: float
    status: AlertStatus
    created_at: datetime
    updated_at: datetime
    enrichment: EnrichmentRead | None = None

    @model_validator(mode="after")
    def _resolve_mitre(self) -> Self:
        info = lookup_technique(self.mitre_technique)
        if info is not None:
            self.technique_name = info.name
            self.tactic = info.tactic
        return self


class AlertStatusUpdate(BaseModel):
    """Triage action: move an alert through its lifecycle."""

    status: AlertStatus
