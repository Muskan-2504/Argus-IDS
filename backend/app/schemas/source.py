"""Schemas for log sources and their ingest-agent keys."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import SourceType

# Agents send batches; cap them so one request can't tie up a worker.
MAX_BATCH_LINES = 5000
MAX_LINE_CHARS = 16_384


class SourceCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_.:/-]+$")
    type: SourceType = SourceType.custom
    description: str | None = Field(default=None, max_length=255)


class IngestKeyRead(BaseModel):
    """Key metadata. The key itself is never returned after creation."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    prefix: str
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None


class SourceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    type: SourceType
    description: str | None
    created_at: datetime
    keys: list[IngestKeyRead] = []


class IssuedKey(BaseModel):
    """Returned once, when a key is created: store ``api_key`` now."""

    source: SourceRead
    key: IngestKeyRead
    api_key: str


class AgentBatch(BaseModel):
    """A batch of raw lines from an ingest agent."""

    lines: list[str] = Field(min_length=1, max_length=MAX_BATCH_LINES)
    # Omit to detect the format line by line (mixed formats are fine).
    source_type: SourceType | None = None

    @field_validator("lines")
    @classmethod
    def _cap_line_length(cls, lines: list[str]) -> list[str]:
        for line in lines:
            if len(line) > MAX_LINE_CHARS:
                raise ValueError(f"line longer than {MAX_LINE_CHARS} characters")
        return lines
