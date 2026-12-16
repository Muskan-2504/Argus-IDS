"""Admin maintenance operations — reset demo/analyzed data."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import require_min_role
from app.core.config import settings
from app.crud.maintenance import clear_ingested_data
from app.db.session import get_db
from app.models.enums import Role

router = APIRouter(
    prefix="/maintenance",
    tags=["maintenance"],
    dependencies=[Depends(require_min_role(Role.admin))],
)

DbSession = Annotated[Session, Depends(get_db)]


@router.post("/clear")
def clear_data(db: DbSession) -> dict[str, dict[str, int]]:
    """Delete all ingested events, alerts, and enrichment (admin only).

    Leaves user accounts and detection rules intact, so the system is ready to
    analyze fresh logs. Returns the row counts removed per table. Disabled in
    demo mode, where the data is reset on a schedule instead.
    """
    if settings.demo_mode:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Clearing data is disabled in demo mode; it resets nightly."
        )
    return {"deleted": clear_ingested_data(db)}
