"""WebSocket endpoint streaming live alerts to authenticated dashboards.

Browsers cannot set an ``Authorization`` header on a WebSocket, so the JWT is
passed as a ``token`` query parameter and validated on connect, with the same
check as the REST API: the user must still exist and be active. The wire
protocol is a small envelope: a ``{"type": "ready"}`` frame once subscribed,
then ``{"type": "alert", "data": {...}}`` for each new alert.
"""

from __future__ import annotations

import asyncio
from typing import Annotated

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect, status
from sqlalchemy.orm import Session

from app.api.deps import user_from_token
from app.db.session import get_db
from app.realtime.broadcaster import broadcaster

router = APIRouter()


@router.websocket("/ws/alerts")
async def ws_alerts(
    websocket: WebSocket, db: Annotated[Session, Depends(get_db)], token: str = ""
) -> None:
    user = user_from_token(db, token)
    # Release the DB connection now: the socket may stay open for hours and
    # must not pin a pooled connection for its whole lifetime.
    db.close()
    if user is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await websocket.accept()
    queue = await broadcaster.subscribe()

    async def forward() -> None:
        try:
            while True:
                await websocket.send_json(await queue.get())
        except (WebSocketDisconnect, RuntimeError):
            pass  # client went away mid-send

    await websocket.send_json({"type": "ready"})
    forward_task = asyncio.create_task(forward())
    try:
        # We don't expect inbound frames; this loop just detects disconnect.
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        forward_task.cancel()
        broadcaster.unsubscribe(queue)
