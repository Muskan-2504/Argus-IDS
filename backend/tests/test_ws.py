"""Tests for the alert WebSocket endpoint (auth + streaming)."""

import logging
from collections.abc import Callable

import pytest
from fastapi import WebSocketDisconnect
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.log_redaction import RedactTokensFilter, redact
from app.core.security import create_access_token
from app.models.enums import Role
from app.models.user import User
from app.realtime.broadcaster import broadcaster


def _assert_rejected(client: TestClient, token: str) -> None:
    with pytest.raises(WebSocketDisconnect) as exc:  # noqa: PT012
        with client.websocket_connect(f"/api/ws/alerts?token={token}") as ws:
            ws.receive_text()
    assert exc.value.code == 1008  # policy violation


def test_ws_rejects_invalid_token(client: TestClient) -> None:
    _assert_rejected(client, "not-a-jwt")


def test_ws_rejects_token_for_unknown_user(client: TestClient) -> None:
    # Validly signed, but the account doesn't exist (e.g. it was deleted).
    _assert_rejected(client, create_access_token(subject="ghost", role="admin"))


def test_ws_rejects_deactivated_user(
    client: TestClient, db_session: Session, make_user: Callable[..., User]
) -> None:
    user = make_user("mallory", role=Role.analyst)
    token = create_access_token(subject=user.username, role=user.role.value)
    user.is_active = False
    db_session.commit()
    _assert_rejected(client, token)


def test_ws_streams_published_alert(client: TestClient, make_user: Callable[..., User]) -> None:
    user = make_user("tester", role=Role.analyst)
    token = create_access_token(subject=user.username, role=user.role.value)
    with client.websocket_connect(f"/api/ws/alerts?token={token}") as ws:
        # The ready frame guarantees the client is subscribed before we publish.
        assert ws.receive_json() == {"type": "ready"}

        broadcaster.publish({"type": "alert", "data": {"id": 99, "title": "Test"}})
        message = ws.receive_json()
        assert message["type"] == "alert"
        assert message["data"]["id"] == 99


def test_rest_and_ws_share_the_active_check(
    client: TestClient, db_session: Session, make_user: Callable[..., User]
) -> None:
    user = make_user("bob", role=Role.viewer)
    token = create_access_token(subject=user.username, role=user.role.value)
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/auth/me", headers=headers).status_code == 200

    user.is_active = False
    db_session.commit()
    assert client.get("/api/auth/me", headers=headers).status_code == 401
    _assert_rejected(client, token)


def test_token_is_redacted_from_logs() -> None:
    assert redact("/api/ws/alerts?token=eyJ.abc.def") == "/api/ws/alerts?token=[redacted]"
    assert redact("/x?a=1&token=secret&b=2") == "/x?a=1&token=[redacted]&b=2"

    # Uvicorn's access record: args tuple must keep its shape.
    record = logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        __file__,
        1,
        '%s - "%s %s HTTP/%s" %d',
        ("1.2.3.4:5", "GET", "/api/ws/alerts?token=eyJ.abc.def", "1.1", 101),
        None,
    )
    assert RedactTokensFilter().filter(record)
    assert "eyJ" not in record.getMessage()
    assert record.args is not None and len(record.args) == 5
