"""Per-source ingest keys: admin management, the agent endpoint and the CLI."""

from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import cli
from app.crud import ingest_key as key_crud
from app.crud import log_source as source_crud
from app.detection.sync import sync_rules
from app.models.enums import Role, SourceType
from app.models.event import Event
from app.models.ingest_key import IngestKey
from app.models.user import User
from tests.test_mixed_formats import MIXED

Headers = Callable[..., dict[str, str]]


@pytest.fixture
def admin(make_user: Callable[..., User], auth_headers: Headers) -> dict[str, str]:
    make_user("root", role=Role.admin)
    return auth_headers("root")


def _issue(client: TestClient, admin: dict[str, str], name: str = "web-01") -> dict:
    resp = client.post("/api/sources", json={"name": name, "type": "nginx"}, headers=admin)
    assert resp.status_code == 201, resp.text
    return resp.json()


def _bearer(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


# -- key storage -------------------------------------------------------------


def test_key_is_stored_hashed_and_verifies(db_session: Session) -> None:
    source = source_crud.get_or_create(db_session, "host-a")
    key, plaintext = key_crud.create_key(db_session, source)

    assert plaintext.startswith(f"argus_{key.prefix}_")
    assert plaintext not in key.key_hash
    assert key_crud.verify_key(db_session, plaintext) == key
    assert key_crud.verify_key(db_session, plaintext + "x") is None
    assert key_crud.verify_key(db_session, f"argus_{key.prefix}_wrong") is None
    assert key_crud.verify_key(db_session, "argus_") is None
    assert key_crud.verify_key(db_session, "not-a-key") is None

    key_crud.revoke(db_session, key)
    assert key_crud.verify_key(db_session, plaintext) is None


# -- admin endpoints -----------------------------------------------------------


def test_admin_creates_source_and_key_shown_once(client: TestClient, admin: dict) -> None:
    issued = _issue(client, admin)
    assert issued["api_key"].startswith("argus_")
    assert issued["source"]["name"] == "web-01"
    assert issued["source"]["type"] == "nginx"

    listed = client.get("/api/sources", headers=admin).json()
    assert [s["name"] for s in listed] == ["web-01"]
    assert listed[0]["keys"][0]["prefix"] == issued["key"]["prefix"]
    assert issued["api_key"] not in str(listed)


def test_duplicate_source_name_conflicts(client: TestClient, admin: dict) -> None:
    _issue(client, admin)
    resp = client.post("/api/sources", json={"name": "web-01"}, headers=admin)
    assert resp.status_code == 409


@pytest.mark.parametrize("role", [Role.viewer, Role.analyst])
def test_non_admins_cannot_manage_keys(
    client: TestClient, make_user: Callable[..., User], auth_headers: Headers, role: Role
) -> None:
    make_user("bob", role=role)
    headers = auth_headers("bob")
    assert client.get("/api/sources", headers=headers).status_code == 403
    assert client.post("/api/sources", json={"name": "x"}, headers=headers).status_code == 403


def test_rotate_then_revoke_old_key(client: TestClient, admin: dict) -> None:
    first = _issue(client, admin)
    sid = first["source"]["id"]
    second = client.post(f"/api/sources/{sid}/keys", headers=admin).json()
    assert second["api_key"] != first["api_key"]

    batch = {"lines": ["hello from the agent 192.0.2.1"]}
    for issued in (first, second):
        assert (
            client.post(
                "/api/ingest/agent", json=batch, headers=_bearer(issued["api_key"])
            ).status_code
            == 200
        )

    resp = client.delete(f"/api/sources/{sid}/keys/{first['key']['id']}", headers=admin)
    assert resp.status_code == 200
    assert resp.json()["revoked_at"] is not None

    old = client.post("/api/ingest/agent", json=batch, headers=_bearer(first["api_key"]))
    assert old.status_code == 401
    new = client.post("/api/ingest/agent", json=batch, headers=_bearer(second["api_key"]))
    assert new.status_code == 200


def test_revoke_checks_key_belongs_to_source(client: TestClient, admin: dict) -> None:
    a = _issue(client, admin, "a")
    b = _issue(client, admin, "b")
    resp = client.delete(f"/api/sources/{a['source']['id']}/keys/{b['key']['id']}", headers=admin)
    assert resp.status_code == 404


# -- agent endpoint ------------------------------------------------------------


def test_agent_batch_mixed_formats_past_blank_lines(
    client: TestClient, admin: dict, db_session: Session
) -> None:
    sync_rules(db_session)
    issued = _issue(client, admin)

    resp = client.post(
        "/api/ingest/agent",
        json={"lines": MIXED.split("\n")},
        headers=_bearer(issued["api_key"]),
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["parsed"] == 10 and body["received"] == 10
    assert set(body["formats"]) == {"auth_log", "nginx", "suricata", "custom"}
    assert body["alerts"] >= 2

    # Events are attributed to the key's source; last_used_at is recorded.
    source_ids = set(db_session.scalars(select(Event.source_id)))
    assert source_ids == {issued["source"]["id"]}
    key = db_session.get(IngestKey, issued["key"]["id"])
    assert key is not None and key.last_used_at is not None


def test_agent_forced_source_type(client: TestClient, admin: dict) -> None:
    issued = _issue(client, admin)
    resp = client.post(
        "/api/ingest/agent",
        json={"lines": ["not nginx at all"], "source_type": "nginx"},
        headers=_bearer(issued["api_key"]),
    )
    assert resp.status_code == 200
    assert resp.json()["parsed"] == 0


@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Bearer nope"}, {"Authorization": "Basic argus_x_y"}],
)
def test_agent_rejects_missing_or_bad_keys(client: TestClient, headers: dict) -> None:
    resp = client.post("/api/ingest/agent", json={"lines": ["x"]}, headers=headers)
    assert resp.status_code == 401
    assert resp.headers["WWW-Authenticate"] == "Bearer"


def test_user_jwt_is_not_an_agent_key(client: TestClient, admin: dict) -> None:
    resp = client.post("/api/ingest/agent", json={"lines": ["x"]}, headers=admin)
    assert resp.status_code == 401


def test_bad_keys_are_rate_limited_per_ip(client: TestClient) -> None:
    codes = [
        client.post(
            "/api/ingest/agent", json={"lines": ["x"]}, headers=_bearer("argus_bad_key")
        ).status_code
        for _ in range(25)
    ]
    assert codes[0] == 401
    assert codes[-1] == 429


def test_valid_key_has_its_own_budget(
    client: TestClient, admin: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.config import settings

    monkeypatch.setattr(settings, "agent_rate_limit_per_key", "3/minute")
    issued = _issue(client, admin)
    codes = [
        client.post("/api/ingest/agent", json={"lines": ["x"]}, headers=_bearer(issued["api_key"]))
        for _ in range(4)
    ]
    assert [r.status_code for r in codes] == [200, 200, 200, 429]
    assert int(codes[-1].headers["Retry-After"]) > 0


@pytest.mark.parametrize(
    "batch",
    [
        {"lines": []},
        {"lines": ["x"] * 5001},
        {"lines": ["x" * 16_385]},
        {"lines": ["x"], "source_type": "bogus"},
    ],
)
def test_agent_batch_limits(client: TestClient, admin: dict, batch: dict) -> None:
    issued = _issue(client, admin)
    resp = client.post("/api/ingest/agent", json=batch, headers=_bearer(issued["api_key"]))
    assert resp.status_code == 422


# -- CLI -------------------------------------------------------------------------


def test_cli_create_ingest_key(
    db_session: Session, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "SessionLocal", lambda: db_session)
    monkeypatch.setattr(db_session, "close", lambda: None)

    assert cli.main(["create-ingest-key", "--source", "fw", "--type", "suricata"]) == 0
    out = capsys.readouterr()
    plaintext = out.out.strip()
    assert "won't be shown again" in out.err

    key = key_crud.verify_key(db_session, plaintext)
    assert key is not None
    assert key.source.name == "fw"
    assert key.source.type == SourceType.suricata


# -- the agent script against the real endpoint -----------------------------------


def test_agent_script_end_to_end(
    client: TestClient, admin: dict, db_session: Session, tmp_path, monkeypatch
) -> None:
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "agent"))
    import argus_agent

    sync_rules(db_session)
    issued = _issue(client, admin)
    monkeypatch.setenv("ARGUS_API_KEY", issued["api_key"])

    def transport(url: str, headers: dict, body: bytes) -> tuple[int, dict, bytes]:
        path = url.split("://", 1)[1].split("/", 1)[1]
        resp = client.post(f"/{path}", content=body, headers=headers)
        return resp.status_code, dict(resp.headers), resp.content

    log = tmp_path / "mixed.log"
    log.write_text(MIXED + "\n")
    argv = ["--url", "http://testserver", "--state", str(tmp_path / "s.json"), "--once", str(log)]
    assert argus_agent.main(argv, transport=transport) == 0

    events = db_session.scalars(select(Event)).all()
    assert len(events) == 10
    assert {e.source_id for e in events} == {issued["source"]["id"]}

    # Revoke the key: the agent stops with exit code 2.
    sid, kid = issued["source"]["id"], issued["key"]["id"]
    client.delete(f"/api/sources/{sid}/keys/{kid}", headers=admin)
    with log.open("a") as fh:
        fh.write("one more line 192.0.2.1\n")
    assert argus_agent.main(argv, transport=transport) == argus_agent.EXIT_FATAL
