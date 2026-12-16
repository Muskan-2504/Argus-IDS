"""Brute-force protection on the auth endpoints (memory:// store in tests)."""

from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from app.core.ratelimit import get_auth_limiter
from app.models.user import User


def _login(client: TestClient, username: str, password: str) -> int:
    resp = client.post("/api/auth/login", data={"username": username, "password": password})
    return resp.status_code


def test_failed_logins_lock_the_username(
    client: TestClient, make_user: Callable[..., User]
) -> None:
    make_user("alice")
    for _ in range(5):
        assert _login(client, "alice", "wrong-password") == 401

    resp = client.post("/api/auth/login", data={"username": "alice", "password": "password123"})
    # Locked: even the right password is refused, so a guess can't be confirmed.
    assert resp.status_code == 429
    assert int(resp.headers["Retry-After"]) > 0
    assert "Too many attempts" in resp.json()["detail"]


def test_username_lock_is_case_insensitive(
    client: TestClient, make_user: Callable[..., User]
) -> None:
    make_user("alice")
    for name in ("Alice", "ALICE", "alice", " alice", "aLiCe"):
        assert _login(client, name, "wrong-password") == 401
    assert _login(client, "alice", "password123") == 429


def test_successful_logins_do_not_count_against_the_user(
    client: TestClient, make_user: Callable[..., User]
) -> None:
    make_user("alice")
    for _ in range(8):
        assert _login(client, "alice", "password123") == 200


def test_lock_on_one_user_leaves_others_alone(
    client: TestClient, make_user: Callable[..., User]
) -> None:
    make_user("alice")
    make_user("bob")
    for _ in range(5):
        _login(client, "alice", "wrong-password")
    assert _login(client, "alice", "password123") == 429
    assert _login(client, "bob", "password123") == 200


def test_per_ip_limit_caps_attempts_across_usernames(client: TestClient) -> None:
    # 20/minute per IP by default; spraying many usernames still hits the cap.
    codes = [_login(client, f"user{i}", "guess") for i in range(21)]
    assert codes[:20] == [401] * 20
    assert codes[20] == 429


def test_register_has_its_own_ip_budget(client: TestClient) -> None:
    for i in range(20):
        _login(client, f"user{i}", "guess")
    assert _login(client, "another", "guess") == 429  # login budget spent

    resp = client.post(
        "/api/auth/register",
        json={"username": "newbie", "email": "newbie@example.com", "password": "password123"},
    )
    assert resp.status_code == 201


def test_limiter_fails_open_when_the_store_is_down(
    client: TestClient, make_user: Callable[..., User], monkeypatch: pytest.MonkeyPatch
) -> None:
    make_user("alice")
    limiter = get_auth_limiter()

    def boom(*_args: object, **_kwargs: object) -> bool:
        raise ConnectionError("redis is down")

    monkeypatch.setattr(limiter._limiter, "hit", boom)
    monkeypatch.setattr(limiter._limiter, "test", boom)
    assert _login(client, "alice", "wrong-password") == 401
    assert _login(client, "alice", "password123") == 200
