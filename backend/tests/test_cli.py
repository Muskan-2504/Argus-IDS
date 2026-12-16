"""Tests for the admin-bootstrap CLI helper."""

import pytest
from sqlalchemy.orm import Session

from app.cli import create_admin_user, ensure_admin_user
from app.models.enums import Role


def test_create_admin_user(db_session: Session) -> None:
    user = create_admin_user(
        db_session, username="root", email="root@argus.local", password="password123"
    )
    assert user.role is Role.admin
    assert user.hashed_password != "password123"  # stored as a hash


def test_create_admin_user_rejects_duplicate(db_session: Session) -> None:
    create_admin_user(db_session, username="root", email="a@b.c", password="password123")
    with pytest.raises(ValueError, match="already exists"):
        create_admin_user(db_session, username="root", email="x@y.z", password="password123")


def test_ensure_admin_skips_when_unconfigured(db_session: Session) -> None:
    assert ensure_admin_user(db_session, username=None, email=None, password=None) == (
        "skipped",
        None,
    )


def test_ensure_admin_creates_then_is_idempotent(db_session: Session) -> None:
    creds = {"username": "boss", "email": "boss@argus.local", "password": "password123"}
    outcome, user = ensure_admin_user(db_session, **creds)
    assert outcome == "created"
    assert user is not None and user.role is Role.admin

    # A second boot with a different password must not touch the account.
    outcome, again = ensure_admin_user(db_session, **{**creds, "password": "different-pass"})
    assert outcome == "exists"
    assert again is not None and again.id == user.id
    assert again.hashed_password == user.hashed_password


def test_ensure_admin_rejects_partial_config(db_session: Session) -> None:
    with pytest.raises(ValueError, match="Set all of"):
        ensure_admin_user(db_session, username="boss", email=None, password=None)


def test_ensure_admin_rejects_email_clash(db_session: Session) -> None:
    create_admin_user(db_session, username="root", email="a@b.c", password="password123")
    with pytest.raises(ValueError, match="already belongs"):
        ensure_admin_user(db_session, username="boss", email="a@b.c", password="password123")
