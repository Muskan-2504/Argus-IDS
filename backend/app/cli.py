"""Command-line admin utilities.

Bootstraps the first administrator, since self-registration only ever creates
``viewer`` accounts. Run after the database is migrated::

    python -m app.cli create-admin --username admin --email admin@argus.local --password '...'
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from sqlalchemy.orm import Session

from app.crud import user as user_crud
from app.db.session import SessionLocal
from app.detection.sync import sync_rules
from app.models.enums import Role, SourceType
from app.models.user import User


def create_admin_user(db: Session, *, username: str, email: str, password: str) -> User:
    """Create an admin account. Raises ``ValueError`` if the name is taken."""
    if user_crud.get_user_by_username(db, username):
        raise ValueError(f"User '{username}' already exists.")
    return user_crud.create_user(
        db, username=username, email=email, password=password, role=Role.admin
    )


def ensure_admin_user(
    db: Session, *, username: str | None, email: str | None, password: str | None
) -> tuple[str, User | None]:
    """Idempotently create the bootstrap admin from configuration.

    Returns ``(outcome, user)`` where outcome is ``"skipped"`` (not configured),
    ``"exists"`` (username already present — left untouched, password included)
    or ``"created"``. Raises ``ValueError`` on partial config or an email clash.
    """
    provided = [v for v in (username, email, password) if v]
    if not provided:
        return "skipped", None
    if len(provided) != 3 or username is None or email is None or password is None:
        raise ValueError(
            "Set all of CREATE_ADMIN_USERNAME, CREATE_ADMIN_EMAIL and CREATE_ADMIN_PASSWORD."
        )
    existing = user_crud.get_user_by_username(db, username)
    if existing is not None:
        return "exists", existing
    if user_crud.get_user_by_email(db, email):
        raise ValueError(f"Email '{email}' already belongs to another user.")
    return "created", create_admin_user(db, username=username, email=email, password=password)


def _cmd_ensure_admin(_args: argparse.Namespace) -> int:
    from app.core.config import settings

    db = SessionLocal()
    try:
        outcome, user = ensure_admin_user(
            db,
            username=settings.create_admin_username,
            email=settings.create_admin_email,
            password=settings.create_admin_password,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()
    if outcome == "skipped":
        print("No CREATE_ADMIN_* settings; skipping admin bootstrap.")
    elif user is not None:
        print(f"Admin '{user.username}' {outcome} (id={user.id}).")
    return 0


def _cmd_create_admin(args: argparse.Namespace) -> int:
    db = SessionLocal()
    try:
        user = create_admin_user(
            db, username=args.username, email=args.email, password=args.password
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()
    print(f"Created admin '{user.username}' (id={user.id}).")
    return 0


def _cmd_sync_rules(_args: argparse.Namespace) -> int:
    db = SessionLocal()
    try:
        created, updated = sync_rules(db)
    finally:
        db.close()
    print(f"Synced detection rules: {created} created, {updated} updated.")
    return 0


def _cmd_simulate(args: argparse.Namespace) -> int:
    """Replay synthetic attack traffic through the real detection pipeline."""
    import random
    from datetime import UTC, datetime

    from app.simulator.runner import build_scenarios, run_simulation

    db = SessionLocal()
    try:
        scenarios = build_scenarios(base=datetime.now(UTC), rng=random.Random())
        if args.replay:
            print(f"Replaying {len(scenarios)} scenarios at {args.speed}x…")
        result = run_simulation(db, scenarios, replay=args.replay, speed=args.speed)
    finally:
        db.close()

    print("\nArgus attack simulation")
    print(f"{'scenario':<14}{'events':>8}{'alerts':>8}{'extended':>10}   status")
    for r in result.scenarios:
        print(f"{r.name:<14}{r.events:>8}{r.alerts:>8}{r.extended:>10}   {r.status}")
    print(
        f"\ntotal: {result.total_events} events, {result.total_alerts} alerts raised, "
        f"{result.total_extended} open alerts extended"
    )
    if result.total_extended:
        print("extended = detected, but an open alert for the same rule + IP absorbed it")
    return 0 if result.all_ok else 1


def _cmd_create_ingest_key(args: argparse.Namespace) -> int:
    """Issue an agent key for a log source, creating the source if needed."""
    from app.crud import ingest_key as key_crud
    from app.crud import log_source as source_crud

    db = SessionLocal()
    try:
        source = source_crud.get_or_create(db, args.source, SourceType(args.type))
        key, plaintext = key_crud.create_key(db, source)
    finally:
        db.close()
    # The key goes to stdout alone so it can be captured: KEY=$(argus create-ingest-key ...)
    print(
        f"Issued key {key.prefix} for source '{args.source}'. It won't be shown again.",
        file=sys.stderr,
    )
    print(plaintext)
    return 0


def _cmd_init_db(_args: argparse.Namespace) -> int:
    """Create all tables directly (for SQLite / zero-setup local dev).

    Production uses ``alembic upgrade head`` instead — that path also creates
    the native PostgreSQL enum types this shortcut skips.
    """
    import app.models  # noqa: F401  -- register every table on the metadata
    from app.db.base import Base
    from app.db.session import engine

    Base.metadata.create_all(engine)
    print("Initialized database schema.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="argus", description="Argus admin utilities.")
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create-admin", help="Create the bootstrap admin user.")
    create.add_argument("--username", required=True)
    create.add_argument("--email", required=True)
    create.add_argument("--password", required=True)
    create.set_defaults(func=_cmd_create_admin)

    ensure = sub.add_parser(
        "ensure-admin", help="Create the admin from CREATE_ADMIN_* settings if missing."
    )
    ensure.set_defaults(func=_cmd_ensure_admin)

    sync = sub.add_parser("sync-rules", help="Load YAML detection rules into the database.")
    sync.set_defaults(func=_cmd_sync_rules)

    sim = sub.add_parser("simulate", help="Replay synthetic attack traffic through detection.")
    sim.add_argument("--replay", action="store_true", help="Pause between scenarios (live demo).")
    sim.add_argument("--speed", type=float, default=1.0, help="Replay speed multiplier.")
    sim.set_defaults(func=_cmd_simulate)

    key = sub.add_parser(
        "create-ingest-key", help="Issue an ingest-agent API key for a log source."
    )
    key.add_argument("--source", required=True, help="Log source name (created if missing).")
    key.add_argument(
        "--type",
        default="custom",
        choices=[t.value for t in SourceType],
        help="Type for a new source (ignored if it exists).",
    )
    key.set_defaults(func=_cmd_create_ingest_key)

    init = sub.add_parser("init-db", help="Create tables directly (SQLite/dev; prod uses alembic).")
    init.set_defaults(func=_cmd_init_db)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
