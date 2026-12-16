"""Authentication endpoints: register, login, demo login, and 'who am I'."""

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app.api.deps import CurrentUser
from app.core.config import settings
from app.core.ratelimit import Blocked, get_auth_limiter
from app.core.security import create_access_token
from app.crud import user as user_crud
from app.db.session import get_db
from app.demo import DemoUserError, ensure_demo_user
from app.schemas.auth import Token
from app.schemas.user import UserRead, UserRegister

router = APIRouter(prefix="/auth", tags=["auth"])
logger = logging.getLogger(__name__)

DbSession = Annotated[Session, Depends(get_db)]


def _client_ip(request: Request) -> str:
    # Behind the bundled nginx, uvicorn's --proxy-headers has already replaced
    # this with the real client address from X-Forwarded-For.
    return request.client.host if request.client else "unknown"


def _too_many(blocked: Blocked) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=f"Too many attempts. Try again in {blocked.retry_after} seconds.",
        headers={"Retry-After": str(blocked.retry_after)},
    )


@router.post("/register", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def register(payload: UserRegister, request: Request, db: DbSession) -> UserRead:
    """Self-service registration. New accounts always start as ``viewer``."""
    if blocked := get_auth_limiter().check_attempt("register", _client_ip(request)):
        raise _too_many(blocked)
    if user_crud.get_user_by_username(db, payload.username):
        raise HTTPException(status.HTTP_409_CONFLICT, "Username already taken.")
    if user_crud.get_user_by_email(db, payload.email):
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered.")
    user = user_crud.create_user(
        db,
        username=payload.username,
        email=payload.email,
        password=payload.password,
    )
    return UserRead.model_validate(user)


@router.post("/login", response_model=Token)
def login(
    form: Annotated[OAuth2PasswordRequestForm, Depends()], request: Request, db: DbSession
) -> Token:
    """Exchange username + password for a signed JWT (OAuth2 password flow).

    Rate limited per client IP and per username (see ``app.core.ratelimit``);
    over the limit the answer is 429 with ``Retry-After``, checked *before*
    the password so a locked account can't be used to confirm a guess.
    """
    limiter = get_auth_limiter()
    if blocked := limiter.check_attempt("login", _client_ip(request), form.username):
        raise _too_many(blocked)
    user = user_crud.authenticate(db, form.username, form.password)
    if user is None:
        limiter.record_failure(form.username)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    user_crud.touch_last_login(db, user)
    token = create_access_token(subject=user.username, role=user.role.value)
    return Token(access_token=token, expires_in=settings.access_token_expire_minutes * 60)


@router.post("/demo", response_model=Token)
def demo_login(request: Request, db: DbSession) -> Token:
    """Passwordless sign-in to the read-only demo account (``DEMO_MODE`` only).

    The account is a ``viewer``: it can browse every alert and report but
    cannot ingest, triage or administer anything.
    """
    if not settings.demo_mode:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not Found")
    if blocked := get_auth_limiter().check_attempt("demo", _client_ip(request)):
        raise _too_many(blocked)
    try:
        user = ensure_demo_user(db, settings.demo_username)
    except DemoUserError as exc:
        logger.exception("demo login misconfigured")
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "Demo login is unavailable."
        ) from exc
    if not user.is_active:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Demo login is unavailable.")
    user_crud.touch_last_login(db, user)
    token = create_access_token(subject=user.username, role=user.role.value)
    return Token(access_token=token, expires_in=settings.access_token_expire_minutes * 60)


@router.get("/me", response_model=UserRead)
def me(current_user: CurrentUser) -> UserRead:
    """Return the profile of the currently authenticated user."""
    return UserRead.model_validate(current_user)
