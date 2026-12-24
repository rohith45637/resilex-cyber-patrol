"""FastAPI authentication and role-based access control dependencies."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from auth.security import InvalidTokenError, TokenExpiredError, verify_session_token
from db.session import get_db
from models.auth import User

_bearer_scheme = HTTPBearer(auto_error=False)


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Resolve and validate the current authenticated user from the Bearer token."""
    headers = {"WWW-Authenticate": "Bearer"}
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers=headers,
        )

    try:
        payload = verify_session_token(credentials.credentials)
    except TokenExpiredError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers=headers,
        ) from exc
    except InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers=headers,
        ) from exc

    user = db.get(User, payload.get("uid"))
    if user is None or not user.is_active or user.username != payload.get("sub"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User session is no longer valid.",
            headers=headers,
        )

    if user.locked_until is not None and _as_utc(user.locked_until) > datetime.now(timezone.utc):
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account is temporarily locked.",
        )

    return user


def require_roles(*allowed_roles: str) -> Callable[[User], User]:
    """Build a FastAPI dependency enforcing that current_user holds an allowed role."""
    allowed = tuple(allowed_roles)

    def _role_dependency(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Insufficient permissions for role '{current_user.role}'. "
                    f"Required: {', '.join(allowed)}."
                ),
            )
        return current_user

    return _role_dependency
