"""Argon2 password hashing and expiring signed session token utilities."""

from __future__ import annotations

from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.config import settings

_PASSWORD_HASHER = PasswordHasher()
_TOKEN_SALT = "resilex-session-v1"


class TokenExpiredError(Exception):
    """Raised when a signed session token has exceeded its configured lifetime."""


class InvalidTokenError(Exception):
    """Raised when a session token is malformed or fails signature verification."""


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    if not plain_password:
        raise ValueError("Password must not be empty.")
    return _PASSWORD_HASHER.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2 hash."""
    if not plain_password or not password_hash:
        return False
    try:
        return _PASSWORD_HASHER.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """Return True if the stored Argon2 hash parameters should be upgraded."""
    try:
        return _PASSWORD_HASHER.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def _get_serializer(secret_key: str | None = None) -> URLSafeTimedSerializer:
    key = secret_key or settings.SECRET_KEY
    return URLSafeTimedSerializer(secret_key=key, salt=_TOKEN_SALT)


def create_session_token(
    *,
    user_id: int,
    username: str,
    role: str,
    secret_key: str | None = None,
) -> str:
    """Issue a signed, timestamped session token for an authenticated user."""
    serializer = _get_serializer(secret_key=secret_key)
    payload = {
        "uid": user_id,
        "sub": username,
        "role": role,
    }
    return serializer.dumps(payload)


def verify_session_token(
    token: str,
    *,
    max_age_minutes: int | None = None,
    max_age_seconds: int | None = None,
    secret_key: str | None = None,
) -> dict[str, Any]:
    """Validate signature and expiry of a session token, returning its payload."""
    if not token:
        raise InvalidTokenError("Empty authentication token.")

    ttl_seconds = (
        max_age_seconds
        if max_age_seconds is not None
        else (max_age_minutes if max_age_minutes is not None else settings.SESSION_TIMEOUT_MINUTES)
        * 60
    )
    if ttl_seconds < 0:
        raise TokenExpiredError("Session expired. Please sign in again.")

    serializer = _get_serializer(secret_key=secret_key)
    try:
        payload = serializer.loads(token, max_age=ttl_seconds)
    except SignatureExpired as exc:
        raise TokenExpiredError("Session expired. Please sign in again.") from exc
    except BadSignature as exc:
        raise InvalidTokenError("Invalid authentication token.") from exc

    if not isinstance(payload, dict) or "uid" not in payload or "sub" not in payload:
        raise InvalidTokenError("Malformed session token payload.")
    return payload
