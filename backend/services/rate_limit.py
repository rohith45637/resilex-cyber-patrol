"""Thread-safe sliding-window rate limiter for login and heavy endpoints."""

from __future__ import annotations

from collections import defaultdict, deque
import math
import threading
import time

from fastapi import HTTPException, Request, status

from app.config import settings


class SlidingWindowRateLimiter:
    """In-process sliding-window counter keyed by (scope, client_ip)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def check_and_record(
        self,
        *,
        scope: str,
        client_id: str,
        limit: int,
        window_sec: float = 60.0,
    ) -> tuple[bool, int]:
        """Record request if within limit, returning (allowed, retry_after_sec)."""
        if limit <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - window_sec
        key = (scope, client_id)

        with self._lock:
            bucket = self._events[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, math.ceil(window_sec - (now - bucket[0])))
                return False, retry_after
            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all recorded rate-limit timestamps (used in unit tests)."""
        with self._lock:
            self._events.clear()


rate_limiter = SlidingWindowRateLimiter()


def _client_identifier(request: Request) -> str:
    if request.client and request.client.host:
        return str(request.client.host)
    return "unknown"


def rate_limit_login(request: Request) -> None:
    """Enforce per-client login rate limit (returns HTTP 429 on excess)."""
    if not settings.RATE_LIMIT_ENABLED:
        return
    allowed, retry_after = rate_limiter.check_and_record(
        scope="auth_login",
        client_id=_client_identifier(request),
        limit=settings.RATE_LIMIT_LOGIN_PER_MIN,
        window_sec=60.0,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts from this address. Wait before retrying.",
            headers={"Retry-After": str(retry_after)},
        )


def rate_limit_heavy(request: Request) -> None:
    """Enforce per-client rate limit on heavy upload, scan, scoring, notice, and export endpoints."""
    if not settings.RATE_LIMIT_ENABLED:
        return
    allowed, retry_after = rate_limiter.check_and_record(
        scope="heavy_ops",
        client_id=_client_identifier(request),
        limit=settings.RATE_LIMIT_HEAVY_PER_MIN,
        window_sec=60.0,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded for heavy operation. Wait briefly before retrying.",
            headers={"Retry-After": str(retry_after)},
        )
