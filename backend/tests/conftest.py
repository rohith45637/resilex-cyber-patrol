"""Shared pytest configuration resetting in-memory rate limits between isolated test cases."""

from __future__ import annotations

import pytest

from services.rate_limit import rate_limiter


@pytest.fixture(autouse=True)
def _reset_rate_limiter_per_test():
    """Keep sliding-window rate-limit state isolated per test case."""
    rate_limiter.reset()
    yield
    rate_limiter.reset()
