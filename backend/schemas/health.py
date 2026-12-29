"""Schemas for the basic liveness /health and detailed /api/health/details endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """Health status payload returned by GET /health."""

    status: str
    service: str
    database: str
    config_loaded: bool
    demo_mode: bool


class HealthCheckItem(BaseModel):
    """Single subsystem health report with plain-language message."""

    id: str
    name: str
    status: Literal["ok", "warning", "unavailable", "error"]
    message: str
    detail: str | None = None


class DetailedHealthResponse(BaseModel):
    """Phase 10 detailed local subsystem readiness payload."""

    overall_status: Literal["ok", "degraded", "error"]
    checked_at: datetime
    demo_mode: bool
    checks: list[HealthCheckItem] = Field(default_factory=list)
