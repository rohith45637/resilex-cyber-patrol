"""Pydantic schemas for Phase 9 Passive Domain Monitoring and Change Alerts."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

MonitorSchedule = Literal["hourly", "daily", "weekly"]


class MonitorCreateRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=255)
    schedule: MonitorSchedule = "daily"
    notes: str | None = Field(default=None, max_length=255)
    run_initial_check: bool = True


class MonitorUpdateRequest(BaseModel):
    is_active: bool | None = None
    schedule: MonitorSchedule | None = None
    notes: str | None = Field(default=None, max_length=255)


class MonitorItemResponse(BaseModel):
    id: int
    domain: str
    schedule: str
    last_snapshot_hash: str | None = None
    last_checked_at: datetime | None = None
    notes: str | None = None
    is_active: bool
    is_demo_data: bool = False
    alerts_count: int = 0
    unacknowledged_alerts_count: int = 0
    created_at: datetime


class MonitorListResponse(BaseModel):
    total: int
    scheduler_enabled: bool
    scheduler_running: bool
    items: list[MonitorItemResponse] = Field(default_factory=list)


class MonitorSnapshotResponse(BaseModel):
    id: int
    monitor_id: int
    domain: str
    snapshot_hash: str
    availability: str
    is_demo_data: bool
    snapshot: dict[str, Any] = Field(default_factory=dict)
    captured_at: datetime


class AlertItemResponse(BaseModel):
    id: int
    monitor_id: int | None = None
    domain: str
    change_type: str
    alert_time: datetime
    details: str | None = None
    acknowledged: bool


class AlertListResponse(BaseModel):
    total: int
    unacknowledged_count: int
    items: list[AlertItemResponse] = Field(default_factory=list)


class MonitorCheckResponse(BaseModel):
    monitor: MonitorItemResponse
    snapshot: MonitorSnapshotResponse
    alerts_raised: list[AlertItemResponse] = Field(default_factory=list)
    changes_detected: int
    message: str
