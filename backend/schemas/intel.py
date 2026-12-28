"""Pydantic schemas for local threat-intelligence CSV import and management."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

IntelListType = Literal["reported", "blacklisted", "whitelisted", "monitored", "actioned"]


class IntelEntryResponse(BaseModel):
    """Serialized IntelEntry row returned by GET /api/intel."""

    id: int
    indicator: str
    indicator_type: str
    list_type: IntelListType
    source: str
    date: datetime | None = None
    reason: str | None = None
    reliability: str | None = None
    previous_action: str | None = None
    related_domains: list[str] = Field(default_factory=list)


class IntelListResponse(BaseModel):
    """Paginated threat-intelligence listing with per-list counts."""

    total: int
    limit: int
    offset: int
    items: list[IntelEntryResponse] = Field(default_factory=list)
    counts: dict[str, int] = Field(default_factory=dict)


class IntelImportError(BaseModel):
    """Row-level error encountered while importing an intelligence CSV."""

    row: int
    error: str


class IntelImportResponse(BaseModel):
    """Summary returned by POST /api/intel/import."""

    filename: str
    total_rows: int
    created: int
    updated: int
    skipped: int
    correlated_domains: int
    errors: list[IntelImportError] = Field(default_factory=list)


class IntelDeleteResponse(BaseModel):
    """Summary returned by DELETE /api/intel/{entry_id}."""

    deleted_id: int
    indicator: str
    list_type: str
    correlated_domains: int
