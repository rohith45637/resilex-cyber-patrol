"""Pydantic schemas for audit log listing and hash-chain verification."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel


class AuditEntryResponse(BaseModel):
    """Single hash-chained audit trail record."""

    id: int
    time: datetime
    user: str
    action: str
    object: str
    details: str | None = None
    previous_hash: str
    entry_hash: str


class AuditListResponse(BaseModel):
    """Paginated audit log listing."""

    total: int
    items: list[AuditEntryResponse]


class AuditVerifyResponse(BaseModel):
    """Result of verifying the full audit_log hash chain."""

    valid: bool
    total_entries: int
    checked_entries: int
    broken_at_id: int | None = None
    reason: str | None = None
    latest_hash: str | None = None
