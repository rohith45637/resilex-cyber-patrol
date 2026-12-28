"""Pydantic schemas for Phase 5 Domain Intelligence snapshots and Blacklist checks."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class DomainLookupRequest(BaseModel):
    """Request body for POST /api/domain-intel/lookup."""

    domain: str = Field(min_length=1, max_length=2048)
    scan_id: int | None = None
    complaint_id: int | None = None


class BlacklistCheckRequest(BaseModel):
    """Request body for POST /api/blacklist/check."""

    domain: str = Field(min_length=1, max_length=2048)
    complaint_id: int | None = None


class DomainInfoSnapshotResponse(BaseModel):
    """Serialized DomainInfo snapshot row."""

    id: int
    domain_id: int | None = None
    domain_name: str
    scan_id: int | None = None
    registrar: str | None = None
    registration_details: dict[str, Any] = Field(default_factory=dict)
    created: datetime | None = None
    expires: datetime | None = None
    domain_age_days: int | None = None
    domain_status: str | None = None
    abuse_email: str | None = None
    legal_email: str | None = None
    dns_records: dict[str, list[str]] = Field(default_factory=dict)
    nameservers: list[str] = Field(default_factory=list)
    mx: list[str] = Field(default_factory=list)
    ip: str | None = None
    asn: str | None = None
    hosting_org: str | None = None
    cdn_proxy: str | None = None
    ssl_issuer: str | None = None
    ssl_valid_from: datetime | None = None
    ssl_valid_to: datetime | None = None
    ssl_valid_now: bool | None = None
    is_demo_data: bool = False
    lookup_status: str = "ok"
    lookup_error: str | None = None
    checked_at: datetime


class BlacklistSourceCheck(BaseModel):
    """Individual blacklist feed evaluation status from config/sources.yaml."""

    id: str
    name: str
    type: str
    enabled: bool
    status: str
    detail: str


class BlacklistResultResponse(BaseModel):
    """Structured blacklist check output with mandatory non-proof disclaimer."""

    domain: str
    status: str
    source: str
    checked_at: datetime
    entry_date: str | None = None
    reason: str | None = None
    source_reliability: str | None = None
    previous_internal_complaints: int = 0
    later_internal_complaints: int = 0
    previous_action: str | None = None
    related_blacklisted_domains: list[str] = Field(default_factory=list)
    sources_checked: list[BlacklistSourceCheck] = Field(default_factory=list)
    indicator_disclaimer: str


class DomainBundleResponse(BaseModel):
    """Combined latest domain intelligence snapshot, snapshot history, and blacklist evaluation."""

    domain: str
    latest_snapshot: DomainInfoSnapshotResponse | None = None
    history: list[DomainInfoSnapshotResponse] = Field(default_factory=list)
    blacklist: BlacklistResultResponse
