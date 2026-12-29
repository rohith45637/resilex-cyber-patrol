"""Pydantic schemas for Phase 4 web inspection scans and evidence verification."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class ScanCreateRequest(BaseModel):
    """Request body for POST /api/scans."""

    url: str = Field(min_length=4, max_length=2048)
    complaint_id: int | None = None


class EvidenceItemResponse(BaseModel):
    """Preserved evidence artifact metadata for a scan."""

    id: int
    type: str
    filename: str
    file_path: str
    sha256: str
    locked: bool
    created_at: datetime


class ScanResponse(BaseModel):
    """Complete passive web-inspection scan record and evidence hashes."""

    id: int
    domain_id: int | None = None
    complaint_id: int | None = None
    url: str
    final_url: str | None = None
    scheme: str | None = None
    http_status: int | None = None
    redirects: list[str] = Field(default_factory=list)
    accessed_at: datetime
    failure_reason: str | None = None
    page_title: str | None = None
    text_path: str | None = None
    visible_text_preview: str | None = None
    page_elements: dict[str, Any] = Field(default_factory=dict)
    is_demo_mock: bool = False
    scanner_error_message: str | None = None
    evidence_items: list[EvidenceItemResponse] = Field(default_factory=list)


class ScanListResponse(BaseModel):
    """List of scans for a complaint, domain, or global Websites view."""

    total: int
    website_failures_count: int = 0
    failure_counts: dict[str, int] = Field(default_factory=dict)
    items: list[ScanResponse]


class DockerPreflightResponse(BaseModel):
    """Pre-check result indicating whether the Docker scanner daemon is ready."""

    ready: bool
    status: str
    server_version: str | None = None
    message: str


class EvidenceFileVerifyStatus(BaseModel):
    """Hash-verification detail for one evidence artifact."""

    evidence_id: int | None = None
    type: str
    filename: str
    file_path: str
    expected_sha256: str
    actual_sha256: str | None = None
    manifest_sha256: str | None = None
    locked: bool
    status: str


class EvidenceVerifyResponse(BaseModel):
    """Result returned by POST /api/scans/{scan_id}/verify."""

    scan_id: int
    valid: bool
    manifest_present: bool
    checked_at: datetime
    files: list[EvidenceFileVerifyStatus] = Field(default_factory=list)
    tampered_files: list[str] = Field(default_factory=list)
    missing_files: list[str] = Field(default_factory=list)
    message: str
