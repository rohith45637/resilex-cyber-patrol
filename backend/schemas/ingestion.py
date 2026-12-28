"""Pydantic schemas for Phase 2 complaint ingestion, background jobs, and complaint views."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class CanonicalFieldInfo(BaseModel):
    """Metadata describing a canonical NCRP field available for column mapping."""

    key: str
    label: str
    required: bool = False


class IngestionPreviewResponse(BaseModel):
    """Response returned by POST /api/ingestion/preview."""

    filename: str
    file_type: Literal["xlsx", "csv"]
    headers: list[str]
    suggested_mapping: dict[str, str | None]
    canonical_fields: list[CanonicalFieldInfo]
    preview_rows: list[dict[str, Any]]
    total_rows: int


class IngestionUploadResponse(BaseModel):
    """Response returned when a background ingestion job is queued."""

    job_id: str
    upload_batch: str
    filename: str
    total_rows: int
    use_llm: Literal["auto", "always", "never"]
    status: str


class IngestionJobStatusResponse(BaseModel):
    """Live progress and summary counters for an ingestion job."""

    job_id: str
    upload_batch: str
    filename: str
    status: Literal["queued", "running", "completed", "failed"]
    stage: Literal[
        "validating",
        "ingesting",
        "regex_extraction",
        "llm_extraction",
        "done",
        "failed",
    ]
    percent: int = Field(ge=0, le=100)
    processed_rows: int = Field(ge=0)
    total_rows: int = Field(ge=0)
    complaints_created: int = Field(ge=0)
    complaints_skipped: int = Field(default=0, ge=0)
    indicators_created: int = Field(ge=0)
    error: str | None = None


class WatchScanFileError(BaseModel):
    """Error detail for a single file that failed during watch-folder scan."""

    filename: str
    error: str


class WatchScanResponse(BaseModel):
    """Summary returned by POST /api/ingestion/watch-scan."""

    watch_folder: str
    scanned_files: int
    processed_files: list[str]
    complaints_created: int
    complaints_skipped: int
    indicators_created: int
    upload_batches: list[str]
    errors: list[WatchScanFileError]


class IndicatorResponse(BaseModel):
    """Single extracted indicator persisted for a complaint."""

    id: int
    type: str
    value: str
    extraction_method: str
    confidence: float
    needs_review: bool = False
    review_reason: str | None = None
    correlation_status: str | None = None
    correlation_rule: str | None = None
    correlation_reason: str | None = None
    similar_domains: list[dict[str, Any]] = Field(default_factory=list)
    seen_in_complaints: int = 1
    earlier_complaints_count: int = 0
    later_complaints_count: int = 0
    repeat_note: str | None = None


class ComplaintListItem(BaseModel):
    """Summary row for GET /api/complaints."""

    id: int
    complaint_id: str
    language: str | None = None
    category: str | None = None
    district: str | None = None
    state: str | None = None
    reported_date: str | None = None
    amount: float | None = None
    upload_batch: str | None = None
    indicator_count: int
    raw_text_preview: str
    created_at: datetime


class ComplaintListResponse(BaseModel):
    """Paginated complaint listing with filter facet values."""

    total: int
    limit: int
    offset: int
    items: list[ComplaintListItem]
    batches: list[str] = Field(default_factory=list)
    languages: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)


class ComplaintDetailResponse(BaseModel):
    """Full complaint detail including suspect fields and extracted indicators."""

    id: int
    complaint_id: str
    raw_text: str
    suspect_fields: dict[str, Any] = Field(default_factory=dict)
    amount: float | None = None
    upload_batch: str | None = None
    created_at: datetime
    indicators: list[IndicatorResponse] = Field(default_factory=list)
    similar_domains: list[dict[str, Any]] = Field(default_factory=list)
