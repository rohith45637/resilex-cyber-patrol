"""Pydantic schemas for Phase 8 Section 79(3)(b) notices and consolidated exports."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class NoticeGenerateResponse(BaseModel):
    """Metadata returned when generating or listing a draft Section 79(3)(b) notice."""

    id: int
    review_id: int
    scan_id: int
    domain: str
    final_category: str
    template: str
    draft_banner: str
    docx_filename: str
    pdf_filename: str
    confirmed_flags_count: int = 0
    rendered_preview: str = ""
    tamil_font_supported: bool = True
    font_warning: str | None = None
    created_at: datetime


class NoticeListResponse(BaseModel):
    total: int
    items: list[NoticeGenerateResponse] = Field(default_factory=list)
