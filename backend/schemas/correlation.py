"""Pydantic schemas for Phase 3 domain correlation, look-alike matches, and batch correlation runs."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class SimilarDomainMatch(BaseModel):
    """Single look-alike, TLD variant, typo variant, or related infrastructure match."""

    domain: str
    match_type: Literal["lookalike", "tld_variant", "typo_variant", "related_infra"]
    target: str
    source: str
    similarity: float
    fuzzer: str | None = None
    reason: str


class DomainCorrelationItem(BaseModel):
    """Tracked domain record enriched with correlation status, rule, reason, and similar domains."""

    id: int
    domain: str
    status_label: str
    rule_fired: str | None = None
    status_reason: str | None = None
    tld: str | None = None
    first_seen: datetime
    last_seen: datetime
    similar_domains: list[SimilarDomainMatch] = Field(default_factory=list)
    complaint_count: int = 0


class DomainCorrelationListResponse(BaseModel):
    """Paginated domain correlation listing with status counts."""

    total: int
    limit: int
    offset: int
    items: list[DomainCorrelationItem] = Field(default_factory=list)
    status_counts: dict[str, int] = Field(default_factory=dict)


class CorrelationRunResponse(BaseModel):
    """Summary returned by POST /api/correlation/run."""

    correlated_domains: int
    status_counts: dict[str, int] = Field(default_factory=dict)
