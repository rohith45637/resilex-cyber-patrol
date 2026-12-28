"""Correlation API endpoints for viewing tracked domains and re-running correlation."""

from __future__ import annotations

from collections import defaultdict
from datetime import timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from agents.correlation import (
    ALLOWED_STATUSES,
    correlate_all_domains,
    normalize_domain,
)
from auth.dependencies import require_roles
from db.session import get_db
from models.auth import User
from models.intake import Domain, Indicator
from schemas.correlation import (
    CorrelationRunResponse,
    DomainCorrelationItem,
    DomainCorrelationListResponse,
    SimilarDomainMatch,
)

router = APIRouter(prefix="/api/correlation", tags=["correlation"])


def _as_utc(dt):
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _domain_complaint_counts(db: Session) -> dict[str, int]:
    rows = db.execute(
        select(Indicator.type, Indicator.value, Indicator.complaint_id).where(
            Indicator.type.in_(["domain", "url"])
        )
    ).all()
    counts: dict[str, set[int]] = defaultdict(set)
    for _itype, val, cid in rows:
        dom = normalize_domain(val)
        if dom:
            counts[dom].add(int(cid))
    return {dom: len(cids) for dom, cids in counts.items()}


@router.get("/domains", response_model=DomainCorrelationListResponse)
def list_correlated_domains(
    status_label: str | None = Query(default=None),
    status: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> DomainCorrelationListResponse:
    """Return tracked domains with correlation status labels, rules, reasons, and similar domains."""
    all_domains = db.execute(select(Domain).order_by(Domain.last_seen.desc(), Domain.id.desc())).scalars().all()
    complaint_counts = _domain_complaint_counts(db)

    status_counts: dict[str, int] = {label: 0 for label in ALLOWED_STATUSES}
    for dom in all_domains:
        status_counts[dom.status_label] = status_counts.get(dom.status_label, 0) + 1

    active_status = (status_label or status or "").strip().lower() or None
    search_term = search.strip().lower() if search and search.strip() else None

    filtered: list[DomainCorrelationItem] = []
    for dom in all_domains:
        if active_status and dom.status_label.lower() != active_status:
            continue
        if search_term:
            haystack = " ".join(
                [
                    dom.domain,
                    dom.status_label,
                    dom.rule_fired or "",
                    dom.status_reason or "",
                ]
            ).lower()
            if search_term not in haystack:
                continue

        sim_items = [
            SimilarDomainMatch(**item)
            for item in (dom.similar_domains or [])
            if isinstance(item, dict)
        ]
        filtered.append(
            DomainCorrelationItem(
                id=dom.id,
                domain=dom.domain,
                status_label=dom.status_label,
                rule_fired=dom.rule_fired,
                status_reason=dom.status_reason,
                tld=dom.tld,
                first_seen=_as_utc(dom.first_seen),
                last_seen=_as_utc(dom.last_seen),
                similar_domains=sim_items,
                complaint_count=complaint_counts.get(normalize_domain(dom.domain), 0),
            )
        )

    return DomainCorrelationListResponse(
        total=len(filtered),
        limit=limit,
        offset=offset,
        items=filtered[offset : offset + limit],
        status_counts=status_counts,
    )


@router.post("/run", response_model=CorrelationRunResponse)
def run_correlation(
    _current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> CorrelationRunResponse:
    """Re-run local intelligence and look-alike correlation across all tracked domains."""
    summary = correlate_all_domains(db, commit=True)
    return CorrelationRunResponse(
        correlated_domains=summary["correlated_domains"],
        status_counts=summary["status_counts"],
    )
