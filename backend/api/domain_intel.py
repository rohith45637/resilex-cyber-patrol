"""Phase 5 Domain Intelligence & Blacklist API endpoints."""

from __future__ import annotations

from datetime import timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from agents.blacklist import check_domain_blacklist
from agents.correlation import normalize_domain
from agents.domain_intel import lookup_domain_intelligence
from auth.dependencies import require_roles
from db.session import get_db
from models.auth import User
from models.inspection import DomainInfo
from models.intake import Domain
from schemas.domain_intel import (
    BlacklistCheckRequest,
    BlacklistResultResponse,
    DomainBundleResponse,
    DomainInfoSnapshotResponse,
    DomainLookupRequest,
)
from services.audit import ACTION_BLACKLIST_CHECK, ACTION_DOMAIN_LOOKUP, record_audit

router = APIRouter(tags=["domain-intel"])


def _as_utc(dt):
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _to_snapshot_response(row: DomainInfo, fallback_domain: str) -> DomainInfoSnapshotResponse:
    return DomainInfoSnapshotResponse(
        id=row.id,
        domain_id=row.domain_id,
        domain_name=row.domain_name or fallback_domain,
        scan_id=row.scan_id,
        registrar=row.registrar,
        registration_details=dict(row.registration_details or {}),
        created=_as_utc(row.created),
        expires=_as_utc(row.expires),
        domain_age_days=row.domain_age_days,
        domain_status=row.domain_status,
        abuse_email=row.abuse_email,
        legal_email=row.legal_email,
        dns_records=dict(row.dns_records or {}),
        nameservers=list(row.nameservers or []),
        mx=list(row.mx or []),
        ip=row.ip,
        asn=row.asn,
        hosting_org=row.hosting_org,
        cdn_proxy=row.cdn_proxy,
        ssl_issuer=row.ssl_issuer,
        ssl_valid_from=_as_utc(row.ssl_valid_from),
        ssl_valid_to=_as_utc(row.ssl_valid_to),
        ssl_valid_now=row.ssl_valid_now,
        is_demo_data=bool(row.is_demo_data),
        lookup_status=row.lookup_status or "ok",
        lookup_error=row.lookup_error,
        checked_at=_as_utc(row.checked_at),
    )


def _get_domain_history(db: Session, norm_domain: str) -> list[DomainInfo]:
    dom_row = db.execute(select(Domain).where(Domain.domain == norm_domain)).scalar_one_or_none()
    if dom_row is not None:
        stmt = (
            select(DomainInfo)
            .where(or_(DomainInfo.domain_id == dom_row.id, DomainInfo.domain_name == norm_domain))
            .order_by(DomainInfo.checked_at.desc(), DomainInfo.id.desc())
        )
    else:
        stmt = (
            select(DomainInfo)
            .where(DomainInfo.domain_name == norm_domain)
            .order_by(DomainInfo.checked_at.desc(), DomainInfo.id.desc())
        )
    return db.execute(stmt).scalars().all()


@router.post("/api/domain-intel/lookup", response_model=DomainBundleResponse)
def run_domain_lookup(
    payload: DomainLookupRequest,
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> DomainBundleResponse:
    """Run a Domain Intelligence snapshot and Blacklist check for a domain (admin & officer only)."""
    norm = normalize_domain(payload.domain)
    if not norm or "." not in norm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please provide a valid domain name or URL.",
        )

    snapshot = lookup_domain_intelligence(db, norm, scan_id=payload.scan_id)
    blacklist = check_domain_blacklist(db, norm, current_complaint_id=payload.complaint_id)
    history = _get_domain_history(db, norm)

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_DOMAIN_LOOKUP,
        obj=f"domain:{norm}",
        details={
            "lookup_status": snapshot.lookup_status,
            "is_demo_data": bool(snapshot.is_demo_data),
            "blacklist_status": blacklist["status"],
        },
    )

    return DomainBundleResponse(
        domain=norm,
        latest_snapshot=_to_snapshot_response(snapshot, norm),
        history=[_to_snapshot_response(row, norm) for row in history],
        blacklist=BlacklistResultResponse(**blacklist),
    )


@router.get("/api/domain-intel/{domain:path}", response_model=DomainBundleResponse)
def get_domain_intelligence(
    domain: str,
    complaint_id: int | None = Query(default=None),
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> DomainBundleResponse:
    """Return stored Domain Intelligence snapshot history and current Blacklist evaluation."""
    norm = normalize_domain(domain)
    if not norm or "." not in norm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please provide a valid domain name.",
        )

    history = _get_domain_history(db, norm)
    blacklist = check_domain_blacklist(db, norm, current_complaint_id=complaint_id)
    latest = _to_snapshot_response(history[0], norm) if history else None

    return DomainBundleResponse(
        domain=norm,
        latest_snapshot=latest,
        history=[_to_snapshot_response(row, norm) for row in history],
        blacklist=BlacklistResultResponse(**blacklist),
    )


@router.post("/api/blacklist/check", response_model=BlacklistResultResponse)
def run_blacklist_check(
    payload: BlacklistCheckRequest,
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> BlacklistResultResponse:
    """Evaluate a domain against config/sources.yaml and local intelligence."""
    norm = normalize_domain(payload.domain)
    result = check_domain_blacklist(db, payload.domain, current_complaint_id=payload.complaint_id)
    record_audit(
        db,
        user=current_user.username,
        action=ACTION_BLACKLIST_CHECK,
        obj=f"domain:{norm or payload.domain[:120]}",
        details={"status": result["status"], "source": result["source"]},
    )
    return BlacklistResultResponse(**result)
