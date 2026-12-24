"""Audit log inspection and hash-chain integrity verification endpoints."""

from __future__ import annotations

from datetime import timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from auth.dependencies import require_roles
from db.session import get_db
from models.auth import User
from models.monitoring import AuditLog
from schemas.audit import AuditEntryResponse, AuditListResponse, AuditVerifyResponse
from services.audit import verify_chain

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("", response_model=AuditListResponse)
def list_audit_entries(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    action: str | None = Query(default=None),
    user: str | None = Query(default=None),
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> AuditListResponse:
    """List audit log entries newest first for authorized roles."""
    stmt = select(AuditLog)
    count_stmt = select(func.count(AuditLog.id))

    if action:
        stmt = stmt.where(AuditLog.action == action)
        count_stmt = count_stmt.where(AuditLog.action == action)
    if user:
        stmt = stmt.where(AuditLog.user == user)
        count_stmt = count_stmt.where(AuditLog.user == user)

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(stmt.order_by(AuditLog.id.desc()).offset(offset).limit(limit))
        .scalars()
        .all()
    )

    items = [
        AuditEntryResponse(
            id=row.id,
            time=(
                row.time.replace(tzinfo=timezone.utc)
                if row.time.tzinfo is None
                else row.time.astimezone(timezone.utc)
            ),
            user=row.user,
            action=row.action,
            object=row.object,
            details=row.details,
            previous_hash=row.previous_hash,
            entry_hash=row.entry_hash,
        )
        for row in rows
    ]
    return AuditListResponse(total=total, items=items)


@router.get("/verify", response_model=AuditVerifyResponse)
def verify_audit_chain(
    _current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> AuditVerifyResponse:
    """Verify the audit_log SHA-256 hash chain (admin and officer roles only)."""
    result = verify_chain(db)
    return AuditVerifyResponse(**result)
