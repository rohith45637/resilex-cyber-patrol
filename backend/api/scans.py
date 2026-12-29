"""Phase 4 Web Inspection scan & evidence vault API endpoints."""

from __future__ import annotations

from datetime import timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from agents.web_inspect import SCANNER_ERROR_STATUS, SSRFBlockedError, check_docker_status, inspect_url_and_save
from app.config import settings
from auth.dependencies import require_roles
from db.session import get_db
from models.auth import User
from models.inspection import Evidence, Scan
from schemas.scans import (
    DockerPreflightResponse,
    EvidenceItemResponse,
    EvidenceVerifyResponse,
    ScanCreateRequest,
    ScanListResponse,
    ScanResponse,
)
from services.audit import (
    ACTION_EVIDENCE_VERIFY,
    ACTION_EVIDENCE_VIEW,
    ACTION_SCAN_RUN,
    record_audit,
)
from services.evidence import verify_scan_evidence, verify_single_evidence_file
from services.rate_limit import rate_limit_heavy

router = APIRouter(prefix="/api/scans", tags=["scans"])


def _as_utc(dt):
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _read_visible_text_preview(text_path: str | None) -> str | None:
    if not text_path:
        return None
    path = Path(text_path)
    if not path.is_file():
        return None
    try:
        content = path.read_text(encoding="utf-8", errors="replace").strip()
    except Exception:
        return None
    if len(content) > 600:
        return content[:600] + "..."
    return content


def _to_scan_response(scan: Scan) -> ScanResponse:
    evidence_items = [
        EvidenceItemResponse(
            id=ev.id,
            type=ev.type,
            filename=Path(ev.file_path).name,
            file_path=ev.file_path,
            sha256=ev.sha256,
            locked=bool(ev.locked),
            created_at=_as_utc(ev.created_at),
        )
        for ev in sorted(scan.evidence_items, key=lambda item: item.id)
    ]
    elements = dict(scan.page_elements or {})
    scanner_error_message = (
        str(elements.get("scanner_message") or "")
        if scan.failure_reason == SCANNER_ERROR_STATUS
        else None
    ) or None

    return ScanResponse(
        id=scan.id,
        domain_id=scan.domain_id,
        complaint_id=scan.complaint_id,
        url=scan.url,
        final_url=scan.final_url,
        scheme=scan.scheme,
        http_status=scan.http_status,
        redirects=list(scan.redirects or []),
        accessed_at=_as_utc(scan.accessed_at),
        failure_reason=scan.failure_reason,
        page_title=scan.page_title,
        text_path=scan.text_path,
        visible_text_preview=None
        if scan.failure_reason == SCANNER_ERROR_STATUS
        else _read_visible_text_preview(scan.text_path),
        page_elements=elements,
        is_demo_mock=bool(scan.is_demo_mock),
        scanner_error_message=scanner_error_message,
        evidence_items=evidence_items,
    )


@router.post("", response_model=ScanResponse, dependencies=[Depends(rate_limit_heavy)])
def create_scan(
    payload: ScanCreateRequest,
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> ScanResponse:
    """Safely inspect a URL in an ephemeral Docker Playwright container and preserve evidence."""
    try:
        scan = inspect_url_and_save(
            db,
            url=payload.url,
            complaint_id=payload.complaint_id,
        )
    except SSRFBlockedError as exc:
        record_audit(
            db,
            user=current_user.username,
            action=ACTION_SCAN_RUN,
            obj=f"scan:blocked:{payload.url[:180]}",
            details={"blocked": True, "reason": str(exc)},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_SCAN_RUN,
        obj=f"scan:{scan.id}",
        details={
            "url": scan.url,
            "final_url": scan.final_url,
            "http_status": scan.http_status,
            "failure_reason": scan.failure_reason,
            "is_demo_mock": bool(scan.is_demo_mock),
        },
    )
    return _to_scan_response(scan)


@router.get("/preflight", response_model=DockerPreflightResponse)
def docker_preflight(
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
) -> DockerPreflightResponse:
    """Pre-check whether the Docker scanner daemon is running before an officer starts a scan."""
    return DockerPreflightResponse(**check_docker_status())


@router.get("", response_model=ScanListResponse)
def list_scans(
    complaint_id: int | None = Query(default=None),
    url: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> ScanListResponse:
    """List recorded scans newest first, optionally filtered by complaint_id or URL."""
    stmt = select(Scan).options(selectinload(Scan.evidence_items)).order_by(Scan.id.desc())
    if complaint_id is not None:
        stmt = stmt.where(Scan.complaint_id == complaint_id)
    if url and url.strip():
        stmt = stmt.where(Scan.url == url.strip())
    rows = db.execute(stmt.limit(limit)).scalars().all()
    items = [_to_scan_response(row) for row in rows]
    failure_counts: dict[str, int] = {}
    for row in rows:
        reason = (row.failure_reason or "").strip()
        if not reason or reason == SCANNER_ERROR_STATUS:
            continue
        failure_counts[reason] = failure_counts.get(reason, 0) + 1
    return ScanListResponse(
        total=len(items),
        website_failures_count=sum(failure_counts.values()),
        failure_counts=failure_counts,
        items=items,
    )


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(
    scan_id: int,
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> ScanResponse:
    """Return a single scan record with page elements, failure reason, and evidence hashes."""
    scan = db.execute(
        select(Scan).options(selectinload(Scan.evidence_items)).where(Scan.id == scan_id)
    ).scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan '{scan_id}' not found.")
    return _to_scan_response(scan)


@router.post("/{scan_id}/verify", response_model=EvidenceVerifyResponse)
def verify_scan_evidence_endpoint(
    scan_id: int,
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> EvidenceVerifyResponse:
    """Re-hash preserved evidence artifacts against DB and manifest.json (admin & officer only)."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan '{scan_id}' not found.")

    result = verify_scan_evidence(db, scan)
    record_audit(
        db,
        user=current_user.username,
        action=ACTION_EVIDENCE_VERIFY,
        obj=f"scan:{scan.id}",
        details={
            "valid": result["valid"],
            "tampered_files": result["tampered_files"],
            "missing_files": result["missing_files"],
        },
    )
    return EvidenceVerifyResponse(**result)


@router.get("/{scan_id}/evidence/{evidence_id}/file")
def download_evidence_file(
    scan_id: int,
    evidence_id: int,
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> FileResponse:
    """Serve a preserved evidence file (screenshot/HTML/text) to Admin or Officer roles only."""
    evidence = db.execute(
        select(Evidence).where(Evidence.id == evidence_id, Evidence.scan_id == scan_id)
    ).scalar_one_or_none()
    if evidence is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence artifact not found.")

    file_path = Path(evidence.file_path).resolve()
    evidence_root = settings.resolved_evidence_dir.resolve()
    if not file_path.is_file() or not file_path.is_relative_to(evidence_root):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence file missing on disk.")

    integrity = verify_single_evidence_file(evidence, evidence_root=evidence_root)
    if not integrity["valid"]:
        record_audit(
            db,
            user=current_user.username,
            action=ACTION_EVIDENCE_VERIFY,
            obj=f"evidence:{evidence.id}",
            details={
                "scan_id": scan_id,
                "valid": False,
                "reason": integrity["reason"],
            },
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=integrity["reason"],
        )

    media_types = {
        "screenshot": "image/png",
        "html": "text/html; charset=utf-8",
        "text": "text/plain; charset=utf-8",
    }
    record_audit(
        db,
        user=current_user.username,
        action=ACTION_EVIDENCE_VIEW,
        obj=f"evidence:{evidence.id}",
        details={"scan_id": scan_id, "type": evidence.type},
    )
    return FileResponse(
        path=str(file_path),
        media_type=media_types.get(evidence.type, "application/octet-stream"),
        filename=file_path.name,
    )
