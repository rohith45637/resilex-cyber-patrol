"""Phase 8 Reporting API: Section 79(3)(b) DOCX/PDF notices, 24-field CSV/XLSX exports, and Case ZIP."""

from __future__ import annotations

from datetime import timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from agents.correlation import normalize_domain
from agents.reporting import (
    DRAFT_BANNER,
    NoticeNotAllowedError,
    build_case_zip_bytes,
    build_consolidated_records,
    export_consolidated_csv_bytes,
    export_consolidated_xlsx_bytes,
    generate_draft_notice,
)
from auth.dependencies import require_roles
from db.session import get_db
from models.assessment import Assessment, Notice, RedFlag, Review
from models.auth import User
from models.inspection import Scan
from schemas.notices import NoticeGenerateResponse, NoticeListResponse
from services.audit import ACTION_EXPORT, ACTION_NOTICE_GENERATE, record_audit
from services.rate_limit import rate_limit_heavy

router = APIRouter(tags=["phase8-notices-exports"])


def _as_utc(dt):
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _notice_to_response(
    notice: Notice,
    *,
    review: Review,
    assess: Assessment,
    scan: Scan,
    rendered_preview: str = "",
    confirmed_flags_count: int = 0,
    tamil_font_supported: bool = True,
    font_warning: str | None = None,
) -> NoticeGenerateResponse:
    site_domain = normalize_domain(scan.url if scan.is_demo_mock else (scan.final_url or scan.url))
    return NoticeGenerateResponse(
        id=notice.id,
        review_id=notice.review_id,
        scan_id=scan.id,
        domain=site_domain,
        final_category=review.final_category or assess.final_category or assess.website_type or "",
        template=notice.template,
        draft_banner=DRAFT_BANNER,
        docx_filename=Path(notice.docx_path).name if notice.docx_path else f"notice_{notice.id}.docx",
        pdf_filename=Path(notice.pdf_path).name if notice.pdf_path else f"notice_{notice.id}.pdf",
        confirmed_flags_count=confirmed_flags_count,
        rendered_preview=rendered_preview,
        tamil_font_supported=tamil_font_supported,
        font_warning=font_warning,
        created_at=_as_utc(notice.created_at),
    )


@router.post("/api/scans/{scan_id}/notice", response_model=NoticeGenerateResponse, dependencies=[Depends(rate_limit_heavy)])
def create_draft_notice(
    scan_id: int,
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> NoticeGenerateResponse:
    """Generate DOCX and PDF Section 79(3)(b) draft notice (requires Confirmed latest review; Admin/Officer only)."""
    try:
        result = generate_draft_notice(
            db,
            scan_id=scan_id,
            actor_username=current_user.username,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except NoticeNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_NOTICE_GENERATE,
        obj=f"notice:{result['id']}",
        details={
            "scan_id": result["scan_id"],
            "review_id": result["review_id"],
            "domain": result["domain"],
            "final_category": result["final_category"],
            "template": result["template"],
            "confirmed_flags_count": result["confirmed_flags_count"],
        },
    )

    return NoticeGenerateResponse(
        id=result["id"],
        review_id=result["review_id"],
        scan_id=result["scan_id"],
        domain=result["domain"],
        final_category=result["final_category"],
        template=result["template"],
        draft_banner=result["draft_banner"],
        docx_filename=Path(result["docx_path"]).name,
        pdf_filename=Path(result["pdf_path"]).name,
        confirmed_flags_count=result["confirmed_flags_count"],
        rendered_preview=result["rendered_preview"],
        tamil_font_supported=result["tamil_font_supported"],
        font_warning=result["font_warning"],
        created_at=_as_utc(result["created_at"]),
    )


@router.get("/api/notices", response_model=NoticeListResponse)
def list_notices(
    scan_id: int | None = Query(default=None),
    _current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> NoticeListResponse:
    """List generated Section 79(3)(b) draft notices newest first (Admin/Officer only)."""
    rows = (
        db.execute(
            select(Notice, Review, Assessment, Scan)
            .join(Review, Notice.review_id == Review.id)
            .join(Assessment, Review.assessment_id == Assessment.id)
            .join(Scan, Assessment.scan_id == Scan.id)
            .order_by(Notice.created_at.desc(), Notice.id.desc())
        )
        .all()
    )
    items: list[NoticeGenerateResponse] = []
    for notice, review, assess, scan in rows:
        if scan_id is not None and scan.id != scan_id:
            continue
        conf_cnt = len(
            db.execute(
                select(RedFlag.id).where(
                    RedFlag.scan_id == scan.id,
                    RedFlag.officer_status == "Confirmed",
                )
            )
            .scalars()
            .all()
        )
        items.append(
            _notice_to_response(
                notice,
                review=review,
                assess=assess,
                scan=scan,
                confirmed_flags_count=conf_cnt,
            )
        )
    return NoticeListResponse(total=len(items), items=items)


@router.get("/api/notices/{notice_id}/download")
def download_notice_file(
    notice_id: int,
    file_format: str = Query(default="pdf", alias="format"),
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> Response:
    """Download a generated notice in DOCX or PDF format (Admin/Officer only)."""
    notice = db.get(Notice, notice_id)
    if notice is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Notice '{notice_id}' not found.")

    fmt = (file_format or "pdf").strip().lower()
    if fmt not in {"docx", "pdf"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Format must be 'docx' or 'pdf'.")

    file_str = notice.docx_path if fmt == "docx" else notice.pdf_path
    if not file_str or not Path(file_str).is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Notice {fmt.upper()} file missing on disk.")

    file_path = Path(file_str)
    media_type = (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        if fmt == "docx"
        else "application/pdf"
    )
    record_audit(
        db,
        user=current_user.username,
        action=ACTION_EXPORT,
        obj=f"notice:{notice.id}:{fmt}",
        details={"filename": file_path.name, "format": fmt},
    )
    return Response(
        content=file_path.read_bytes(),
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{file_path.name}"'},
    )


@router.get("/api/exports/consolidated", dependencies=[Depends(rate_limit_heavy)])
def export_consolidated_records(
    file_format: str = Query(default="csv", alias="format"),
    scan_id: int | None = Query(default=None),
    complaint_id: int | None = Query(default=None),
    verified_only: bool = Query(default=False),
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> Response:
    """Export all 24 Appendix E consolidated fields as formula-safe CSV or XLSX (Admin/Officer only)."""
    fmt = (file_format or "csv").strip().lower()
    if fmt not in {"csv", "xlsx"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Format must be 'csv' or 'xlsx'.")

    records = build_consolidated_records(
        db,
        scan_id=scan_id,
        complaint_id=complaint_id,
        verified_only=verified_only,
    )

    if fmt == "csv":
        payload = export_consolidated_csv_bytes(records)
        media_type = "text/csv; charset=utf-8"
        filename = "resilex_consolidated_24_fields.csv"
    else:
        payload = export_consolidated_xlsx_bytes(records)
        media_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        filename = "resilex_consolidated_24_fields.xlsx"

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_EXPORT,
        obj=f"consolidated:{fmt}",
        details={
            "format": fmt,
            "rows": len(records),
            "verified_only": verified_only,
            "scan_id": scan_id,
            "complaint_id": complaint_id,
        },
    )
    return Response(
        content=payload,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/api/scans/{scan_id}/case-zip")
def download_case_zip(
    scan_id: int,
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> Response:
    """Verify evidence hashes and download a Case ZIP (evidence, manifest, notice) without modifying originals."""
    try:
        zip_bytes, meta = build_case_zip_bytes(
            db,
            scan_id=scan_id,
            actor_username=current_user.username,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except NoticeNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    filename = f"resilex_case_scan_{scan_id}.zip"
    record_audit(
        db,
        user=current_user.username,
        action=ACTION_EXPORT,
        obj=f"case_zip:scan:{scan_id}",
        details={
            "notice_id": meta["notice_id"],
            "packed_files": meta["packed_files"],
            "evidence_verified": meta["evidence_verified"],
        },
    )
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
