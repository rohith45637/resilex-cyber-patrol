"""Phase 2 ingestion, upload preview/progress, watch-folder scan, and complaint endpoints."""

from __future__ import annotations

from datetime import timezone
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from agents.correlation import correlate_complaint_indicators, deduplicate_similar_domains
from agents.ingestion import (
    CANONICAL_FIELDS,
    VALID_LLM_MODES,
    IngestionValidationError,
    detect_column_mapping,
    get_job_state,
    parse_mapping_json,
    parse_tabular_bytes,
    resolve_column_mapping,
    run_ingestion_job,
    scan_watch_folder,
    start_ingestion_job_record,
)
from app.config import get_extraction_config
from auth.dependencies import require_roles
from db.session import get_db
from models.auth import User
from models.intake import Complaint, Indicator
from schemas.ingestion import (
    CanonicalFieldInfo,
    ComplaintDetailResponse,
    ComplaintListItem,
    ComplaintListResponse,
    IndicatorResponse,
    IngestionJobStatusResponse,
    IngestionPreviewResponse,
    IngestionUploadResponse,
    WatchScanFileError,
    WatchScanResponse,
)
from services.audit import ACTION_VIEW, record_audit
from services.rate_limit import rate_limit_heavy

router = APIRouter(prefix="/api", tags=["ingestion", "complaints"])

ACTION_INGESTION_UPLOAD = "INGESTION_UPLOAD"
ACTION_WATCH_SCAN = "WATCH_SCAN"


def _as_utc(dt):
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


@router.post("/ingestion/preview", response_model=IngestionPreviewResponse)
async def preview_ingestion_file(
    file: UploadFile = File(...),
    _current_user: User = Depends(require_roles("admin", "officer")),
) -> IngestionPreviewResponse:
    """Validate an uploaded XLSX/CSV file, detect column mappings, and return up to 5 preview rows."""
    content = await file.read()
    try:
        table = parse_tabular_bytes(file.filename or "", content)
    except IngestionValidationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    suggested_mapping = detect_column_mapping(table.headers)
    canonical_fields = [
        CanonicalFieldInfo(key=key, label=label, required=required)
        for key, label, required in CANONICAL_FIELDS
    ]
    return IngestionPreviewResponse(
        filename=table.filename,
        file_type=table.file_type,  # type: ignore[arg-type]
        headers=table.headers,
        suggested_mapping=suggested_mapping,
        canonical_fields=canonical_fields,
        preview_rows=table.rows[:5],
        total_rows=len(table.rows),
    )


@router.post("/ingestion/upload", response_model=IngestionUploadResponse, dependencies=[Depends(rate_limit_heavy)])
async def upload_complaints_file(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    mapping_json: str | None = Form(default=None),
    use_llm: str | None = Form(default=None),
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> IngestionUploadResponse:
    """Validate upload, queue background ingestion & extraction job, and log an audit entry."""
    raw_use_llm = (
        use_llm
        if (use_llm is not None and use_llm.strip())
        else str(get_extraction_config()["use_llm"])
    )
    normalized_llm = raw_use_llm.strip().lower()
    if normalized_llm not in VALID_LLM_MODES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid use_llm '{use_llm}'. Must be 'auto', 'always', or 'never'.",
        )

    content = await file.read()
    try:
        table = parse_tabular_bytes(file.filename or "", content)
        override_mapping = parse_mapping_json(mapping_json)
        resolved_mapping = resolve_column_mapping(table.headers, override_mapping)
    except IngestionValidationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    job = start_ingestion_job_record(
        filename=table.filename,
        total_rows=len(table.rows),
    )

    bind = db.get_bind()
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=bind, future=True)

    background_tasks.add_task(
        run_ingestion_job,
        job_id=job.job_id,
        upload_batch=job.upload_batch,
        table=table,
        mapping=resolved_mapping,
        use_llm=normalized_llm,
        session_factory=session_factory,
    )

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_INGESTION_UPLOAD,
        obj=job.upload_batch,
        details={
            "filename": table.filename,
            "total_rows": len(table.rows),
            "use_llm": normalized_llm,
            "job_id": job.job_id,
        },
    )

    return IngestionUploadResponse(
        job_id=job.job_id,
        upload_batch=job.upload_batch,
        filename=table.filename,
        total_rows=len(table.rows),
        use_llm=normalized_llm,  # type: ignore[arg-type]
        status=job.status,
    )


@router.get("/ingestion/jobs/{job_id}", response_model=IngestionJobStatusResponse)
def get_ingestion_job_status(
    job_id: str,
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
) -> IngestionJobStatusResponse:
    """Return live progress and summary counts for a background ingestion job."""
    job = get_job_state(job_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Ingestion job '{job_id}' not found.",
        )
    return IngestionJobStatusResponse(
        job_id=job.job_id,
        upload_batch=job.upload_batch,
        filename=job.filename,
        status=job.status,  # type: ignore[arg-type]
        stage=job.stage,  # type: ignore[arg-type]
        percent=job.percent,
        processed_rows=job.processed_rows,
        total_rows=job.total_rows,
        complaints_created=job.complaints_created,
        complaints_skipped=job.complaints_skipped,
        indicators_created=job.indicators_created,
        error=job.error,
    )


@router.post("/ingestion/watch-scan", response_model=WatchScanResponse)
def trigger_watch_folder_scan(
    use_llm: str | None = Query(default=None),
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> WatchScanResponse:
    """Scan WATCH_FOLDER_PATH for pending XLSX/CSV files, ingest them, and archive processed files."""
    raw_use_llm = (
        use_llm
        if (use_llm is not None and use_llm.strip())
        else str(get_extraction_config()["use_llm"])
    )
    normalized_llm = raw_use_llm.strip().lower()
    if normalized_llm not in VALID_LLM_MODES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid use_llm '{use_llm}'. Must be 'auto', 'always', or 'never'.",
        )

    result = scan_watch_folder(db, use_llm=normalized_llm)

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_WATCH_SCAN,
        obj="watch_folder",
        details={
            "scanned_files": result["scanned_files"],
            "processed_files": result["processed_files"],
            "complaints_created": result["complaints_created"],
            "indicators_created": result["indicators_created"],
            "errors_count": len(result["errors"]),
        },
    )

    return WatchScanResponse(
        watch_folder=result["watch_folder"],
        scanned_files=result["scanned_files"],
        processed_files=result["processed_files"],
        complaints_created=result["complaints_created"],
        complaints_skipped=result["complaints_skipped"],
        indicators_created=result["indicators_created"],
        upload_batches=result["upload_batches"],
        errors=[WatchScanFileError(**err) for err in result["errors"]],
    )


@router.get("/complaints", response_model=ComplaintListResponse)
def list_complaints(
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    search: str | None = Query(default=None),
    language: str | None = Query(default=None),
    category: str | None = Query(default=None),
    batch: str | None = Query(default=None),
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> ComplaintListResponse:
    """Return a paginated, filterable list of ingested complaints with indicator counts."""
    all_complaints = db.execute(select(Complaint).order_by(Complaint.id.desc())).scalars().all()

    count_rows = db.execute(
        select(Indicator.complaint_id, func.count(Indicator.id)).group_by(Indicator.complaint_id)
    ).all()
    counts_by_complaint: dict[int, int] = {row[0]: int(row[1]) for row in count_rows}

    search_matched_ids: set[int] | None = None
    search_term = search.strip().lower() if search and search.strip() else None
    if search_term:
        indicator_hits = db.execute(
            select(Indicator.complaint_id).where(func.lower(Indicator.value).contains(search_term))
        ).scalars().all()
        search_matched_ids = set(indicator_hits)

    batches_set: set[str] = set()
    languages_set: set[str] = set()
    categories_set: set[str] = set()

    lang_filter = language.strip().lower() if language and language.strip() else None
    cat_filter = category.strip().lower() if category and category.strip() else None
    batch_filter = batch.strip() if batch and batch.strip() else None

    filtered: list[ComplaintListItem] = []
    for comp in all_complaints:
        sf: dict[str, Any] = comp.suspect_fields or {}
        comp_lang = sf.get("language")
        comp_cat = sf.get("category")
        comp_district = sf.get("district")
        comp_state = sf.get("state")
        comp_date = sf.get("reported_date")

        if comp.upload_batch:
            batches_set.add(comp.upload_batch)
        if comp_lang:
            languages_set.add(str(comp_lang))
        if comp_cat:
            categories_set.add(str(comp_cat))

        if batch_filter and comp.upload_batch != batch_filter:
            continue
        if lang_filter and (not comp_lang or str(comp_lang).strip().lower() != lang_filter):
            continue
        if cat_filter and (not comp_cat or str(comp_cat).strip().lower() != cat_filter):
            continue
        if search_term:
            haystack = " ".join(
                [
                    comp.complaint_id,
                    comp.raw_text,
                    *(str(v) for v in sf.values() if isinstance(v, str)),
                ]
            ).lower()
            if search_term not in haystack and comp.id not in (search_matched_ids or set()):
                continue

        preview = comp.raw_text[:180] + ("..." if len(comp.raw_text) > 180 else "")
        filtered.append(
            ComplaintListItem(
                id=comp.id,
                complaint_id=comp.complaint_id,
                language=str(comp_lang) if comp_lang else None,
                category=str(comp_cat) if comp_cat else None,
                district=str(comp_district) if comp_district else None,
                state=str(comp_state) if comp_state else None,
                reported_date=str(comp_date) if comp_date else None,
                amount=comp.amount,
                upload_batch=comp.upload_batch,
                indicator_count=counts_by_complaint.get(comp.id, 0),
                raw_text_preview=preview,
                created_at=_as_utc(comp.created_at),
            )
        )

    total = len(filtered)
    page_items = filtered[offset : offset + limit]

    return ComplaintListResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=page_items,
        batches=sorted(batches_set, reverse=True),
        languages=sorted(languages_set),
        categories=sorted(categories_set),
    )


@router.get("/complaints/{complaint_pk}", response_model=ComplaintDetailResponse)
def get_complaint_detail(
    complaint_pk: int,
    current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> ComplaintDetailResponse:
    """Return full complaint text, suspect fields, and extracted indicators."""
    complaint = db.get(Complaint, complaint_pk)
    if complaint is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Complaint '{complaint_pk}' not found.",
        )

    indicators = (
        db.execute(
            select(Indicator)
            .where(Indicator.complaint_id == complaint.id)
            .order_by(Indicator.id.asc())
        )
        .scalars()
        .all()
    )

    corr_by_indicator = correlate_complaint_indicators(db, complaint, indicators)

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_VIEW,
        obj=f"complaint:{complaint.complaint_id}",
        details={"role": current_user.role, "complaint_pk": complaint.id},
    )

    indicator_responses = [
        IndicatorResponse(
            id=ind.id,
            type=ind.type,
            value=ind.value,
            extraction_method=ind.extraction_method,
            confidence=ind.confidence,
            needs_review=bool(ind.needs_review),
            review_reason=ind.review_reason,
            **corr_by_indicator.get(ind.id, {}),
        )
        for ind in indicators
    ]
    deduped_similar = deduplicate_similar_domains(
        [
            {
                "type": item.type,
                "value": item.value,
                "similar_domains": item.similar_domains,
            }
            for item in indicator_responses
        ]
    )

    return ComplaintDetailResponse(
        id=complaint.id,
        complaint_id=complaint.complaint_id,
        raw_text=complaint.raw_text,
        suspect_fields=complaint.suspect_fields or {},
        amount=complaint.amount,
        upload_batch=complaint.upload_batch,
        created_at=_as_utc(complaint.created_at),
        indicators=indicator_responses,
        similar_domains=deduped_similar,
    )
