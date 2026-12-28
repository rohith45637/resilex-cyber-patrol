"""Admin-only threat-intelligence CSV import, listing, filtering, and deletion API."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
from pathlib import Path
import re
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from agents.correlation import (
    VALID_INTEL_LIST_TYPES,
    correlate_all_domains,
    normalize_indicator_value,
    parse_related_domains,
)
from app.config import settings
from auth.dependencies import require_roles
from db.session import get_db
from models.auth import User
from models.intake import IntelEntry
from schemas.intel import (
    IntelDeleteResponse,
    IntelEntryResponse,
    IntelImportError,
    IntelImportResponse,
    IntelListResponse,
)
from services.audit import ACTION_INTEL_DELETE, ACTION_INTEL_IMPORT, record_audit

router = APIRouter(prefix="/api/intel", tags=["intel"])

_HEADER_ALIASES: dict[str, set[str]] = {
    "indicator": {"indicator", "value", "ioc"},
    "indicator_type": {"indicator type", "type", "ioc type"},
    "list_type": {"list", "list type", "status", "intel list"},
    "source": {"source", "feed", "intel source"},
    "date": {"date", "reported date", "added date", "timestamp"},
    "reason": {"reason", "reason or category", "category", "description", "notes"},
    "reliability": {"reliability", "source reliability", "confidence"},
    "previous_action": {"previous action", "previous action taken", "action taken", "action"},
    "related_domains": {"related domains", "related domain", "related", "linked domains"},
}

_INDICATOR_TYPE_ALIASES: dict[str, str] = {
    "domain": "domain",
    "domains": "domain",
    "url": "url",
    "urls": "url",
    "upi": "upi_id",
    "upi_id": "upi_id",
    "upi id": "upi_id",
    "vpa": "upi_id",
    "telegram": "telegram",
    "telegram_handle": "telegram",
    "instagram": "instagram",
    "facebook": "facebook",
    "whatsapp": "whatsapp",
    "social_handle": "social_handle",
    "social": "social_handle",
    "handle": "social_handle",
    "phone": "phone",
    "mobile": "phone",
    "email": "email",
    "crypto": "crypto_wallet",
    "crypto_wallet": "crypto_wallet",
    "wallet": "crypto_wallet",
    "payment_link": "payment_link",
    "ip": "ip",
}


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _normalize_csv_header(raw_header: str) -> str:
    cleaned = re.sub(r"[_\-/()\[\]{}:.#]+", " ", raw_header.strip().lower())
    return re.sub(r"\s+", " ", cleaned).strip()


def _map_csv_headers(headers: list[str]) -> dict[str, int]:
    col_map: dict[str, int] = {}
    for idx, raw in enumerate(headers):
        norm = _normalize_csv_header(raw)
        if not norm:
            continue
        for canonical, aliases in _HEADER_ALIASES.items():
            if norm in aliases and canonical not in col_map:
                col_map[canonical] = idx
                break
    return col_map


def _parse_intel_date(raw_date: str | None) -> datetime | None:
    if not raw_date or not raw_date.strip():
        return None
    text = raw_date.strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return _as_utc(parsed)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%Y/%m/%d", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _validate_csv_payload(filename: str, content: bytes) -> str:
    clean_name = Path(filename or "").name.strip()
    if not clean_name:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Filename is required.")
    if Path(clean_name).suffix.lower() != ".csv":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file type. Only .csv files are allowed for intelligence import.",
        )
    if not content:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded CSV file is empty.")

    max_bytes = max(settings.MAX_UPLOAD_MB, 1) * 1024 * 1024
    if len(content) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File size exceeds maximum allowed limit of {settings.MAX_UPLOAD_MB} MB.",
        )
    if b"\x00" in content or content.startswith((b"MZ", b"PK\x03\x04", b"\x7fELF")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid .csv file: binary payload detected.",
        )
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid .csv file: must be valid UTF-8 text.",
        ) from exc


def _serialize_intel_entry(entry: IntelEntry) -> IntelEntryResponse:
    return IntelEntryResponse(
        id=entry.id,
        indicator=entry.indicator,
        indicator_type=entry.indicator_type or "domain",
        list_type=entry.list_type,  # type: ignore[arg-type]
        source=entry.source,
        date=_as_utc(entry.date),
        reason=entry.reason,
        reliability=entry.reliability,
        previous_action=entry.previous_action,
        related_domains=list(entry.related_domains or []),
    )


@router.post("/import", response_model=IntelImportResponse)
async def import_intel_csv(
    file: UploadFile = File(...),
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> IntelImportResponse:
    """Import local threat-intelligence CSV entries (Admin only) and refresh domain correlations."""
    content = await file.read()
    filename = Path(file.filename or "intel.csv").name.strip() or "intel.csv"
    text = _validate_csv_payload(filename, content)

    reader = csv.reader(io.StringIO(text))
    rows = [row for row in reader if any(cell.strip() != "" for cell in row)]
    if len(rows) < 2:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="CSV must include a header row and at least one intelligence row.",
        )

    col_map = _map_csv_headers(rows[0])
    if "indicator" not in col_map or "list_type" not in col_map:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="CSV header must include at least 'indicator' and 'list' (or 'list_type') columns.",
        )

    def _cell(row_vals: list[str], field: str) -> str:
        idx = col_map.get(field)
        if idx is None or idx >= len(row_vals):
            return ""
        return row_vals[idx].strip()

    created = 0
    updated = 0
    skipped = 0
    errors: list[IntelImportError] = []
    data_rows = rows[1:]

    for row_num, row_vals in enumerate(data_rows, start=2):
        raw_ind = _cell(row_vals, "indicator")
        raw_type = _cell(row_vals, "indicator_type").lower()
        ind_type = _INDICATOR_TYPE_ALIASES.get(raw_type, raw_type or "domain")
        norm_ind = normalize_indicator_value(ind_type, raw_ind)
        raw_list = _cell(row_vals, "list_type").lower()
        source = _cell(row_vals, "source") or "Local CSV"
        parsed_date = _parse_intel_date(_cell(row_vals, "date"))
        reason = _cell(row_vals, "reason") or None
        reliability = _cell(row_vals, "reliability") or None
        previous_action = _cell(row_vals, "previous_action") or None
        related = parse_related_domains(_cell(row_vals, "related_domains"))

        if not norm_ind:
            errors.append(IntelImportError(row=row_num, error="Missing or empty indicator."))
            continue
        if raw_list not in VALID_INTEL_LIST_TYPES:
            errors.append(
                IntelImportError(
                    row=row_num,
                    error=(
                        f"Invalid list '{raw_list}'. Must be one of: "
                        f"{', '.join(sorted(VALID_INTEL_LIST_TYPES))}."
                    ),
                )
            )
            continue

        existing = db.execute(
            select(IntelEntry).where(
                IntelEntry.indicator == norm_ind,
                IntelEntry.list_type == raw_list,
                IntelEntry.source == source,
            )
        ).scalar_one_or_none()

        if existing is not None:
            changed = (
                existing.indicator_type != ind_type
                or _as_utc(existing.date) != parsed_date
                or existing.reason != reason
                or existing.reliability != reliability
                or existing.previous_action != previous_action
                or list(existing.related_domains or []) != related
            )
            if not changed:
                skipped += 1
                continue
            existing.indicator_type = ind_type
            existing.date = parsed_date
            existing.reason = reason
            existing.reliability = reliability
            existing.previous_action = previous_action
            existing.related_domains = related
            updated += 1
        else:
            db.add(
                IntelEntry(
                    indicator=norm_ind[:512],
                    indicator_type=ind_type[:64],
                    list_type=raw_list,
                    source=source[:128],
                    date=parsed_date,
                    reason=reason,
                    reliability=reliability[:32] if reliability else None,
                    previous_action=previous_action[:255] if previous_action else None,
                    related_domains=related,
                )
            )
            created += 1

    db.commit()
    corr_summary = correlate_all_domains(db, commit=True)

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_INTEL_IMPORT,
        obj=filename,
        details={
            "total_rows": len(data_rows),
            "created": created,
            "updated": updated,
            "skipped": skipped,
            "errors_count": len(errors),
            "correlated_domains": corr_summary["correlated_domains"],
        },
    )

    return IntelImportResponse(
        filename=filename,
        total_rows=len(data_rows),
        created=created,
        updated=updated,
        skipped=skipped,
        correlated_domains=corr_summary["correlated_domains"],
        errors=errors,
    )


@router.get("", response_model=IntelListResponse)
def list_intel_entries(
    list_type: str | None = Query(default=None),
    indicator_type: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> IntelListResponse:
    """List and filter local threat-intelligence entries (Admin only)."""
    all_entries = db.execute(select(IntelEntry).order_by(IntelEntry.id.desc())).scalars().all()

    counts: dict[str, int] = {lt: 0 for lt in sorted(VALID_INTEL_LIST_TYPES)}
    for entry in all_entries:
        counts[entry.list_type] = counts.get(entry.list_type, 0) + 1

    lt_filter = list_type.strip().lower() if list_type and list_type.strip() else None
    it_filter = indicator_type.strip().lower() if indicator_type and indicator_type.strip() else None
    search_term = search.strip().lower() if search and search.strip() else None

    filtered: list[IntelEntryResponse] = []
    for entry in all_entries:
        if lt_filter and entry.list_type.lower() != lt_filter:
            continue
        if it_filter and (entry.indicator_type or "domain").lower() != it_filter:
            continue
        if search_term:
            haystack = " ".join(
                [
                    entry.indicator,
                    entry.indicator_type or "",
                    entry.list_type,
                    entry.source,
                    entry.reason or "",
                    entry.previous_action or "",
                    " ".join(entry.related_domains or []),
                ]
            ).lower()
            if search_term not in haystack:
                continue
        filtered.append(_serialize_intel_entry(entry))

    return IntelListResponse(
        total=len(filtered),
        limit=limit,
        offset=offset,
        items=filtered[offset : offset + limit],
        counts=counts,
    )


@router.delete("/{entry_id}", response_model=IntelDeleteResponse)
def delete_intel_entry(
    entry_id: int,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> IntelDeleteResponse:
    """Delete an intelligence entry (Admin only), re-correlate domains, and log an audit entry."""
    entry = db.get(IntelEntry, entry_id)
    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Intel entry '{entry_id}' not found.",
        )

    indicator_val = entry.indicator
    list_val = entry.list_type
    db.delete(entry)
    db.commit()

    corr_summary = correlate_all_domains(db, commit=True)

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_INTEL_DELETE,
        obj=f"intel:{entry_id}",
        details={
            "indicator": indicator_val,
            "list_type": list_val,
            "correlated_domains": corr_summary["correlated_domains"],
        },
    )

    return IntelDeleteResponse(
        deleted_id=entry_id,
        indicator=indicator_val,
        list_type=list_val,
        correlated_domains=corr_summary["correlated_domains"],
    )
