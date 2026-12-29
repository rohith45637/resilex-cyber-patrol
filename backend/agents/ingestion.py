"""Ingestion agent: validates, parses, maps, and persists NCRP-style XLSX/CSV complaints."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import date, datetime, timezone
import io
import json
from pathlib import Path
import re
import shutil
import threading
from typing import Any, Callable
import uuid
import zipfile

from openpyxl import load_workbook
from sqlalchemy import select
from sqlalchemy.orm import Session

from agents.correlation import correlate_all_domains
from agents.extraction import extract_indicators
from app.config import settings
from models.intake import Complaint, Indicator

ALLOWED_EXTENSIONS = {".xlsx", ".csv"}
VALID_LLM_MODES = {"auto", "always", "never"}

CANONICAL_FIELDS: list[tuple[str, str, bool]] = [
    ("complaint_id", "Complaint ID", False),
    ("crime_additional_info", "Crime Additional Information", True),
    ("suspect_url", "Suspect Website/URL", False),
    ("suspect_payment", "Suspect Payment ID", False),
    ("suspect_social", "Suspect Social/Handle", False),
    ("suspect_phone", "Suspect Phone", False),
    ("suspect_email", "Suspect Email", False),
    ("amount", "Amount Lost (INR)", False),
    ("reported_date", "Reported Date", False),
    ("category", "Category", False),
    ("language", "Language", False),
    ("district", "District", False),
    ("state", "State", False),
]

CANONICAL_FIELD_KEYS = [item[0] for item in CANONICAL_FIELDS]

# Ordered aliases (exact normalized phrase -> score, substring keyword -> score)
_EXACT_ALIASES: dict[str, set[str]] = {
    "complaint_id": {
        "complaint id",
        "complaint no",
        "complaint number",
        "acknowledgement no",
        "acknowledgement number",
        "ack no",
        "ack number",
        "ncrp id",
        "ncrp ref",
        "ncrp reference",
        "case id",
        "reference no",
        "reference id",
        "ticket id",
        "id",
    },
    "crime_additional_info": {
        "crime additional information",
        "crime additional info",
        "additional information",
        "additional info",
        "complaint text",
        "complaint description",
        "crime details",
        "incident details",
        "victim narrative",
        "narrative",
        "description",
        "details",
        "remarks",
        "modus operandi",
        "summary",
    },
    "suspect_url": {
        "suspect website url",
        "suspect website",
        "suspect url",
        "website url",
        "website",
        "url",
        "domain",
        "phishing url",
        "scam url",
        "scam site",
        "portal url",
        "web address",
        "link",
    },
    "suspect_payment": {
        "suspect payment id",
        "suspect payment",
        "payment id",
        "payment details",
        "upi id",
        "upi",
        "vpa",
        "wallet",
        "crypto wallet",
        "wallet address",
        "bank account",
        "account no",
        "account number",
        "payment link",
    },
    "suspect_social": {
        "suspect social handle",
        "suspect social",
        "social handle",
        "social media",
        "social profile",
        "handle",
        "telegram",
        "telegram handle",
        "whatsapp",
        "instagram",
        "facebook",
        "fraudster handle",
    },
    "suspect_phone": {
        "suspect phone",
        "suspect mobile",
        "phone number",
        "phone no",
        "phone",
        "mobile number",
        "mobile no",
        "mobile",
        "contact no",
        "contact number",
        "caller number",
        "whatsapp number",
    },
    "suspect_email": {
        "suspect email",
        "email id",
        "email address",
        "email",
        "e mail",
        "mail id",
    },
    "amount": {
        "amount lost inr",
        "amount lost",
        "loss amount",
        "fraud amount",
        "transaction amount",
        "disputed amount",
        "amount",
        "lost inr",
    },
    "reported_date": {
        "reported date",
        "complaint date",
        "incident date",
        "report date",
        "date of complaint",
        "created date",
        "date",
    },
    "category": {
        "category",
        "crime category",
        "fraud category",
        "fraud type",
        "scam type",
        "sub category",
        "subcategory",
        "offence",
    },
    "language": {
        "language",
        "lang",
        "complaint language",
    },
    "district": {
        "district",
        "city",
        "police district",
        "station district",
    },
    "state": {
        "state",
        "province",
        "ut",
    },
}

_KEYWORD_WEIGHTS: dict[str, list[tuple[str, int]]] = {
    "complaint_id": [("complaint id", 95), ("ack", 85), ("ncrp", 80), ("case id", 80), ("ref", 65)],
    "crime_additional_info": [
        ("additional info", 95),
        ("narrative", 90),
        ("incident", 85),
        ("modus", 80),
        ("description", 80),
        ("complaint text", 90),
        ("remark", 70),
        ("detail", 65),
    ],
    "suspect_url": [("website", 90), ("url", 88), ("domain", 85), ("phish", 80), ("portal", 70), ("link", 60)],
    "suspect_payment": [("payment", 90), ("upi", 90), ("vpa", 88), ("wallet", 85), ("crypto", 80), ("bank", 70), ("account", 65)],
    "suspect_social": [("social", 90), ("handle", 88), ("telegram", 85), ("instagram", 85), ("facebook", 85), ("whatsapp", 80)],
    "suspect_phone": [("phone", 90), ("mobile", 88), ("caller", 80), ("contact", 70)],
    "suspect_email": [("email", 95), ("e mail", 90), ("mail", 75)],
    "amount": [("amount", 90), ("loss", 75), ("lost", 75), ("inr", 70), ("rupee", 70)],
    "reported_date": [("reported date", 95), ("incident date", 90), ("date", 75)],
    "category": [("category", 95), ("fraud type", 85), ("scam type", 85), ("offence", 75)],
    "language": [("language", 95), ("lang", 80)],
    "district": [("district", 95), ("city", 75)],
    "state": [("state", 95), ("province", 80)],
}


class IngestionValidationError(ValueError):
    """Raised when an uploaded file fails security or format validation."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass
class ParsedTable:
    """Validated tabular data extracted from an XLSX or CSV file."""

    filename: str
    file_type: str
    headers: list[str]
    rows: list[dict[str, Any]]


@dataclass
class IngestionJobState:
    """Thread-safe in-memory progress state for a background ingestion job."""

    job_id: str
    upload_batch: str
    filename: str
    status: str = "queued"
    stage: str = "validating"
    percent: int = 0
    processed_rows: int = 0
    total_rows: int = 0
    complaints_created: int = 0
    complaints_skipped: int = 0
    indicators_created: int = 0
    error: str | None = None


_JOBS_LOCK = threading.Lock()
_JOBS: dict[str, IngestionJobState] = {}


def get_job_state(job_id: str) -> IngestionJobState | None:
    """Return a copy of the current state for job_id, or None if missing."""
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is None:
            return None
        return IngestionJobState(**job.__dict__)


def _create_job_state(*, job_id: str, upload_batch: str, filename: str, total_rows: int) -> IngestionJobState:
    state = IngestionJobState(
        job_id=job_id,
        upload_batch=upload_batch,
        filename=filename,
        status="queued",
        stage="validating",
        percent=5,
        processed_rows=0,
        total_rows=total_rows,
    )
    with _JOBS_LOCK:
        _JOBS[job_id] = state
    return state


def _update_job_state(job_id: str, **updates: Any) -> None:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is None:
            return
        for key, value in updates.items():
            setattr(job, key, value)


def _normalize_header(text: str) -> str:
    cleaned = re.sub(r"[_\-/()\[\]{}:.#]+", " ", text.strip().lower())
    return re.sub(r"\s+", " ", cleaned).strip()


def _cell_to_python(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date().isoformat() if value.hour == 0 and value.minute == 0 and value.second == 0 else value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, (int, float)):
        return value
    return str(value).strip()


def validate_upload_file(filename: str, content: bytes, max_upload_mb: int | None = None) -> str:
    """Validate upload extension, byte size, ZIP structure, and absence of VBA macros."""
    clean_name = Path(filename or "").name.strip()
    if not clean_name:
        raise IngestionValidationError("Filename is required.", status_code=400)

    ext = Path(clean_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise IngestionValidationError(
            f"Unsupported file type '{ext or 'unknown'}'. Only .xlsx and .csv files are allowed.",
            status_code=400,
        )

    if not content:
        raise IngestionValidationError("Uploaded file is empty.", status_code=400)

    limit_mb = max_upload_mb if max_upload_mb is not None else settings.MAX_UPLOAD_MB
    max_bytes = max(limit_mb, 1) * 1024 * 1024
    if len(content) > max_bytes:
        raise IngestionValidationError(
            f"File size exceeds maximum allowed limit of {limit_mb} MB.",
            status_code=413,
        )

    if ext == ".xlsx":
        if not zipfile.is_zipfile(io.BytesIO(content)):
            raise IngestionValidationError(
                "Invalid .xlsx file: file is not a valid Office Open XML ZIP archive.",
                status_code=400,
            )
        try:
            with zipfile.ZipFile(io.BytesIO(content), "r") as zf:
                infos = zf.infolist()
                names = [info.filename for info in infos]
                total_uncompressed = sum(max(info.file_size, 0) for info in infos)
        except zipfile.BadZipFile as exc:
            raise IngestionValidationError(
                "Invalid .xlsx file: corrupt ZIP container.",
                status_code=400,
            ) from exc

        max_uncompressed = max(settings.MAX_XLSX_UNCOMPRESSED_MB, 1) * 1024 * 1024
        if total_uncompressed > max_uncompressed:
            raise IngestionValidationError(
                f"Rejected .xlsx file: uncompressed contents exceed {settings.MAX_XLSX_UNCOMPRESSED_MB} MB safety limit.",
                status_code=413,
            )

        lowered_names = [name.lower() for name in names]
        if any(
            "vbaproject.bin" in name
            or ("vba" in name and name.endswith(".bin"))
            or name.startswith("xl/macrosheets/")
            for name in lowered_names
        ):
            raise IngestionValidationError(
                "Rejected .xlsx file: embedded VBA macros (vbaProject.bin) are not permitted.",
                status_code=400,
            )
        if "[content_types].xml" not in lowered_names or not any(
            name.startswith("xl/") for name in lowered_names
        ):
            raise IngestionValidationError(
                "Invalid .xlsx file: missing required workbook XML entries.",
                status_code=400,
            )
        return "xlsx"

    # CSV security checks: reject binary/executable payloads or null bytes
    if b"\x00" in content or content.startswith((b"MZ", b"PK\x03\x04", b"\x7fELF")):
        raise IngestionValidationError(
            "Invalid .csv file: binary payload detected.",
            status_code=400,
        )
    try:
        content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise IngestionValidationError(
            "Invalid .csv file: must be valid UTF-8 text.",
            status_code=400,
        ) from exc
    return "csv"


def parse_tabular_bytes(
    filename: str,
    content: bytes,
    max_upload_mb: int | None = None,
) -> ParsedTable:
    """Validate and parse an uploaded .xlsx or .csv payload into headers and row dicts."""
    file_type = validate_upload_file(filename, content, max_upload_mb=max_upload_mb)
    clean_name = Path(filename).name.strip()

    if file_type == "xlsx":
        try:
            wb = load_workbook(io.BytesIO(content), read_only=True, data_only=True)
        except Exception as exc:
            raise IngestionValidationError(
                f"Failed to read .xlsx workbook: {exc}",
                status_code=400,
            ) from exc

        try:
            if not wb.sheetnames:
                raise IngestionValidationError("Workbook contains no worksheets.", status_code=400)
            ws = wb.active
            raw_rows = list(ws.iter_rows(values_only=True))
        finally:
            wb.close()

        if not raw_rows:
            raise IngestionValidationError("Workbook is empty.", status_code=400)

        header_idx = None
        for idx, row in enumerate(raw_rows):
            if any(cell is not None and str(cell).strip() != "" for cell in row):
                header_idx = idx
                break
        if header_idx is None:
            raise IngestionValidationError("Workbook contains no header row.", status_code=400)

        raw_headers = raw_rows[header_idx]
        active_indices: list[int] = []
        headers: list[str] = []
        seen_headers: set[str] = set()
        for col_idx, cell in enumerate(raw_headers):
            label = str(cell).strip() if cell is not None else ""
            if not label:
                continue
            if len(label) > 200 or any(ord(ch) < 32 for ch in label):
                raise IngestionValidationError(
                    "Rejected workbook: column header contains invalid control characters or exceeds 200 characters.",
                    status_code=400,
                )
            if label in seen_headers:
                label = f"{label}_{col_idx + 1}"
            seen_headers.add(label)
            active_indices.append(col_idx)
            headers.append(label)

        if not headers:
            raise IngestionValidationError("Workbook header row is empty.", status_code=400)

        rows: list[dict[str, Any]] = []
        for raw_row in raw_rows[header_idx + 1 :]:
            row_dict: dict[str, Any] = {}
            has_data = False
            for col_idx, header in zip(active_indices, headers):
                val = raw_row[col_idx] if col_idx < len(raw_row) else None
                py_val = _cell_to_python(val)
                if py_val is not None and py_val != "":
                    has_data = True
                row_dict[header] = py_val
            if has_data:
                rows.append(row_dict)
    else:
        text = content.decode("utf-8-sig")
        reader = csv.reader(io.StringIO(text))
        all_rows = [row for row in reader if any(cell.strip() != "" for cell in row)]
        if not all_rows:
            raise IngestionValidationError("CSV file contains no headers or rows.", status_code=400)

        raw_headers = all_rows[0]
        active_indices = []
        headers = []
        seen_headers = set()
        for col_idx, cell in enumerate(raw_headers):
            label = cell.strip()
            if not label:
                continue
            if len(label) > 200 or any(ord(ch) < 32 for ch in label):
                raise IngestionValidationError(
                    "Rejected CSV: column header contains invalid control characters or exceeds 200 characters.",
                    status_code=400,
                )
            if label in seen_headers:
                label = f"{label}_{col_idx + 1}"
            seen_headers.add(label)
            active_indices.append(col_idx)
            headers.append(label)

        if not headers:
            raise IngestionValidationError("CSV header row is empty.", status_code=400)

        rows = []
        for raw_row in all_rows[1:]:
            row_dict = {}
            has_data = False
            for col_idx, header in zip(active_indices, headers):
                raw_val = raw_row[col_idx].strip() if col_idx < len(raw_row) else ""
                val: Any = raw_val if raw_val != "" else None
                if val is not None:
                    has_data = True
                row_dict[header] = val
            if has_data:
                rows.append(row_dict)

    if not rows:
        raise IngestionValidationError(
            "File contains headers but no non-empty complaint rows.",
            status_code=400,
        )
    if len(rows) > max(settings.MAX_UPLOAD_ROWS, 1):
        raise IngestionValidationError(
            f"Uploaded file has {len(rows)} rows, exceeding MAX_UPLOAD_ROWS ({settings.MAX_UPLOAD_ROWS}).",
            status_code=413,
        )

    return ParsedTable(
        filename=clean_name,
        file_type=file_type,
        headers=headers,
        rows=rows,
    )


def _score_header_for_field(canonical_field: str, header: str) -> int:
    norm = _normalize_header(header)
    if not norm:
        return 0
    if norm in _EXACT_ALIASES.get(canonical_field, set()):
        return 100

    best = 0
    for keyword, weight in _KEYWORD_WEIGHTS.get(canonical_field, []):
        if keyword in norm:
            best = max(best, weight)

    # Disambiguation penalties so "suspect payment id" does not map to "complaint_id", etc.
    if canonical_field == "complaint_id" and any(
        tok in norm for tok in ("payment", "upi", "transaction", "email", "mail")
    ):
        best = 0
    if canonical_field == "suspect_phone" and "email" in norm:
        best = 0
    if canonical_field == "suspect_email" and "phone" in norm:
        best = 0
    if canonical_field == "suspect_url" and "payment" in norm:
        best = 0
    return best


def detect_column_mapping(headers: list[str]) -> dict[str, str | None]:
    """Automatically map arbitrary NCRP column names to canonical ingestion fields."""
    mapping: dict[str, str | None] = {key: None for key in CANONICAL_FIELD_KEYS}
    candidates: list[tuple[int, str, str]] = []
    for field in CANONICAL_FIELD_KEYS:
        for header in headers:
            score = _score_header_for_field(field, header)
            if score >= 60:
                candidates.append((score, field, header))

    # Assign highest-scoring unique (field, header) pairs first
    candidates.sort(key=lambda item: (-item[0], CANONICAL_FIELD_KEYS.index(item[1])))
    used_headers: set[str] = set()
    for _score, field, header in candidates:
        if mapping[field] is not None or header in used_headers:
            continue
        mapping[field] = header
        used_headers.add(header)
    return mapping


def resolve_column_mapping(
    headers: list[str],
    override_mapping: dict[str, str | None] | None = None,
) -> dict[str, str | None]:
    """Merge auto-detected mappings with optional user-supplied column overrides."""
    resolved = detect_column_mapping(headers)
    if not override_mapping:
        return resolved

    header_set = set(headers)
    for key, value in override_mapping.items():
        if key not in resolved:
            continue
        if value is None or str(value).strip() == "":
            resolved[key] = None
            continue
        candidate = str(value).strip()
        if candidate not in header_set:
            raise IngestionValidationError(
                f"Mapped column '{candidate}' for '{key}' does not exist in uploaded headers.",
                status_code=400,
            )
        resolved[key] = candidate
    return resolved


def _parse_amount(raw_value: Any) -> float | None:
    if raw_value is None or raw_value == "":
        return None
    if isinstance(raw_value, (int, float)):
        return float(raw_value)
    cleaned = re.sub(r"[^\d.\-]", "", str(raw_value).replace(",", ""))
    if not cleaned or cleaned in {"-", "."}:
        return None
    try:
        return float(cleaned)
    except ValueError:
        return None


def _clean_cell_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def build_complaint_payload(
    row: dict[str, Any],
    mapping: dict[str, str | None],
    *,
    upload_batch: str,
    row_index: int,
) -> dict[str, Any]:
    """Combine narrative and suspect columns into clean Complaint fields and suspect_fields JSON."""

    def _get(field: str) -> Any:
        col = mapping.get(field)
        return row.get(col) if col else None

    complaint_id = _clean_cell_str(_get("complaint_id")) or f"{upload_batch}-ROW-{row_index:04d}"
    narrative = _clean_cell_str(_get("crime_additional_info")) or ""

    suspect_fields: dict[str, Any] = {}
    for key in (
        "suspect_url",
        "suspect_payment",
        "suspect_social",
        "suspect_phone",
        "suspect_email",
        "reported_date",
        "category",
        "language",
        "district",
        "state",
    ):
        val = _clean_cell_str(_get(key))
        if val is not None:
            suspect_fields[key] = val

    # Include any unmapped non-empty columns with suspect/url/payment/phone/handle hints
    mapped_cols = {col for col in mapping.values() if col}
    extra_parts: list[str] = []
    for header, value in row.items():
        if header in mapped_cols:
            continue
        cleaned = _clean_cell_str(value)
        if cleaned is not None:
            suspect_fields[f"extra:{header}"] = cleaned
            extra_parts.append(f"{header}: {cleaned}")

    if not narrative:
        fallback_parts = [
            f"{k.replace('_', ' ').title()}: {v}"
            for k, v in suspect_fields.items()
            if not k.startswith("extra:") and isinstance(v, str)
        ]
        fallback_parts.extend(extra_parts)
        narrative = " | ".join(fallback_parts) if fallback_parts else f"Complaint {complaint_id}"

    return {
        "complaint_id": complaint_id[:128],
        "raw_text": narrative,
        "suspect_fields": suspect_fields,
        "amount": _parse_amount(_get("amount")),
    }


def _deduplicate_indicators(
    indicators: list[Any],
) -> list[tuple[str, str, str, float, bool, str | None]]:
    """Deduplicate extracted indicators by (type, value), keeping highest confidence."""
    best: dict[tuple[str, str], tuple[str, float, bool, str | None]] = {}
    for item in indicators:
        ind_type = str(getattr(item, "type", "")).strip()
        ind_val = str(getattr(item, "value", "")).strip()
        if not ind_type or not ind_val:
            continue
        method = str(getattr(item, "extraction_method", "regex")).strip() or "regex"
        conf = float(getattr(item, "confidence", 1.0))
        needs_review = bool(getattr(item, "needs_review", False))
        raw_reason = getattr(item, "review_reason", None)
        review_reason = str(raw_reason).strip()[:255] if raw_reason else None
        key = (ind_type, ind_val[:512])
        prev = best.get(key)
        if prev is None or conf > prev[1]:
            best[key] = (method, conf, needs_review, review_reason)
    return [(k[0], k[1], v[0], v[1], v[2], v[3]) for k, v in best.items()]


def ingest_parsed_table(
    db: Session,
    table: ParsedTable,
    *,
    mapping: dict[str, str | None] | None = None,
    use_llm: str = "auto",
    upload_batch: str | None = None,
    progress_cb: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Persist complaints from a ParsedTable and run indicator extraction for each row."""
    if use_llm not in VALID_LLM_MODES:
        raise IngestionValidationError(
            f"Invalid use_llm mode '{use_llm}'. Must be one of: auto, always, never.",
            status_code=400,
        )

    batch_id = upload_batch or f"batch-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6]}"
    resolved_mapping = resolve_column_mapping(table.headers, mapping)
    total_rows = len(table.rows)

    if progress_cb:
        progress_cb(
            {
                "status": "running",
                "stage": "ingesting",
                "percent": 15,
                "processed_rows": 0,
                "total_rows": total_rows,
            }
        )

    # Stage 2: Ingest / upsert Complaint rows
    created_or_updated: list[tuple[Complaint, bool]] = []
    complaints_created = 0
    complaints_skipped = 0

    for idx, row in enumerate(table.rows, start=1):
        payload = build_complaint_payload(row, resolved_mapping, upload_batch=batch_id, row_index=idx)
        existing = db.execute(
            select(Complaint).where(Complaint.complaint_id == payload["complaint_id"])
        ).scalar_one_or_none()

        if existing is not None:
            # Skip identical duplicate complaints so re-uploads do not duplicate indicators
            if (
                existing.raw_text == payload["raw_text"]
                and (existing.suspect_fields or {}) == payload["suspect_fields"]
                and existing.amount == payload["amount"]
            ):
                complaints_skipped += 1
                continue
            existing.raw_text = payload["raw_text"]
            existing.suspect_fields = payload["suspect_fields"]
            existing.amount = payload["amount"]
            existing.upload_batch = batch_id
            # Clear old indicators before re-extracting updated complaint
            existing.indicators.clear()
            db.flush()
            created_or_updated.append((existing, False))
        else:
            complaint = Complaint(
                complaint_id=payload["complaint_id"],
                raw_text=payload["raw_text"],
                suspect_fields=payload["suspect_fields"],
                amount=payload["amount"],
                upload_batch=batch_id,
            )
            db.add(complaint)
            db.flush()
            complaints_created += 1
            created_or_updated.append((complaint, True))

    db.commit()

    if progress_cb:
        progress_cb(
            {
                "stage": "regex_extraction",
                "percent": 35,
                "complaints_created": complaints_created,
                "complaints_skipped": complaints_skipped,
            }
        )

    # Stage 3 & 4: Extraction (regex first, then local LLM hard cases inside extract_indicators)
    indicators_created = 0
    processed_rows = complaints_skipped
    total_to_extract = len(created_or_updated)

    # Process non-Tamil/non-hard rows first when use_llm='auto' so stage transitions cleanly
    if use_llm != "never" and total_to_extract > 1:
        def _is_hard_case(comp: Complaint) -> bool:
            lang = str((comp.suspect_fields or {}).get("language") or "").strip().lower()
            return lang in {"tamil", "tanglish"}

        ordered_items = sorted(created_or_updated, key=lambda pair: _is_hard_case(pair[0]))
    else:
        ordered_items = created_or_updated

    entered_llm_stage = False
    for step_idx, (complaint, _is_new) in enumerate(ordered_items, start=1):
        lang = str((complaint.suspect_fields or {}).get("language") or "").strip().lower()
        if use_llm == "always" or (
            use_llm == "auto" and (lang in {"tamil", "tanglish"} or step_idx > max(total_to_extract // 2, 1))
        ):
            if not entered_llm_stage and progress_cb:
                entered_llm_stage = True
                progress_cb({"stage": "llm_extraction"})

        extracted = extract_indicators(
            raw_text=complaint.raw_text,
            suspect_fields=complaint.suspect_fields,
            use_llm=use_llm,
        )
        deduped = _deduplicate_indicators(extracted)
        for ind_type, ind_val, method, confidence, needs_review, review_reason in deduped:
            db.add(
                Indicator(
                    type=ind_type,
                    value=ind_val,
                    complaint_id=complaint.id,
                    extraction_method=method,
                    confidence=confidence,
                    needs_review=needs_review,
                    review_reason=review_reason,
                )
            )
            indicators_created += 1

        processed_rows += 1
        if progress_cb and (step_idx % 5 == 0 or step_idx == total_to_extract):
            percent = 35 + int(60 * (step_idx / max(total_to_extract, 1)))
            progress_cb(
                {
                    "percent": min(percent, 95),
                    "processed_rows": processed_rows,
                    "indicators_created": indicators_created,
                }
            )

    db.commit()
    correlate_all_domains(db, commit=True)

    if progress_cb:
        progress_cb(
            {
                "status": "completed",
                "stage": "done",
                "percent": 100,
                "processed_rows": total_rows,
                "complaints_created": complaints_created,
                "complaints_skipped": complaints_skipped,
                "indicators_created": indicators_created,
            }
        )

    return {
        "upload_batch": batch_id,
        "filename": table.filename,
        "total_rows": total_rows,
        "complaints_created": complaints_created,
        "complaints_skipped": complaints_skipped,
        "indicators_created": indicators_created,
        "mapping": resolved_mapping,
    }


def start_ingestion_job_record(
    *,
    filename: str,
    total_rows: int,
    upload_batch: str | None = None,
) -> IngestionJobState:
    """Register a new queued ingestion job and return its initial state."""
    job_id = uuid.uuid4().hex
    batch_id = upload_batch or f"batch-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{job_id[:6]}"
    return _create_job_state(
        job_id=job_id,
        upload_batch=batch_id,
        filename=filename,
        total_rows=total_rows,
    )


def run_ingestion_job(
    *,
    job_id: str,
    upload_batch: str,
    table: ParsedTable,
    mapping: dict[str, str | None] | None,
    use_llm: str,
    session_factory: Callable[[], Session],
) -> None:
    """Background worker executing ingestion and updating in-memory job progress."""
    _update_job_state(job_id, status="running", stage="validating", percent=10)
    db = session_factory()
    try:
        ingest_parsed_table(
            db,
            table,
            mapping=mapping,
            use_llm=use_llm,
            upload_batch=upload_batch,
            progress_cb=lambda patch: _update_job_state(job_id, **patch),
        )
    except Exception as exc:
        db.rollback()
        _update_job_state(
            job_id,
            status="failed",
            stage="failed",
            error=str(exc),
        )
    finally:
        db.close()


def scan_watch_folder(
    db: Session,
    *,
    watch_dir: Path | None = None,
    use_llm: str = "auto",
) -> dict[str, Any]:
    """Scan WATCH_FOLDER_PATH for .xlsx/.csv files, ingest them, and archive into processed/."""
    target_dir = Path(watch_dir) if watch_dir is not None else settings.resolved_watch_folder_path
    target_dir.mkdir(parents=True, exist_ok=True)
    processed_dir = target_dir / "processed"

    candidates = sorted(
        p
        for p in target_dir.iterdir()
        if p.is_file()
        and not p.name.startswith(".")
        and not p.name.startswith("~$")
        and p.suffix.lower() in ALLOWED_EXTENSIONS
    )

    processed_files: list[str] = []
    upload_batches: list[str] = []
    errors: list[dict[str, str]] = []
    complaints_created = 0
    complaints_skipped = 0
    indicators_created = 0

    for file_path in candidates:
        try:
            content = file_path.read_bytes()
            table = parse_tabular_bytes(file_path.name, content)
            batch_id = f"watch-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6]}"
            result = ingest_parsed_table(
                db,
                table,
                use_llm=use_llm,
                upload_batch=batch_id,
            )
            processed_dir.mkdir(parents=True, exist_ok=True)
            dest = processed_dir / file_path.name
            if dest.exists():
                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                dest = processed_dir / f"{file_path.stem}_{stamp}{file_path.suffix}"
            shutil.move(str(file_path), str(dest))

            processed_files.append(file_path.name)
            upload_batches.append(result["upload_batch"])
            complaints_created += result["complaints_created"]
            complaints_skipped += result["complaints_skipped"]
            indicators_created += result["indicators_created"]
        except Exception as exc:
            db.rollback()
            errors.append({"filename": file_path.name, "error": str(exc)})

    return {
        "watch_folder": str(target_dir),
        "scanned_files": len(candidates),
        "processed_files": processed_files,
        "complaints_created": complaints_created,
        "complaints_skipped": complaints_skipped,
        "indicators_created": indicators_created,
        "upload_batches": upload_batches,
        "errors": errors,
    }


def parse_mapping_json(raw_mapping_json: str | None) -> dict[str, str | None] | None:
    """Parse optional JSON column mapping string submitted by the upload form."""
    if raw_mapping_json is None or not raw_mapping_json.strip():
        return None
    try:
        parsed = json.loads(raw_mapping_json)
    except json.JSONDecodeError as exc:
        raise IngestionValidationError(f"Invalid mapping_json: {exc}", status_code=400) from exc
    if not isinstance(parsed, dict):
        raise IngestionValidationError("mapping_json must be a JSON object.", status_code=400)
    return {str(k): (str(v) if v is not None else None) for k, v in parsed.items()}
