"""Idempotent demo sample loader for complaints.xlsx and intel_sample.csv (Admin only)."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from agents.correlation import correlate_all_domains, normalize_indicator_value, parse_related_domains
from agents.ingestion import (
    ParsedTable,
    ingest_parsed_table,
    parse_tabular_bytes,
    resolve_column_mapping,
)
from api.intel import (
    _INDICATOR_TYPE_ALIASES,
    _map_csv_headers,
    _parse_intel_date,
    VALID_INTEL_LIST_TYPES,
)
from app.config import PROJECT_ROOT
from models.intake import Complaint, IntelEntry
from services.audit import ACTION_SEED, record_audit


def _load_sample_intel(db: Session, csv_path: Path) -> tuple[int, int]:
    """Insert non-duplicate IntelEntry rows from CSV without modifying or deleting existing rows."""
    if not csv_path.is_file():
        return 0, 0

    text = csv_path.read_text(encoding="utf-8-sig")
    reader = csv.reader(io.StringIO(text))
    rows = [row for row in reader if any(cell.strip() != "" for cell in row)]
    if len(rows) < 2:
        return 0, 0

    col_map = _map_csv_headers(rows[0])
    if "indicator" not in col_map or "list_type" not in col_map:
        return 0, 0

    def _cell(row_vals: list[str], field: str) -> str:
        idx = col_map.get(field)
        if idx is None or idx >= len(row_vals):
            return ""
        return row_vals[idx].strip()

    existing_keys = {
        (row[0], row[1], row[2])
        for row in db.execute(
            select(IntelEntry.indicator, IntelEntry.list_type, IntelEntry.source)
        ).all()
    }

    added = 0
    skipped = 0
    for row_vals in rows[1:]:
        raw_ind = _cell(row_vals, "indicator")
        raw_type = _cell(row_vals, "indicator_type").lower()
        ind_type = _INDICATOR_TYPE_ALIASES.get(raw_type, raw_type or "domain")
        norm_ind = normalize_indicator_value(ind_type, raw_ind)
        raw_list = _cell(row_vals, "list_type").lower()
        source = _cell(row_vals, "source") or "Local CSV"
        if not norm_ind or raw_list not in VALID_INTEL_LIST_TYPES:
            skipped += 1
            continue

        key = (norm_ind[:512], raw_list, source[:128])
        if key in existing_keys:
            skipped += 1
            continue

        parsed_date = _parse_intel_date(_cell(row_vals, "date"))
        reason = _cell(row_vals, "reason") or None
        reliability = _cell(row_vals, "reliability") or None
        previous_action = _cell(row_vals, "previous_action") or None
        related = parse_related_domains(_cell(row_vals, "related_domains"))

        db.add(
            IntelEntry(
                indicator=key[0],
                indicator_type=ind_type[:64],
                list_type=raw_list,
                source=key[2],
                date=parsed_date,
                reason=reason,
                reliability=reliability[:32] if reliability else None,
                previous_action=previous_action[:255] if previous_action else None,
                related_domains=related,
            )
        )
        existing_keys.add(key)
        added += 1

    db.commit()
    return added, skipped


def load_sample_data(
    db: Session,
    *,
    actor: str,
    sample_dir: Path | None = None,
) -> dict[str, Any]:
    """Load fictional sample intel & complaints idempotently (regex-only, no duplicates or deletions)."""
    root = Path(sample_dir) if sample_dir is not None else (PROJECT_ROOT / "data" / "sample")
    intel_added, intel_skipped = _load_sample_intel(db, root / "intel_sample.csv")

    complaints_added = 0
    complaints_skipped = 0
    indicators_extracted = 0

    complaints_path = root / "complaints.xlsx"
    if complaints_path.is_file():
        content = complaints_path.read_bytes()
        table = parse_tabular_bytes(complaints_path.name, content)
        mapping = resolve_column_mapping(table.headers, None)
        cid_header = mapping.get("complaint_id")

        existing_cids = {
            str(cid).strip()
            for (cid,) in db.execute(select(Complaint.complaint_id)).all()
            if cid
        }

        new_rows: list[dict[str, Any]] = []
        for row in table.rows:
            cid_val = str(row.get(cid_header) or "").strip() if cid_header else ""
            if cid_val and cid_val in existing_cids:
                complaints_skipped += 1
            else:
                new_rows.append(row)

        if new_rows:
            filtered_table = ParsedTable(
                filename=table.filename,
                file_type=table.file_type,
                headers=table.headers,
                rows=new_rows,
            )
            res = ingest_parsed_table(
                db,
                filtered_table,
                mapping=mapping,
                use_llm="never",
                upload_batch="sample-data",
            )
            complaints_added = int(res.get("complaints_created", 0))
            complaints_skipped += int(res.get("complaints_skipped", 0))
            indicators_extracted = int(res.get("indicators_extracted", 0))

    corr_summary = correlate_all_domains(db, commit=True)

    record_audit(
        db,
        user=actor,
        action=ACTION_SEED,
        obj="demo:load-sample",
        details={
            "complaints_added": complaints_added,
            "complaints_skipped": complaints_skipped,
            "intel_added": intel_added,
            "intel_skipped": intel_skipped,
            "indicators_extracted": indicators_extracted,
            "correlated_domains": corr_summary.get("correlated_domains", 0),
        },
    )

    return {
        "status": "ok",
        "complaints_added": complaints_added,
        "complaints_skipped": complaints_skipped,
        "intel_added": intel_added,
        "intel_skipped": intel_skipped,
        "indicators_extracted": indicators_extracted,
        "correlated_domains": int(corr_summary.get("correlated_domains", 0)),
        "message": (
            f"Loaded {complaints_added} new sample complaints ({complaints_skipped} skipped) "
            f"and {intel_added} new intel entries ({intel_skipped} skipped)."
        ),
    }
