"""Generate ground-truth indicator labels in data/sample/labels.json from complaints.xlsx.

Reads all 80 synthetic NCRP-style complaints from data/sample/complaints.xlsx and emits
normalized ground-truth indicators ({type, value}) matching the Phase 2 extraction
normalization contract, without depending on the extraction module itself.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit

from openpyxl import load_workbook

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INPUT_PATH = PROJECT_ROOT / "data" / "sample" / "complaints.xlsx"
DEFAULT_OUTPUT_PATH = PROJECT_ROOT / "data" / "sample" / "labels.json"


def _normalize_url(raw_url: str) -> str:
    cleaned = raw_url.strip().rstrip(".,;)")
    parts = urlsplit(cleaned)
    scheme = (parts.scheme or "https").lower()
    netloc = parts.netloc.lower()
    path = parts.path or ""
    query = f"?{parts.query}" if parts.query else ""
    return f"{scheme}://{netloc}{path}{query}"


def _extract_domain(norm_url: str) -> str:
    parts = urlsplit(norm_url)
    return (parts.hostname or "").lower()


def _normalize_phone(raw_phone: str) -> str:
    digits = re.sub(r"\D", "", raw_phone)
    if len(digits) == 12 and digits.startswith("91"):
        return f"+{digits}"
    if len(digits) == 10:
        return f"+91{digits}"
    if len(digits) == 11 and digits.startswith("0"):
        return f"+91{digits[1:]}"
    return f"+{digits}" if raw_phone.strip().startswith("+") else raw_phone.strip()


def _classify_payment(raw_payment: str, category: str) -> dict[str, str]:
    val = raw_payment.strip()
    if category == "crypto-only" or val.startswith(("T", "0x", "bc1")):
        return {"type": "crypto_wallet", "value": val}
    return {"type": "upi_id", "value": val.lower()}


def build_labels_dataset(input_path: Path = DEFAULT_INPUT_PATH) -> dict[str, Any]:
    """Read complaints.xlsx and build the deterministic 80-row ground-truth dataset."""
    wb = load_workbook(input_path, data_only=True)
    ws = wb.active
    rows_iter = ws.iter_rows(values_only=True)
    headers = [str(h) for h in next(rows_iter)]

    items: list[dict[str, Any]] = []
    lang_counts: Counter[str] = Counter()
    cat_counts: Counter[str] = Counter()

    for row in rows_iter:
        if all(cell is None for cell in row):
            continue
        record = dict(zip(headers, row))
        complaint_id = str(record["Complaint ID"]).strip()
        language = str(record["Language"]).strip()
        category = str(record["Category"]).strip()
        raw_text = str(record["Crime Additional Information"]).strip()

        raw_url = str(record["Suspect Website/URL"]).strip()
        raw_payment = str(record["Suspect Payment ID"]).strip()
        raw_handle = str(record["Suspect Social/Handle"]).strip()
        raw_phone = str(record["Suspect Phone"]).strip()

        norm_url = _normalize_url(raw_url)
        domain = _extract_domain(norm_url)
        payment_ind = _classify_payment(raw_payment, category)
        telegram_ind = {"type": "telegram", "value": raw_handle.lower()}
        phone_ind = {"type": "phone", "value": _normalize_phone(raw_phone)}

        indicators = [
            {"type": "url", "value": norm_url},
            {"type": "domain", "value": domain},
            payment_ind,
            telegram_ind,
            phone_ind,
        ]

        lang_counts[language] += 1
        cat_counts[category] += 1

        items.append(
            {
                "complaint_id": complaint_id,
                "language": language,
                "category": category,
                "raw_text": raw_text,
                "suspect_fields": {
                    "suspect_url": raw_url,
                    "suspect_payment": raw_payment,
                    "suspect_social": raw_handle,
                    "suspect_phone": raw_phone,
                },
                "indicators": indicators,
            }
        )

    return {
        "version": "1.0",
        "source": "data/sample/complaints.xlsx",
        "total_complaints": len(items),
        "language_counts": dict(sorted(lang_counts.items())),
        "category_counts": dict(sorted(cat_counts.items())),
        "complaints": items,
    }


def main(
    input_path: Path = DEFAULT_INPUT_PATH,
    output_path: Path = DEFAULT_OUTPUT_PATH,
) -> Path:
    """Generate and write data/sample/labels.json."""
    dataset = build_labels_dataset(input_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(dataset, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return output_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate ground-truth labels.json from complaints.xlsx.")
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT_PATH)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT_PATH)
    args = parser.parse_args()
    out = main(args.input, args.output)
    print(f"Generated {out}")
