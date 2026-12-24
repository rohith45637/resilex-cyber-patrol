"""Verification tests for synthetic NCRP sample complaints generator and workbook."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from openpyxl import load_workbook

from app.config import PROJECT_ROOT
from scripts.generate_sample_complaints import COLUMNS, generate_rows, main as generate_workbook

SAMPLE_XLSX = PROJECT_ROOT / "data" / "sample" / "complaints.xlsx"

EXPECTED_CATEGORIES = {
    "fake investment",
    "loan app",
    "job scam",
    "fake bank login",
    "crypto-only",
}
EXPECTED_LANGUAGES = {"English", "Tamil", "Tanglish"}
TAMIL_SCRIPT_RE = re.compile(r"[\u0B80-\u0BFF]")
URL_RE = re.compile(r"https?://[a-zA-Z0-9.-]+\.example(?:/[^\s,)]*)?")
UPI_RE = re.compile(r"[a-zA-Z0-9._-]+@(?:ybl|okicici|paytm|oksbi|axl)\b")
TELEGRAM_RE = re.compile(r"@[a-zA-Z0-9_]+_demo\b")
PHONE_RE = re.compile(r"\+91-90000001(?:0[1-9]|[1-7][0-9]|80)\b")


def _load_rows(xlsx_path: Path) -> tuple[list[str], list[dict[str, object]]]:
    wb = load_workbook(xlsx_path, data_only=False)
    ws = wb.active
    rows_iter = ws.iter_rows(values_only=False)
    header_cells = next(rows_iter)
    headers = [cell.value for cell in header_cells]

    records: list[dict[str, object]] = []
    for row_cells in rows_iter:
        assert all(cell.data_type != "f" for cell in row_cells), "No formula cells allowed"
        records.append({headers[i]: row_cells[i].value for i in range(len(headers))})
    return headers, records


def test_sample_complaints_workbook_exists_and_schema() -> None:
    """Verify data/sample/complaints.xlsx exists with exact expected headers and 80 rows."""
    assert SAMPLE_XLSX.is_file(), f"Missing sample workbook at {SAMPLE_XLSX}"

    headers, records = _load_rows(SAMPLE_XLSX)
    assert headers == COLUMNS
    assert len(records) == 80

    complaint_ids = [str(r["Complaint ID"]) for r in records]
    assert len(set(complaint_ids)) == 80


def test_sample_complaints_languages_and_categories() -> None:
    """Verify balanced coverage across English/Tamil/Tanglish and all 5 scam categories."""
    _, records = _load_rows(SAMPLE_XLSX)

    category_counts = Counter(r["Category"] for r in records)
    assert set(category_counts.keys()) == EXPECTED_CATEGORIES
    for category, count in category_counts.items():
        assert count == 16, f"Expected 16 rows for {category}, got {count}"

    lang_counts = Counter(r["Language"] for r in records)
    assert set(lang_counts.keys()) == EXPECTED_LANGUAGES
    assert lang_counts["English"] == 28
    assert lang_counts["Tamil"] == 26
    assert lang_counts["Tanglish"] == 26

    for r in records:
        narrative = str(r["Crime Additional Information"] or "")
        assert len(narrative) > 40
        if r["Language"] == "Tamil":
            assert TAMIL_SCRIPT_RE.search(narrative), "Tamil row must include Tamil script"
        assert isinstance(r["Amount Lost (INR)"], int) and r["Amount Lost (INR)"] > 0


def test_sample_complaints_fictional_indicators() -> None:
    """Verify URLs (.example), UPI IDs, Telegram handles, and fictional phone numbers exist."""
    _, records = _load_rows(SAMPLE_XLSX)

    upi_hits = 0
    crypto_hits = 0
    for r in records:
        narrative = str(r["Crime Additional Information"])
        url = str(r["Suspect Website/URL"])
        payment = str(r["Suspect Payment ID"])
        handle = str(r["Suspect Social/Handle"])
        phone = str(r["Suspect Phone"])

        assert URL_RE.fullmatch(url), f"Invalid fictional URL: {url}"
        assert url in narrative
        assert TELEGRAM_RE.fullmatch(handle), f"Invalid fictional handle: {handle}"
        assert handle in narrative
        assert PHONE_RE.fullmatch(phone), f"Invalid fictional phone: {phone}"
        assert phone in narrative
        assert payment in narrative

        if UPI_RE.fullmatch(payment):
            upi_hits += 1
        if r["Category"] == "crypto-only":
            assert any(prefix in payment for prefix in ("T", "0x", "bc1q"))
            crypto_hits += 1

    assert upi_hits == 64  # All 4 non-crypto categories use fictional UPI IDs
    assert crypto_hits == 16


def test_generator_script_deterministic(tmp_path: Path) -> None:
    """Verify generator script creates a valid 80-row workbook in an isolated path."""
    generated = generate_workbook(tmp_path / "complaints.xlsx")
    assert generated.is_file()
    headers, records = _load_rows(generated)
    assert headers == COLUMNS
    assert len(records) == len(generate_rows()) == 80
