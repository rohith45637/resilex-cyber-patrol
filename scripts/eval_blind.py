"""BLIND EVALUATION ONLY - DO NOT TUNE ANY RULE, REGEX, PROMPT, OR THRESHOLD USING THE BLIND SET.

Single-shot blind benchmark for RESILEX indicator extraction across:
- regex_only     (use_llm="never")
- llm_only       (use_llm="only")
- regex_plus_llm (use_llm="always")
- auto           (use_llm="auto", optional via --include-auto)

Expected inputs (configurable via --xlsx and --labels):
- data/blind/blind_cases.xlsx
- data/blind/blind_labels.json
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import sys
import time
from typing import Any
from urllib.parse import urlparse

from openpyxl import load_workbook

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from agents.extraction import extract_indicators_with_meta  # noqa: E402
from agents.ingestion import detect_column_mapping  # noqa: E402
from app.config import settings  # noqa: E402
from services.llm import OllamaClient  # noqa: E402

DEFAULT_XLSX_PATH = PROJECT_ROOT / "data" / "blind" / "blind_cases.xlsx"
DEFAULT_LABELS_PATH = PROJECT_ROOT / "data" / "blind" / "blind_labels.json"

BASE_MODES: list[tuple[str, str]] = [
    ("regex_only", "never"),
    ("llm_only", "only"),
    ("regex_plus_llm", "always"),
]
AUTO_MODE: tuple[str, str] = ("auto", "auto")
PREFERRED_LANGUAGES = ("English", "Tamil", "Tanglish")

_FALLBACK_HEADERS: dict[str, str] = {
    "complaint_id": "Complaint ID",
    "language": "Language",
    "crime_additional_info": "Crime Additional Information",
    "suspect_url": "Suspect Website/URL",
    "suspect_payment": "Suspect Payment ID",
    "suspect_social": "Suspect Social/Handle",
    "suspect_phone": "Suspect Phone",
    "suspect_email": "Suspect Email",
}


@dataclass
class BlindModeResult:
    """Aggregated blind evaluation metrics for a single extraction mode."""

    name: str
    use_llm: str
    model_name: str
    total_complaints: int
    complaints_using_llm: int
    llm_calls: int
    total_seconds: float
    avg_seconds: float
    lang_counts: dict[str, list[int]]
    norm_lang_counts: dict[str, list[int]] = field(default_factory=dict)


_LINK_SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)
_URL_HOST_REST_RE = re.compile(r"^([^/?#]+)(.*)$")
_SOCIAL_HOST_RE = re.compile(
    r"^(?:www\.)?(?:t\.me|telegram\.me|telegram\.dog|instagram\.com|instagr\.am|facebook\.com|fb\.com|fb\.me)(?:/|$)",
    re.IGNORECASE,
)


def _extract_normalized_url_host(url_value: str) -> str:
    """Return lowercase hostname with leading 'www.' stripped for a URL value."""
    candidate = url_value.strip()
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    host = (urlparse(candidate).hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return host


def normalize_indicator(ind_type: str, value: str) -> tuple[str, str]:
    """Canonicalise an indicator value for normalized scoring while keeping type strict."""
    typ = ind_type.strip()
    val = value.strip()
    low = val.lower()

    if typ in ("phone", "whatsapp"):
        if "wa.me/" in low or "whatsapp.com" in low or low.startswith(("http://", "https://")):
            return typ, _LINK_SCHEME_RE.sub("", val).lower()
        digits = re.sub(r"\D", "", val)
        if len(digits) >= 10:
            return typ, digits[-10:]
        return typ, val

    if typ in ("telegram", "instagram", "facebook"):
        stripped = _LINK_SCHEME_RE.sub("", val)
        if _SOCIAL_HOST_RE.match(stripped):
            host, sep, rest = stripped.partition("/")
            return typ, f"{host.lower()}{sep}{rest}"
        return typ, val.lstrip("@").lower()

    if typ == "domain":
        domain = low
        if domain.startswith("www."):
            domain = domain[4:]
        return typ, domain

    if typ == "url":
        stripped = _LINK_SCHEME_RE.sub("", val)
        if "://" in stripped:
            return typ, stripped
        match = _URL_HOST_REST_RE.match(stripped)
        if match:
            host, rest = match.group(1).lower(), match.group(2)
            if rest == "/":
                rest = ""
            return typ, f"{host}{rest}"
        return typ, stripped

    return typ, val


def score_normalized_complaint(
    predicted: set[tuple[str, str]],
    expected: set[tuple[str, str]],
) -> tuple[set[tuple[str, str]], set[tuple[str, str]], set[tuple[str, str]]]:
    """Compute normalized (TP, FP, FN) sets for a single complaint."""
    norm_expected = {normalize_indicator(t, v) for t, v in expected}
    norm_predicted_raw = {normalize_indicator(t, v) for t, v in predicted}

    predicted_url_hosts = {
        _extract_normalized_url_host(v)
        for t, v in predicted
        if t == "url"
    }
    predicted_url_hosts.discard("")

    norm_predicted = {
        (t, v)
        for t, v in norm_predicted_raw
        if not (
            t == "domain"
            and v in predicted_url_hosts
            and ("domain", v) not in norm_expected
        )
    }

    matched = norm_predicted & norm_expected
    fps = norm_predicted - norm_expected
    fns = norm_expected - norm_predicted
    return matched, fps, fns


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return precision, recall, f1


def _clean_cell(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _parse_labels(labels_path: Path) -> dict[str, dict[str, Any]]:
    payload = json.loads(labels_path.read_text(encoding="utf-8"))
    if isinstance(payload, dict) and isinstance(payload.get("complaints"), list):
        by_id: dict[str, dict[str, Any]] = {}
        for row in payload["complaints"]:
            cid = _clean_cell(row.get("complaint_id"))
            if cid:
                by_id[cid] = row
        return by_id
    if isinstance(payload, dict):
        by_id = {}
        for cid, entry in payload.items():
            if isinstance(entry, list):
                by_id[str(cid).strip()] = {"complaint_id": str(cid).strip(), "indicators": entry}
            elif isinstance(entry, dict):
                by_id[str(cid).strip()] = entry
        return by_id
    raise ValueError(f"Unsupported blind labels format in {labels_path}")


def load_blind_dataset(xlsx_path: Path, labels_path: Path) -> list[dict[str, Any]]:
    """Load blind complaints from XLSX using detect_column_mapping and match JSON labels."""
    label_by_id = _parse_labels(labels_path)

    wb = load_workbook(xlsx_path, data_only=True)
    try:
        ws = wb.active
        rows_iter = ws.iter_rows(values_only=True)
        try:
            raw_headers = next(rows_iter)
        except StopIteration as exc:
            raise ValueError(f"Workbook {xlsx_path} is empty.") from exc

        headers = [_clean_cell(h) for h in raw_headers]
        col_map = detect_column_mapping(headers)
        header_set = set(headers)

        def _col_for(field: str) -> str | None:
            mapped = col_map.get(field)
            if mapped:
                return mapped
            fallback = _FALLBACK_HEADERS.get(field)
            return fallback if fallback and fallback in header_set else None

        cid_col = _col_for("complaint_id")
        lang_col = _col_for("language")
        text_col = _col_for("crime_additional_info")
        if not cid_col:
            raise ValueError(
                f"Could not detect a Complaint ID column in {xlsx_path} headers: {headers}"
            )
        if not text_col:
            raise ValueError(
                f"Could not detect a narrative/Crime Additional Information column in {xlsx_path} headers: {headers}"
            )

        dataset: list[dict[str, Any]] = []
        for row in rows_iter:
            if all(cell is None or _clean_cell(cell) == "" for cell in row):
                continue
            rec = dict(zip(headers, row))
            cid = _clean_cell(rec.get(cid_col))
            if cid not in label_by_id:
                raise ValueError(f"Complaint ID {cid!r} in {xlsx_path} missing from {labels_path}")

            gt_row = label_by_id[cid]
            lang = _clean_cell(rec.get(lang_col)) if lang_col else ""
            if not lang:
                lang = _clean_cell(gt_row.get("language")) or "Unknown"

            suspect_fields: dict[str, str] = {}
            for s_key in (
                "suspect_url",
                "suspect_payment",
                "suspect_social",
                "suspect_phone",
                "suspect_email",
            ):
                s_col = _col_for(s_key)
                suspect_fields[s_key] = _clean_cell(rec.get(s_col)) if s_col else ""

            dataset.append(
                {
                    "complaint_id": cid,
                    "language": lang,
                    "raw_text": str(rec.get(text_col) or ""),
                    "suspect_fields": suspect_fields,
                    "expected": {
                        (str(ind["type"]).strip(), str(ind["value"]).strip())
                        for ind in gt_row.get("indicators", [])
                    },
                }
            )
    finally:
        wb.close()

    if len(dataset) != len(label_by_id):
        raise ValueError(
            f"Row count mismatch: xlsx has {len(dataset)} rows, labels has {len(label_by_id)}"
        )
    return dataset


def evaluate_blind_mode(
    dataset: list[dict[str, Any]],
    mode_name: str,
    use_llm: str,
    llm_client: OllamaClient,
) -> BlindModeResult:
    """Run extraction over the blind dataset for one mode and compute aggregate metrics."""
    lang_counts: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    norm_lang_counts: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    total_calls = 0
    complaints_using_llm = 0
    total_seconds = 0.0

    for item in dataset:
        lang = item["language"]
        expected: set[tuple[str, str]] = item["expected"]

        t0 = time.perf_counter()
        extracted, calls_made = extract_indicators_with_meta(
            raw_text=item["raw_text"],
            suspect_fields=item["suspect_fields"],
            use_llm=use_llm,
            llm_client=llm_client if use_llm != "never" else None,
        )
        total_seconds += time.perf_counter() - t0
        total_calls += calls_made
        if calls_made > 0:
            complaints_using_llm += 1

        predicted = {(ind.type, ind.value) for ind in extracted}
        lang_counts[lang][0] += len(predicted & expected)
        lang_counts[lang][1] += len(predicted - expected)
        lang_counts[lang][2] += len(expected - predicted)

        n_matched, n_fps, n_fns = score_normalized_complaint(predicted, expected)
        norm_lang_counts[lang][0] += len(n_matched)
        norm_lang_counts[lang][1] += len(n_fps)
        norm_lang_counts[lang][2] += len(n_fns)

    avg_seconds = total_seconds / len(dataset) if dataset else 0.0
    return BlindModeResult(
        name=mode_name,
        use_llm=use_llm,
        model_name=llm_client.model,
        total_complaints=len(dataset),
        complaints_using_llm=complaints_using_llm,
        llm_calls=total_calls,
        total_seconds=total_seconds,
        avg_seconds=avg_seconds,
        lang_counts=dict(lang_counts),
        norm_lang_counts=dict(norm_lang_counts),
    )


def _ordered_languages(lang_counts: dict[str, list[int]]) -> list[str]:
    ordered = [lang for lang in PREFERRED_LANGUAGES if lang in lang_counts]
    extras = sorted(lang for lang in lang_counts if lang not in PREFERRED_LANGUAGES)
    return ordered + extras


def print_blind_report(dataset: list[dict[str, Any]], results: list[BlindModeResult]) -> None:
    """Print aggregate blind evaluation metrics per language and overall."""
    total_gt = sum(len(item["expected"]) for item in dataset)
    print("=" * 88)
    print("RESILEX BLIND EVALUATION REPORT")
    print("BLIND EVALUATION ONLY - DO NOT TUNE ANY RULE, REGEX, PROMPT, OR THRESHOLD USING THE BLIND SET.")
    print(f"Complaints: {len(dataset)} | Ground-Truth Indicators: {total_gt}")
    print(f"Configured Ollama Model: {settings.OLLAMA_MODEL} (base URL: {settings.OLLAMA_BASE_URL})")
    print("=" * 88)

    for res in results:
        print(f"\n--- Mode: {res.name} (use_llm={res.use_llm!r}) ---")
        print(
            f"Ollama Model: {res.model_name} | "
            f"Complaints Using LLM: {res.complaints_using_llm}/{res.total_complaints} | "
            f"LLM Calls: {res.llm_calls} | "
            f"Total Time: {res.total_seconds:.2f}s | Avg/Complaint: {res.avg_seconds:.3f}s"
        )
        for lang in _ordered_languages(res.lang_counts):
            stp, sfp, sfn = res.lang_counts[lang]
            sp, sr, sf1 = _prf(stp, sfp, sfn)
            ntp, nfp, nfn = res.norm_lang_counts.get(lang, [0, 0, 0])
            np, nr, nf1 = _prf(ntp, nfp, nfn)
            print(
                f"  {lang:<10} | "
                f"Strict P={sp:.4f} R={sr:.4f} F1={sf1:.4f} ({stp}/{sfp}/{sfn}) | "
                f"Norm P={np:.4f} R={nr:.4f} F1={nf1:.4f} ({ntp}/{nfp}/{nfn})"
            )
        ostp = sum(v[0] for v in res.lang_counts.values())
        osfp = sum(v[1] for v in res.lang_counts.values())
        osfn = sum(v[2] for v in res.lang_counts.values())
        osp, osr, osf1 = _prf(ostp, osfp, osfn)
        ontp = sum(v[0] for v in res.norm_lang_counts.values())
        onfp = sum(v[1] for v in res.norm_lang_counts.values())
        onfn = sum(v[2] for v in res.norm_lang_counts.values())
        onp, onr, onf1 = _prf(ontp, onfp, onfn)
        print(
            f"  {'Overall':<10} | "
            f"Strict P={osp:.4f} R={osr:.4f} F1={osf1:.4f} ({ostp}/{osfp}/{osfn}) | "
            f"Norm P={onp:.4f} R={onr:.4f} F1={onf1:.4f} ({ontp}/{onfp}/{onfn})"
        )


def _validate_blind_paths(xlsx_path: Path, labels_path: Path) -> list[str]:
    missing: list[str] = []
    if not xlsx_path.is_file():
        missing.append(f"Blind workbook not found: {xlsx_path}")
    if not labels_path.is_file():
        missing.append(f"Blind labels JSON not found: {labels_path}")
    return missing


def run_blind_evaluation(
    xlsx_path: Path,
    labels_path: Path,
    *,
    include_auto: bool = False,
    llm_client: OllamaClient | None = None,
) -> tuple[list[dict[str, Any]], list[BlindModeResult]]:
    """Load blind data and run the blind evaluation suite once."""
    dataset = load_blind_dataset(xlsx_path, labels_path)
    client = llm_client or OllamaClient()
    modes = list(BASE_MODES)
    if include_auto:
        modes.insert(1, AUTO_MODE)

    results = [
        evaluate_blind_mode(dataset, mode_name, use_llm, client)
        for mode_name, use_llm in modes
    ]
    return dataset, results


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(
        description=(
            "BLIND EVALUATION ONLY - Run regex_only, llm_only, and regex_plus_llm "
            "once on a held-out blind evaluation set."
        )
    )
    parser.add_argument(
        "--xlsx",
        type=Path,
        default=DEFAULT_XLSX_PATH,
        help="Path to blind complaints .xlsx file (default: data/blind/blind_cases.xlsx)",
    )
    parser.add_argument(
        "--labels",
        type=Path,
        default=DEFAULT_LABELS_PATH,
        help="Path to blind ground-truth .json file (default: data/blind/blind_labels.json)",
    )
    parser.add_argument(
        "--include-auto",
        action="store_true",
        help="Also run use_llm='auto' alongside regex_only, llm_only, and regex_plus_llm.",
    )
    args = parser.parse_args(argv)

    missing = _validate_blind_paths(args.xlsx, args.labels)
    if missing:
        print("ERROR: Blind evaluation files are not present yet:", file=sys.stderr)
        for line in missing:
            print(f"  - {line}", file=sys.stderr)
        print(
            "\nPlace your held-out blind set at data/blind/blind_cases.xlsx and "
            "data/blind/blind_labels.json,\n"
            "or pass explicit paths via --xlsx <path> --labels <path>.\n"
            "Note: Do NOT tune any rule, regex, prompt, or threshold using the blind set.",
            file=sys.stderr,
        )
        return 1

    llm_client = OllamaClient()
    if not llm_client.is_available():
        print(
            f"ERROR: Local Ollama is not reachable at {llm_client.base_url}. "
            f"Start Ollama with {llm_client.model} before running blind evaluation.",
            file=sys.stderr,
        )
        return 1

    dataset, results = run_blind_evaluation(
        args.xlsx,
        args.labels,
        include_auto=args.include_auto,
        llm_client=llm_client,
    )
    print_blind_report(dataset, results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
