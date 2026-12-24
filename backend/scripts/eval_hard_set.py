"""Benchmark regex_only, auto, llm_only, and regex_plus_llm on data/sample/hard_cases.xlsx."""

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

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from agents.extraction import extract_indicators_with_meta  # noqa: E402
from app.config import settings  # noqa: E402
from services.llm import OllamaClient  # noqa: E402

DEFAULT_XLSX_PATH = PROJECT_ROOT / "data" / "sample" / "hard_cases.xlsx"
DEFAULT_LABELS_PATH = PROJECT_ROOT / "data" / "sample" / "hard_labels.json"

MODES: list[tuple[str, str]] = [
    ("regex_only", "never"),
    ("auto", "auto"),
    ("llm_only", "only"),
    ("regex_plus_llm", "always"),
]
LANGUAGES = ("English", "Tamil", "Tanglish")


@dataclass(frozen=True)
class IndicatorError:
    """Single false positive or false negative record."""

    complaint_id: str
    language: str
    ind_type: str
    value: str
    snippet: str


@dataclass
class ModeResult:
    """Aggregated evaluation results for a single extraction mode."""

    name: str
    use_llm: str
    model_name: str
    total_complaints: int
    complaints_using_llm: int
    llm_calls: int
    total_seconds: float
    avg_seconds: float
    lang_counts: dict[str, list[int]]
    tp_keys: set[tuple[str, str, str]]
    false_positives: list[IndicatorError]
    false_negatives: list[IndicatorError]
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


def _make_snippet(text: str, max_len: int = 140) -> str:
    compact = " ".join((text or "").split())
    if len(compact) <= max_len:
        return compact
    return compact[: max_len - 3] + "..."


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return precision, recall, f1


def load_hard_dataset(xlsx_path: Path, labels_path: Path) -> list[dict[str, Any]]:
    """Load complaints from hard_cases.xlsx and match ground-truth indicators from hard_labels.json."""
    labels_payload = json.loads(labels_path.read_text(encoding="utf-8"))
    label_by_id: dict[str, dict[str, Any]] = {
        row["complaint_id"]: row for row in labels_payload["complaints"]
    }

    wb = load_workbook(xlsx_path, data_only=True)
    ws = wb.active
    rows_iter = ws.iter_rows(values_only=True)
    headers = [str(h) for h in next(rows_iter)]

    dataset: list[dict[str, Any]] = []
    for row in rows_iter:
        if all(cell is None for cell in row):
            continue
        rec = dict(zip(headers, row))
        cid = str(rec["Complaint ID"]).strip()
        if cid not in label_by_id:
            raise ValueError(f"Complaint ID {cid!r} in {xlsx_path} missing from {labels_path}")

        gt_row = label_by_id[cid]
        suspect_fields = {
            "suspect_url": str(rec.get("Suspect Website/URL") or "").strip(),
            "suspect_payment": str(rec.get("Suspect Payment ID") or "").strip(),
            "suspect_social": str(rec.get("Suspect Social/Handle") or "").strip(),
            "suspect_phone": str(rec.get("Suspect Phone") or "").strip(),
        }
        dataset.append(
            {
                "complaint_id": cid,
                "language": str(rec["Language"]).strip(),
                "category": str(rec["Category"]).strip(),
                "raw_text": str(rec["Crime Additional Information"] or ""),
                "suspect_fields": suspect_fields,
                "expected": {
                    (ind["type"], ind["value"]) for ind in gt_row["indicators"]
                },
            }
        )

    if len(dataset) != len(label_by_id):
        raise ValueError(
            f"Row count mismatch: xlsx has {len(dataset)} rows, labels has {len(label_by_id)}"
        )
    return dataset


def evaluate_mode(
    dataset: list[dict[str, Any]],
    mode_name: str,
    use_llm: str,
    llm_client: OllamaClient,
) -> ModeResult:
    """Run extraction over all complaints for one mode and compute metrics & error lists."""
    lang_counts: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    norm_lang_counts: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    tp_keys: set[tuple[str, str, str]] = set()
    false_positives: list[IndicatorError] = []
    false_negatives: list[IndicatorError] = []
    total_calls = 0
    complaints_using_llm = 0
    total_seconds = 0.0

    for item in dataset:
        cid = item["complaint_id"]
        lang = item["language"]
        raw_text = item["raw_text"]
        suspect_fields = item["suspect_fields"]
        expected: set[tuple[str, str]] = item["expected"]
        snippet = _make_snippet(raw_text)

        t0 = time.perf_counter()
        extracted, calls_made = extract_indicators_with_meta(
            raw_text=raw_text,
            suspect_fields=suspect_fields,
            use_llm=use_llm,
            llm_client=llm_client if use_llm != "never" else None,
        )
        total_seconds += time.perf_counter() - t0
        total_calls += calls_made
        if calls_made > 0:
            complaints_using_llm += 1

        predicted = {(ind.type, ind.value) for ind in extracted}
        matched = predicted & expected
        fps = sorted(predicted - expected)
        fns = sorted(expected - predicted)

        lang_counts[lang][0] += len(matched)
        lang_counts[lang][1] += len(fps)
        lang_counts[lang][2] += len(fns)

        n_matched, n_fps, n_fns = score_normalized_complaint(predicted, expected)
        norm_lang_counts[lang][0] += len(n_matched)
        norm_lang_counts[lang][1] += len(n_fps)
        norm_lang_counts[lang][2] += len(n_fns)

        for ind_type, ind_val in matched:
            tp_keys.add((cid, ind_type, ind_val))
        for ind_type, ind_val in fps:
            false_positives.append(
                IndicatorError(cid, lang, ind_type, ind_val, snippet)
            )
        for ind_type, ind_val in fns:
            false_negatives.append(
                IndicatorError(cid, lang, ind_type, ind_val, snippet)
            )

    avg_seconds = total_seconds / len(dataset) if dataset else 0.0
    return ModeResult(
        name=mode_name,
        use_llm=use_llm,
        model_name=llm_client.model,
        total_complaints=len(dataset),
        complaints_using_llm=complaints_using_llm,
        llm_calls=total_calls,
        total_seconds=total_seconds,
        avg_seconds=avg_seconds,
        lang_counts=dict(lang_counts),
        tp_keys=tp_keys,
        false_positives=false_positives,
        false_negatives=false_negatives,
        norm_lang_counts=dict(norm_lang_counts),
    )


def _overall_counts(res: ModeResult) -> tuple[int, int, int]:
    tp = sum(v[0] for v in res.lang_counts.values())
    fp = sum(v[1] for v in res.lang_counts.values())
    fn = sum(v[2] for v in res.lang_counts.values())
    return tp, fp, fn


def print_report(dataset: list[dict[str, Any]], results: list[ModeResult]) -> None:
    """Print full benchmark metrics, cross-mode comparison, and all FPs/FNs."""
    total_gt = sum(len(item["expected"]) for item in dataset)
    zero_ind_rows = sum(1 for item in dataset if not item["expected"])
    print("=" * 88)
    print("RESILEX Hard-Set Extraction Benchmark")
    print(f"Complaints: {len(dataset)} (including {zero_ind_rows} zero-indicator decoy rows)")
    print(f"Total Ground-Truth Indicators: {total_gt}")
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
        for lang in LANGUAGES:
            stp, sfp, sfn = res.lang_counts.get(lang, [0, 0, 0])
            sp, sr, sf1 = _prf(stp, sfp, sfn)
            ntp, nfp, nfn = res.norm_lang_counts.get(lang, [0, 0, 0])
            np, nr, nf1 = _prf(ntp, nfp, nfn)
            print(
                f"  {lang:<8} | "
                f"Strict P={sp:.4f} R={sr:.4f} F1={sf1:.4f} ({stp}/{sfp}/{sfn}) | "
                f"Norm P={np:.4f} R={nr:.4f} F1={nf1:.4f} ({ntp}/{nfp}/{nfn})"
            )
        ostp, osfp, osfn = _overall_counts(res)
        osp, osr, osf1 = _prf(ostp, osfp, osfn)
        ontp = sum(v[0] for v in res.norm_lang_counts.values())
        onfp = sum(v[1] for v in res.norm_lang_counts.values())
        onfn = sum(v[2] for v in res.norm_lang_counts.values())
        onp, onr, onf1 = _prf(ontp, onfp, onfn)
        print(
            f"  {'Overall':<8} | "
            f"Strict P={osp:.4f} R={osr:.4f} F1={osf1:.4f} ({ostp}/{osfp}/{osfn}) | "
            f"Norm P={onp:.4f} R={onr:.4f} F1={onf1:.4f} ({ontp}/{onfp}/{onfn})"
        )

    by_name = {res.name: res for res in results}
    if {"regex_only", "llm_only", "regex_plus_llm"}.issubset(by_name):
        rx = by_name["regex_only"]
        lm = by_name["llm_only"]
        cb = by_name["regex_plus_llm"]

        rx_only_hits = sorted(rx.tp_keys - lm.tp_keys)
        lm_only_hits = sorted(lm.tp_keys - rx.tp_keys)
        cb_over_rx = sorted(cb.tp_keys - rx.tp_keys)
        cb_over_lm = sorted(cb.tp_keys - lm.tp_keys)

        print("\n" + "=" * 88)
        print("Cross-Mode Unique Indicator Comparison (True Positives)")
        print("=" * 88)
        print(f"Found by regex_only, MISSED by llm_only ({len(rx_only_hits)}):")
        for cid, ind_type, val in rx_only_hits:
            print(f"  - [{cid}] ({ind_type}) {val}")

        print(f"\nFound by llm_only, MISSED by regex_only ({len(lm_only_hits)}):")
        for cid, ind_type, val in lm_only_hits:
            print(f"  - [{cid}] ({ind_type}) {val}")

        print(f"\nGains of regex_plus_llm over regex_only (+{len(cb_over_rx)} TP):")
        for cid, ind_type, val in cb_over_rx:
            print(f"  - [{cid}] ({ind_type}) {val}")

        print(f"\nGains of regex_plus_llm over llm_only (+{len(cb_over_lm)} TP):")
        for cid, ind_type, val in cb_over_lm:
            print(f"  - [{cid}] ({ind_type}) {val}")

    for res in results:
        print("\n" + "=" * 88)
        print(f"Detailed Errors for {res.name}: {len(res.false_positives)} FP, {len(res.false_negatives)} FN")
        print("=" * 88)
        print(f"FALSE POSITIVES ({len(res.false_positives)}):")
        if not res.false_positives:
            print("  (none)")
        for err in res.false_positives:
            print(
                f"  FP | {err.complaint_id} | {err.language:<8} | {err.ind_type:<13} | "
                f"{err.value} | snippet={err.snippet!r}"
            )

        print(f"\nFALSE NEGATIVES ({len(res.false_negatives)}):")
        if not res.false_negatives:
            print("  (none)")
        for err in res.false_negatives:
            print(
                f"  FN | {err.complaint_id} | {err.language:<8} | {err.ind_type:<13} | "
                f"{err.value} | snippet={err.snippet!r}"
            )


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(description="Evaluate extraction modes on hard_cases.xlsx.")
    parser.add_argument("--xlsx", type=Path, default=DEFAULT_XLSX_PATH)
    parser.add_argument("--labels", type=Path, default=DEFAULT_LABELS_PATH)
    args = parser.parse_args()

    dataset = load_hard_dataset(args.xlsx, args.labels)
    llm_client = OllamaClient()
    if not llm_client.is_available():
        print(
            f"ERROR: Local Ollama is not reachable at {llm_client.base_url}. "
            "Start Ollama with qwen2.5:7b-instruct before running this benchmark.",
            file=sys.stderr,
        )
        return 1

    results = [
        evaluate_mode(dataset, mode_name, use_llm, llm_client)
        for mode_name, use_llm in MODES
    ]
    print_report(dataset, results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
