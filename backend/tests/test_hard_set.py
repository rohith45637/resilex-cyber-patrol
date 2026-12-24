"""Tests for the 40-row independent hard set and general Phase 2 hardening fixes."""

from __future__ import annotations

import ast
from collections import Counter, defaultdict
import importlib.util
import json
from pathlib import Path
import sys

import httpx
from openpyxl import Workbook, load_workbook
import pytest

from agents.extraction import (
    ExtractedIndicator,
    _needs_llm_fallback,
    extract_indicators,
    extract_indicators_with_meta,
)
from app.config import PROJECT_ROOT, get_extraction_config, settings
from services.llm import OllamaClient

HARD_XLSX_PATH = PROJECT_ROOT / "data" / "sample" / "hard_cases.xlsx"
HARD_LABELS_PATH = PROJECT_ROOT / "data" / "sample" / "hard_labels.json"
GENERATE_HARD_CASES_PATH = PROJECT_ROOT / "backend" / "scripts" / "generate_hard_cases.py"


def _load_hard_cases_rows() -> list[dict[str, object]]:
    wb = load_workbook(HARD_XLSX_PATH, data_only=True)
    ws = wb.active
    rows_iter = ws.iter_rows(values_only=True)
    headers = [str(h) for h in next(rows_iter)]
    records: list[dict[str, object]] = []
    for row in rows_iter:
        if all(cell is None for cell in row):
            continue
        records.append(dict(zip(headers, row)))
    wb.close()
    return records


def test_hard_dataset_exists_distribution_and_zero_extractor_dependency() -> None:
    """Verify hard_cases.xlsx, hard_labels.json, and zero agents.extraction import in generator."""
    assert HARD_XLSX_PATH.is_file(), f"Missing {HARD_XLSX_PATH}"
    assert HARD_LABELS_PATH.is_file(), f"Missing {HARD_LABELS_PATH}"
    assert GENERATE_HARD_CASES_PATH.is_file(), f"Missing {GENERATE_HARD_CASES_PATH}"

    rows = _load_hard_cases_rows()
    assert len(rows) == 40
    lang_counts = Counter(str(r["Language"]).strip() for r in rows)
    assert lang_counts == {"English": 14, "Tamil": 13, "Tanglish": 13}

    labels_payload = json.loads(HARD_LABELS_PATH.read_text(encoding="utf-8"))
    assert labels_payload["total_complaints"] == 40
    assert labels_payload["language_counts"] == {"English": 14, "Tamil": 13, "Tanglish": 13}
    assert len(labels_payload["complaints"]) == 40

    # AST & source verification: generate_hard_cases.py must never import agents.extraction or regex extractors
    source = GENERATE_HARD_CASES_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported_modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.append(node.module)
    assert not any(
        mod == "agents.extraction"
        or mod.startswith("agents.extraction.")
        or mod == "agents"
        or mod.startswith("agents.")
        or mod == "services.llm"
        for mod in imported_modules
    ), f"Forbidden extractor import in generate_hard_cases.py: {imported_modules}"


def test_hard_set_zero_indicator_decoys_produce_no_false_positives() -> None:
    """Zero-indicator decoy rows in hard_labels.json must produce 0 false positives in regex mode."""
    labels_payload = json.loads(HARD_LABELS_PATH.read_text(encoding="utf-8"))
    decoys = [row for row in labels_payload["complaints"] if not row["indicators"]]
    assert len(decoys) == 5

    for item in decoys:
        extracted = extract_indicators(
            raw_text=item["raw_text"],
            suspect_fields=item["suspect_fields"],
            use_llm="never",
        )
        assert extracted == [], (
            f"Decoy {item['complaint_id']} produced false positives: "
            f"{[(i.type, i.value) for i in extracted]}"
        )


def test_hard_set_regex_precision_and_recall_floors() -> None:
    """Verify regex-only mode achieves >= 0.90 precision and recall overall and per language."""
    labels_payload = json.loads(HARD_LABELS_PATH.read_text(encoding="utf-8"))
    complaints = labels_payload["complaints"]
    assert len(complaints) == 40

    counts: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])  # [TP, FP, FN]
    for item in complaints:
        extracted = extract_indicators(
            raw_text=item["raw_text"],
            suspect_fields=item["suspect_fields"],
            use_llm="never",
        )
        predicted = {(ind.type, ind.value) for ind in extracted}
        expected = {(ind["type"], ind["value"]) for ind in item["indicators"]}
        lang = item["language"]
        counts[lang][0] += len(predicted & expected)
        counts[lang][1] += len(predicted - expected)
        counts[lang][2] += len(expected - predicted)

    total_tp = total_fp = total_fn = 0
    for lang in ("English", "Tamil", "Tanglish"):
        tp, fp, fn = counts[lang]
        total_tp += tp
        total_fp += fp
        total_fn += fn
        precision = tp / (tp + fp) if (tp + fp) else 1.0
        recall = tp / (tp + fn) if (tp + fn) else 1.0
        assert precision >= 0.90, f"{lang} regex precision {precision:.4f} < 0.90"
        assert recall >= 0.90, f"{lang} regex recall {recall:.4f} < 0.90"

    overall_p = total_tp / (total_tp + total_fp)
    overall_r = total_tp / (total_tp + total_fn)
    assert overall_p >= 0.90
    assert overall_r >= 0.90


def test_general_spaced_scheme_and_schemeless_url_with_path() -> None:
    """Extract space-padded URL schemes and scheme-less URLs with paths."""
    text = (
        "Open https : // verify - kyc . example / step1 or hxxp : // axis - portal . example / pan . "
        "Also saw www.tn-equity-vip.example/ipo and easy-loan-tn.example/apply today."
    )
    found = {(i.type, i.value) for i in extract_indicators(text, use_llm="never")}

    assert ("url", "https://verify-kyc.example/step1") in found
    assert ("domain", "verify-kyc.example") in found
    assert ("url", "http://axis-portal.example/pan") in found
    assert ("domain", "axis-portal.example") in found
    assert ("url", "https://www.tn-equity-vip.example/ipo") in found
    assert ("domain", "tn-equity-vip.example") in found
    assert ("url", "https://easy-loan-tn.example/apply") in found
    assert ("domain", "easy-loan-tn.example") in found


def test_general_unlabeled_atless_handles_and_tamil_typo_whatsapp_labels() -> None:
    """Extract @-less labeled social handles and Tamil/typo WhatsApp numbers without phone duplication."""
    text = (
        "Saw Instagram page chennai_deals_demo and டெலிகிராம் ஐடி stock_tips_tn_demo "
        "and Facebook page fast_cash_tn_demo. "
        "Message watsapp no +91 90000 00205 or வாட்ஸ்அப் எண் +91 90000 00216."
    )
    found = {(i.type, i.value) for i in extract_indicators(text, use_llm="never")}

    assert ("instagram", "@chennai_deals_demo") in found
    assert ("telegram", "@stock_tips_tn_demo") in found
    assert ("facebook", "@fast_cash_tn_demo") in found
    assert ("whatsapp", "+919000000205") in found
    assert ("whatsapp", "+919000000216") in found
    assert ("phone", "+919000000205") not in found
    assert ("phone", "+919000000216") not in found


def test_general_labeled_social_handles_with_filler_words_and_separators() -> None:
    """Extract social handles across filler words, separators, Tamil labels, and stop-word guards."""
    text = (
        "Enakku instagram la avaroda id : craft_deals_tn, telegram id - metro_alerts_demo, "
        "insta username: silk_saree_hub, and facebook page madurai_bakery_promo anupinanga. "
        "Also டெலிகிராம் அவரோட கணக்கு : tn_gold_signal and இன்ஸ்டாகிராம் ஐடி - @kovai_gadget_zone. "
        "My instagram account was closed and facebook page reported today; call telegram id: 9845123456."
    )
    found = {(i.type, i.value) for i in extract_indicators(text, use_llm="never")}

    assert ("instagram", "@craft_deals_tn") in found
    assert ("telegram", "@metro_alerts_demo") in found
    assert ("instagram", "@silk_saree_hub") in found
    assert ("facebook", "@madurai_bakery_promo") in found
    assert ("telegram", "@tn_gold_signal") in found
    assert ("instagram", "@kovai_gadget_zone") in found
    assert ("phone", "+919845123456") in found

    social_vals = {val for typ, val in found if typ in {"instagram", "telegram", "facebook"}}
    assert "@closed" not in social_vals
    assert "@reported" not in social_vals
    assert "@9845123456" not in social_vals


def test_general_whatsapp_context_window_and_grouped_spacing() -> None:
    """Classify phones within 5 words of WhatsApp as whatsapp across grouped spacing and keep distant phones as phone."""
    text = (
        "Contact whatsap la avanga number 9047 556 612 or wp la msg anupunga +91 98450 12345. "
        "Also 09176 445 890 la WA msg pannanga. "
        "Tamil: 94 43 11 22 33 என்ற வாட்ஸ்அப் எண் matrum வாட்ஸ் ஆப் நம்பர் +91 98401 77889. "
        "Or ping wa.me/919000000299 or call 98402 33445. "
        "I saw a whatsapp status about jobs and later a stranger called from 98403 55667. "
        "Msg on whatsapp. Later call 98404 66778."
    )
    found = {(i.type, i.value) for i in extract_indicators(text, use_llm="never")}

    expected_wa = [
        "+919047556612",
        "+919845012345",
        "+919176445890",
        "+919443112233",
        "+919840177889",
    ]
    for num in expected_wa:
        assert ("whatsapp", num) in found
        assert ("phone", num) not in found

    assert ("whatsapp", "wa.me/919000000299") in found
    for call_num in ("+919840233445", "+919840355667", "+919840466778"):
        assert ("phone", call_num) in found
        assert ("whatsapp", call_num) not in found


def test_general_bank_account_ord_exclusion_and_spoken_word_phones() -> None:
    """Extract A/c No, exclude ORD-/Ref/UTR/PIN decoys from phones, and decode spoken-word phones."""
    text = (
        "Transferred from A/c No: 309812345678 near PIN 600020 under Order ID ORD-2026-519082 "
        "and UTR 319482756104. Scammer called from nine zero zero zero zero zero zero two zero two."
    )
    found = {(i.type, i.value) for i in extract_indicators(text, use_llm="never")}

    assert ("other_id", "309812345678") in found
    assert ("phone", "+919000000202") in found
    # ORD-2026-519082 digits (2026519082) and UTR (319482756104) must NOT be extracted as phone
    phone_vals = [val for typ, val in found if typ == "phone"]
    assert phone_vals == ["+919000000202"]


def test_use_llm_only_and_extract_indicators_with_meta_call_counting() -> None:
    """Verify use_llm='only' skips regex, tracks retry HTTP attempts, and filters hallucinations."""
    calls = {"count": 0}

    def _handler(_request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        if calls["count"] == 1:
            return httpx.Response(200, json={"message": {"content": "{not-json"}})
        return httpx.Response(
            200,
            json={
                "message": {
                    "content": json.dumps(
                        {
                            "indicators": [
                                {"type": "url", "value": "https://scam-portal.example/pay", "confidence": 0.9},
                                {"type": "phone", "value": "+919000000202", "confidence": 0.85},
                                {"type": "upi_id", "value": "fake.hallucinated@ybl", "confidence": 0.99},
                            ]
                        }
                    )
                }
            },
        )

    # Note: 9000000202 appears only as spoken words, and scammer@ybl would have been caught by regex
    # if regex had run. Under use_llm="only", regex-only items (scammer@ybl) must NOT appear.
    text = (
        "Visit https://scam-portal.example/pay or pay scammer@ybl. "
        "Caller used nine zero zero zero zero zero zero two zero two."
    )
    with httpx.Client(transport=httpx.MockTransport(_handler)) as http_client:
        client = OllamaClient(http_client=http_client)
        extracted, llm_calls_made = extract_indicators_with_meta(
            raw_text=text,
            use_llm="only",
            llm_client=client,
        )

    assert calls["count"] == 2
    assert llm_calls_made == 2
    pairs = {(i.type, i.value) for i in extracted}
    methods = {i.extraction_method for i in extracted}
    assert methods == {"llm"}
    assert ("url", "https://scam-portal.example/pay") in pairs
    assert ("domain", "scam-portal.example") in pairs
    assert ("phone", "+919000000202") in pairs
    # Regex-only item skipped because use_llm="only"
    assert ("upi_id", "scammer@ybl") not in pairs
    # Hallucinated item rejected by _passes_hallucination_check
    assert ("upi_id", "fake.hallucinated@ybl") not in pairs


def test_merge_rules_regex_wins_structured_and_overlapping_spans() -> None:
    """Regex must win for structured types and block overlapping LLM additions/overwrites."""
    text = (
        "Send Rs 4999 via https://sbi-kyc-check.example/login or UPI help.sbi@ybl. "
        "Email help.sbi@gmail.com, IFSC SBIN0004812, wallet bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh, "
        "WhatsApp watsapp no +91 90000 00205, or call +91 90000 00201."
    )
    llm_payload = {
        "indicators": [
            # Attempt to overwrite / re-emit structured types on overlapping regex spans
            {"type": "url", "value": "https://sbi-kyc-check.example/login", "confidence": 0.99},
            {"type": "upi_id", "value": "help.sbi@ybl", "confidence": 0.99},
            {"type": "email", "value": "help.sbi@gmail.com", "confidence": 0.99},
            {"type": "other_id", "value": "SBIN0004812", "confidence": 0.99},
            {
                "type": "crypto_wallet",
                "value": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
                "confidence": 0.99,
            },
            # Attempt to re-emit WhatsApp number as 'phone' on an overlapping regex span
            {"type": "phone", "value": "+919000000205", "confidence": 0.99},
            {"type": "phone", "value": "9000000201", "confidence": 0.99},
        ]
    }
    with httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"message": {"content": json.dumps(llm_payload)}}))) as http_client:
        client = OllamaClient(http_client=http_client)
        extracted, calls_made = extract_indicators_with_meta(
            raw_text=text,
            use_llm="always",
            llm_client=client,
        )

    assert calls_made == 1
    by_key = {(ind.type, ind.value): ind for ind in extracted}

    expected_regex_keys = [
        ("url", "https://sbi-kyc-check.example/login"),
        ("domain", "sbi-kyc-check.example"),
        ("upi_id", "help.sbi@ybl"),
        ("email", "help.sbi@gmail.com"),
        ("other_id", "SBIN0004812"),
        ("crypto_wallet", "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"),
        ("whatsapp", "+919000000205"),
        ("phone", "+919000000201"),
    ]
    for key in expected_regex_keys:
        assert key in by_key, f"Missing expected indicator {key}"
        assert by_key[key].extraction_method == "regex"

    # Overlapping LLM phone on WhatsApp span must be rejected
    assert ("phone", "+919000000205") not in by_key


def test_merge_rules_drops_truncated_llm_url_and_bare_social_domains() -> None:
    """Truncated LLM URLs and bare social platform hosts must be dropped."""
    text = (
        "Pay fee at https://cash-emi-app.example/fee or join fb.com/madurai.jobs.demo, "
        "facebook.com/tn.wfh.jobs.demo, instagram.com/scam_shop_demo, "
        "t.me/nifty_calls_demo, telegram.me/equity_demo, and wa.me/919000000223."
    )
    llm_payload = {
        "indicators": [
            {"type": "url", "value": "https://cash-emi-app.example", "confidence": 0.95},
            {"type": "domain", "value": "facebook.com", "confidence": 0.95},
            {"type": "domain", "value": "fb.com", "confidence": 0.95},
            {"type": "domain", "value": "instagram.com", "confidence": 0.95},
            {"type": "domain", "value": "t.me", "confidence": 0.95},
            {"type": "domain", "value": "wa.me", "confidence": 0.95},
            {"type": "domain", "value": "telegram.me", "confidence": 0.95},
        ]
    }
    with httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"message": {"content": json.dumps(llm_payload)}}))) as http_client:
        client = OllamaClient(http_client=http_client)
        extracted, calls_made = extract_indicators_with_meta(
            raw_text=text,
            use_llm="always",
            llm_client=client,
        )

    assert calls_made == 1
    found = {(ind.type, ind.value) for ind in extracted}

    # Longer regex URL wins; truncated LLM URL is dropped
    assert ("url", "https://cash-emi-app.example/fee") in found
    assert ("domain", "cash-emi-app.example") in found
    assert ("url", "https://cash-emi-app.example") not in found

    # Social links/profiles kept, bare social hosts as 'domain' dropped
    assert ("facebook", "fb.com/madurai.jobs.demo") in found
    assert ("facebook", "facebook.com/tn.wfh.jobs.demo") in found
    assert ("instagram", "instagram.com/scam_shop_demo") in found
    assert ("telegram", "t.me/nifty_calls_demo") in found
    assert ("telegram", "telegram.me/equity_demo") in found
    assert ("whatsapp", "wa.me/919000000223") in found

    for bare_host in ("facebook.com", "fb.com", "instagram.com", "t.me", "wa.me", "telegram.me"):
        assert ("domain", bare_host) not in found


def test_auto_mode_config_and_selective_llm_triggers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify rules.yaml extraction config and auto mode skipping vs. triggering rules."""
    monkeypatch.setattr(settings, "USE_LLM", None)
    monkeypatch.setattr(settings, "LLM_CONFIDENCE_THRESHOLD", None)
    monkeypatch.setattr(settings, "LLM_LONG_TEXT_CHARS", None)

    cfg = get_extraction_config()
    assert cfg["use_llm"] == "auto"
    assert cfg["llm_confidence_threshold"] == pytest.approx(0.85)
    assert cfg["llm_long_text_chars"] == 300

    calls = {"count": 0}

    def _counting_handler(_request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(200, json={"message": {"content": json.dumps({"indicators": []})}})

    with httpx.Client(transport=httpx.MockTransport(_counting_handler)) as http_client:
        client = OllamaClient(http_client=http_client)

        # 1. Clean regex hit on normal short text (<300 chars) -> LLM skipped
        clean_text = "Transferred money to help.sbi@ybl after call from +91 90000 00201."
        extracted_clean, calls_clean = extract_indicators_with_meta(
            raw_text=clean_text,
            use_llm=None,
            llm_client=client,
        )
        assert calls_clean == 0
        assert calls["count"] == 0
        assert ("upi_id", "help.sbi@ybl") in {(i.type, i.value) for i in extracted_clean}

        # 2. Zero regex hits -> LLM triggered
        _, calls_zero = extract_indicators_with_meta(
            raw_text="Victim lost money after trusting an unknown caller yesterday.",
            use_llm=None,
            llm_client=client,
        )
        assert calls_zero == 1
        assert calls["count"] == 1

        # 3. Long text (>= 300 chars) even with clean regex hit -> LLM triggered
        long_text = "Pay to help.sbi@ybl. " + ("victim waited for refund confirmation " * 10)
        assert len(long_text) >= 300
        _, calls_long = extract_indicators_with_meta(
            raw_text=long_text,
            use_llm=None,
            llm_client=client,
        )
        assert calls_long == 1
        assert calls["count"] == 2

        # 4. Low-confidence regex hit (< llm_confidence_threshold) -> LLM triggered
        low_conf_indicator = ExtractedIndicator(
            type="domain",
            value="demo-portal.example",
            extraction_method="regex",
            confidence=0.80,
        )
        assert _needs_llm_fallback(
            "Check demo-portal.example",
            [low_conf_indicator],
            confidence_threshold=0.85,
            long_text_chars=300,
        )
        monkeypatch.setattr(settings, "LLM_CONFIDENCE_THRESHOLD", 0.90)
        _, calls_low_conf = extract_indicators_with_meta(
            raw_text="Open fake-staking.example/apply now.",
            use_llm=None,
            llm_client=client,
        )
        assert calls_low_conf == 1
        assert calls["count"] == 3


def test_eval_blind_script_end_to_end_and_missing_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Test scripts/eval_blind.py with temp blind files and mocked OllamaClient without touching data/blind/."""
    eval_blind_path = PROJECT_ROOT / "scripts" / "eval_blind.py"
    assert eval_blind_path.is_file()
    spec = importlib.util.spec_from_file_location("eval_blind", eval_blind_path)
    assert spec is not None and spec.loader is not None
    eval_blind = importlib.util.module_from_spec(spec)
    sys.modules["eval_blind"] = eval_blind
    try:
        spec.loader.exec_module(eval_blind)
    finally:
        sys.modules.pop("eval_blind", None)

    assert "BLIND EVALUATION ONLY - DO NOT TUNE ANY RULE, REGEX, PROMPT, OR THRESHOLD USING THE BLIND SET." in (
        eval_blind.__doc__ or ""
    )

    # 1. Missing blind files fail cleanly with exit code 1 and helpful stderr message
    missing_rc = eval_blind.main(
        [
            "--xlsx",
            str(tmp_path / "does_not_exist.xlsx"),
            "--labels",
            str(tmp_path / "does_not_exist.json"),
        ]
    )
    assert missing_rc == 1
    missing_err = capsys.readouterr().err
    assert "Blind workbook not found" in missing_err
    assert "Blind labels JSON not found" in missing_err

    # 2. Build a temporary blind XLSX (flexible column names) + matching labels JSON
    xlsx_path = tmp_path / "temp_blind_cases.xlsx"
    labels_path = tmp_path / "temp_blind_labels.json"

    wb = Workbook()
    ws = wb.active
    ws.append(
        [
            "Ack No",
            "Language",
            "Crime Narrative",
            "Website",
            "UPI ID",
            "Social Handle",
            "Mobile",
        ]
    )
    ws.append(
        [
            "BLIND-001",
            "English",
            "Pay via help.sbi@ybl or open https://blind-bank.example/kyc.",
            "",
            "",
            "",
            "",
        ]
    )
    ws.append(
        [
            "BLIND-002",
            "Tamil",
            "டெலிகிராம் @blind_tips_demo மூலம் தொடர்பு கொண்டனர் +91 90000 00991.",
            "",
            "",
            "",
            "",
        ]
    )
    ws.append(
        [
            "BLIND-003",
            "Tanglish",
            "watsapp no +91 90000 00992 la msg pannanga.",
            "",
            "",
            "",
            "",
        ]
    )
    wb.save(xlsx_path)
    wb.close()

    labels_payload = {
        "version": "1.0",
        "complaints": [
            {
                "complaint_id": "BLIND-001",
                "language": "English",
                "indicators": [
                    {"type": "upi_id", "value": "help.sbi@ybl"},
                    {"type": "url", "value": "https://blind-bank.example/kyc"},
                    {"type": "domain", "value": "blind-bank.example"},
                ],
            },
            {
                "complaint_id": "BLIND-002",
                "language": "Tamil",
                "indicators": [
                    {"type": "telegram", "value": "@blind_tips_demo"},
                    {"type": "phone", "value": "+919000000991"},
                ],
            },
            {
                "complaint_id": "BLIND-003",
                "language": "Tanglish",
                "indicators": [
                    {"type": "whatsapp", "value": "+919000000992"},
                ],
            },
        ],
    }
    labels_path.write_text(json.dumps(labels_payload), encoding="utf-8")

    mock_responses = {
        "BLIND-001": [
            {"type": "upi_id", "value": "help.sbi@ybl", "confidence": 0.9},
            {"type": "url", "value": "https://blind-bank.example/kyc", "confidence": 0.9},
        ],
        "BLIND-002": [
            {"type": "telegram", "value": "@blind_tips_demo", "confidence": 0.9},
            {"type": "phone", "value": "+919000000991", "confidence": 0.9},
        ],
        "BLIND-003": [
            {"type": "whatsapp", "value": "+919000000992", "confidence": 0.9},
        ],
    }

    def _blind_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        user_msg = body["messages"][-1]["content"]
        if "help.sbi@ybl" in user_msg:
            items = mock_responses["BLIND-001"]
        elif "@blind_tips_demo" in user_msg:
            items = mock_responses["BLIND-002"]
        else:
            items = mock_responses["BLIND-003"]
        return httpx.Response(200, json={"message": {"content": json.dumps({"indicators": items})}})

    class _FakeOllamaClient(OllamaClient):
        def __init__(self) -> None:
            super().__init__(http_client=httpx.Client(transport=httpx.MockTransport(_blind_handler)))

        def is_available(self) -> bool:
            return True

    monkeypatch.setattr(eval_blind, "OllamaClient", _FakeOllamaClient)

    blind_dir = PROJECT_ROOT / "data" / "blind"
    blind_snapshot_before = sorted(
        (p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in blind_dir.iterdir()
    )

    rc = eval_blind.main(
        [
            "--xlsx",
            str(xlsx_path),
            "--labels",
            str(labels_path),
            "--include-auto",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "RESILEX BLIND EVALUATION REPORT" in out
    assert "Mode: regex_only" in out
    assert "Mode: auto" in out
    assert "Mode: llm_only" in out
    assert "Mode: regex_plus_llm" in out
    assert "English" in out
    assert "Tamil" in out
    assert "Tanglish" in out
    assert (
        "Overall    | Strict P=1.0000 R=1.0000 F1=1.0000 (6/0/0) | "
        "Norm P=1.0000 R=1.0000 F1=1.0000 (6/0/0)" in out
    )
    assert "qwen2.5:7b-instruct" in out

    # Confirm data/blind/ remains untouched after running eval_blind on temp files
    blind_snapshot_after = sorted(
        (p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in blind_dir.iterdir()
    )
    assert blind_snapshot_after == blind_snapshot_before


def test_tamil_case_suffix_platform_cues_and_closest_cue_selection() -> None:
    """Tamil platform keywords with case suffixes classify WhatsApp, Instagram, Telegram, Facebook, and UPI."""
    text = (
        "வாட்ஸ்அப்பில் +91 98400 11111 என்ற எண்ணிலிருந்தும், "
        "வாட்ஸ்அப்பிலிருந்து 9840022222 மூலமும், வாட்சப்புக்கு 9840033333 எண்ணிலும் பேசினார்கள். "
        "இன்ஸ்டாகிராமில் @silk_offer_tn கணக்கையும், இன்ஸ்டாவில் பக்கம் @jewel_zone_tn மற்றும் "
        "டெலிகிராமுக்கு @gold_signal_tn ஐடியையும் அனுப்பினார்கள். "
        "முகநூலில் கணக்கு fast_loan_madurai மற்றும் ஃபேஸ்புக்கில் பக்கத்தில் kovai_cash_demo இருந்தது. "
        "யுபிஐயில் merchant.pay@custompsp முகவரிக்கு பணம் கட்டச் சொன்னார்கள்."
    )
    extracted = extract_indicators(text, use_llm="never")
    found = {(ind.type, ind.value) for ind in extracted}

    assert ("whatsapp", "+919840011111") in found
    assert ("whatsapp", "+919840022222") in found
    assert ("whatsapp", "+919840033333") in found
    assert ("phone", "+919840011111") not in found
    assert ("phone", "+919840022222") not in found
    assert ("phone", "+919840033333") not in found

    assert ("instagram", "@silk_offer_tn") in found
    assert ("instagram", "@jewel_zone_tn") in found
    assert ("telegram", "@silk_offer_tn") not in found
    assert ("telegram", "@jewel_zone_tn") not in found
    assert ("telegram", "@gold_signal_tn") in found

    assert ("facebook", "@fast_loan_madurai") in found
    assert ("facebook", "@kovai_cash_demo") in found
    assert ("upi_id", "merchant.pay@custompsp") in found

    # Closest cue wins when multiple platform cues appear in the same sentence
    multi_cue_text = "இன்ஸ்டாவில் @nearest_insta_demo மற்றும் டெலிகிராமுக்கு @nearest_tg_demo"
    multi_found = {(ind.type, ind.value) for ind in extract_indicators(multi_cue_text, use_llm="never")}
    assert ("instagram", "@nearest_insta_demo") in multi_found
    assert ("telegram", "@nearest_tg_demo") in multi_found

    # Tamil cue checks in _needs_llm_fallback
    assert _needs_llm_fallback(
        "யுபிஐயில் பணம் அனுப்பினேன் +91 98400 44444",
        [ExtractedIndicator(type="phone", value="+919840044444", extraction_method="regex", confidence=0.95)],
        confidence_threshold=0.85,
        long_text_chars=300,
    )
    assert not _needs_llm_fallback(
        "வாட்ஸ்அப்பில் +91 98400 11111",
        [ExtractedIndicator(type="whatsapp", value="+919840011111", extraction_method="regex", confidence=0.92)],
        confidence_threshold=0.85,
        long_text_chars=300,
    )


def test_instagram_handle_with_tamil_cue_not_labeled_telegram() -> None:
    """Instagram handles preceded by இன்ஸ்டாகிராம் / இன்ஸ்டா must be instagram, never telegram."""
    text_long = "இன்ஸ்டாகிராம் மூலம் @chennai_boutique_demo என்னை தொடர்பு கொண்டு பணம் கேட்டார்."
    text_short = "இன்ஸ்டா ஐடி @madurai_crafts_demo வழியாக ஆர்டர் செய்தேன்."

    for sample, handle in ((text_long, "@chennai_boutique_demo"), (text_short, "@madurai_crafts_demo")):
        extracted = extract_indicators(sample, use_llm="never")
        matches = [ind for ind in extracted if ind.value == handle]
        assert len(matches) == 1
        assert matches[0].type == "instagram"
        assert matches[0].needs_review is False
        assert matches[0].review_reason is None


def test_bare_at_handle_without_platform_cue_flags_social_handle_for_review() -> None:
    """Bare @handle with no nearby platform cue must emit social_handle with needs_review=True, never telegram."""
    text = "அந்த நபர் @unknown_trader_demo மூலமாக மெசேஜ் அனுப்பி 15000 ரூபாய் கேட்டார்."
    extracted = extract_indicators(text, use_llm="never")
    matches = [ind for ind in extracted if ind.value == "@unknown_trader_demo"]
    assert len(matches) == 1

    ind = matches[0]
    assert ind.type == "social_handle"
    assert ind.confidence == pytest.approx(0.72)
    assert ind.needs_review is True
    assert ind.review_reason == (
        "Platform unknown for bare @handle; officer review required before issuing takedown notice."
    )
    assert ("telegram", "@unknown_trader_demo") not in {(i.type, i.value) for i in extracted}


def test_sqlite_init_db_migrates_indicator_review_columns(tmp_path: Path) -> None:
    """init_db() safely adds needs_review and review_reason to legacy SQLite indicators tables."""
    from sqlalchemy import inspect, text
    from db.session import build_engine, init_db

    legacy_db = tmp_path / "legacy_phase2.db"
    engine = build_engine(f"sqlite:///{legacy_db.as_posix()}")
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "CREATE TABLE complaints ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "complaint_id VARCHAR(128) NOT NULL UNIQUE, "
                    "raw_text TEXT NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "CREATE TABLE indicators ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "type VARCHAR(32) NOT NULL, "
                    "value VARCHAR(512) NOT NULL, "
                    "complaint_id INTEGER NOT NULL, "
                    "extraction_method VARCHAR(32) NOT NULL, "
                    "confidence FLOAT NOT NULL)"
                )
            )
        init_db(target_engine=engine)
        cols = {col["name"] for col in inspect(engine).get_columns("indicators")}
        assert "needs_review" in cols
        assert "review_reason" in cols
    finally:
        engine.dispose()
