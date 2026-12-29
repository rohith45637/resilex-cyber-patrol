"""Payment Analysis agent: passive detection of payment modes, gateways, QR/OCR, and Appendix A/B flags."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from agents.correlation import _build_intel_context, normalize_domain
from app.config import CONFIG_FILES, load_yaml_file, settings
from models.inspection import Evidence, PaymentFinding, Scan
from models.intake import Domain, Indicator
from services.ocr import inspect_scan_media, parse_upi_uri

# Appendix A exact 16 rule IDs
APPENDIX_A_RULE_IDS: tuple[str, ...] = (
    "PAY_ANON",
    "PAY_PERSONAL_ACC",
    "PAY_THIRD_PARTY",
    "PAY_UPI_MISMATCH",
    "PAY_MULTI_ID",
    "PAY_LINK_SUSP",
    "PAY_GW_UNKNOWN",
    "PAY_GW_ILLEGAL",
    "PAY_GW_MISMATCH",
    "PAY_PAGE_OFFDOMAIN",
    "PAY_CRYPTO_ONLY",
    "PAY_GIFTCARD",
    "PAY_QR_NOBENEF",
    "PAY_METHOD_ODD",
    "PAY_ID_CHANGES",
    "PAY_IMAGE_ONLY",
)

KNOWN_GATEWAYS: dict[str, str] = {
    "razorpay.com": "Razorpay",
    "rzp.io": "Razorpay",
    "razorpay.me": "Razorpay",
    "cashfree.com": "Cashfree",
    "payu.in": "PayU",
    "paytm.in": "Paytm",
    "paytm.me": "Paytm",
    "securegw.paytm.in": "Paytm",
    "phonepe.com": "PhonePe",
    "stripe.com": "Stripe",
    "buy.stripe.com": "Stripe",
    "paypal.com": "PayPal",
    "paypal.me": "PayPal",
    "instamojo.com": "Instamojo",
    "imjo.in": "Instamojo",
    "ccavenue.com": "CCAvenue",
    "billdesk.com": "BillDesk",
}

_PAYMENT_LINK_RE = re.compile(
    r"(?:upi://pay\?[^\s\"'<>]+|https?://(?:rzp\.io|razorpay\.me|paytm\.me|imjo\.in|paypal\.me|buy\.stripe\.com)[^\s\"'<>]*|https?://[^\s\"'<>]*(?:pay|checkout|deposit|upi|wallet|invoice)[^\s\"'<>]*)",
    re.IGNORECASE,
)
_UPI_RE = re.compile(r"\b([A-Za-z0-9][A-Za-z0-9._-]{1,63}@[A-Za-z0-9]{2,32})\b")
_IFSC_RE = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")
_ACCOUNT_LABELED_RE = re.compile(
    r"(?:a/c|account\s*(?:no|number|#)?|acct)\s*[:\-]?\s*(\d{9,18})\b",
    re.IGNORECASE,
)
_BENEFICIARY_RE = re.compile(
    r"(?:beneficiary|payee(?:\s+name)?|account\s+holder|pay\s+to)\s*[:\-]\s*([A-Za-z0-9 .&_-]{3,80})",
    re.IGNORECASE,
)
_TRC20_RE = re.compile(r"\b(T[1-9A-HJ-NP-Za-km-z]{33})\b")
_ETH_RE = re.compile(r"\b(0x[a-fA-F0-9]{40})\b")
_BTC_RE = re.compile(r"\b(bc1[a-zA-HJ-NP-Z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_FORM_ACTION_RE = re.compile(r"<form[^>]+action\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
_IFRAME_SRC_RE = re.compile(r"<iframe[^>]+src\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)

_PERSONAL_NAME_HINT_RE = re.compile(r"^[a-z]+(?:[._][a-z]+)+\d*$", re.IGNORECASE)
_WEAK_PERSONAL_VPA_RE = re.compile(r"^[a-z]{3,14}\d{2,4}$", re.IGNORECASE)
_COMPANY_SUFFIXES = ("ltd", "limited", "pvt", "llp", "inc", "corp", "bank", "enterprises", "services", "desk", "official")
_BUSINESS_VPA_TOKENS = {
    "desk", "fee", "fees", "qr", "pay", "payment", "payments", "loan", "loans",
    "trading", "trade", "vip", "cash", "support", "help", "helpdesk", "care",
    "billing", "bill", "merchant", "merchants", "official", "portal", "club",
    "admin", "info", "order", "orders", "service", "services", "ltd", "limited",
    "pvt", "llp", "inc", "corp", "bank", "enterprises", "enterprise", "store",
    "shop", "mart", "bazaar", "finance", "fintech", "invest", "capital", "wealth",
    "fund", "funds", "profit", "arbitrage", "yield", "pool", "task", "hr", "jobs",
    "recruit", "team", "dept", "office", "verify", "kyc", "update", "reward",
    "claims", "claim", "agent", "backup", "node", "wallet", "crypto", "usdt",
}
_GENERIC_IDENTITY_TERMS = {
    "cybercrime", "cyber crime", "upi", "pan", "gst", "itr", "dak", "epf",
    "uan", "rupay", "ut", "1930", "bank", "portal", "government", "india",
}
_SCRIPT_STYLE_RE = re.compile(r"<(?:script|style)\b[^>]*>.*?</(?:script|style)>", re.IGNORECASE | re.DOTALL)
_FOOTER_TAG_RE = re.compile(r"<footer\b[^>]*>(.*?)</footer>", re.IGNORECASE | re.DOTALL)
_TITLE_TAG_RE = re.compile(r"<title\b[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_HEADING_TAG_RE = re.compile(r"<h[1-4]\b[^>]*>(.*?)</h[1-4]>", re.IGNORECASE | re.DOTALL)
_ALT_OR_TITLE_ATTR_RE = re.compile(r"\b(?:alt|title)\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
_LOGO_ELEMENT_RE = re.compile(
    r"<(?:div|span|a|p)\b[^>]*(?:id|class)\s*=\s*[\"'][^\"']*(?:logo|brand)[^\"']*[\"'][^>]*>(.*?)</(?:div|span|a|p)>",
    re.IGNORECASE | re.DOTALL,
)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_DEMO_MOCK_LINE_RE = re.compile(r"\bDEMO\s+MOCK\b[^\n\r<]*", re.IGNORECASE)


def _load_rules_weights(config_dir: Path | None = None) -> dict[str, dict[str, Any]]:
    cfg_dir = config_dir or settings.resolved_config_dir
    raw = load_yaml_file(cfg_dir / CONFIG_FILES["rules"])
    flags_map: dict[str, dict[str, Any]] = {}
    for item in raw.get("flags") or []:
        if isinstance(item, dict) and item.get("id"):
            flags_map[str(item["id"])] = dict(item)
    return flags_map


def _load_upi_catalog(config_dir: Path | None = None) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    cfg_dir = config_dir or settings.resolved_config_dir
    raw = load_yaml_file(cfg_dir / CONFIG_FILES["upi_handles"])
    handles = raw.get("upi_handles") if isinstance(raw.get("upi_handles"), dict) else {}
    ifsc_prefixes = raw.get("ifsc_prefixes") if isinstance(raw.get("ifsc_prefixes"), dict) else {}
    return (
        {str(k).lower(): dict(v) for k, v in handles.items() if isinstance(v, dict)},
        {str(k).upper(): str(v) for k, v in ifsc_prefixes.items()},
    )


def _load_brands(config_dir: Path | None = None) -> list[dict[str, Any]]:
    cfg_dir = config_dir or settings.resolved_config_dir
    raw = load_yaml_file(cfg_dir / CONFIG_FILES["brands"])
    brands = raw.get("brands")
    return [dict(b) for b in brands if isinstance(b, dict)] if isinstance(brands, list) else []


def _extract_upi_ids(text: str, known_handles: dict[str, dict[str, Any]]) -> list[str]:
    found: list[str] = []
    for match in _UPI_RE.findall(text or ""):
        cand = match.strip().lower()
        local, suffix = cand.split("@", 1)
        # Skip regular email domains (containing dots after '@') unless known handle suffix
        if "." in suffix:
            continue
        if suffix in known_handles or suffix in {"ybl", "ibl", "axl", "okicici", "oksbi", "okaxis", "okhdfcbank", "paytm", "upi", "apl", "sbi", "icici", "hdfcbank", "axisbank", "fbl", "kotak", "indus"}:
            if cand not in found:
                found.append(cand)
    return found


def _extract_crypto_wallets(text: str) -> list[str]:
    wallets: list[str] = []
    for pattern in (_TRC20_RE, _ETH_RE, _BTC_RE):
        for w in pattern.findall(text or ""):
            if w not in wallets:
                wallets.append(w)
    return wallets


def _strip_html_tags(text: str) -> str:
    cleaned = _HTML_TAG_RE.sub(" ", text or "")
    return re.sub(r"\s+", " ", cleaned).strip()


def _scrub_demo_mock_text(text: str) -> str:
    scrubbed = _DEMO_MOCK_LINE_RE.sub(" ", text or "")
    return re.sub(r"\s+", " ", scrubbed).strip()


def _extract_meaningful_zones(
    *,
    page_title: str = "",
    visible_text: str = "",
    html_text: str = "",
    site_domain: str = "",
) -> list[tuple[str, str]]:
    """Extract title, headings, logo/alt text, first screen text, and domain while ignoring footers and DEMO MOCK."""
    raw = html_text or ""
    raw_no_scripts = _SCRIPT_STYLE_RE.sub(" ", raw)

    footer_texts: list[str] = []
    for fmatch in _FOOTER_TAG_RE.findall(raw_no_scripts):
        ftext = _strip_html_tags(fmatch)
        if ftext:
            footer_texts.append(ftext)

    clean_html = _FOOTER_TAG_RE.sub(" ", raw_no_scripts)
    clean_html = _DEMO_MOCK_LINE_RE.sub(" ", clean_html)

    title_parts: list[str] = []
    if page_title:
        title_parts.append(_scrub_demo_mock_text(page_title))
    for tmatch in _TITLE_TAG_RE.findall(clean_html):
        tclean = _scrub_demo_mock_text(_strip_html_tags(tmatch))
        if tclean and tclean not in title_parts:
            title_parts.append(tclean)

    heading_parts = [
        _scrub_demo_mock_text(_strip_html_tags(h))
        for h in _HEADING_TAG_RE.findall(clean_html)
    ]
    heading_text = " | ".join(h for h in heading_parts if h)

    logo_parts = [_scrub_demo_mock_text(a) for a in _ALT_OR_TITLE_ATTR_RE.findall(clean_html)]
    logo_parts.extend(
        _scrub_demo_mock_text(_strip_html_tags(lg))
        for lg in _LOGO_ELEMENT_RE.findall(clean_html)
    )
    logo_text = " | ".join(p for p in logo_parts if p)

    vis = visible_text or ""
    for ftext in footer_texts:
        vis = vis.replace(ftext, " ")
        vis_no_demo = _scrub_demo_mock_text(ftext)
        if vis_no_demo:
            vis = vis.replace(vis_no_demo, " ")
    if not vis.strip() and clean_html:
        body_no_title = _TITLE_TAG_RE.sub(" ", clean_html)
        vis = _strip_html_tags(body_no_title)
    first_screen = _scrub_demo_mock_text(vis)[:1200]

    zones: list[tuple[str, str]] = []
    if title_parts:
        zones.append(("page title", " | ".join(p for p in title_parts if p)))
    if heading_text:
        zones.append(("heading", heading_text))
    if logo_text:
        zones.append(("logo/alt text", logo_text))
    if first_screen:
        zones.append(("first screen", first_screen))
    if site_domain:
        zones.append(("domain", site_domain.strip()))
    return [(z, txt) for z, txt in zones if txt]


def _brand_identity_terms(brand: dict[str, Any]) -> list[str]:
    candidates: list[str] = []
    raw_name = str(brand.get("name") or "").strip()
    if raw_name:
        candidates.append(raw_name)
        base_name = re.sub(r"\s*\([^)]*\)\s*", " ", raw_name).strip()
        if base_name and base_name.lower() != raw_name.lower():
            candidates.append(base_name)
    for dom in brand.get("official_domains") or []:
        d = normalize_domain(str(dom))
        if d:
            candidates.append(d)
    for kw in brand.get("keywords") or []:
        k = str(kw).strip()
        if k:
            candidates.append(k)

    filtered: list[str] = []
    seen: set[str] = set()
    for term in candidates:
        low = term.lower().strip()
        if len(low) < 3 or low in _GENERIC_IDENTITY_TERMS or low in seen:
            continue
        seen.add(low)
        filtered.append(term)
    filtered.sort(key=len, reverse=True)
    return filtered


def detect_claimed_brands_with_evidence(
    *,
    page_title: str = "",
    visible_text: str = "",
    html_text: str = "",
    site_domain: str = "",
    brands: list[dict[str, Any]] | None = None,
    config_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Detect brand/government identities via whole-word matches in meaningful zones only."""
    catalog = brands if brands is not None else _load_brands(config_dir)
    zones = _extract_meaningful_zones(
        page_title=page_title,
        visible_text=visible_text,
        html_text=html_text,
        site_domain=site_domain,
    )
    if not zones:
        return []

    matched: list[dict[str, Any]] = []
    for brand in catalog:
        terms = _brand_identity_terms(brand)
        hit: dict[str, Any] | None = None
        for zone_name, zone_text in zones:
            for term in terms:
                pattern = re.compile(rf"(?<![A-Za-z0-9]){re.escape(term)}(?![A-Za-z0-9])", re.IGNORECASE)
                m = pattern.search(zone_text)
                if m:
                    start = max(0, m.start() - 25)
                    end = min(len(zone_text), m.end() + 45)
                    snippet = zone_text[start:end].strip()
                    matched_txt = m.group(0)
                    hit = dict(brand)
                    hit["matched_term"] = matched_txt
                    hit["matched_location"] = zone_name
                    hit["matched_snippet"] = snippet
                    hit["match_summary"] = f"matched '{matched_txt}' in {zone_name} (\"{snippet}\")"
                    break
            if hit is not None:
                break
        if hit is not None:
            matched.append(hit)
    return matched


def _detect_claimed_brands(text_blob: str, brands: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return detect_claimed_brands_with_evidence(visible_text=text_blob, brands=brands)


def _classify_upi_personal_signal(vpa: str, site_domain: str = "") -> str:
    """Classify whether a UPI VPA local-part strongly or weakly looks like a personal name."""
    if not vpa or "@" not in vpa:
        return "none"
    local = vpa.split("@", 1)[0].lower()
    raw_tokens = [t for t in re.split(r"[._-]+", local) if t]
    if not raw_tokens:
        return "none"

    alpha_tokens = [re.sub(r"\d+$", "", tok) for tok in raw_tokens]
    alpha_tokens = [t for t in alpha_tokens if t]
    if not alpha_tokens:
        return "none"

    if any(t in _BUSINESS_VPA_TOKENS for t in alpha_tokens):
        return "none"

    domain_stems = {
        tok
        for tok in re.split(r"[-.]", (site_domain or "").split(".")[0].lower())
        if len(tok) >= 3
    }
    if alpha_tokens and all(t in domain_stems for t in alpha_tokens):
        return "none"

    if len(raw_tokens) in {2, 3} and _PERSONAL_NAME_HINT_RE.match(local):
        first_len = len(alpha_tokens[0])
        rest_ok = all(len(t) >= 2 and t.isalpha() for t in alpha_tokens[1:])
        if alpha_tokens[0].isalpha() and ((first_len >= 2 and rest_ok) or (first_len == 1 and len(alpha_tokens[1]) >= 3 and rest_ok)):
            return "strong"

    if len(raw_tokens) == 1 and _WEAK_PERSONAL_VPA_RE.match(local):
        return "weak"

    return "none"


def _read_scan_artifacts(db: Session, scan: Scan | None) -> tuple[bytes | None, str, str]:
    """Read preserved screenshot bytes, HTML, and visible text for a scan."""
    if scan is None:
        return None, "", ""

    screenshot_bytes: bytes | None = None
    html_text = ""
    visible_text = ""

    ev_rows = db.execute(select(Evidence).where(Evidence.scan_id == scan.id)).scalars().all()
    for ev in ev_rows:
        p = Path(ev.file_path)
        if not p.is_file():
            continue
        if ev.type == "screenshot":
            screenshot_bytes = p.read_bytes()
        elif ev.type == "html":
            html_text = p.read_text(encoding="utf-8", errors="replace")
        elif ev.type == "text":
            visible_text = p.read_text(encoding="utf-8", errors="replace")

    if not visible_text and scan.text_path:
        tp = Path(scan.text_path)
        if tp.is_file():
            visible_text = tp.read_text(encoding="utf-8", errors="replace")

    return screenshot_bytes, html_text, visible_text


def analyze_scan_payments(
    db: Session,
    *,
    scan: Scan | None = None,
    domain: str = "",
    visible_text: str | None = None,
    html_text: str | None = None,
    screenshot_bytes: bytes | None = None,
    page_elements: dict[str, Any] | None = None,
    tesseract_cmd: str | None = None,
    config_dir: Path | None = None,
    monitoring_snapshots: list[dict[str, Any]] | None = None,
    persist: bool = True,
) -> dict[str, Any]:
    """Run passive Appendix A/B payment analysis on captured scan text, HTML, QR codes, and images."""
    rules_map = _load_rules_weights(config_dir)
    upi_handles_map, ifsc_map = _load_upi_catalog(config_dir)
    brands_catalog = _load_brands(config_dir)

    effective_url = (
        scan.url if (scan and scan.is_demo_mock) else ((scan.final_url or scan.url) if scan else "")
    )
    site_domain = normalize_domain(domain or effective_url)
    if scan is not None and visible_text is None and html_text is None and screenshot_bytes is None:
        screenshot_bytes, html_text, visible_text = _read_scan_artifacts(db, scan)
    vis_text = visible_text or ""
    raw_html = html_text or ""
    elements = page_elements if page_elements is not None else (dict(scan.page_elements or {}) if scan else {})

    # Inspect QR & optional OCR from screenshot and embedded/mock images
    media_info = inspect_scan_media(
        screenshot_bytes=screenshot_bytes,
        html_text=raw_html,
        is_demo_mock=bool(scan.is_demo_mock) if scan else False,
        tesseract_cmd=tesseract_cmd,
    )
    qr_payloads = media_info["qr_payloads"]
    ocr_text = media_info["ocr_text"]
    ocr_status = media_info["ocr_status"]

    # Separate plain-page text from image/QR-only text to detect PAY_IMAGE_ONLY accurately
    plain_text_blob = f"{vis_text}\n{raw_html}".strip()
    qr_text_blob = "\n".join(item["raw"] for item in qr_payloads)
    image_text_blob = f"{qr_text_blob}\n{ocr_text}".strip()
    combined_blob = f"{plain_text_blob}\n{image_text_blob}".strip()

    plain_upis = _extract_upi_ids(plain_text_blob, upi_handles_map)
    image_upis = _extract_upi_ids(image_text_blob, upi_handles_map)
    for item in qr_payloads:
        upi_meta = item.get("upi")
        if upi_meta and upi_meta.get("pa") and upi_meta["pa"] not in image_upis:
            image_upis.append(upi_meta["pa"])

    all_upis = list(dict.fromkeys(plain_upis + image_upis))
    image_only_upis = [u for u in image_upis if u not in plain_upis]

    plain_wallets = _extract_crypto_wallets(plain_text_blob)
    image_wallets = _extract_crypto_wallets(image_text_blob)
    all_wallets = list(dict.fromkeys(plain_wallets + image_wallets))
    image_only_wallets = [w for w in image_wallets if w not in plain_wallets]

    ifsc_codes = list(dict.fromkeys(_IFSC_RE.findall(combined_blob)))
    account_numbers = list(dict.fromkeys(_ACCOUNT_LABELED_RE.findall(combined_blob)))
    payment_links = list(dict.fromkeys(_PAYMENT_LINK_RE.findall(combined_blob)))
    for qr_item in qr_payloads:
        if qr_item["raw"].lower().startswith(("upi://", "http://", "https://")) and qr_item["raw"] not in payment_links:
            payment_links.append(qr_item["raw"])

    # Extract beneficiary names from page text or QR `pn=`
    beneficiaries: list[str] = [b.strip(" .,\n\r\t") for b in _BENEFICIARY_RE.findall(combined_blob) if b.strip()]
    qr_missing_beneficiary = False
    for qr_item in qr_payloads:
        upi_meta = qr_item.get("upi")
        if upi_meta:
            if upi_meta.get("pn"):
                if upi_meta["pn"] not in beneficiaries:
                    beneficiaries.append(upi_meta["pn"])
            else:
                qr_missing_beneficiary = True
        elif not any(kw in qr_item["raw"].lower() for kw in ("pn=", "beneficiary", "payee")):
            qr_missing_beneficiary = True

    beneficiary_visible = bool(beneficiaries)

    # Identify payment handles / PSP banks from config/upi_handles.yaml
    upi_handle_details: list[dict[str, str]] = []
    for vpa in all_upis:
        suffix = vpa.split("@", 1)[1].lower()
        info = upi_handles_map.get(suffix)
        upi_handle_details.append(
            {
                "upi_id": vpa,
                "handle": suffix,
                "psp": str(info.get("psp")) if info else "Unknown PSP",
                "sponsor_bank": str(info.get("sponsor_bank")) if info else "Unknown Bank",
            }
        )

    # Detect payment gateways and off-domain payment URLs / form actions
    candidate_domains: list[str] = []
    for link in payment_links + _URL_IN_TEXT_RE.findall(raw_html) + _FORM_ACTION_RE.findall(raw_html) + _IFRAME_SRC_RE.findall(raw_html):
        if link.lower().startswith("http"):
            dom = normalize_domain(link)
            if dom and dom not in candidate_domains:
                candidate_domains.append(dom)

    identified_gateway: str | None = None
    gateway_domain: str | None = None
    for dom in candidate_domains:
        for known_dom, gw_name in KNOWN_GATEWAYS.items():
            if dom == known_dom or dom.endswith(f".{known_dom}"):
                identified_gateway = gw_name
                gateway_domain = dom
                break
        if identified_gateway:
            break

    low_blob = combined_blob.lower()
    if not identified_gateway:
        for known_dom, gw_name in KNOWN_GATEWAYS.items():
            if gw_name.lower() in low_blob or known_dom in low_blob:
                identified_gateway = gw_name
                gateway_domain = known_dom
                break

    # Detect all payment mechanisms mentioned
    detected_modes: list[str] = []
    if all_upis:
        detected_modes.append("UPI")
    if qr_payloads or "qr" in low_blob:
        detected_modes.append("UPI QR" if all_upis or any(q.get("upi") for q in qr_payloads) else "QR Payments")
    if account_numbers or ifsc_codes or any(k in low_blob for k in ("bank transfer", "account number", "ifsc")):
        detected_modes.append("Bank Transfer")
    if any(k in low_blob for k in ("imps", "neft", "rtgs")):
        detected_modes.append("IMPS/NEFT/RTGS")
    if any(k in low_blob for k in ("debit card", "credit card", "card number", "cvv")):
        detected_modes.append("Debit/Credit Card")
    if any(k in low_blob for k in ("net banking", "netbanking", "internet banking")):
        detected_modes.append("Net Banking")
    if identified_gateway or any(k in low_blob for k in ("payment gateway", "checkout")):
        detected_modes.append("Payment Gateway")
    if any(k in low_blob for k in ("wallet", "paytm wallet", "phonepe wallet", "mobikwik")) and not all_wallets:
        detected_modes.append("Wallets")
    if all_wallets or any(k in low_blob for k in ("usdt", "trc20", "erc20", "bitcoin", "btc", "crypto", "ethereum", "crypto only")):
        detected_modes.append("Cryptocurrency")
    if any(k in low_blob for k in ("gift card", "voucher", "google play card", "amazon voucher", "itunes card", "steam card")):
        detected_modes.append("Gift Cards/Vouchers")
    if payment_links:
        detected_modes.append("Payment Links")
    if any(k in low_blob for k in ("wire transfer", "swift", "western union", "moneygram", "iban", "remitly", "wise")):
        detected_modes.append("International Methods")
    if not detected_modes and elements.get("payment_page"):
        detected_modes.append("Other")

    # Appendix B primary mode mapping
    if "Cryptocurrency" in detected_modes and not any(
        m in detected_modes for m in ("UPI", "UPI QR", "Bank Transfer", "IMPS/NEFT/RTGS", "Debit/Credit Card", "Net Banking", "Payment Gateway")
    ):
        primary_mode = "Crypto"
    elif "UPI" in detected_modes or "UPI QR" in detected_modes:
        primary_mode = "UPI"
    elif "Bank Transfer" in detected_modes or "IMPS/NEFT/RTGS" in detected_modes:
        primary_mode = "Bank Transfer"
    elif "Debit/Credit Card" in detected_modes or "Net Banking" in detected_modes:
        primary_mode = "Card"
    elif "Payment Gateway" in detected_modes:
        primary_mode = "Gateway"
    elif detected_modes:
        primary_mode = "Other"
    else:
        primary_mode = "None Detected"

    # Cross-check intel & brands
    intel_ctx = _build_intel_context(db)
    claimed_brands = detect_claimed_brands_with_evidence(
        page_title=scan.page_title if scan else "",
        visible_text=vis_text,
        html_text=raw_html,
        site_domain=site_domain,
        brands=brands_catalog,
        config_dir=config_dir,
    )

    # Check if any candidate payment link / gateway domain is blacklisted or unknown
    suspicious_payment_links: list[str] = []
    offdomain_payment_hosts: list[str] = []
    illegal_gw_entries: list[str] = []
    unknown_gw_hosts: list[str] = []

    for link in payment_links:
        if not link.lower().startswith("http"):
            continue
        ldom = normalize_domain(link)
        if not ldom:
            continue
        is_known_gw = any(ldom == k or ldom.endswith(f".{k}") for k in KNOWN_GATEWAYS)
        intel_hits = intel_ctx["domain_entries"].get(ldom, [])
        if any(e.list_type in {"blacklisted", "actioned"} for e in intel_hits):
            suspicious_payment_links.append(ldom)
            illegal_gw_entries.append(ldom)
        elif not is_known_gw and ldom != site_domain:
            suspicious_payment_links.append(ldom)
            offdomain_payment_hosts.append(ldom)
            unknown_gw_hosts.append(ldom)

    # Check form action / iframe off-domain payment host
    for act in _FORM_ACTION_RE.findall(raw_html) + _IFRAME_SRC_RE.findall(raw_html):
        if act.lower().startswith("http"):
            adom = normalize_domain(act)
            if adom and adom != site_domain and not any(adom == k or adom.endswith(f".{k}") for k in KNOWN_GATEWAYS):
                if adom not in offdomain_payment_hosts:
                    offdomain_payment_hosts.append(adom)
                if any(e.list_type in {"blacklisted", "actioned"} for e in intel_ctx["domain_entries"].get(adom, [])):
                    if adom not in illegal_gw_entries:
                        illegal_gw_entries.append(adom)

    # Evaluate all 16 Appendix A payment red flags
    flag_results: list[dict[str, Any]] = []
    not_applicable_flags: list[dict[str, Any]] = []

    def _record_flag(
        rule_id: str,
        status: str,
        reason: str,
        *,
        weight_override: float | None = None,
        verification_status: str | None = None,
    ) -> None:
        meta = rules_map.get(rule_id, {})
        weight = float(weight_override if weight_override is not None else meta.get("weight", 10))
        entry = {
            "rule_id": rule_id,
            "category": "payment",
            "weight": weight,
            "status": status,  # triggered | clear | not_applicable
            "reason": reason,
            "default_text": str(meta.get("text") or reason),
        }
        if verification_status:
            entry["verification_status"] = verification_status
        if status == "not_applicable":
            not_applicable_flags.append(entry)
        else:
            flag_results.append(entry)

    has_any_payment_signal = bool(
        detected_modes
        or all_upis
        or account_numbers
        or all_wallets
        or payment_links
        or qr_payloads
        or elements.get("payment_page")
    )

    # 1. PAY_ANON
    has_anonymous = bool(
        all_wallets
        or "Gift Cards/Vouchers" in detected_modes
        or any(k in low_blob for k in ("no kyc", "anonymous", "untraceable", "crypto only", "wallet only"))
        or (bool(detected_modes) and not beneficiary_visible and not identified_gateway and ("Wallets" in detected_modes or "Cryptocurrency" in detected_modes))
    )
    _record_flag(
        "PAY_ANON",
        ("triggered" if has_anonymous else "clear") if has_any_payment_signal else "not_applicable",
        (
            "Anonymous transfer channel detected (cryptocurrency wallet, gift card, or wallet-only transfer without named beneficiary)."
            if has_anonymous
            else "No anonymous fund transfer mechanism detected."
        )
        if has_any_payment_signal
        else "No payment interface or transfer method detected on page.",
    )

    # 2. PAY_PERSONAL_ACC
    personal_vpa_strong = [
        u for u in all_upis if _classify_upi_personal_signal(u, site_domain) == "strong"
    ]
    personal_vpa_weak = [
        u for u in all_upis if _classify_upi_personal_signal(u, site_domain) == "weak"
    ]
    explicit_individual_prompt = any(
        k in low_blob
        for k in (
            "personal account",
            "individual account",
            "personal upi",
            "pay to individual",
            "transfer to individual",
            "personal gpay",
            "personal phonepe",
            "transfer to agent",
        )
    )
    personal_benef = [
        b
        for b in beneficiaries
        if b and not any(suf in b.lower() for suf in _COMPANY_SUFFIXES) and len(b.split()) in {2, 3}
    ]
    business_context_present = bool(
        claimed_brands
        or any(
            k in low_blob
            for k in (
                "ltd", "limited", "pvt", "llp", "enterprises", "official",
                "portal", "desk", "corp", "services", "investment", "loan",
            )
        )
    )

    strong_signals: list[str] = []
    if personal_vpa_strong:
        strong_signals.append(f"VPA name looks like a person's name ({', '.join(personal_vpa_strong)})")
    if explicit_individual_prompt:
        strong_signals.append("page explicitly asks to pay a personal/individual account")
    if personal_benef and account_numbers:
        strong_signals.append(f"individual beneficiary '{personal_benef[0]}' paired with bank account")
    if business_context_present and personal_vpa_strong:
        strong_signals.append(
            f"business/brand claim directed to personal-looking VPA ({', '.join(personal_vpa_strong)})"
        )

    weak_signals: list[str] = []
    if not strong_signals:
        if personal_vpa_weak:
            weak_signals.append(f"ambiguous VPA local-part ({', '.join(personal_vpa_weak)})")
        if "savings account" in low_blob:
            weak_signals.append("mentions 'savings account' without confirmed individual payee")
        if personal_benef and all_upis and not personal_vpa_strong:
            weak_signals.append(f"unverified beneficiary name heuristic ('{personal_benef[0]}')")

    pay_personal_meta = rules_map.get("PAY_PERSONAL_ACC", {})
    full_personal_weight = float(pay_personal_meta.get("weight", 15))
    weak_personal_weight = float(pay_personal_meta.get("weak_weight", max(1, round(full_personal_weight / 3))))

    if not has_any_payment_signal:
        _record_flag(
            "PAY_PERSONAL_ACC",
            "not_applicable",
            "No payment interface or account details detected on page.",
        )
    elif strong_signals:
        _record_flag(
            "PAY_PERSONAL_ACC",
            "triggered",
            f"Personal-account signal fired: {'; '.join(strong_signals)}.",
        )
    elif weak_signals:
        _record_flag(
            "PAY_PERSONAL_ACC",
            "triggered",
            f"Requires Verification — weak personal-account signal ({'; '.join(weak_signals)}); lowered weight from {full_personal_weight:g} to {weak_personal_weight:g}.",
            weight_override=weak_personal_weight,
            verification_status="Requires Verification",
        )
    else:
        _record_flag(
            "PAY_PERSONAL_ACC",
            "clear",
            "No personal/individual account signal found (UPI VPAs are business/service-style or absent).",
        )

    # 3. PAY_THIRD_PARTY
    third_party_mismatch = False
    third_party_reasons: list[str] = []
    if beneficiaries and site_domain:
        site_stem = site_domain.split(".")[0].replace("-", " ")
        for benef in beneficiaries:
            b_low = benef.lower()
            brand_match = any(
                any(kw in b_low for kw in (br.get("keywords") or []))
                for br in claimed_brands
            )
            stem_tokens = [t for t in site_stem.split() if len(t) >= 4]
            stem_match = any(t in b_low for t in stem_tokens)
            if not brand_match and not stem_match:
                third_party_mismatch = True
                third_party_reasons.append(f"Beneficiary '{benef}' does not match '{site_domain}'")
    if any(k in low_blob for k in ("third party account", "third-party account", "vendor account", "partner agent account")):
        third_party_mismatch = True
        third_party_reasons.append("Page directs payment to a third-party/agent account.")
    third_party_applicable = bool(beneficiaries or third_party_mismatch)
    _record_flag(
        "PAY_THIRD_PARTY",
        ("triggered" if third_party_mismatch else "clear") if third_party_applicable else "not_applicable",
        ("; ".join(third_party_reasons) if third_party_mismatch else "Beneficiary aligns with site/brand.")
        if third_party_applicable
        else "No beneficiary name presented on page to compare.",
    )

    # 4. PAY_UPI_MISMATCH
    upi_mismatch_reasons: list[str] = []
    if all_upis:
        for detail in upi_handle_details:
            vpa = detail["upi_id"]
            local_part = vpa.split("@", 1)[0]
            sponsor = detail["sponsor_bank"].lower()
            for brand in claimed_brands:
                brand_name = str(brand.get("name") or "").lower()
                if "bank" in brand_name and brand_name.split()[0] not in sponsor and brand_name.split()[0] not in local_part:
                    upi_mismatch_reasons.append(
                        f"UPI '{vpa}' ({detail['psp']} / {detail['sponsor_bank']}) does not match claimed '{brand.get('name')}'"
                    )
            if site_domain and not claimed_brands:
                stem_tokens = [t for t in re.split(r"[-.]", site_domain.split(".")[0]) if len(t) >= 4]
                if stem_tokens and not any(t in local_part for t in stem_tokens):
                    upi_mismatch_reasons.append(
                        f"UPI '{vpa}' handle does not align with website domain '{site_domain}'"
                    )
    _record_flag(
        "PAY_UPI_MISMATCH",
        ("triggered" if upi_mismatch_reasons else "clear") if all_upis else "not_applicable",
        ("; ".join(upi_mismatch_reasons) if upi_mismatch_reasons else "UPI ID handle matches site/brand.")
        if all_upis
        else "No UPI IDs found on page.",
    )

    # 5. PAY_MULTI_ID
    unique_pay_ids = list(dict.fromkeys(all_upis + account_numbers + all_wallets))
    has_multi_id = len(unique_pay_ids) >= 2
    _record_flag(
        "PAY_MULTI_ID",
        ("triggered" if has_multi_id else "clear") if unique_pay_ids else "not_applicable",
        (
            f"Multiple ({len(unique_pay_ids)}) distinct payment IDs found: {', '.join(unique_pay_ids[:4])}."
            if has_multi_id
            else "Single payment ID present."
        )
        if unique_pay_ids
        else "No payment IDs found on page.",
    )

    # 6. PAY_LINK_SUSP
    http_payment_links = [lnk for lnk in payment_links if lnk.lower().startswith("http")]
    _record_flag(
        "PAY_LINK_SUSP",
        ("triggered" if suspicious_payment_links else "clear") if http_payment_links else "not_applicable",
        (
            f"Payment link targets suspicious/unrecognised domain(s): {', '.join(suspicious_payment_links)}."
            if suspicious_payment_links
            else "External payment links point to recognised domains."
        )
        if http_payment_links
        else "No external payment links found on page.",
    )

    # 7. PAY_GW_UNKNOWN
    has_gw_prompt = "Payment Gateway" in detected_modes or bool(unknown_gw_hosts) or any(
        k in low_blob for k in ("pay now", "checkout", "payment portal", "processing fee")
    )
    gw_unknown = bool(unknown_gw_hosts) or (has_gw_prompt and not identified_gateway and bool(detected_modes))
    gw_applicable = bool(has_gw_prompt or identified_gateway)
    _record_flag(
        "PAY_GW_UNKNOWN",
        ("triggered" if gw_unknown else "clear") if gw_applicable else "not_applicable",
        (
            f"Payment interface uses unrecognised/unverified gateway ({', '.join(unknown_gw_hosts) or 'no recognised PSP identified'})."
            if gw_unknown
            else f"Recognised gateway identified ({identified_gateway})."
        )
        if gw_applicable
        else "No payment gateway integration detected.",
    )

    # 8. PAY_GW_ILLEGAL
    has_illegal_gw_kw = any(k in low_blob for k in ("unlicensed gateway", "unauthorised gateway", "offshore gateway", "apk pay"))
    is_illegal_gw = bool(illegal_gw_entries or has_illegal_gw_kw)
    if is_illegal_gw:
        illegal_gateway_status = "Yes"
        illegal_reason = f"Blacklisted or unauthorised payment gateway detected ({', '.join(illegal_gw_entries) or 'suspicious gateway wording'})."
    elif gw_unknown or offdomain_payment_hosts:
        illegal_gateway_status = "Requires Verification"
        illegal_reason = "Gateway is unrecognised or off-domain; requires officer verification."
    else:
        illegal_gateway_status = "No"
        illegal_reason = "No illegal or blacklisted payment gateway detected."
    _record_flag(
        "PAY_GW_ILLEGAL",
        ("triggered" if is_illegal_gw else "clear") if (gw_applicable or is_illegal_gw) else "not_applicable",
        illegal_reason if (gw_applicable or is_illegal_gw) else "No payment gateway present to check against blocklist.",
    )

    # 9. PAY_GW_MISMATCH
    gw_mismatch = False
    gw_mismatch_reason = "Payment gateway aligns with site/brand."
    suspicious_gw_hosts = list(dict.fromkeys(unknown_gw_hosts + illegal_gw_entries))
    if suspicious_gw_hosts and site_domain:
        gw_mismatch = True
        gw_mismatch_reason = f"Payment gateway host ({', '.join(suspicious_gw_hosts)}) differs from site domain '{site_domain}'."
    elif identified_gateway and claimed_brands:
        for br in claimed_brands:
            if "bank" in str(br.get("name") or "").lower() and identified_gateway in {"PayPal", "Stripe"}:
                gw_mismatch = True
                gw_mismatch_reason = f"Foreign gateway '{identified_gateway}' does not match Indian bank '{br.get('name')}'."
    gw_mismatch_applicable = bool(identified_gateway or suspicious_gw_hosts)
    _record_flag(
        "PAY_GW_MISMATCH",
        ("triggered" if gw_mismatch else "clear") if gw_mismatch_applicable else "not_applicable",
        gw_mismatch_reason if gw_mismatch_applicable else "No payment gateway domain present.",
    )

    # 10. PAY_PAGE_OFFDOMAIN
    has_external_forms_or_links = bool(offdomain_payment_hosts or http_payment_links or _FORM_ACTION_RE.findall(raw_html))
    _record_flag(
        "PAY_PAGE_OFFDOMAIN",
        ("triggered" if offdomain_payment_hosts else "clear") if has_external_forms_or_links else "not_applicable",
        (
            f"Payment form or link directs off-domain to suspicious host(s): {', '.join(offdomain_payment_hosts)}."
            if offdomain_payment_hosts
            else "Payment forms remain on the site or known PSP domain."
        )
        if has_external_forms_or_links
        else "No external payment form or checkout link present.",
    )

    # 11. PAY_CRYPTO_ONLY
    has_non_crypto_fiat = any(
        m in detected_modes for m in ("UPI", "UPI QR", "Bank Transfer", "IMPS/NEFT/RTGS", "Debit/Credit Card", "Net Banking", "Payment Gateway")
    )
    is_crypto_only = bool(
        ("Cryptocurrency" in detected_modes and not has_non_crypto_fiat)
        or any(k in low_blob for k in ("crypto only", "crypto-only", "trc20 only", "usdt only"))
    )
    _record_flag(
        "PAY_CRYPTO_ONLY",
        ("triggered" if is_crypto_only else "clear") if has_any_payment_signal else "not_applicable",
        (
            "Site demands cryptocurrency-only settlement (no regulated fiat/INR payment interface)."
            if is_crypto_only
            else "Site is not cryptocurrency-only."
        )
        if has_any_payment_signal
        else "No payment interface detected on page.",
    )

    # 12. PAY_GIFTCARD
    has_giftcard = "Gift Cards/Vouchers" in detected_modes
    _record_flag(
        "PAY_GIFTCARD",
        ("triggered" if has_giftcard else "clear") if has_any_payment_signal else "not_applicable",
        (
            "Site requests payment via gift cards or prepaid vouchers."
            if has_giftcard
            else "No gift-card or voucher payment requests detected."
        )
        if has_any_payment_signal
        else "No payment interface detected on page.",
    )

    # 13. PAY_QR_NOBENEF
    has_qr_signal = bool(qr_payloads or "QR Payments" in detected_modes or "UPI QR" in detected_modes)
    has_qr_without_benef = bool(qr_missing_beneficiary or (("QR Payments" in detected_modes or "UPI QR" in detected_modes) and not beneficiary_visible))
    _record_flag(
        "PAY_QR_NOBENEF",
        ("triggered" if has_qr_without_benef else "clear") if has_qr_signal else "not_applicable",
        (
            "Decoded payment QR code has no visible payee/beneficiary name (pn= empty)."
            if has_qr_without_benef
            else "QR payment code includes beneficiary information."
        )
        if has_qr_signal
        else "No payment QR code present on page.",
    )

    # 14. PAY_METHOD_ODD
    odd_method_reason = ""
    if claimed_brands and any(m in detected_modes for m in ("Cryptocurrency", "Gift Cards/Vouchers", "UPI", "UPI QR")):
        for br in claimed_brands:
            cat = str(br.get("category") or "").lower()
            if cat in {"bank", "government", "regulator", "payment_infra"}:
                where_detail = f" ({br['match_summary']})" if br.get("match_summary") else ""
                odd_method_reason = (
                    f"Claimed {cat} identity ('{br.get('name')}'){where_detail} requests unusual "
                    f"retail/anonymous transfer ({', '.join(detected_modes)})."
                )
                break
    if not odd_method_reason and any(k in low_blob for k in ("loan", "ipo", "investment", "job")) and (
        "Gift Cards/Vouchers" in detected_modes or is_crypto_only or any(k in low_blob for k in ("processing fee", "noc fee"))
    ):
        odd_method_reason = f"Loan/investment/job portal asks for upfront/irregular payment ({', '.join(detected_modes)})."
    _record_flag(
        "PAY_METHOD_ODD",
        ("triggered" if odd_method_reason else "clear") if has_any_payment_signal else "not_applicable",
        (odd_method_reason or "Payment methods are consistent with typical site flow.")
        if has_any_payment_signal
        else "No payment methods detected on page.",
    )

    # 15. PAY_ID_CHANGES (requires Phase 9 monitoring snapshots; not applicable until snapshots exist)
    if monitoring_snapshots and len(monitoring_snapshots) >= 2:
        distinct_sets = {tuple(sorted(s.get("payment_ids") or [])) for s in monitoring_snapshots if s.get("payment_ids")}
        changed = len(distinct_sets) >= 2
        _record_flag(
            "PAY_ID_CHANGES",
            "triggered" if changed else "clear",
            "Payment identifiers changed across monitoring snapshots." if changed else "Payment identifiers remained stable across snapshots.",
        )
    else:
        _record_flag(
            "PAY_ID_CHANGES",
            "not_applicable",
            "Not applicable until Phase 9 monitoring snapshots are recorded over time.",
        )

    # 16. PAY_IMAGE_ONLY
    has_image_only = bool(image_only_upis or image_only_wallets or any(
        qr_item.get("upi") and qr_item["upi"]["pa"] in image_only_upis for qr_item in qr_payloads
    ))
    _record_flag(
        "PAY_IMAGE_ONLY",
        ("triggered" if has_image_only else "clear") if has_any_payment_signal else "not_applicable",
        (
            f"Payment identifier(s) found ONLY inside QR/image content (not plain HTML interface): {', '.join(image_only_upis + image_only_wallets)}."
            if has_image_only
            else "No image-only payment identifiers detected."
        )
        if has_any_payment_signal
        else "No payment details or images detected on page.",
    )

    # Calculate Payment Risk Percentage using configurable weights
    triggered_payment = [f for f in flag_results if f["status"] == "triggered"]
    applicable_weight = sum(f["weight"] for f in flag_results)
    triggered_weight = sum(f["weight"] for f in triggered_payment)
    payment_risk_percent = round((triggered_weight / applicable_weight) * 100.0, 1) if applicable_weight > 0 else 0.0

    # Determine if site has any international payment indicator
    is_international = "International Methods" in detected_modes or "Cryptocurrency" in detected_modes
    primary_identifier = unique_pay_ids[0] if unique_pay_ids else None
    suspicious_payment = len(triggered_payment) > 0

    ai_explanations = [f"{f['rule_id']}: {f['reason']}" for f in triggered_payment]

    result_payload: dict[str, Any] = {
        "payment_mode": primary_mode,
        "detected_modes": detected_modes,
        "payment_gateway": "Identified" if identified_gateway else "Not Identified",
        "gateway_name": identified_gateway,
        "gateway_domain": gateway_domain,
        "beneficiary_visible": beneficiary_visible,
        "beneficiaries": beneficiaries,
        "anonymous_payment": has_anonymous,
        "suspicious_payment": suspicious_payment,
        "illegal_gateway": illegal_gateway_status,
        "international": is_international,
        "image_only": has_image_only,
        "payment_red_flags_count": len(triggered_payment),
        "payment_applicable_count": len(flag_results),
        "payment_risk_percent": payment_risk_percent,
        "ai_explanations": ai_explanations,
        "human_verification": "Pending",
        "extracted_identifiers": {
            "upi_ids": all_upis,
            "upi_handle_details": upi_handle_details,
            "ifsc_codes": [
                {"code": code, "bank": ifsc_map.get(code[:4], "Unknown IFSC Bank")}
                for code in ifsc_codes
            ],
            "account_numbers": account_numbers,
            "crypto_wallets": all_wallets,
            "payment_links": payment_links,
            "image_only_identifiers": image_only_upis + image_only_wallets,
        },
        "ocr_status": ocr_status,
        "ocr_text": ocr_text,
        "qr_payloads": qr_payloads,
        "payment_flags": flag_results,
        "not_applicable_flags": not_applicable_flags,
    }

    if persist and scan is not None:
        db.execute(delete(PaymentFinding).where(PaymentFinding.scan_id == scan.id))
        db.add(
            PaymentFinding(
                scan_id=scan.id,
                mode=primary_mode,
                gateway="Identified" if identified_gateway else "Not Identified",
                gateway_domain=gateway_domain,
                identifier=primary_identifier,
                beneficiary_visible=beneficiary_visible,
                image_only=has_image_only,
                anonymous=has_anonymous,
                illegal_gateway=illegal_gateway_status,
                international=is_international,
                details=result_payload,
            )
        )
        db.flush()

    return result_payload
