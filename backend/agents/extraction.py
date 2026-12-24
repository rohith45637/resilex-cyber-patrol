"""Extraction agent: regex-first indicator extraction + local Ollama LLM fallback for hard cases."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

from app.config import get_extraction_config, load_yaml_file, settings
from services.llm import OllamaClient

try:
    import phonenumbers
except ImportError:  # pragma: no cover - fallback if phonenumbers is not yet installed
    phonenumbers = None  # type: ignore[assignment]

try:
    import tldextract
except ImportError:  # pragma: no cover - fallback if tldextract is not yet installed
    tldextract = None  # type: ignore[assignment]


@dataclass
class ExtractedIndicator:
    """Normalized cyber-fraud indicator extracted from complaint text or suspect fields."""

    type: str
    value: str
    extraction_method: str
    confidence: float
    raw_match: str = ""
    matched_span: tuple[int, int] | None = None
    needs_review: bool = False
    review_reason: str | None = None


_BARE_HANDLE_REVIEW_REASON = (
    "Platform unknown for bare @handle; officer review required before issuing takedown notice."
)


_DEFAULT_UPI_HANDLES = {
    "ybl",
    "ibl",
    "axl",
    "okicici",
    "oksbi",
    "okaxis",
    "okhdfcbank",
    "paytm",
    "apl",
    "sbi",
    "upi",
    "icici",
    "hdfcbank",
    "axisbank",
    "okbizaxis",
    "yapl",
    "rapl",
    "waicici",
    "waaxis",
    "wahdfcbank",
    "wasbi",
    "airtel",
    "jio",
    "kotak",
    "indus",
    "federal",
    "yesbank",
    "barodampay",
    "pnb",
    "cnrb",
    "idbi",
    "fbl",
    "slice",
    "jupiteraxis",
    "cred",
    "fam",
    "ikwik",
    "freecharge",
    "postbank",
    "ptsbi",
    "pthdfc",
    "ptaxis",
    "ptyes",
}

_STRUCTURED_TYPES = frozenset({"url", "phone", "upi_id", "email", "other_id", "crypto_wallet"})

_BARE_SOCIAL_HOSTS = frozenset(
    {
        "facebook.com",
        "fb.com",
        "fb.me",
        "instagram.com",
        "instagr.am",
        "t.me",
        "telegram.me",
        "telegram.dog",
        "wa.me",
        "chat.whatsapp.com",
        "api.whatsapp.com",
        "x.com",
        "twitter.com",
        "youtube.com",
        "youtu.be",
        "linkedin.com",
    }
)

_SOCIAL_INDICATOR_TYPES = frozenset(
    {"facebook", "instagram", "telegram", "whatsapp", "social_url", "social_handle"}
)

_PLATFORM_KEYWORDS = ("telegram", "instagram", "facebook", "whatsapp")

_SOCIAL_PLATFORM_TYPES: dict[str, str] = {
    "instagram.com": "instagram",
    "instagr.am": "instagram",
    "facebook.com": "facebook",
    "fb.com": "facebook",
    "fb.me": "facebook",
    "t.me": "telegram",
    "telegram.me": "telegram",
    "telegram.dog": "telegram",
    "wa.me": "whatsapp",
    "chat.whatsapp.com": "whatsapp",
    "api.whatsapp.com": "whatsapp",
    "x.com": "social_url",
    "twitter.com": "social_url",
    "linkedin.com": "social_url",
    "youtube.com": "social_url",
    "youtu.be": "social_url",
    "threads.net": "social_url",
    "snapchat.com": "social_url",
}

_PAYMENT_LINK_HOSTS = {
    "rzp.io",
    "razorpay.me",
    "pages.razorpay.com",
    "paytm.me",
    "p.paytm.me",
    "phon.pe",
    "gpay.app.goo.gl",
    "cashfree.com",
    "payments.cashfree.com",
    "instamojo.com",
    "imjo.in",
    "buy.stripe.com",
    "paypal.me",
}

_COMMON_TLDS = {
    "com",
    "in",
    "org",
    "net",
    "co",
    "io",
    "gov",
    "edu",
    "biz",
    "info",
    "xyz",
    "top",
    "club",
    "online",
    "site",
    "shop",
    "store",
    "live",
    "tech",
    "pro",
    "app",
    "me",
    "ly",
    "cc",
    "vip",
    "bank",
    "sbi",
    "example",
    "uk",
    "us",
    "de",
    "ru",
    "cn",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "work",
    "click",
    "link",
    "icu",
    "win",
    "loan",
    "trade",
    "bet",
    "finance",
    "money",
    "cash",
    "pay",
}

_TAMIL_SCRIPT_RE = re.compile(r"[\u0B80-\u0BFF]")
_TANGLISH_HINT_RE = re.compile(
    r"\b(?:panninen|kitta|irundhu|sonnanga|solli|kidaikum|vandhuchu|venum|aagidum|"
    r"mudiyala|aayiduchu|pochu|kettanga|anupinen|matrum|irukku|unnga|unga|enna|"
    r"avanga|ippo|apram|dhaan|illa|kooda|moolam|vaangitu|miratturanga|panna|panren|"
    r"vandha|kuduthanga|athula|udane|maari|kootitu|ponanga|varudhu|maatengudhu)\b",
    re.IGNORECASE,
)

# Regex patterns (ASCII-boundary safe around Tamil/Unicode suffixes)
_EMAIL_OR_UPI_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"([A-Za-z0-9][A-Za-z0-9._-]{0,63})"
    r"(?:@|\s*\[@\]\s*)"
    r"([A-Za-z0-9-]+(?:(?:\.|\s*(?:\[\.\]|\(\.\)|\{\.\})\s*)[A-Za-z0-9-]+)*)"
    r"(?![A-Za-z0-9_-])"
)

_UPI_DEEP_LINK_RE = re.compile(
    r"(?i)\bupi://pay\?[^\s<>\"'()\[\]{}]+"
)

_SPACED_URL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])"
    r"(?:hxxps?|https?)\s*(?:\[://\]|(?:\[:\]|:)\s*(?:/\s*/|\[//\]))\s*"
    r"[A-Za-z0-9]+(?:(?:\s*-\s*|\s+)[A-Za-z0-9]+){0,5}"
    r"(?:\s*(?:\.|\[\.\]|\(\.\)|\{\.\})\s*[A-Za-z0-9-]{2,24})+"
    r"(?:\s*/\s*[A-Za-z0-9._~:/?#@!$&*+,;=%-]+)?"
)

_COMPACT_URL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])"
    r"(?:hxxps?|https?)(?:\[://\]|(?:\[:\]|:)(?://|\[//\]))"
    r"(?:[^\s<>\"'()\u0B80-\u0BFF]|\(\.\))+"
)

_SCHEME_LESS_PLATFORM_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9@./])"
    r"(?:www\.)?"
    r"(t\.me|telegram\.me|telegram\.dog|wa\.me|chat\.whatsapp\.com|api\.whatsapp\.com|"
    r"instagram\.com|instagr\.am|facebook\.com|fb\.com|fb\.me|"
    r"x\.com|twitter\.com|linkedin\.com|youtube\.com|youtu\.be|threads\.net|snapchat\.com|"
    r"rzp\.io|razorpay\.me|pages\.razorpay\.com|paytm\.me|p\.paytm\.me|phon\.pe|"
    r"gpay\.app\.goo\.gl|imjo\.in|buy\.stripe\.com|paypal\.me)"
    r"/[A-Za-z0-9._~/?#@!$&*+,;=%-]+"
)

_SPACED_DOMAIN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9@./])"
    r"[A-Za-z0-9][A-Za-z0-9-]{0,40}(?:\s*-\s*[A-Za-z0-9]{1,30})*"
    r"(?:\s*(?:\[\.\]|\(\.\)|\{\.\})\s*[A-Za-z0-9-]{2,24})+"
    r"(?:/[A-Za-z0-9._~/?#@!$&*+,;=%-]*)?"
)

_COMPACT_DOMAIN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9@./_-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,12})"
    r"(?:/[A-Za-z0-9._~/?#@!$&*+,;=%-]*)?"
    r"(?![A-Za-z0-9@_-])"
)

_SOCIAL_PLATFORM_LABEL_ALT = (
    r"telegram|teligram|tg|டெலிகிராம\u0BCD?[\u0B80-\u0BFF]*|"
    r"instagram|insta|ig|(?:இன்ஸ்டாகிராம\u0BCD?|இன்ஸ்டா)[\u0B80-\u0BFF]*|"
    r"facebook|fb|(?:ஃபேஸ்புக\u0BCD?|முகநூல\u0BCD?)[\u0B80-\u0BFF]*"
)
_SOCIAL_HANDLE_LABEL_ALT = (
    r"username|user|id|handle|page|channel|group|account|name|"
    r"(?:ஐடி|பக்கம்|பக்கத்|கணக்கு|கணக்)[\u0B80-\u0BFF]*"
)
_LABELED_SOCIAL_HANDLE_RE = re.compile(
    r"(?i)(?<![\u0B80-\u0BFFA-Za-z0-9_])"
    rf"({_SOCIAL_PLATFORM_LABEL_ALT})"
    rf"(?:[\s-]+(?!(?:{_SOCIAL_PLATFORM_LABEL_ALT})(?![\u0B80-\u0BFFA-Za-z0-9_]))[^\s.,;!?\n]+){{0,4}}"
    rf"[\s-]+(?:{_SOCIAL_HANDLE_LABEL_ALT})"
    r"[:=\-\s]+@?([A-Za-z0-9_.]{4,32})(?![A-Za-z0-9_])"
)

_INSTAGRAM_CUE_RE = re.compile(
    r"(?i)(?<![\u0B80-\u0BFFA-Za-z0-9_])"
    r"(?:instagram|insta|ig|(?:இன்ஸ்டாகிராம\u0BCD?|இன்ஸ்டா)[\u0B80-\u0BFF]*)"
    r"(?![\u0B80-\u0BFFA-Za-z0-9_])"
)
_FACEBOOK_CUE_RE = re.compile(
    r"(?i)(?<![\u0B80-\u0BFFA-Za-z0-9_])"
    r"(?:facebook|fb|(?:ஃபேஸ்புக\u0BCD?|முகநூல\u0BCD?)[\u0B80-\u0BFF]*)"
    r"(?![\u0B80-\u0BFFA-Za-z0-9_])"
)
_TELEGRAM_CUE_RE = re.compile(
    r"(?i)(?<![\u0B80-\u0BFFA-Za-z0-9_])"
    r"(?:telegram|teligram|tg|டெலிகிராம\u0BCD?[\u0B80-\u0BFF]*)"
    r"(?![\u0B80-\u0BFFA-Za-z0-9_])"
)
_UPI_CUE_RE = re.compile(
    r"(?i)(?<![\u0B80-\u0BFFA-Za-z0-9_])"
    r"(?:upi|vpa|gpay|phonepe|paytm|bhim|யுபிஐ[\u0B80-\u0BFF]*)"
    r"(?![\u0B80-\u0BFFA-Za-z0-9_])"
)

_HANDLE_STOP_WORDS = {
    "http",
    "https",
    "hxxp",
    "hxxps",
    "www",
    "link",
    "links",
    "page",
    "pages",
    "group",
    "groups",
    "channel",
    "channels",
    "account",
    "accounts",
    "profile",
    "user",
    "users",
    "username",
    "handle",
    "name",
    "names",
    "admin",
    "admins",
    "owner",
    "owners",
    "member",
    "members",
    "hacked",
    "blocked",
    "suspended",
    "deleted",
    "closed",
    "reported",
    "removed",
    "banned",
    "disabled",
    "stolen",
    "compromised",
    "impersonating",
    "created",
    "posted",
    "called",
    "messaged",
    "shared",
    "clicked",
    "joined",
    "fake",
    "scam",
    "fraud",
    "details",
    "number",
    "numbers",
    "message",
    "messages",
    "money",
    "offer",
    "offers",
    "this",
    "that",
    "they",
    "them",
    "their",
    "there",
    "these",
    "those",
    "with",
    "from",
    "have",
    "were",
    "been",
    "will",
    "would",
    "could",
    "should",
    "said",
    "sent",
    "told",
    "asked",
    "made",
    "came",
    "went",
    "only",
    "also",
    "then",
    "when",
    "where",
    "what",
    "which",
    "about",
    "after",
    "before",
    "into",
    "onto",
    "upon",
    "over",
    "under",
    "through",
    "using",
    "open",
    "click",
    "join",
    "check",
    "verify",
    "here",
    "none",
    "null",
    "panni",
    "moolam",
    "kitta",
    "irundhu",
    "sonnanga",
    "kettanga",
    "vandhuchu",
    "anupinanga",
}

_TELEGRAM_AT_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])@([A-Za-z0-9_]{4,32})(?![A-Za-z0-9_])"
)

# Covers standard TRC20/ETH/BTC and synthetic demo fixtures (e.g. T9xDemo..., 0xDeMo..., bc1qdemo...)
_CRYPTO_TRC20_RE = re.compile(r"(?<![A-Za-z0-9])(T[A-Za-z0-9]{31,35})(?![A-Za-z0-9])")
_CRYPTO_ETH_RE = re.compile(r"(?<![A-Za-z0-9])(0x[A-Za-z0-9]{32,42})(?![A-Za-z0-9])")
_CRYPTO_BTC_BECH32_RE = re.compile(r"(?<![A-Za-z0-9])(bc1[a-zA-Z0-9]{24,62})(?![A-Za-z0-9])")
_CRYPTO_BTC_LEGACY_RE = re.compile(r"(?<![A-Za-z0-9])([13][a-km-zA-HJ-NP-Z1-9]{25,34})(?![A-Za-z0-9])")

_IFSC_RE = re.compile(r"(?<![A-Za-z0-9])([A-Za-z]{4}0[A-Za-z0-9]{6})(?![A-Za-z0-9])")
_BANK_ACCOUNT_RE = re.compile(
    r"(?i)(?:bank\s*)?(?:a/c|acct|account)\s*(?:no\.?|number|num|#)?\s*[:#-]?\s*(\d{9,18})(?!\d)"
)
_PAN_RE = re.compile(r"(?i)(?:pan(?:\s*(?:no\.?|number|card))?)\s*[:#-]?\s*([A-Z]{5}\d{4}[A-Z])(?![A-Za-z0-9])")

_INDIAN_PHONE_RE = re.compile(
    r"(?<!\d)"
    r"(?:(?:\+91|91|0)[-\s.]?)?"
    r"([6-9]\d{4}[-\s.]?\d{5}|[6-9]\d{9})"
    r"(?!\d)"
)

_WHATSAPP_KEYWORD_PATTERN = (
    r"(?<![\u0B80-\u0BFFA-Za-z0-9_.])"
    r"(?:whats\s*app|watsapp|whatsap|wp|wa|"
    r"(?:வாட்ஸ்\s*ஆப|வாட்ஸ்அப|வாட்சப|வாட்ஸப)\u0BCD?[\u0B80-\u0BFF]*)"
    r"(?![\u0B80-\u0BFFA-Za-z0-9_])"
    r"(?!\.\s*me(?![A-Za-z0-9_])|\.[A-Za-z0-9])"
)
_WHATSAPP_KEYWORD_RE = re.compile(_WHATSAPP_KEYWORD_PATTERN, re.IGNORECASE)

_WHATSAPP_LABEL_RE = re.compile(
    rf"(?i)(?:{_WHATSAPP_KEYWORD_PATTERN})"
    r"(?:\s*(?:no\.?|number|num|id|msg|message|on|எண்|நம்பர்)){0,2}"
    r"\s*[:=-]?\s*"
    r"((?:\+?\d{1,3}[-\s.]?)?(?:0)?[6-9]\d{4}[-\s.]?\d{5}|(?:\+?\d{1,3}[-\s.]?)?[6-9]\d{9})(?!\d)"
)

_CLAUSE_BREAK_RE = re.compile(
    r"(?i)(?:[\n;]|(?<!\bno)(?<!\bph)(?<!\bmob)(?<!\btel)\.\s)"
)
_OTHER_PHONE_SPAN_RE = re.compile(r"(?<!\d)\+?\d(?:[-\s.]?\d){6,}(?!\d)")
_WHATSAPP_FOLLOWING_NUM_RE = re.compile(
    r"^(?:\s*(?:la|no\.?|number|num|id|msg|message|on|at|எண்|நம்பர்))*\s*[:=-]?\s*(?:\+?\d[\d\s.-]{6,})",
    re.IGNORECASE,
)
_VOICE_CALL_OVERRIDE_RE = re.compile(
    r"(?i)(?<![\u0B80-\u0BFFA-Za-z0-9_])"
    r"(?:call|called|calling|phone|mobile|mob|tel|அழைப்பு|கால்|அழைத்தார்கள்)"
    r"(?![\u0B80-\u0BFFA-Za-z0-9_])"
)

_SPOKEN_PHONE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])"
    r"(?:(?:\+\s*91|(?<!\d)91|plus\s+nine\s+one)[\s,-]+)?"
    r"\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b"
    r"(?:[\s,-]+\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b){9,11}"
    r"(?!\s*[-,]?\s*\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b)"
)

_NON_PHONE_LABEL_RE = re.compile(
    r"(?i)(?:\border\s*(?:id|no\.?|number|#)?|\bref(?:erence)?\s*(?:id|no\.?|number|#)?|"
    r"\butr\s*(?:id|no\.?|number|#)?|\btxn\s*(?:id|no\.?|number|#)?|\btransaction\s*(?:id|no\.?|number|#)?|"
    r"\baadhaar\s*(?:id|no\.?|number|#)?|\bpin\s*(?:code|no\.?|number|#)?|"
    r"\back(?:nowledg(?:e)?ment)?\s*(?:id|no\.?|number|#)?|\bticket\s*(?:id|no\.?|number|#)?)\s*[:#-]?\s*$"
)
_PREFIX_DASH_ID_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?!phone|mobile|mob|call|tel|whatsapp|wa)[A-Za-z]{2,}(?:-[A-Za-z0-9]+)*-\s*$"
)

_TRAILING_PUNCT = ".,;:!?)'\"]}>"


@lru_cache(maxsize=1)
def _load_upi_handles() -> set[str]:
    """Load known UPI PSP handle suffixes from config/upi_handles.yaml."""
    handles = set(_DEFAULT_UPI_HANDLES)
    data = load_yaml_file(settings.resolved_config_dir / "upi_handles.yaml")
    raw_handles = data.get("upi_handles")
    if isinstance(raw_handles, dict):
        for key in raw_handles:
            handles.add(str(key).strip().lower())
    elif isinstance(raw_handles, list):
        for key in raw_handles:
            handles.add(str(key).strip().lower())
    return handles


@lru_cache(maxsize=1)
def _get_tld_extractor() -> Any:
    """Create an offline-only tldextract instance (no outbound network calls)."""
    if tldextract is None:
        return None
    return tldextract.TLDExtract(suffix_list_urls=())


def _strip_trailing_punct(value: str) -> str:
    cleaned = value.strip()
    while cleaned and cleaned[-1] in _TRAILING_PUNCT:
        if cleaned[-1] == ")" and "(" in cleaned[:-1]:
            break
        cleaned = cleaned[:-1]
    return cleaned.strip()


def _refang_text(raw: str) -> str:
    """Refang defanged schemes, dots, colons, and spaces around URL separators."""
    text = raw.strip()
    text = re.sub(r"(?i)hxxps\s*\[\s*://\s*\]", "https://", text)
    text = re.sub(r"(?i)hxxp\s*\[\s*://\s*\]", "http://", text)
    text = re.sub(r"(?i)https\s*\[\s*://\s*\]", "https://", text)
    text = re.sub(r"(?i)http\s*\[\s*://\s*\]", "http://", text)
    text = re.sub(r"(?i)hxxps\s*(?:\[:\]|:)\s*(?://|\[//\])", "https://", text)
    text = re.sub(r"(?i)hxxp\s*(?:\[:\]|:)\s*(?://|\[//\])", "http://", text)
    text = re.sub(r"(?i)\[\s*://\s*\]", "://", text)
    text = re.sub(r"\s*(?:\[\.\]|\(\.\)|\{\.\})\s*", ".", text)
    text = re.sub(r"\s*\[:\]\s*", ":", text)
    text = re.sub(r"\s*\[@\]\s*", "@", text)
    return text


def _refang_spaced_url(raw: str) -> str:
    """Refang and collapse internal spacing inside a messy spaced URL."""
    text = _refang_text(raw)
    text = re.sub(r"(?i)(hxxps?|https?)\s*:\s*/\s*/\s*", r"\1://", text)
    text = re.sub(r"(?i)\bhxxp(s?)://", r"http\1://", text)
    # Collapse spaces around '-', '.', '/' inside the matched URL
    text = re.sub(r"\s*-\s*", "-", text)
    text = re.sub(r"\s*\.\s*", ".", text)
    text = re.sub(r"\s*/\s*", "/", text)
    # Collapse remaining single spaces inside the host portion (before the first path '/')
    if "://" in text:
        scheme, rest = text.split("://", 1)
        if "/" in rest:
            host, path = rest.split("/", 1)
            host = re.sub(r"\s+", "", host)
            path = re.sub(r"\s+", "", path)
            text = f"{scheme}://{host}/{path}"
        else:
            text = f"{scheme}://{re.sub(r'\s+', '', rest)}"
    else:
        text = re.sub(r"\s+", "", text)
    return _strip_trailing_punct(text)


def _normalize_url(raw_url: str) -> str:
    """Normalize URL by refanging, lowercasing scheme+host, and stripping trailing punctuation."""
    refanged = _refang_spaced_url(raw_url)
    parsed = urlparse(refanged)
    if not parsed.scheme or not parsed.netloc:
        return refanged
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    if netloc.startswith("www.") and len(netloc) > 4:
        pass  # Keep host intact for URL, strip www only when deriving platform/domain if appropriate
    path = parsed.path or ""
    if path == "/":
        path = ""
    query = f"?{parsed.query}" if parsed.query else ""
    fragment = f"#{parsed.fragment}" if parsed.fragment else ""
    return f"{scheme}://{netloc}{path}{query}{fragment}"


def _extract_host(url_or_domain: str) -> str:
    """Extract lowercase hostname from a URL or host string."""
    candidate = url_or_domain.strip()
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return host


def _is_valid_domain(domain: str) -> bool:
    """Check whether a domain has a plausible label + TLD (including .example)."""
    host = domain.lower().strip(".")
    if not host or "." not in host or len(host) > 253:
        return False
    parts = host.split(".")
    tld = parts[-1]
    if tld == "example":
        return len(parts) >= 2 and all(bool(p) for p in parts)
    extractor = _get_tld_extractor()
    if extractor is not None:
        ext = extractor(host)
        if ext.domain and ext.suffix:
            return True
    return tld in _COMMON_TLDS and len(parts) >= 2 and all(len(p) >= 1 for p in parts)


def _normalize_phone(raw_phone: str) -> str | None:
    """Normalize phone numbers, enforcing +91XXXXXXXXXX for 10-digit Indian mobile numbers."""
    digits = re.sub(r"\D", "", raw_phone)
    if len(digits) == 10 and digits[0] in "6789":
        return f"+91{digits}"
    if len(digits) == 11 and digits.startswith("0") and digits[1] in "6789":
        return f"+91{digits[1:]}"
    if len(digits) == 12 and digits.startswith("91") and digits[2] in "6789":
        return f"+{digits}"

    if phonenumbers is not None:
        try:
            parsed = phonenumbers.parse(raw_phone, "IN")
            if phonenumbers.is_possible_number(parsed) and phonenumbers.is_valid_number(parsed):
                return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        except Exception:
            pass
    return None


def _spans_overlap(span_a: tuple[int, int], span_b: tuple[int, int]) -> bool:
    return span_a[0] < span_b[1] and span_b[0] < span_a[1]


def _overlaps_any(span: tuple[int, int], occupied: list[tuple[int, int]]) -> bool:
    return any(_spans_overlap(span, other) for other in occupied)


def _classify_url_indicator(normalized_url: str) -> tuple[str, str]:
    """Classify a normalized URL into platform-specific type or generic url."""
    host = _extract_host(normalized_url)
    parsed = urlparse(normalized_url if "://" in normalized_url else f"https://{normalized_url}")
    path = parsed.path.rstrip("/")
    query = f"?{parsed.query}" if parsed.query else ""

    if host in _PAYMENT_LINK_HOSTS:
        return "payment_link", f"{host}{path}{query}"

    platform_type = _SOCIAL_PLATFORM_TYPES.get(host)
    if platform_type is not None:
        if platform_type == "social_url":
            return "social_url", normalized_url
        return platform_type, f"{host}{path}{query}"

    return "url", normalized_url


def _is_non_phone_reference_context(text: str, start: int, end: int) -> bool:
    """Reject phone candidates preceded by currency, letters+'-' IDs, or reference labels."""
    prefix_short = text[max(0, start - 6) : start].lower()
    if any(curr in prefix_short for curr in ("rs.", "rs ", "inr", "ரூ.")):
        return True
    prefix_med = text[max(0, start - 24) : start]
    if _PREFIX_DASH_ID_RE.search(prefix_med):
        return True
    if re.search(r"(?i)wa\.me/\s*\d*$", prefix_med):
        return True
    prefix_long = text[max(0, start - 36) : start]
    if _NON_PHONE_LABEL_RE.search(prefix_long):
        return True
    return False


def _count_context_words(segment: str) -> int:
    """Count non-punctuation words in a context slice (safe for Tamil combining marks)."""
    tokens = re.split(r"[\s,:/()\[\]{}\"'\-]+", segment.strip())
    return sum(1 for tok in tokens if tok and not all(ch in ".:;!?-" for ch in tok))


def _has_whatsapp_context(
    text: str,
    start: int,
    end: int,
    *,
    field_hint: str | None = None,
) -> bool:
    """Return True when a WhatsApp keyword appears within ~5 words before or after a phone span."""
    if field_hint and "whatsapp" in field_hint.lower():
        return True

    before_raw = text[max(0, start - 160) : start]
    before_breaks = list(_CLAUSE_BREAK_RE.finditer(before_raw))
    if before_breaks:
        before_raw = before_raw[before_breaks[-1].end() :]
    before_nums = list(_OTHER_PHONE_SPAN_RE.finditer(before_raw))
    had_prev_num = bool(before_nums)
    if before_nums:
        before_raw = before_raw[before_nums[-1].end() :]

    before_matches = list(_WHATSAPP_KEYWORD_RE.finditer(before_raw))
    if before_matches:
        wa_match = before_matches[-1]
        between_prev_and_wa = before_raw[: wa_match.start()]
        between_before = before_raw[wa_match.end() :]
        if (
            _count_context_words(between_before) <= 5
            and not _VOICE_CALL_OVERRIDE_RE.search(between_before)
            and not (had_prev_num and "," in between_before and "," not in between_prev_and_wa)
        ):
            return True

    after_raw = text[end : min(len(text), end + 160)]
    after_break = _CLAUSE_BREAK_RE.search(after_raw)
    after_clause = after_raw[: after_break.start()] if after_break else after_raw
    after_num = _OTHER_PHONE_SPAN_RE.search(after_clause)
    if after_num:
        after_clause = after_clause[: after_num.start()]

    after_match = _WHATSAPP_KEYWORD_RE.search(after_clause)
    if after_match:
        between_after = after_clause[: after_match.start()]
        if _count_context_words(between_after) <= 5:
            trailing = after_raw[after_match.end() :]
            if not _WHATSAPP_FOLLOWING_NUM_RE.match(trailing):
                return True

    return False


def _platform_from_label(label: str) -> str:
    """Map English/Tamil/short social platform label to canonical indicator type."""
    low = label.strip().lower()
    if low.startswith(("t", "டெ")):
        return "telegram"
    if low.startswith(("i", "இ")):
        return "instagram"
    return "facebook"


def _infer_at_handle_platform(
    text: str,
    span: tuple[int, int],
    field_hint: str | None = None,
) -> str | None:
    """Infer social platform for an @handle from field_hint or closest nearby cue, else None."""
    hint_lower = (field_hint or "").lower()
    if "instagram" in hint_lower:
        return "instagram"
    if "facebook" in hint_lower:
        return "facebook"
    if "telegram" in hint_lower:
        return "telegram"

    win_start = max(0, span[0] - 60)
    win_end = min(len(text), span[1] + 60)
    window = text[win_start:win_end]

    best_platform: str | None = None
    best_key: tuple[int, int] | None = None
    for platform, cue_re in (
        ("instagram", _INSTAGRAM_CUE_RE),
        ("facebook", _FACEBOOK_CUE_RE),
        ("telegram", _TELEGRAM_CUE_RE),
    ):
        for m in cue_re.finditer(window):
            abs_start = win_start + m.start()
            abs_end = win_start + m.end()
            if abs_end <= span[0]:
                dist = span[0] - abs_end
                side = 0  # Prefer preceding cue on exact distance tie
            elif abs_start >= span[1]:
                dist = abs_start - span[1]
                side = 1
            else:
                dist = 0
                side = 0
            cand_key = (dist, side)
            if best_key is None or cand_key < best_key:
                best_key = cand_key
                best_platform = platform
    return best_platform


def _has_crypto_context(text: str, start: int, end: int) -> bool:
    window = text[max(0, start - 50) : min(len(text), end + 50)].lower()
    return any(
        kw in window
        for kw in ("btc", "bitcoin", "crypto", "wallet", "address", "usdt", "transfer", "deposit")
    )


def _is_plausible_btc_legacy(token: str, text: str, start: int, end: int) -> bool:
    has_digit = any(c.isdigit() for c in token)
    has_upper = any(c.isupper() for c in token)
    has_lower = any(c.islower() for c in token)
    if not (has_digit and has_upper and has_lower):
        return False
    return _has_crypto_context(text, start, end) or len(token) >= 30


def _is_plausible_trc20(token: str) -> bool:
    has_digit = any(c.isdigit() for c in token)
    has_upper = any(c.isupper() for c in token)
    has_lower = any(c.islower() for c in token)
    return has_digit and has_upper and has_lower


def _extract_regex_from_text(
    text: str,
    *,
    track_spans: bool = True,
    field_hint: str | None = None,
) -> list[ExtractedIndicator]:
    """Run deterministic regex extraction over a single text string."""
    if not text or not text.strip():
        return []

    results: list[ExtractedIndicator] = []
    occupied_spans: list[tuple[int, int]] = []
    upi_handles = _load_upi_handles()

    def _make_span(start: int, end: int) -> tuple[int, int] | None:
        return (start, end) if track_spans else None

    # 1. UPI deep links (upi://pay?pa=...)
    for match in _UPI_DEEP_LINK_RE.finditer(text):
        raw_match = _strip_trailing_punct(match.group(0))
        end = match.start() + len(raw_match)
        span = (match.start(), end)
        occupied_spans.append(span)
        results.append(
            ExtractedIndicator(
                type="payment_link",
                value=raw_match,
                extraction_method="regex",
                confidence=0.98,
                raw_match=raw_match,
                matched_span=_make_span(*span),
            )
        )
        qs = parse_qs(urlparse(raw_match).query)
        for pa in qs.get("pa", []):
            pa_clean = pa.strip().lower()
            if "@" in pa_clean:
                pa_idx = raw_match.lower().find(pa_clean)
                pa_span = (
                    (match.start() + pa_idx, match.start() + pa_idx + len(pa_clean))
                    if pa_idx != -1
                    else span
                )
                results.append(
                    ExtractedIndicator(
                        type="upi_id",
                        value=pa_clean,
                        extraction_method="regex",
                        confidence=0.98,
                        raw_match=pa,
                        matched_span=_make_span(*pa_span),
                    )
                )

    # 2. Compact & spaced/defanged full URLs (http/https/hxxp/hxxps)
    for url_re in (_COMPACT_URL_RE, _SPACED_URL_RE):
        for match in url_re.finditer(text):
            raw_match = _strip_trailing_punct(match.group(0))
            end = match.start() + len(raw_match)
            span = (match.start(), end)
            if _overlaps_any(span, occupied_spans):
                continue

            normalized = _normalize_url(raw_match)
            host = _extract_host(normalized)
            if not _is_valid_domain(host):
                continue

            occupied_spans.append(span)
            ind_type, ind_value = _classify_url_indicator(normalized)
            results.append(
                ExtractedIndicator(
                    type=ind_type,
                    value=ind_value,
                    extraction_method="regex",
                    confidence=0.96,
                    raw_match=raw_match,
                    matched_span=_make_span(*span),
                )
            )
            if ind_type == "url" and host:
                results.append(
                    ExtractedIndicator(
                        type="domain",
                        value=host,
                        extraction_method="regex",
                        confidence=0.95,
                        raw_match=raw_match,
                        matched_span=_make_span(*span),
                    )
                )

    # 3. Scheme-less platform / payment shortener links (t.me/..., wa.me/..., instagram.com/..., rzp.io/...)
    for match in _SCHEME_LESS_PLATFORM_RE.finditer(text):
        raw_match = _strip_trailing_punct(match.group(0))
        end = match.start() + len(raw_match)
        span = (match.start(), end)
        if _overlaps_any(span, occupied_spans):
            continue

        normalized = _normalize_url(f"https://{raw_match}")
        ind_type, ind_value = _classify_url_indicator(normalized)
        occupied_spans.append(span)
        results.append(
            ExtractedIndicator(
                type=ind_type,
                value=ind_value,
                extraction_method="regex",
                confidence=0.95,
                raw_match=raw_match,
                matched_span=_make_span(*span),
            )
        )

    # 4. Emails and UPI IDs (must run BEFORE standalone domain and @handle extraction)
    for match in _EMAIL_OR_UPI_RE.finditer(text):
        raw_match = _strip_trailing_punct(match.group(0))
        end = match.start() + len(raw_match)
        span = (match.start(), end)
        if _overlaps_any(span, occupied_spans):
            continue

        local_part = match.group(1).strip().lower()
        domain_part = _refang_text(match.group(2)).strip().lower()
        domain_part = _strip_trailing_punct(domain_part)
        if not domain_part:
            continue

        if "." in domain_part:
            if not _is_valid_domain(domain_part):
                continue
            occupied_spans.append(span)
            results.append(
                ExtractedIndicator(
                    type="email",
                    value=f"{local_part}@{domain_part}",
                    extraction_method="regex",
                    confidence=0.96,
                    raw_match=raw_match,
                    matched_span=_make_span(*span),
                )
            )
        else:
            # No dot -> UPI ID if handle is known or in payment context
            context_win = text[max(0, match.start() - 35) : min(len(text), end + 35)]
            is_upi_context = (
                domain_part in upi_handles
                or (field_hint and "payment" in field_hint.lower())
                or bool(_UPI_CUE_RE.search(context_win))
            )
            if is_upi_context:
                occupied_spans.append(span)
                results.append(
                    ExtractedIndicator(
                        type="upi_id",
                        value=f"{local_part}@{domain_part}",
                        extraction_method="regex",
                        confidence=0.97 if domain_part in upi_handles else 0.88,
                        raw_match=raw_match,
                        matched_span=_make_span(*span),
                    )
                )

    # 5. Defanged/spaced standalone domains (example[.]com, example(.)in) and scheme-less URLs with paths
    for domain_re in (_SPACED_DOMAIN_RE, _COMPACT_DOMAIN_RE):
        for match in domain_re.finditer(text):
            raw_match = _strip_trailing_punct(match.group(0))
            end = match.start() + len(raw_match)
            span = (match.start(), end)
            if _overlaps_any(span, occupied_spans):
                continue
            # Avoid matching email/UPI local-part right before '@'
            if end < len(text) and text[end] == "@":
                continue

            refanged = _refang_spaced_url(raw_match)
            if "/" in refanged and not refanged.lower().startswith("http"):
                normalized = _normalize_url(f"https://{refanged}")
                host = _extract_host(normalized)
                if not _is_valid_domain(host):
                    continue
                parsed = urlparse(normalized)
                has_path = bool(parsed.path or parsed.query or parsed.fragment)
                ind_type, ind_value = _classify_url_indicator(normalized)
                if ind_type != "url":
                    if not has_path:
                        continue
                    occupied_spans.append(span)
                    results.append(
                        ExtractedIndicator(
                            type=ind_type,
                            value=ind_value,
                            extraction_method="regex",
                            confidence=0.90,
                            raw_match=raw_match,
                            matched_span=_make_span(*span),
                        )
                    )
                else:
                    occupied_spans.append(span)
                    if has_path:
                        results.append(
                            ExtractedIndicator(
                                type="url",
                                value=ind_value,
                                extraction_method="regex",
                                confidence=0.88,
                                raw_match=raw_match,
                                matched_span=_make_span(*span),
                            )
                        )
                    results.append(
                        ExtractedIndicator(
                            type="domain",
                            value=host,
                            extraction_method="regex",
                            confidence=0.90,
                            raw_match=raw_match,
                            matched_span=_make_span(*span),
                        )
                    )
            else:
                host = _extract_host(refanged.lower())
                if not _is_valid_domain(host):
                    continue
                if host in _SOCIAL_PLATFORM_TYPES or host in _PAYMENT_LINK_HOSTS:
                    continue
                occupied_spans.append(span)
                results.append(
                    ExtractedIndicator(
                        type="domain",
                        value=host,
                        extraction_method="regex",
                        confidence=0.90,
                        raw_match=raw_match,
                        matched_span=_make_span(*span),
                    )
                )

    # 6. Crypto wallets (TRC20, ETH, BTC) - before phone so embedded digits are never misread
    for match in _CRYPTO_TRC20_RE.finditer(text):
        token = match.group(1)
        span = (match.start(1), match.end(1))
        if _overlaps_any(span, occupied_spans) or not _is_plausible_trc20(token):
            continue
        occupied_spans.append(span)
        results.append(
            ExtractedIndicator(
                type="crypto_wallet",
                value=token,
                extraction_method="regex",
                confidence=0.95,
                raw_match=token,
                matched_span=_make_span(*span),
            )
        )

    for match in _CRYPTO_ETH_RE.finditer(text):
        token = match.group(1)
        span = (match.start(1), match.end(1))
        if _overlaps_any(span, occupied_spans):
            continue
        occupied_spans.append(span)
        results.append(
            ExtractedIndicator(
                type="crypto_wallet",
                value=token,
                extraction_method="regex",
                confidence=0.96,
                raw_match=token,
                matched_span=_make_span(*span),
            )
        )

    for match in _CRYPTO_BTC_BECH32_RE.finditer(text):
        token = match.group(1)
        span = (match.start(1), match.end(1))
        if _overlaps_any(span, occupied_spans):
            continue
        occupied_spans.append(span)
        results.append(
            ExtractedIndicator(
                type="crypto_wallet",
                value=token.lower(),
                extraction_method="regex",
                confidence=0.95,
                raw_match=token,
                matched_span=_make_span(*span),
            )
        )

    for match in _CRYPTO_BTC_LEGACY_RE.finditer(text):
        token = match.group(1)
        span = (match.start(1), match.end(1))
        if _overlaps_any(span, occupied_spans) or not _is_plausible_btc_legacy(text=text, token=token, start=span[0], end=span[1]):
            continue
        occupied_spans.append(span)
        results.append(
            ExtractedIndicator(
                type="crypto_wallet",
                value=token,
                extraction_method="regex",
                confidence=0.88,
                raw_match=token,
                matched_span=_make_span(*span),
            )
        )

    # 7a. Labeled social handles with or without '@' (e.g. 'Instagram page foo', 'Telegram id: bar')
    for match in _LABELED_SOCIAL_HANDLE_RE.finditer(text):
        platform = _platform_from_label(match.group(1))
        raw_handle = match.group(2).rstrip(".")
        if len(raw_handle) < 4 or raw_handle.startswith(".") or not any(c.isalpha() for c in raw_handle):
            continue
        handle_end = match.start(2) + len(raw_handle)
        after_handle = text[handle_end : handle_end + 3]
        if after_handle.startswith(("://", "/", "@")):
            continue
        if raw_handle.lower() in _HANDLE_STOP_WORDS or _is_valid_domain(raw_handle):
            continue
        has_at = match.start(2) > 0 and text[match.start(2) - 1] == "@"
        span_start = match.start(2) - 1 if has_at else match.start(2)
        span = (span_start, handle_end)
        if _overlaps_any(span, occupied_spans):
            continue
        occupied_spans.append(span)
        results.append(
            ExtractedIndicator(
                type=platform,
                value=f"@{raw_handle.lower()}",
                extraction_method="regex",
                confidence=0.91,
                raw_match=text[span_start:handle_end],
                matched_span=_make_span(*span),
            )
        )

    # 7b. @handles (classified when a platform cue/hint is nearby; else 'social_handle' for officer review)
    for match in _TELEGRAM_AT_RE.finditer(text):
        raw_match = match.group(0)
        span = (match.start(), match.end())
        if _overlaps_any(span, occupied_spans):
            continue
        inferred_platform = _infer_at_handle_platform(text, span, field_hint=field_hint)
        occupied_spans.append(span)
        if inferred_platform is not None:
            results.append(
                ExtractedIndicator(
                    type=inferred_platform,
                    value=raw_match.lower(),
                    extraction_method="regex",
                    confidence=0.94,
                    raw_match=raw_match,
                    matched_span=_make_span(*span),
                )
            )
        else:
            results.append(
                ExtractedIndicator(
                    type="social_handle",
                    value=raw_match.lower(),
                    extraction_method="regex",
                    confidence=0.72,
                    raw_match=raw_match,
                    matched_span=_make_span(*span),
                    needs_review=True,
                    review_reason=_BARE_HANDLE_REVIEW_REASON,
                )
            )

    # 8. Labeled WhatsApp numbers (emit whatsapp and reserve span so step 10 does not duplicate as phone)
    for match in _WHATSAPP_LABEL_RE.finditer(text):
        raw_num = match.group(1).strip()
        normalized_wa = _normalize_phone(raw_num)
        if not normalized_wa:
            continue
        num_span = (match.start(1), match.end(1))
        if _overlaps_any(num_span, occupied_spans):
            continue
        if _is_non_phone_reference_context(text, num_span[0], num_span[1]):
            continue
        occupied_spans.append(num_span)
        results.append(
            ExtractedIndicator(
                type="whatsapp",
                value=normalized_wa,
                extraction_method="regex",
                confidence=0.92,
                raw_match=raw_num,
                matched_span=_make_span(*num_span),
            )
        )

    # 9. Other IDs (IFSC, labeled Bank Account, labeled PAN)
    for match in _IFSC_RE.finditer(text):
        token = match.group(1)
        span = (match.start(1), match.end(1))
        if _overlaps_any(span, occupied_spans):
            continue
        occupied_spans.append(span)
        results.append(
            ExtractedIndicator(
                type="other_id",
                value=token.upper(),
                extraction_method="regex",
                confidence=0.93,
                raw_match=token,
                matched_span=_make_span(*span),
            )
        )

    for match in _BANK_ACCOUNT_RE.finditer(text):
        token = match.group(1)
        span = (match.start(1), match.end(1))
        if _overlaps_any(span, occupied_spans):
            continue
        occupied_spans.append(span)
        results.append(
            ExtractedIndicator(
                type="other_id",
                value=token,
                extraction_method="regex",
                confidence=0.90,
                raw_match=token,
                matched_span=_make_span(*span),
            )
        )

    for match in _PAN_RE.finditer(text):
        token = match.group(1)
        span = (match.start(1), match.end(1))
        if _overlaps_any(span, occupied_spans):
            continue
        occupied_spans.append(span)
        results.append(
            ExtractedIndicator(
                type="other_id",
                value=token.upper(),
                extraction_method="regex",
                confidence=0.90,
                raw_match=token,
                matched_span=_make_span(*span),
            )
        )

    # 10. Phone numbers (regex + phonenumbers verification/normalization + spoken-word phones)
    #     Unified WhatsApp context check classifies numbers within ~5 words of WhatsApp as 'whatsapp'.
    for match in _INDIAN_PHONE_RE.finditer(text):
        raw_match = match.group(0).strip()
        span = (match.start(), match.end())
        if _overlaps_any(span, occupied_spans):
            continue
        if _is_non_phone_reference_context(text, span[0], span[1]):
            continue
        normalized_phone = _normalize_phone(raw_match)
        if not normalized_phone:
            continue
        is_wa = _has_whatsapp_context(text, span[0], span[1], field_hint=field_hint)
        occupied_spans.append(span)
        results.append(
            ExtractedIndicator(
                type="whatsapp" if is_wa else "phone",
                value=normalized_phone,
                extraction_method="regex",
                confidence=0.92 if is_wa else 0.95,
                raw_match=raw_match,
                matched_span=_make_span(*span),
            )
        )

    if phonenumbers is not None:
        try:
            for p_match in phonenumbers.PhoneNumberMatcher(text, "IN"):
                span = (p_match.start, p_match.end)
                if _overlaps_any(span, occupied_spans):
                    continue
                if _is_non_phone_reference_context(text, span[0], span[1]):
                    continue
                e164 = phonenumbers.format_number(
                    p_match.number, phonenumbers.PhoneNumberFormat.E164
                )
                is_wa = _has_whatsapp_context(text, span[0], span[1], field_hint=field_hint)
                occupied_spans.append(span)
                results.append(
                    ExtractedIndicator(
                        type="whatsapp" if is_wa else "phone",
                        value=e164,
                        extraction_method="regex",
                        confidence=0.92 if is_wa else 0.93,
                        raw_match=p_match.raw_string,
                        matched_span=_make_span(*span),
                    )
                )
        except Exception:
            pass

    for match in _SPOKEN_PHONE_RE.finditer(text):
        raw_match = match.group(0).strip()
        span = (match.start(), match.end())
        if _overlaps_any(span, occupied_spans):
            continue
        if _is_non_phone_reference_context(text, span[0], span[1]):
            continue
        spoken_converted = re.sub(r"(?i)\bplus\s+nine\s+one\b", "91", raw_match)
        digits_only = re.sub(r"\D", "", _spoken_digits_to_str(spoken_converted))
        normalized_phone = _normalize_phone(digits_only)
        if not normalized_phone:
            continue
        is_wa = _has_whatsapp_context(text, span[0], span[1], field_hint=field_hint)
        occupied_spans.append(span)
        results.append(
            ExtractedIndicator(
                type="whatsapp" if is_wa else "phone",
                value=normalized_phone,
                extraction_method="regex",
                confidence=0.92 if is_wa else 0.89,
                raw_match=raw_match,
                matched_span=_make_span(*span),
            )
        )

    return results


_FALLBACK_CUE_CHECKS: tuple[tuple[frozenset[str], re.Pattern[str]], ...] = (
    (
        frozenset({"telegram"}),
        re.compile(
            r"(?<![\u0B80-\u0BFFA-Za-z0-9_])(?:telegram|teligram|டெலிகிராம\u0BCD?[\u0B80-\u0BFF]*)(?![\u0B80-\u0BFFA-Za-z0-9_])",
            re.IGNORECASE,
        ),
    ),
    (
        frozenset({"instagram"}),
        re.compile(
            r"(?<![\u0B80-\u0BFFA-Za-z0-9_])(?:instagram|(?:இன்ஸ்டாகிராம\u0BCD?|இன்ஸ்டா)[\u0B80-\u0BFF]*)(?![\u0B80-\u0BFFA-Za-z0-9_])",
            re.IGNORECASE,
        ),
    ),
    (
        frozenset({"facebook"}),
        re.compile(
            r"(?<![\u0B80-\u0BFFA-Za-z0-9_])(?:facebook|(?:ஃபேஸ்புக\u0BCD?|முகநூல\u0BCD?)[\u0B80-\u0BFF]*)(?![\u0B80-\u0BFFA-Za-z0-9_])",
            re.IGNORECASE,
        ),
    ),
    (
        frozenset({"whatsapp"}),
        re.compile(
            r"(?<![\u0B80-\u0BFFA-Za-z0-9_])(?:whats\s*app|watsapp|whatsap|(?:வாட்ஸ்\s*ஆப|வாட்ஸ்அப|வாட்சப|வாட்ஸப)\u0BCD?[\u0B80-\u0BFF]*)(?![\u0B80-\u0BFFA-Za-z0-9_])",
            re.IGNORECASE,
        ),
    ),
    (
        frozenset({"upi_id", "payment_link"}),
        re.compile(
            r"(?<![\u0B80-\u0BFFA-Za-z0-9_])(?:upi|யுபிஐ[\u0B80-\u0BFF]*)(?![\u0B80-\u0BFFA-Za-z0-9_])",
            re.IGNORECASE,
        ),
    ),
)


def _needs_llm_fallback(
    combined_text: str,
    regex_results: list[ExtractedIndicator],
    *,
    confidence_threshold: float | None = None,
    long_text_chars: int | None = None,
) -> bool:
    """Decide whether use_llm='auto' should invoke local Ollama for hard cases."""
    if confidence_threshold is None or long_text_chars is None:
        ext_cfg = get_extraction_config()
        if confidence_threshold is None:
            confidence_threshold = float(ext_cfg["llm_confidence_threshold"])
        if long_text_chars is None:
            long_text_chars = int(ext_cfg["llm_long_text_chars"])

    # (a) Regex found no indicators
    if len(regex_results) == 0:
        return True

    # (b) Any regex indicator has confidence below threshold
    if any(ind.confidence < confidence_threshold for ind in regex_results):
        return True

    # (c) Long text, obfuscation markers, or platform/UPI keyword without matching indicator
    if len(combined_text) >= long_text_chars:
        return True

    lowered = combined_text.lower()
    if any(marker in lowered for marker in ("[.]", "(.)", "{.}", "[at]", "(at)")) or re.search(
        r"\bdot\b", lowered
    ):
        return True

    found_types = {ind.type for ind in regex_results}
    for expected_types, cue_re in _FALLBACK_CUE_CHECKS:
        if cue_re.search(combined_text) and not (found_types & expected_types):
            return True

    return False


def _extract_core_url_token(cleaned: str) -> str:
    """Extract the core URL/domain token if an LLM attached trailing prose or prefix text."""
    for regex in (_UPI_DEEP_LINK_RE, _COMPACT_URL_RE, _SPACED_URL_RE, _SCHEME_LESS_PLATFORM_RE):
        match = regex.search(cleaned)
        if match:
            return _strip_trailing_punct(match.group(0))
    for regex in (_SPACED_DOMAIN_RE, _COMPACT_DOMAIN_RE):
        match = regex.search(cleaned)
        if match:
            return _strip_trailing_punct(match.group(0))
    return cleaned


def _normalize_and_classify_llm_value(ind_type: str, raw_value: str) -> tuple[str, str]:
    """Normalize and classify an LLM-proposed indicator consistently with regex rules."""
    cleaned = _strip_trailing_punct(raw_value)
    if ind_type in {"url", "social_url"}:
        if ind_type == "social_url" and cleaned.startswith("@") and "." not in cleaned and "://" not in cleaned:
            return "social_url", cleaned.lower()
        token = _extract_core_url_token(cleaned)
        if token.lower().startswith("upi://"):
            return "payment_link", token
        refanged = _refang_spaced_url(token)
        if "://" not in refanged and "." in refanged:
            refanged = f"https://{refanged}"
        normalized = _normalize_url(refanged)
        if "://" in normalized and "." in normalized:
            classified_type, classified_val = _classify_url_indicator(normalized)
            if ind_type == "url" or classified_type in {
                "instagram",
                "facebook",
                "telegram",
                "whatsapp",
                "payment_link",
                "social_url",
            }:
                return classified_type, classified_val
        return ind_type, normalized

    if ind_type == "payment_link":
        upi_match = _UPI_DEEP_LINK_RE.search(cleaned)
        if upi_match:
            return "payment_link", _strip_trailing_punct(upi_match.group(0))
        if cleaned.lower().startswith("upi://"):
            return "payment_link", cleaned.split()[0]
        token = _extract_core_url_token(cleaned)
        refanged = _refang_spaced_url(token)
        if "://" not in refanged and "." in refanged:
            refanged = f"https://{refanged}"
        if "://" in refanged:
            return _classify_url_indicator(_normalize_url(refanged))
        return "payment_link", cleaned

    if ind_type == "domain":
        token = _extract_core_url_token(cleaned)
        return "domain", _extract_host(_refang_spaced_url(token))

    if ind_type in {"email", "upi_id"}:
        refanged = _refang_text(cleaned)
        match = _EMAIL_OR_UPI_RE.search(refanged)
        if match:
            local_part = match.group(1).strip().lower()
            domain_part = _strip_trailing_punct(_refang_text(match.group(2)).strip().lower())
            val = f"{local_part}@{domain_part}"
            if ind_type == "email" and "." not in domain_part and domain_part in _load_upi_handles():
                return "upi_id", val
            return ind_type, val
        return ind_type, refanged.lower()

    if ind_type == "crypto_wallet":
        for wallet_re, lowercase in (
            (_CRYPTO_TRC20_RE, False),
            (_CRYPTO_ETH_RE, False),
            (_CRYPTO_BTC_BECH32_RE, True),
            (_CRYPTO_BTC_LEGACY_RE, False),
        ):
            match = wallet_re.search(cleaned)
            if match:
                val = match.group(1)
                return "crypto_wallet", val.lower() if lowercase else val
        return "crypto_wallet", cleaned

    if ind_type in {"telegram", "instagram", "facebook", "whatsapp", "social_handle"}:
        refanged = _refang_text(cleaned)
        if refanged.startswith("@"):
            at_match = _TELEGRAM_AT_RE.search(refanged)
            if at_match:
                return ind_type, f"@{at_match.group(1).lower()}"
            return ind_type, refanged.lower()
        if ind_type == "whatsapp":
            norm_phone = _normalize_phone(_spoken_digits_to_str(refanged))
            if norm_phone and "wa.me" not in refanged.lower() and "whatsapp" not in refanged.lower():
                return "whatsapp", norm_phone
        if "://" in refanged or "." in refanged:
            token = _extract_core_url_token(refanged)
            norm_url = _normalize_url(f"https://{token}" if "://" not in token else token)
            _, norm_val = _classify_url_indicator(norm_url)
            return ind_type, norm_val
        if ind_type in {"telegram", "instagram", "facebook", "social_handle"}:
            at_match = _TELEGRAM_AT_RE.search(refanged)
            if at_match:
                return ind_type, f"@{at_match.group(1).lower()}"
            if re.fullmatch(r"[A-Za-z0-9_.]{3,32}", refanged):
                return ind_type, f"@{refanged.rstrip('.').lower()}"
        return ind_type, refanged.lower()

    if ind_type == "phone":
        spoken = re.sub(r"(?i)\bplus\s+nine\s+one\b", "91", cleaned)
        return "phone", _normalize_phone(_spoken_digits_to_str(spoken)) or cleaned

    if ind_type == "other_id":
        for id_re in (_IFSC_RE, _PAN_RE, _BANK_ACCOUNT_RE):
            match = id_re.search(cleaned)
            if match:
                return "other_id", match.group(1).upper()
        return "other_id", cleaned.upper()

    return ind_type, cleaned


def _normalize_llm_value(ind_type: str, raw_value: str) -> str:
    """Normalize an LLM-proposed indicator value consistently with regex rules."""
    _, norm_val = _normalize_and_classify_llm_value(ind_type, raw_value)
    return norm_val


_SPOKEN_DIGIT_MAP = {
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}
_SPOKEN_DIGIT_RUN_RE = re.compile(
    r"\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b"
    r"(?:[\s,-]+\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b){6,}",
    re.IGNORECASE,
)


def _spoken_digits_to_str(text: str) -> str:
    """Convert runs of 7+ English digit words (e.g. 'nine zero ...') into digit characters."""
    return _SPOKEN_DIGIT_RUN_RE.sub(
        lambda m: "".join(_SPOKEN_DIGIT_MAP[w.lower()] for w in re.findall(r"[a-z]+", m.group(0))),
        text,
    )


def _passes_hallucination_check(
    ind_type: str,
    raw_value: str,
    normalized_value: str,
    combined_source: str,
) -> bool:
    """CRITICAL HALLUCINATION CHECK: reject any LLM indicator not literally present in source text."""
    if not raw_value or len(raw_value.strip()) < 3 or not normalized_value:
        return False

    raw_lower = raw_value.strip().lower()
    norm_lower = normalized_value.strip().lower()
    source_lower = combined_source.lower()
    refanged_source_lower = _refang_spaced_url(combined_source).lower()

    # Basic type structure validation so vague fragments are rejected
    if ind_type in {"upi_id", "email"} and "@" not in norm_lower:
        return False
    if ind_type == "email" and "." not in norm_lower.split("@", 1)[-1]:
        return False
    if ind_type == "domain":
        if "." not in norm_lower or len(norm_lower) < 4 or not _is_valid_domain(norm_lower):
            return False
        domain_re = re.compile(rf"(?<![a-z0-9-]){re.escape(norm_lower)}(?![a-z0-9-])")
        has_non_email_local_hit = False
        for text_variant in (source_lower, refanged_source_lower):
            for match in domain_re.finditer(text_variant):
                after = text_variant[match.end() : match.end() + 4].lstrip()
                if not after.startswith(("@", "[@]")):
                    has_non_email_local_hit = True
                    break
            if has_non_email_local_hit:
                break
        return has_non_email_local_hit

    if ind_type == "url" and "://" not in norm_lower:
        return False
    if ind_type == "social_url" and ("://" not in norm_lower or "." not in norm_lower):
        return False

    if ind_type == "other_id":
        norm_upper = normalized_value.strip().upper()
        if re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", norm_upper) or re.fullmatch(r"[A-Z]{5}\d{4}[A-Z]", norm_upper):
            return bool(
                re.search(rf"(?<![A-Za-z0-9]){re.escape(norm_upper)}(?![A-Za-z0-9])", combined_source, re.IGNORECASE)
            )
        if re.fullmatch(r"\d{9,18}", norm_upper):
            bank_matches = {m.group(1) for m in _BANK_ACCOUNT_RE.finditer(combined_source)}
            if norm_upper in bank_matches:
                return True
            for match in re.finditer(rf"(?<!\d){re.escape(norm_upper)}(?!\d)", combined_source):
                if _is_non_phone_reference_context(combined_source, match.start(), match.end()):
                    continue
                window = combined_source[max(0, match.start() - 45) : min(len(combined_source), match.end() + 25)].lower()
                if any(kw in window for kw in ("account", "a/c", "acct", "bank", "கணக்கு", "வங்கி")):
                    return True
        return False

    if ind_type == "phone":
        target_digits = re.sub(r"\D", "", norm_lower)
        if len(target_digits) < 10:
            return False
        spoken_source = _spoken_digits_to_str(re.sub(r"(?i)\bplus\s+nine\s+one\b", "91", source_lower))
        core_10 = target_digits[-10:]
        digit_pattern = r"[-\s.]*".join(re.escape(ch) for ch in core_10)
        for match in re.finditer(rf"(?<!\d){digit_pattern}(?!\d)", spoken_source):
            if not _is_non_phone_reference_context(spoken_source, match.start(), match.end()):
                return True
        return False

    if ind_type == "whatsapp":
        wa_digits = re.sub(r"\D", "", norm_lower)
        if len(wa_digits) >= 10 and "wa.me" not in norm_lower and "whatsapp" not in norm_lower:
            source_digits_collapsed = re.sub(
                r"(?<=\d)[-\s.]+(?=\d)",
                "",
                _spoken_digits_to_str(re.sub(r"(?i)\bplus\s+nine\s+one\b", "91", source_lower)),
            )
            if wa_digits[-10:] in source_digits_collapsed:
                return True

    if ind_type in {"telegram", "instagram", "facebook", "social_handle"} and norm_lower.startswith("@") and len(norm_lower) >= 5:
        handle_body = norm_lower[1:]
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(handle_body)}(?![A-Za-z0-9_])", source_lower):
            return True

    return (
        raw_lower in source_lower
        or norm_lower in source_lower
        or raw_lower in refanged_source_lower
        or norm_lower in refanged_source_lower
    )


def _find_literal_span(raw_text: str, candidate: str) -> tuple[int, int] | None:
    """Find character span of candidate in raw_text (case-insensitive) for UI highlighting."""
    if not raw_text or not candidate:
        return None
    idx = raw_text.lower().find(candidate.lower())
    if idx == -1:
        return None
    return (idx, idx + len(candidate))


def _build_defang_tolerant_regex(candidate: str) -> re.Pattern[str] | None:
    """Build a regex matching defanged or space-padded forms of a URL, domain, email, or UPI ID."""
    target = candidate.strip()
    if not target:
        return None
    has_scheme = False
    scheme_pat = ""
    if "://" in target:
        scheme_part, rest = target.split("://", 1)
        if scheme_part.lower() in {"http", "https"}:
            has_scheme = True
            scheme_pat = r"(?:(?:hxxps?|https?)\s*(?:\[://\]|(?:\[:\]|:)\s*(?:/\s*/|\[//\]))\s*)?"
            target = rest
    parts = re.split(r"([.\-/@:?&=])", target)
    buf: list[str] = [scheme_pat] if has_scheme else []
    if has_scheme and not target.lower().startswith("www."):
        buf.append(r"(?:www\s*(?:\[\.\]|\(\.\)|\{\.\}|\.)\s*)?")
    for part in parts:
        if not part:
            continue
        if part == ".":
            buf.append(r"\s*(?:\[\.\]|\(\.\)|\{\.\}|\bdot\b|\.)\s*")
        elif part == "-":
            buf.append(r"\s*-\s*")
        elif part == "/":
            buf.append(r"\s*/\s*")
        elif part == "@":
            buf.append(r"\s*(?:\[@\]|\[at\]|\(at\]|\(at\)|@)\s*")
        elif part == ":":
            buf.append(r"\s*(?:\[:\]|:)\s*")
        elif part in "?&=":
            buf.append(rf"\s*{re.escape(part)}\s*")
        else:
            buf.append(re.escape(part))
    pattern = "".join(buf)
    if not pattern:
        return None
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error:
        return None


def _find_indicator_span_in_narrative(
    narrative: str,
    ind_type: str,
    raw_value: str,
    norm_value: str,
) -> tuple[int, int] | None:
    """Locate an LLM indicator's literal, refanged, or digit span inside narrative."""
    if not narrative:
        return None

    # 1. Exact literal matches (raw or normalized)
    for candidate in (raw_value.strip(), norm_value.strip()):
        span = _find_literal_span(narrative, candidate)
        if span is not None:
            return span

    # 2. Scheme-less / www-less URL or handle body matches
    if "://" in norm_value:
        without_scheme = norm_value.split("://", 1)[1]
        if len(without_scheme) >= 4:
            span = _find_literal_span(narrative, without_scheme)
            if span is not None:
                return span
            if without_scheme.lower().startswith("www.") and len(without_scheme) > 8:
                span = _find_literal_span(narrative, without_scheme[4:])
                if span is not None:
                    return span

    if ind_type in {"telegram", "instagram", "facebook", "social_handle"} and norm_value.startswith("@") and len(norm_value) >= 5:
        handle_body = norm_value[1:]
        match = re.search(
            rf"(?<![A-Za-z0-9_]){re.escape(handle_body)}(?![A-Za-z0-9_])",
            narrative,
            re.IGNORECASE,
        )
        if match:
            return (match.start(), match.end())

    # 3. Phone / WhatsApp digit and spoken-digit span matching
    if ind_type in {"phone", "whatsapp"}:
        digits = re.sub(r"\D", "", norm_value) or re.sub(r"\D", "", raw_value)
        if len(digits) >= 10:
            core_10 = digits[-10:]
            digit_pat = r"[-\s.]*".join(re.escape(ch) for ch in core_10)
            match = re.search(rf"(?<!\d)(?:(?:\+?\s*91|0)[-\s.]*)?{digit_pat}(?!\d)", narrative)
            if match:
                return (match.start(), match.end())
            for sp_match in _SPOKEN_PHONE_RE.finditer(narrative):
                spoken_conv = re.sub(r"(?i)\bplus\s+nine\s+one\b", "91", sp_match.group(0))
                spoken_digits = re.sub(r"\D", "", _spoken_digits_to_str(spoken_conv))
                if spoken_digits.endswith(core_10):
                    return (sp_match.start(), sp_match.end())

    # 4. Bank account / numeric other_id digit span
    if ind_type == "other_id" and re.fullmatch(r"\d{9,18}", norm_value):
        digit_pat = r"[-\s.]*".join(re.escape(ch) for ch in norm_value)
        match = re.search(rf"(?<!\d){digit_pat}(?!\d)", narrative)
        if match:
            return (match.start(), match.end())

    # 5. Defanged / spaced URL, domain, email, or UPI pattern matching
    if ind_type in {
        "url",
        "domain",
        "social_url",
        "payment_link",
        "email",
        "upi_id",
        "instagram",
        "facebook",
        "telegram",
        "whatsapp",
        "social_handle",
    }:
        for candidate in (norm_value, raw_value):
            pattern = _build_defang_tolerant_regex(candidate)
            if pattern is not None:
                match = pattern.search(narrative)
                if match:
                    return (match.start(), match.end())

    return None


def _is_shorter_or_truncated_url(
    candidate_type: str,
    candidate_value: str,
    regex_results: list[ExtractedIndicator],
) -> bool:
    """Return True if candidate is a shorter/truncated version of a regex-extracted URL."""
    url_like_types = {"url", "social_url", "payment_link", "facebook", "instagram", "telegram", "whatsapp"}
    if candidate_type not in url_like_types:
        return False
    if candidate_value.startswith(("@", "+")) or candidate_value.lower().startswith("upi://"):
        return False
    if "://" not in candidate_value and "." not in candidate_value:
        return False

    cand_url = candidate_value if "://" in candidate_value else f"https://{candidate_value}"
    p_cand = urlparse(cand_url)
    if not p_cand.scheme or not p_cand.netloc:
        return False
    cand_scheme = p_cand.scheme.lower()
    cand_netloc = p_cand.netloc.lower()
    cand_suffix = (p_cand.path.rstrip("/")) + (f"?{p_cand.query}" if p_cand.query else "") + (
        f"#{p_cand.fragment}" if p_cand.fragment else ""
    )

    for reg in regex_results:
        if reg.type not in url_like_types:
            continue
        if reg.value.startswith(("@", "+")) or reg.value.lower().startswith("upi://"):
            continue
        if "://" not in reg.value and "." not in reg.value:
            continue
        reg_url = reg.value if "://" in reg.value else f"https://{reg.value}"
        p_reg = urlparse(reg_url)
        if p_reg.scheme.lower() != cand_scheme or p_reg.netloc.lower() != cand_netloc:
            continue
        reg_suffix = (p_reg.path.rstrip("/")) + (f"?{p_reg.query}" if p_reg.query else "") + (
            f"#{p_reg.fragment}" if p_reg.fragment else ""
        )
        if len(cand_suffix) < len(reg_suffix) and reg_suffix.startswith(cand_suffix):
            return True
    return False


def _filter_bare_social_domains(indicators: list[ExtractedIndicator]) -> list[ExtractedIndicator]:
    """Drop bare social platform hosts emitted as 'domain' alongside a social link/profile or matching URL."""
    has_social_indicator = any(ind.type in _SOCIAL_INDICATOR_TYPES for ind in indicators)
    url_hosts = {_extract_host(ind.value) for ind in indicators if ind.type == "url"}
    filtered: list[ExtractedIndicator] = []
    for ind in indicators:
        if ind.type == "domain":
            host = _extract_host(ind.value)
            if host in _BARE_SOCIAL_HOSTS and (has_social_indicator or host in url_hosts):
                continue
        filtered.append(ind)
    return filtered


def _deduplicate_indicators(indicators: list[ExtractedIndicator]) -> list[ExtractedIndicator]:
    """De-duplicate by (type, value), keeping highest confidence (and regex/span on ties)."""
    best_by_key: dict[tuple[str, str], ExtractedIndicator] = {}
    for item in indicators:
        key = (item.type, item.value)
        existing = best_by_key.get(key)
        if existing is None:
            best_by_key[key] = item
            continue

        item_priority = (item.confidence, 1 if item.extraction_method == "regex" else 0, 1 if item.matched_span else 0)
        existing_priority = (
            existing.confidence,
            1 if existing.extraction_method == "regex" else 0,
            1 if existing.matched_span else 0,
        )
        if item_priority > existing_priority:
            best_by_key[key] = item
    return list(best_by_key.values())


def extract_indicators_with_meta(
    raw_text: str,
    suspect_fields: dict[str, Any] | None = None,
    use_llm: str | None = None,
    llm_client: Any | None = None,
) -> tuple[list[ExtractedIndicator], int]:
    """Extract and normalize cyber indicators, returning ``(indicators, llm_calls_made)``.

    Supports ``use_llm`` modes (defaults to ``get_extraction_config()["use_llm"]`` when ``None``):
    - ``"never"``: deterministic regex only
    - ``"auto"``: regex first, Ollama fallback for hard cases
    - ``"always"``: regex + Ollama
    - ``"only"``: skips regex completely and runs Ollama only
    """
    narrative = raw_text or ""
    suspect_dict = suspect_fields if isinstance(suspect_fields, dict) else {}
    ext_cfg = get_extraction_config()
    raw_mode = ext_cfg["use_llm"] if use_llm is None else use_llm
    mode = (raw_mode or "auto").strip().lower()
    if mode not in {"auto", "always", "never", "only"}:
        raise ValueError(f"Unsupported use_llm mode: {use_llm!r}")

    collected: list[ExtractedIndicator] = []
    if mode != "only":
        collected.extend(_extract_regex_from_text(narrative, track_spans=True))

    suspect_chunks: list[str] = []
    for key, val in suspect_dict.items():
        if val is None:
            continue
        val_str = str(val).strip()
        if not val_str:
            continue
        suspect_chunks.append(f"{key}: {val_str}")
        if mode != "only":
            collected.extend(
                _extract_regex_from_text(val_str, track_spans=False, field_hint=str(key))
            )

    combined_source = narrative
    if suspect_chunks:
        combined_source = f"{narrative}\n" + "\n".join(suspect_chunks)

    regex_results = list(collected)
    regex_spans: list[tuple[int, int]] = [
        ind.matched_span for ind in regex_results if ind.matched_span is not None
    ]
    regex_spans_by_type: dict[str, list[tuple[int, int]]] = {}
    for ind in regex_results:
        if ind.matched_span is not None:
            regex_spans_by_type.setdefault(ind.type, []).append(ind.matched_span)

    should_call_llm = mode in {"always", "only"} or (
        mode == "auto"
        and _needs_llm_fallback(
            combined_source,
            regex_results,
            confidence_threshold=float(ext_cfg["llm_confidence_threshold"]),
            long_text_chars=int(ext_cfg["llm_long_text_chars"]),
        )
    )

    llm_calls_made = 0
    if should_call_llm and combined_source.strip():
        client = llm_client if llm_client is not None else OllamaClient()
        try:
            if hasattr(client, "extract"):
                llm_result = client.extract(combined_source)
            elif hasattr(client, "extract_indicators"):
                llm_result = client.extract_indicators(combined_source)
            elif callable(client):
                llm_result = client(combined_source)
            else:
                llm_result = None
        except Exception:
            llm_result = None
            llm_calls_made += 1
        else:
            if llm_result is not None and hasattr(llm_result, "attempts"):
                llm_calls_made += int(getattr(llm_result, "attempts") or 0)
            elif hasattr(client, "extract") or hasattr(client, "extract_indicators") or callable(client):
                llm_calls_made += 1

        raw_llm_items = getattr(llm_result, "indicators", None)
        if raw_llm_items is None and isinstance(llm_result, dict):
            raw_llm_items = llm_result.get("indicators", [])

        if raw_llm_items:
            regex_phone_vals = {ind.value for ind in regex_results if ind.type == "phone"}
            regex_structured_keys = {
                (ind.type, ind.value) for ind in regex_results if ind.type in _STRUCTURED_TYPES
            }
            llm_accepted: list[ExtractedIndicator] = []
            for item in raw_llm_items:
                ind_type = getattr(item, "type", None) if not isinstance(item, dict) else item.get("type")
                ind_val = getattr(item, "value", None) if not isinstance(item, dict) else item.get("value")
                ind_conf = getattr(item, "confidence", 0.7) if not isinstance(item, dict) else item.get("confidence", 0.7)
                if not isinstance(ind_type, str) or not isinstance(ind_val, str):
                    continue

                norm_type, norm_val = _normalize_and_classify_llm_value(ind_type.strip().lower(), ind_val)
                if not _passes_hallucination_check(norm_type, ind_val, norm_val, combined_source):
                    continue

                span = _find_indicator_span_in_narrative(narrative, norm_type, ind_val, norm_val)

                # Merge rules when regex ran (regex wins on structured types & overlapping spans)
                if mode != "only":
                    if span is not None and _overlaps_any(span, regex_spans):
                        continue
                    if norm_type in _STRUCTURED_TYPES:
                        if span is not None and _overlaps_any(
                            span, regex_spans_by_type.get(norm_type, [])
                        ):
                            continue
                        if (norm_type, norm_val) in regex_structured_keys:
                            continue
                    if _is_shorter_or_truncated_url(norm_type, norm_val, regex_results):
                        continue

                conf_val = max(0.0, min(1.0, float(ind_conf)))
                raw_match = narrative[span[0] : span[1]] if span else ind_val.strip()
                is_social_handle = norm_type == "social_handle"
                llm_accepted.append(
                    ExtractedIndicator(
                        type=norm_type,
                        value=norm_val,
                        extraction_method="llm",
                        confidence=conf_val,
                        raw_match=raw_match,
                        matched_span=span,
                        needs_review=is_social_handle,
                        review_reason=_BARE_HANDLE_REVIEW_REASON if is_social_handle else None,
                    )
                )
                if norm_type == "url":
                    host = _extract_host(norm_val)
                    if (
                        host
                        and _is_valid_domain(host)
                        and host not in _BARE_SOCIAL_HOSTS
                        and host not in _PAYMENT_LINK_HOSTS
                    ):
                        llm_accepted.append(
                            ExtractedIndicator(
                                type="domain",
                                value=host,
                                extraction_method="llm",
                                confidence=conf_val,
                                raw_match=raw_match,
                                matched_span=span,
                            )
                        )

            wa_values = {ind.value for ind in collected + llm_accepted if ind.type == "whatsapp"}
            for item in llm_accepted:
                if item.type == "phone" and item.value not in regex_phone_vals:
                    wa_url = f"wa.me/{item.value.lstrip('+')}"
                    if item.value in wa_values or wa_url in wa_values:
                        continue
                collected.append(item)

    return _deduplicate_indicators(_filter_bare_social_domains(collected)), llm_calls_made


def extract_indicators(
    raw_text: str,
    suspect_fields: dict[str, Any] | None = None,
    use_llm: str | None = None,
    llm_client: Any | None = None,
) -> list[ExtractedIndicator]:
    """Extract and normalize cyber indicators from complaint narrative + suspect fields.

    Runs deterministic regex rules first (unless ``use_llm="only"``), then optionally calls
    the local Ollama LLM (``"always"``, ``"auto"``, or ``"only"``). When ``use_llm`` is
    ``None``, defaults to ``get_extraction_config()["use_llm"]``. Every LLM indicator must
    pass a strict literal-presence hallucination check against the source text.
    """
    indicators, _ = extract_indicators_with_meta(
        raw_text=raw_text,
        suspect_fields=suspect_fields,
        use_llm=use_llm,
        llm_client=llm_client,
    )
    return indicators
