"""Ephemeral sandboxed Playwright Chromium page inspector executed inside Docker.

Security invariants:
- Fresh browser context per run (zero persistent profile, zero saved cookies).
- Blocks all non-GET/HEAD requests (POST, PUT, PATCH, DELETE, form submissions).
- Blocks all file downloads.
- Never types into any field or submits any form.
- Re-validates schemes and non-demo IP addresses on every network request/redirect.
"""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sys
from urllib.parse import urlparse

try:
    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover - Playwright runs inside the Docker sandbox
    PlaywrightError = Exception  # type: ignore[misc,assignment]
    PlaywrightTimeoutError = TimeoutError  # type: ignore[misc,assignment]
    sync_playwright = None  # type: ignore[assignment]

SUSPICIOUS_CLAIM_PATTERNS: list[tuple[str, str]] = [
    ("guaranteed returns", r"\b(guaranteed|assured|fixed|100%\s*safe)\s+(returns?|profit|roi|income|yield)\b"),
    ("daily/weekly high ROI", r"\b(\d{1,4}%\s*(daily|weekly|monthly)|double\s+your\s+money|10x\s+returns?)\b"),
    ("urgent payment demand", r"\b(urgent\s+payment|pay\s+immediately|within\s+\d+\s*(min|minutes|hours)|expires?\s+today|last\s+chance)\b"),
    ("account suspension threat", r"\b(account\s+(will\s+be\s+)?(suspended|blocked|frozen|deactivated)|kyc\s+(expired|blocked|pending))\b"),
    ("upfront fee / processing charge", r"\b(processing\s+fee|registration\s+fee|noc\s+fee|gst\s+charge|unlock\s+fee|deposit\s+first)\b"),
    ("crypto-only payment pressure", r"\b(send\s+usdt|trc20\s+only|crypto\s+only|no\s+refund)\b"),
]


def _is_disallowed_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if getattr(addr, "ipv4_mapped", None) is not None:
        addr = addr.ipv4_mapped
    cgnat = ipaddress.ip_network("100.64.0.0/10")
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or (addr.version == 4 and addr in cgnat)
    )


def _is_url_allowed_in_container(
    raw_url: str,
    *,
    allow_demo_host: str | None,
    allow_demo_prefix: str | None,
) -> tuple[bool, str]:
    parsed = urlparse(raw_url)
    scheme = (parsed.scheme or "").lower()
    if scheme in {"data", "blob", "about"}:
        return True, "inline"
    if scheme not in {"http", "https"}:
        return False, f"Blocked scheme: {scheme}"

    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return False, "Missing hostname"

    port = parsed.port or (443 if scheme == "https" else 80)
    if allow_demo_host and host == allow_demo_host.lower():
        if allow_demo_prefix and not (parsed.path or "").startswith(allow_demo_prefix):
            return False, f"Blocked non-mock path on demo host: {parsed.path}"
        return True, "demo_allowlist"

    if host in {"localhost", "host.docker.internal"} or host.endswith(".local") or host.endswith(".internal"):
        return False, f"Blocked internal host: {host}"

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return False, f"DNS resolution failed: {host}"

    for info in infos:
        ip_str = info[4][0]
        if _is_disallowed_ip(ip_str):
            return False, f"Blocked private/loopback/link-local IP: {ip_str}"

    return True, "public_ok"


def _classify_failure(
    *,
    http_status: int | None,
    title: str,
    visible_text: str,
    error_message: str,
    final_url: str,
) -> str | None:
    err_low = (error_message or "").lower()
    text_blob = f"{title or ''}\n{visible_text or ''}".lower()
    url_low = (final_url or "").lower()

    if "err_name_not_resolved" in err_low or "gaierror" in err_low or "could not resolve" in err_low:
        return "DNS resolution failure"
    if "timeout" in err_low or "err_timed_out" in err_low or http_status in {408, 504}:
        return "timeout"
    if http_status == 451 or any(
        kw in text_blob
        for kw in (
            "not available in your country",
            "not available in your region",
            "geo-blocked",
            "geoblocked",
            "restricted in your location",
        )
    ):
        return "geo-blocked"
    if any(
        kw in text_blob
        for kw in (
            "verify you are human",
            "cf-turnstile",
            "checking your browser before accessing",
            "g-recaptcha",
            "hcaptcha",
            "bot protection",
            "complete the captcha",
        )
    ):
        return "CAPTCHA or bot protection"
    if any(
        kw in text_blob
        for kw in (
            "this domain has expired",
            "domain has expired",
            "domain expired",
            "renew this domain",
            "expired domain",
        )
    ):
        return "domain expired"
    if any(
        kw in text_blob
        for kw in (
            "account suspended",
            "account has been suspended",
            "this account is suspended",
            "channel is unavailable",
            "user has been banned",
        )
    ):
        return "account suspended"
    if any(
        kw in text_blob
        for kw in (
            "this account is private",
            "this profile is private",
            "private profile",
            "private account",
            "follow this account to see",
        )
    ):
        return "private profile"
    if http_status == 403 or any(
        kw in text_blob for kw in ("403 forbidden", "access denied", "you don't have permission")
    ):
        return "access denied"
    if http_status == 401 or (
        ("login required" in text_blob or "sign in to continue" in text_blob or "log in to view" in text_blob)
        and ("login" in url_low or "signin" in url_low or len(visible_text.strip()) < 400)
    ):
        return "login required"
    if (
        (http_status is not None and (http_status == 404 or http_status == 410 or http_status >= 500))
        or "err_connection_refused" in err_low
        or "err_connection_reset" in err_low
        or "err_aborted" in err_low
        or "err_ssl" in err_low
        or error_message
    ):
        return "page unavailable"
    return None


def _detect_page_elements(page, visible_text: str) -> dict[str, object]:
    dom_info = page.evaluate(
        """() => {
            const forms = Array.from(document.querySelectorAll('form'));
            const inputs = Array.from(document.querySelectorAll('input, textarea, select'));
            const buttons = Array.from(document.querySelectorAll('button, input[type="submit"], a'));
            const hasPassword = inputs.some((el) => (el.type || '').toLowerCase() === 'password');
            const inputMeta = inputs.map((el) =>
                `${el.name || ''} ${el.id || ''} ${el.placeholder || ''} ${el.getAttribute('aria-label') || ''}`.toLowerCase()
            ).join(' ');
            const buttonMeta = buttons.map((el) => (el.innerText || el.value || '').toLowerCase()).join(' ');
            return {
                form_count: forms.length,
                has_password: hasPassword,
                input_meta: inputMeta,
                button_meta: buttonMeta,
            };
        }"""
    )
    text_low = (visible_text or "").lower()
    input_meta = str(dom_info.get("input_meta") or "")
    button_meta = str(dom_info.get("button_meta") or "")
    has_password = bool(dom_info.get("has_password"))
    form_count = int(dom_info.get("form_count") or 0)

    is_login = has_password or any(
        kw in (input_meta + " " + button_meta)
        for kw in ("login", "sign in", "netbanking", "password", "otp", "pin")
    )
    is_registration = form_count > 0 and any(
        kw in (input_meta + " " + button_meta + " " + text_low)
        for kw in ("register", "sign up", "signup", "create account", "kyc form", "apply now", "full name", "pan number")
    )
    is_payment = any(
        kw in (text_low + " " + input_meta + " " + button_meta)
        for kw in (
            "upi",
            "pay now",
            "scan qr",
            "usdt",
            "trc20",
            "erc20",
            "bitcoin",
            "wallet address",
            "ifsc",
            "bank transfer",
            "processing fee",
            "card number",
            "cvv",
        )
    )

    emails = re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", visible_text or "")
    phones = re.findall(r"(?:\+91[-\s]?)?[6-9]\d{4}[-\s]?\d{5}", visible_text or "")
    handles = re.findall(r"(?<![A-Za-z0-9._%+-])@[A-Za-z0-9_]{4,}", visible_text or "")
    contacts = list(dict.fromkeys(emails + phones + handles))[:10]

    claims: list[str] = []
    for label, pattern in SUSPICIOUS_CLAIM_PATTERNS:
        if re.search(pattern, visible_text or "", flags=re.IGNORECASE):
            claims.append(label)

    return {
        "registration_form": is_registration,
        "login_page": is_login,
        "payment_page": is_payment,
        "contact_info": bool(contacts),
        "contact_samples": contacts,
        "suspicious_claims": claims,
        "form_count": form_count,
    }


def main() -> int:
    target_url = os.environ.get("TARGET_URL", "").strip()
    output_dir = Path(os.environ.get("OUTPUT_DIR", "/output"))
    timeout_ms = int(os.environ.get("TIMEOUT_MS", "15000"))
    allow_demo_host = os.environ.get("ALLOW_DEMO_HOST", "").strip() or None
    allow_demo_prefix = os.environ.get("ALLOW_DEMO_PREFIX", "").strip() or None
    output_dir.mkdir(parents=True, exist_ok=True)

    result: dict[str, object] = {
        "target_url": target_url,
        "final_url": target_url,
        "scheme": urlparse(target_url).scheme.lower() or None,
        "http_status": None,
        "redirects": [],
        "page_title": None,
        "visible_text": "",
        "html": "",
        "page_elements": {
            "registration_form": False,
            "login_page": False,
            "payment_page": False,
            "contact_info": False,
            "contact_samples": [],
            "suspicious_claims": [],
            "form_count": 0,
        },
        "failure_reason": None,
        "blocked_requests": [],
        "screenshot_saved": False,
    }

    if not target_url:
        result["failure_reason"] = "page unavailable"
        print(json.dumps(result))
        return 1

    blocked_requests: list[str] = []
    redirect_chain: list[str] = []
    error_message = ""
    http_status: int | None = None
    title = ""
    visible_text = ""
    html_content = ""

    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=True,
            args=[
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--disable-extensions",
                "--disable-background-networking",
                "--no-first-run",
            ],
        )
        context = browser.new_context(
            accept_downloads=False,
            viewport={"width": 1366, "height": 768},
            java_script_enabled=True,
            ignore_https_errors=False,
        )
        try:
            page = context.new_page()
            page.set_default_timeout(timeout_ms)
            page.set_default_navigation_timeout(timeout_ms)

            # Never allow file downloads
            page.on("download", lambda d: d.cancel())

            # Passive read-only guard: prevent script-triggered form submissions or popups
            page.add_init_script(
                """() => {
                    if (typeof HTMLFormElement !== 'undefined') {
                        HTMLFormElement.prototype.submit = function () { return false; };
                        HTMLFormElement.prototype.requestSubmit = function () { return false; };
                    }
                    window.open = function () { return null; };
                }"""
            )

            def _handle_route(route) -> None:
                req = route.request
                method = (req.method or "GET").upper()
                if method not in {"GET", "HEAD"}:
                    blocked_requests.append(f"{method} {req.url}")
                    route.abort("blockedbyclient")
                    return
                allowed, reason = _is_url_allowed_in_container(
                    req.url,
                    allow_demo_host=allow_demo_host,
                    allow_demo_prefix=allow_demo_prefix,
                )
                if not allowed:
                    blocked_requests.append(f"{reason}: {req.url}")
                    route.abort("blockedbyclient")
                    return
                route.continue_()

            context.route("**/*", _handle_route)

            response = None
            try:
                response = page.goto(target_url, wait_until="load", timeout=timeout_ms)
                page.wait_for_timeout(300)
            except PlaywrightTimeoutError as exc:
                error_message = f"timeout: {exc}"
            except PlaywrightError as exc:
                error_message = str(exc)

            if response is not None:
                http_status = response.status
                req = response.request
                chain: list[str] = []
                cur = req
                while cur is not None:
                    chain.append(cur.url)
                    cur = cur.redirected_from
                chain.reverse()
                if len(chain) > 1:
                    redirect_chain = chain

            try:
                result["final_url"] = page.url or target_url
                result["scheme"] = urlparse(str(result["final_url"])).scheme.lower() or result["scheme"]
                title = page.title() or ""
                html_content = page.content() or ""
                visible_text = page.evaluate(
                    "() => (document.body && document.body.innerText) ? document.body.innerText : ''"
                ) or ""
                result["page_elements"] = _detect_page_elements(page, visible_text)
                screenshot_path = output_dir / "screenshot.png"
                page.screenshot(path=str(screenshot_path), full_page=True)
                result["screenshot_saved"] = screenshot_path.is_file()
            except Exception as inner_exc:
                if not error_message:
                    error_message = str(inner_exc)
        finally:
            context.close()
            browser.close()

    (output_dir / "page.html").write_text(html_content, encoding="utf-8")
    (output_dir / "visible_text.txt").write_text(visible_text, encoding="utf-8")

    result["http_status"] = http_status
    result["redirects"] = redirect_chain
    result["page_title"] = title
    result["visible_text"] = visible_text
    result["html"] = html_content
    result["blocked_requests"] = blocked_requests
    result["failure_reason"] = _classify_failure(
        http_status=http_status,
        title=title,
        visible_text=visible_text,
        error_message=error_message,
        final_url=str(result["final_url"]),
    )

    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
