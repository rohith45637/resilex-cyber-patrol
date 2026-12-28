"""Domain Intelligence agent: RDAP/WHOIS, DNS, offline GeoLite2 ASN, CDN/proxy, and SSL snapshots."""

from __future__ import annotations

import concurrent.futures
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import ipaddress
from pathlib import Path
import socket
import ssl
from typing import Any, Callable

import dns.exception
import dns.resolver
import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session
import whois  # type: ignore[import-untyped]

from agents.correlation import correlate_domain, normalize_domain
from agents.web_inspect import is_disallowed_ip
from app.config import load_demo_domain_intel_config, lookup_asn, settings
from models.inspection import DomainInfo
from models.intake import Domain

RESERVED_TLDS: tuple[str, ...] = (
    ".example",
    ".test",
    ".invalid",
    ".local",
    ".localhost",
    ".internal",
    ".arpa",
)

_CDN_SIGNATURES: list[tuple[str, str]] = [
    ("cloudflare", "Cloudflare"),
    ("akamai", "Akamai"),
    ("fastly", "Fastly"),
    ("cloudfront", "Amazon CloudFront"),
    ("incapsula", "Imperva / Incapsula"),
    ("imperva", "Imperva"),
    ("sucuri", "Sucuri"),
    ("azureedge", "Azure CDN"),
    ("bunnycdn", "BunnyCDN"),
]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_iso_dt(raw: Any) -> datetime | None:
    if not raw:
        return None
    if isinstance(raw, list):
        raw = raw[0] if raw else None
    if isinstance(raw, datetime):
        return _ensure_utc(raw)
    text = str(raw).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return _ensure_utc(datetime.fromisoformat(text))
    except ValueError:
        pass
    try:
        return _ensure_utc(parsedate_to_datetime(text))
    except (TypeError, ValueError):
        return None


def _compute_age_days(created: datetime | None, now: datetime) -> int | None:
    if created is None:
        return None
    delta = now - _ensure_utc(created)  # type: ignore[operator]
    return max(int(delta.total_seconds() // 86400), 0)


def is_blocked_lookup_target(domain: str) -> str | None:
    """Return a human-readable block reason if domain is a reserved TLD, localhost, or private IP."""
    norm = normalize_domain(domain)
    if not norm or "." not in norm:
        return f"Invalid domain name '{domain}'."
    if norm == "localhost" or any(norm.endswith(tld) for tld in RESERVED_TLDS):
        return f"Blocked reserved/local domain '{norm}'."
    try:
        ipaddress.ip_address(norm)
    except ValueError:
        return None
    if is_disallowed_ip(norm):
        return f"Blocked private/loopback/link-local IP address '{norm}'."
    return f"Raw IP address '{norm}' is not a public domain name."


def _extract_vcard_emails(entity: dict[str, Any]) -> list[str]:
    emails: list[str] = []
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
        for prop in vcard[1]:
            if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() == "email":
                val = str(prop[3] or "").strip()
                if val and "@" in val and val not in emails:
                    emails.append(val)
    return emails


def _extract_vcard_name(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
        for prop in vcard[1]:
            if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() in {"fn", "org"}:
                val = prop[3]
                if isinstance(val, list):
                    val = " ".join(str(x) for x in val if x)
                text = str(val or "").strip()
                if text:
                    return text
    return None


def _default_rdap_query(domain: str, timeout: float) -> dict[str, Any]:
    """Query public RDAP sending ONLY the domain name."""
    url = f"https://rdap.org/domain/{domain}"
    with httpx.Client(timeout=timeout, follow_redirects=True) as client:
        resp = client.get(url, headers={"Accept": "application/rdap+json, application/json"})
        resp.raise_for_status()
        payload = resp.json()

    created: datetime | None = None
    expires: datetime | None = None
    updated: datetime | None = None
    for event in payload.get("events") or []:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction") or "").lower()
        dt = _parse_iso_dt(event.get("eventDate"))
        if action == "registration" and created is None:
            created = dt
        elif action in {"expiration", "expiry"} and expires is None:
            expires = dt
        elif action == "last changed" and updated is None:
            updated = dt

    registrar: str | None = None
    abuse_email: str | None = None
    legal_email: str | None = None
    registrant_org: str | None = None
    privacy_protected = False

    def _walk_entities(entities: list[Any]) -> None:
        nonlocal registrar, abuse_email, legal_email, registrant_org, privacy_protected
        for ent in entities:
            if not isinstance(ent, dict):
                continue
            roles = {str(r).lower() for r in (ent.get("roles") or [])}
            name = _extract_vcard_name(ent)
            emails = _extract_vcard_emails(ent)
            joined = f"{name or ''} {' '.join(emails)}".lower()
            if any(k in joined for k in ("redact", "privacy", "withheld", "whoisguard")):
                privacy_protected = True

            if "registrar" in roles and not registrar and name:
                registrar = name
            if "abuse" in roles and not abuse_email and emails:
                abuse_email = emails[0]
            if ("registrant" in roles or "administrative" in roles or "technical" in roles) and name and not registrant_org:
                registrant_org = name
            if ("legal" in roles or "administrative" in roles) and not legal_email and emails:
                legal_email = emails[0]

            nested = ent.get("entities")
            if isinstance(nested, list):
                _walk_entities(nested)

    _walk_entities(payload.get("entities") or [])

    nameservers: list[str] = []
    for ns in payload.get("nameservers") or []:
        if isinstance(ns, dict) and ns.get("ldhName"):
            ns_name = str(ns["ldhName"]).strip().lower().rstrip(".")
            if ns_name and ns_name not in nameservers:
                nameservers.append(ns_name)

    statuses = [str(s) for s in (payload.get("status") or []) if s]

    return {
        "source": "rdap",
        "registrar": registrar,
        "created": created,
        "expires": expires,
        "updated": updated,
        "domain_status": ", ".join(statuses) if statuses else None,
        "abuse_email": abuse_email,
        "legal_email": legal_email,
        "nameservers": nameservers,
        "registration_details": {
            "source": "rdap",
            "privacy_protected": privacy_protected,
            "registrant_org": registrant_org,
            "rdap_handle": payload.get("handle"),
        },
    }


def _default_whois_query(domain: str, timeout: float) -> dict[str, Any]:
    """Fallback WHOIS query executed inside a bounded thread timeout."""

    def _run():
        return whois.whois(domain)

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(_run)
        data = future.result(timeout=timeout)

    def _first_str(val: Any) -> str | None:
        if isinstance(val, list):
            val = val[0] if val else None
        text = str(val).strip() if val else ""
        return text or None

    raw_emails = data.get("emails") if isinstance(data, dict) else getattr(data, "emails", None)
    emails_list = (
        [str(e).strip() for e in raw_emails if e]
        if isinstance(raw_emails, list)
        else ([str(raw_emails).strip()] if raw_emails else [])
    )
    abuse_email = next((e for e in emails_list if "abuse" in e.lower()), emails_list[0] if emails_list else None)
    legal_email = next((e for e in emails_list if "legal" in e.lower()), None)

    raw_ns = data.get("name_servers") if isinstance(data, dict) else getattr(data, "name_servers", None)
    nameservers: list[str] = []
    if isinstance(raw_ns, (list, set, tuple)):
        for ns in raw_ns:
            clean = str(ns or "").strip().lower().rstrip(".")
            if clean and clean not in nameservers:
                nameservers.append(clean)

    raw_status = data.get("status") if isinstance(data, dict) else getattr(data, "status", None)
    if isinstance(raw_status, list):
        domain_status = ", ".join(str(s) for s in raw_status[:5] if s) or None
    else:
        domain_status = _first_str(raw_status)

    registrar = _first_str(data.get("registrar") if isinstance(data, dict) else getattr(data, "registrar", None))
    org = _first_str(data.get("org") if isinstance(data, dict) else getattr(data, "org", None))
    created = _parse_iso_dt(data.get("creation_date") if isinstance(data, dict) else getattr(data, "creation_date", None))
    expires = _parse_iso_dt(data.get("expiration_date") if isinstance(data, dict) else getattr(data, "expiration_date", None))
    privacy_protected = bool(org and any(k in org.lower() for k in ("redact", "privacy", "withheld", "whoisguard")))

    return {
        "source": "whois",
        "registrar": registrar,
        "created": created,
        "expires": expires,
        "domain_status": domain_status,
        "abuse_email": abuse_email,
        "legal_email": legal_email,
        "nameservers": nameservers,
        "registration_details": {
            "source": "whois",
            "privacy_protected": privacy_protected,
            "registrant_org": org,
            "country": _first_str(data.get("country") if isinstance(data, dict) else getattr(data, "country", None)),
        },
    }


def _default_dns_query(domain: str, timeout: float) -> dict[str, Any]:
    """Query DNS records (A, AAAA, NS, MX, TXT, CNAME) with strict lifetime timeout."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = min(max(timeout, 1.0), 4.0)
    resolver.lifetime = max(timeout, 1.5)

    records: dict[str, list[str]] = {"A": [], "AAAA": [], "NS": [], "MX": [], "TXT": [], "CNAME": []}
    timed_out = False

    for rtype in ("A", "AAAA", "NS", "MX", "TXT", "CNAME"):
        try:
            answers = resolver.resolve(domain, rtype)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            continue
        except dns.exception.Timeout:
            timed_out = True
            continue
        except Exception:
            continue

        for rdata in answers:
            if rtype == "MX":
                val = f"{rdata.preference} {str(rdata.exchange).rstrip('.').lower()}"
            elif rtype in {"NS", "CNAME"}:
                val = str(rdata.target).rstrip(".").lower()
            elif rtype == "TXT":
                val = str(rdata).strip('"')
            else:
                val = str(rdata).strip()
            if val and val not in records[rtype]:
                records[rtype].append(val)

    primary_ip = records["A"][0] if records["A"] else (records["AAAA"][0] if records["AAAA"] else None)
    if primary_ip is None and not timed_out:
        try:
            infos = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
            if infos:
                primary_ip = str(infos[0][4][0])
                if ":" in primary_ip and primary_ip not in records["AAAA"]:
                    records["AAAA"].append(primary_ip)
                elif ":" not in primary_ip and primary_ip not in records["A"]:
                    records["A"].append(primary_ip)
        except Exception:
            pass

    return {
        "dns_records": records,
        "nameservers": records["NS"],
        "mx": records["MX"],
        "ip": primary_ip,
        "timed_out": timed_out,
    }


def _default_ssl_query(domain: str, timeout: float) -> dict[str, Any]:
    """Fetch TLS certificate issuer and validity window via port 443."""
    now = _utc_now()
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=domain) as tls_sock:
                cert = tls_sock.getpeercert() or {}
    except ssl.SSLCertVerificationError as exc:
        return {
            "ssl_issuer": None,
            "ssl_valid_from": None,
            "ssl_valid_to": None,
            "ssl_valid_now": False,
            "ssl_error": f"Certificate verification failed: {exc}",
        }
    except (TimeoutError, socket.timeout) as exc:
        return {
            "ssl_issuer": None,
            "ssl_valid_from": None,
            "ssl_valid_to": None,
            "ssl_valid_now": None,
            "ssl_error": f"SSL timeout: {exc}",
            "timed_out": True,
        }
    except Exception as exc:
        return {
            "ssl_issuer": None,
            "ssl_valid_from": None,
            "ssl_valid_to": None,
            "ssl_valid_now": None,
            "ssl_error": str(exc),
        }

    issuer_parts: dict[str, str] = {}
    for rdn in cert.get("issuer") or ():
        for k, v in rdn:
            issuer_parts[str(k)] = str(v)
    issuer = issuer_parts.get("organizationName") or issuer_parts.get("commonName")

    valid_from = _parse_iso_dt(cert.get("notBefore"))
    valid_to = _parse_iso_dt(cert.get("notAfter"))
    valid_now: bool | None = None
    if valid_from is not None and valid_to is not None:
        valid_now = valid_from <= now <= valid_to

    return {
        "ssl_issuer": issuer,
        "ssl_valid_from": valid_from,
        "ssl_valid_to": valid_to,
        "ssl_valid_now": valid_now,
    }


def _detect_cdn_proxy(
    *,
    dns_records: dict[str, list[str]],
    nameservers: list[str],
    asn: str,
    hosting_org: str | None,
) -> str:
    blob = " ".join(
        [
            *(dns_records.get("CNAME") or []),
            *(dns_records.get("TXT") or []),
            *nameservers,
            asn or "",
            hosting_org or "",
        ]
    ).lower()
    for token, label in _CDN_SIGNATURES:
        if token in blob:
            return label
    return "None detected"


def _extract_hosting_org_from_asn(asn_value: str) -> str | None:
    if not asn_value or asn_value == "ASN unavailable":
        return None
    parts = asn_value.split(" ", 1)
    if len(parts) == 2 and parts[0].startswith("AS"):
        return parts[1].strip() or None
    return asn_value


def _resolve_or_create_domain(db: Session, norm_domain: str) -> Domain | None:
    if not norm_domain or "." not in norm_domain:
        return None
    existing = db.execute(select(Domain).where(Domain.domain == norm_domain)).scalar_one_or_none()
    if existing is not None:
        return existing
    correlate_domain(db, norm_domain, persist=True)
    return db.execute(select(Domain).where(Domain.domain == norm_domain)).scalar_one_or_none()


def lookup_domain_intelligence(
    db: Session,
    raw_domain: str,
    *,
    scan_id: int | None = None,
    demo_mode: bool | None = None,
    timeout_sec: float | None = None,
    geolite2_path: Path | str | None = None,
    demo_intel_path: Path | str | None = None,
    rdap_fn: Callable[[str, float], dict[str, Any]] | None = None,
    whois_fn: Callable[[str, float], dict[str, Any]] | None = None,
    dns_fn: Callable[[str, float], dict[str, Any]] | None = None,
    ssl_fn: Callable[[str, float], dict[str, Any]] | None = None,
) -> DomainInfo:
    """Look up domain registration, DNS, GeoLite2 ASN, CDN, and SSL and persist a timestamped snapshot."""
    now = _utc_now()
    norm = normalize_domain(raw_domain)
    active_demo = settings.DEMO_MODE if demo_mode is None else bool(demo_mode)
    timeout = float(timeout_sec if timeout_sec is not None else settings.DOMAIN_LOOKUP_TIMEOUT_SEC)

    domain_row = _resolve_or_create_domain(db, norm)

    # 1. DEMO DATA path (ONLY when DEMO_MODE=true and domain exists in demo_domain_intel.yaml)
    if active_demo and norm:
        demo_catalog = load_demo_domain_intel_config(demo_intel_path)
        if norm in demo_catalog:
            entry = demo_catalog[norm]
            created_dt = now - timedelta(days=int(entry.get("days_ago_created", 10)))
            expires_dt = now + timedelta(days=int(entry.get("days_until_expiry", 355)))
            ssl_from = now - timedelta(days=int(entry.get("ssl_days_ago", 9)))
            ssl_to = ssl_from + timedelta(days=int(entry.get("ssl_days_valid", 90)))
            ip_addr = entry.get("ip")
            asn_val = lookup_asn(str(ip_addr), db_path=geolite2_path) if ip_addr else "ASN unavailable"
            reg_details = dict(entry.get("registration_details") or {})
            reg_details["source"] = "demo_domain_intel.yaml"

            snapshot = DomainInfo(
                domain_id=domain_row.id if domain_row else None,
                domain_name=norm,
                scan_id=scan_id,
                registrar=entry.get("registrar"),
                registration_details=reg_details,
                created=created_dt,
                expires=expires_dt,
                domain_age_days=_compute_age_days(created_dt, now),
                domain_status=entry.get("domain_status"),
                abuse_email=entry.get("abuse_email"),
                legal_email=entry.get("legal_email"),
                dns_records=dict(entry.get("dns_records") or {}),
                nameservers=list(entry.get("nameservers") or []),
                mx=list(entry.get("mx") or []),
                ip=ip_addr,
                asn=asn_val,
                hosting_org=entry.get("hosting_org") or _extract_hosting_org_from_asn(asn_val),
                cdn_proxy=entry.get("cdn_proxy") or "None detected",
                ssl_issuer=entry.get("ssl_issuer"),
                ssl_valid_from=ssl_from,
                ssl_valid_to=ssl_to,
                ssl_valid_now=bool(ssl_from <= now <= ssl_to),
                is_demo_data=True,
                lookup_status="demo",
                lookup_error=None,
                checked_at=now,
            )
            db.add(snapshot)
            db.commit()
            db.refresh(snapshot)
            return snapshot

    # 2. Privacy & reserved TLD / private IP guard (never sends reserved/private names out)
    block_reason = is_blocked_lookup_target(norm or raw_domain)
    if block_reason is not None:
        snapshot = DomainInfo(
            domain_id=domain_row.id if domain_row else None,
            domain_name=norm or raw_domain.strip().lower(),
            scan_id=scan_id,
            registration_details={"blocked": True, "reason": block_reason},
            asn="ASN unavailable",
            is_demo_data=False,
            lookup_status="blocked",
            lookup_error=f"lookup failed: {block_reason}",
            checked_at=now,
        )
        db.add(snapshot)
        db.commit()
        db.refresh(snapshot)
        return snapshot

    # 3. Live lookups (strictly sending ONLY the bare domain name)
    rdap_caller = rdap_fn or _default_rdap_query
    whois_caller = whois_fn or _default_whois_query
    dns_caller = dns_fn or _default_dns_query
    ssl_caller = ssl_fn or _default_ssl_query

    reg_data: dict[str, Any] = {}
    errors: list[str] = []
    timed_out = False

    try:
        reg_data = rdap_caller(norm, timeout)
    except (httpx.TimeoutException, TimeoutError, socket.timeout) as exc:
        timed_out = True
        errors.append(f"RDAP timeout: {exc}")
    except Exception as exc:
        errors.append(f"RDAP unavailable: {exc}")

    if not reg_data or (not reg_data.get("registrar") and reg_data.get("created") is None):
        try:
            whois_data = whois_caller(norm, timeout)
            if whois_data:
                if not reg_data:
                    reg_data = whois_data
                else:
                    for key in ("registrar", "created", "expires", "domain_status", "abuse_email", "legal_email"):
                        if not reg_data.get(key) and whois_data.get(key):
                            reg_data[key] = whois_data[key]
                    if not reg_data.get("nameservers") and whois_data.get("nameservers"):
                        reg_data["nameservers"] = whois_data["nameservers"]
                    reg_data.setdefault("registration_details", {})["whois_fallback"] = True
        except (concurrent.futures.TimeoutError, TimeoutError, socket.timeout) as exc:
            timed_out = True
            errors.append(f"WHOIS timeout: {exc}")
        except Exception as exc:
            errors.append(f"WHOIS unavailable: {exc}")

    dns_data: dict[str, Any] = {"dns_records": {}, "nameservers": [], "mx": [], "ip": None, "timed_out": False}
    try:
        dns_data = dns_caller(norm, timeout)
        if dns_data.get("timed_out"):
            timed_out = True
    except (dns.exception.Timeout, TimeoutError, socket.timeout) as exc:
        timed_out = True
        errors.append(f"DNS timeout: {exc}")
    except Exception as exc:
        errors.append(f"DNS unavailable: {exc}")

    ssl_data: dict[str, Any] = {}
    try:
        ssl_data = ssl_caller(norm, timeout)
        if ssl_data.get("timed_out"):
            timed_out = True
    except (TimeoutError, socket.timeout) as exc:
        timed_out = True
        errors.append(f"SSL timeout: {exc}")
    except Exception as exc:
        errors.append(f"SSL unavailable: {exc}")

    ip_addr = dns_data.get("ip")
    asn_val = lookup_asn(str(ip_addr), db_path=geolite2_path) if ip_addr else "ASN unavailable"
    nameservers = dns_data.get("nameservers") or reg_data.get("nameservers") or []
    dns_records = dns_data.get("dns_records") or {}
    hosting_org = _extract_hosting_org_from_asn(asn_val)
    cdn_proxy = _detect_cdn_proxy(
        dns_records=dns_records,
        nameservers=nameservers,
        asn=asn_val,
        hosting_org=hosting_org,
    )

    created_dt = _ensure_utc(reg_data.get("created"))
    expires_dt = _ensure_utc(reg_data.get("expires"))
    age_days = _compute_age_days(created_dt, now)

    has_any_signal = bool(
        reg_data.get("registrar")
        or created_dt
        or ip_addr
        or nameservers
        or any(dns_records.values())
        or ssl_data.get("ssl_issuer")
    )

    if not has_any_signal:
        lookup_status = "timeout" if timed_out else "lookup_failed"
        lookup_error = (
            f"lookup failed (timeout): {'; '.join(errors)}"
            if timed_out
            else f"lookup failed: {'; '.join(errors) or 'no records returned'}"
        )
    else:
        lookup_status = "ok"
        lookup_error = None

    reg_details = dict(reg_data.get("registration_details") or {})
    if ssl_data.get("ssl_error"):
        reg_details["ssl_error"] = ssl_data["ssl_error"]
    if errors:
        reg_details["lookup_notes"] = errors

    snapshot = DomainInfo(
        domain_id=domain_row.id if domain_row else None,
        domain_name=norm,
        scan_id=scan_id,
        registrar=reg_data.get("registrar"),
        registration_details=reg_details,
        created=created_dt,
        expires=expires_dt,
        domain_age_days=age_days,
        domain_status=reg_data.get("domain_status"),
        abuse_email=reg_data.get("abuse_email"),
        legal_email=reg_data.get("legal_email"),
        dns_records=dns_records,
        nameservers=nameservers,
        mx=dns_data.get("mx") or [],
        ip=ip_addr,
        asn=asn_val,
        hosting_org=hosting_org,
        cdn_proxy=cdn_proxy,
        ssl_issuer=ssl_data.get("ssl_issuer"),
        ssl_valid_from=_ensure_utc(ssl_data.get("ssl_valid_from")),
        ssl_valid_to=_ensure_utc(ssl_data.get("ssl_valid_to")),
        ssl_valid_now=ssl_data.get("ssl_valid_now"),
        is_demo_data=False,
        lookup_status=lookup_status,
        lookup_error=lookup_error,
        checked_at=now,
    )
    db.add(snapshot)
    db.commit()
    db.refresh(snapshot)
    return snapshot
