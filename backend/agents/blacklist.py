"""Blacklist agent: evaluates domains against config/sources.yaml and local intelligence."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from agents.correlation import (
    _build_intel_context,
    _collect_domain_complaint_ids,
    _find_similar_domains,
    format_complaint_history_note,
    normalize_domain,
    parse_related_domains,
)
from app.config import load_yaml_file, settings
from models.intake import IntelEntry

BL_CONFIRMED = "Confirmed Blacklisted"
BL_REPORTED = "Reported"
BL_SUSPECTED = "Suspected"
BL_NOT_FOUND = "Not Found"
BL_UNKNOWN = "Unknown"

BLACKLIST_STATUSES: tuple[str, ...] = (
    BL_CONFIRMED,
    BL_REPORTED,
    BL_SUSPECTED,
    BL_NOT_FOUND,
    BL_UNKNOWN,
)

INDICATOR_DISCLAIMER = "A match is an indicator, not proof of fraud. Officer verification is mandatory."


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc_iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    utc_dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return utc_dt.isoformat()


def _query_urlhaus_domain(domain: str, auth_key: str, url: str, timeout: float = 6.0) -> dict[str, Any]:
    """Query URLhaus host endpoint sending ONLY the domain name and Auth-Key."""
    endpoint = url.rstrip("/") + "/host/"
    with httpx.Client(timeout=timeout) as client:
        resp = client.post(
            endpoint,
            data={"host": domain},
            headers={"Auth-Key": auth_key},
        )
        resp.raise_for_status()
        return resp.json()


def _query_openphish_feed(url: str, timeout: float = 6.0) -> list[str]:
    """Fetch OpenPhish feed lines when explicitly enabled."""
    with httpx.Client(timeout=timeout) as client:
        resp = client.get(url)
        resp.raise_for_status()
        return [line.strip() for line in resp.text.splitlines() if line.strip()]


def check_domain_blacklist(
    db: Session,
    raw_domain: str,
    *,
    current_complaint_id: int | None = None,
    sources_path: Path | str | None = None,
    urlhaus_auth_key: str | None = None,
    urlhaus_fn: Callable[[str, str, str], dict[str, Any]] | None = None,
    openphish_fn: Callable[[str], list[str]] | None = None,
) -> dict[str, Any]:
    """Evaluate a domain against config/sources.yaml and local DB intel/complaints."""
    now = _utc_now()
    norm = normalize_domain(raw_domain)

    cfg_path = Path(sources_path) if sources_path is not None else (settings.resolved_config_dir / "sources.yaml")
    sources_cfg = load_yaml_file(cfg_path)
    configured_sources = sources_cfg.get("sources") if isinstance(sources_cfg, dict) else []
    if not isinstance(configured_sources, list):
        configured_sources = []

    if not norm or "." not in norm:
        return {
            "domain": norm or str(raw_domain or "").strip().lower(),
            "status": BL_UNKNOWN,
            "source": "Input validation",
            "checked_at": now,
            "entry_date": None,
            "reason": "Invalid or incomplete domain name.",
            "source_reliability": None,
            "previous_internal_complaints": 0,
            "later_internal_complaints": 0,
            "previous_action": None,
            "related_blacklisted_domains": [],
            "sources_checked": [],
            "indicator_disclaimer": INDICATOR_DISCLAIMER,
        }

    intel_ctx = _build_intel_context(db)
    domain_complaints = _collect_domain_complaint_ids(db)
    complaint_ids = domain_complaints.get(norm, set())
    if current_complaint_id is not None:
        previous_complaints = sum(1 for cid in complaint_ids if cid < current_complaint_id)
        later_complaints = sum(1 for cid in complaint_ids if cid > current_complaint_id)
    else:
        previous_complaints = len(complaint_ids)
        later_complaints = 0
    history_note = format_complaint_history_note(previous_complaints, later_complaints)

    all_entries = db.execute(select(IntelEntry).order_by(IntelEntry.id.asc())).scalars().all()
    blacklisted_doms = {
        normalize_domain(e.indicator)
        for e in all_entries
        if e.list_type in {"blacklisted", "actioned"} and normalize_domain(e.indicator)
    }

    local_entries = intel_ctx["domain_entries"].get(norm, [])
    related_infra_entries = intel_ctx["related_infra_links"].get(norm, [])

    related_blacklisted: list[str] = []
    related_blacklisted_labeled: list[str] = []

    def _append_related(indicator_val: str, ind_type: str) -> None:
        if indicator_val not in related_blacklisted:
            related_blacklisted.append(indicator_val)
            related_blacklisted_labeled.append(f"{indicator_val} ({ind_type})")

    for ent in local_entries:
        for rel in parse_related_domains(ent.related_domains):
            if rel in blacklisted_doms:
                _append_related(rel, "domain")
    for ent in related_infra_entries:
        if ent.list_type in {"blacklisted", "actioned"}:
            ind_type = (ent.indicator_type or "indicator").strip().lower()
            parent_val = normalize_domain(ent.indicator) if ind_type in {"domain", "url", "email"} else str(ent.indicator).strip()
            if parent_val:
                _append_related(parent_val, ind_type)

    sources_checked: list[dict[str, Any]] = []
    local_enabled = True
    for src in configured_sources:
        if isinstance(src, dict) and src.get("id") == "local_intel_csv":
            local_enabled = bool(src.get("enabled", True))
            sources_checked.append(
                {
                    "id": "local_intel_csv",
                    "name": str(src.get("name") or "Local Internal Intelligence CSV"),
                    "type": str(src.get("type") or "local_csv"),
                    "enabled": local_enabled,
                    "status": "checked" if local_enabled else "disabled",
                    "detail": f"{len(all_entries)} local intel entries indexed" if local_enabled else "Disabled in config/sources.yaml",
                }
            )

    best_status: str | None = None
    best_source = "Local Internal Intelligence"
    best_entry_date: str | None = None
    best_reason: str | None = None
    best_reliability: str | None = None
    best_action: str | None = None

    if local_enabled:
        # Priority: blacklisted / actioned -> Confirmed Blacklisted
        confirmed_entry = next(
            (e for e in local_entries if e.list_type in {"blacklisted", "actioned"}),
            None,
        )
        if confirmed_entry is not None:
            best_status = BL_CONFIRMED
            best_source = confirmed_entry.source
            best_entry_date = _as_utc_iso(confirmed_entry.date)
            best_reason = confirmed_entry.reason or f"Matched local {confirmed_entry.list_type} entry"
            best_reliability = confirmed_entry.reliability or "High"
            best_action = confirmed_entry.previous_action

        if best_status is None:
            reported_entry = next((e for e in local_entries if e.list_type == "reported"), None)
            if reported_entry is not None:
                best_status = BL_REPORTED
                best_source = reported_entry.source
                best_entry_date = _as_utc_iso(reported_entry.date)
                best_reason = reported_entry.reason or "Previously reported in local intelligence"
                best_reliability = reported_entry.reliability or "Medium"
                best_action = reported_entry.previous_action

        if best_status is None:
            monitored_entry = next((e for e in local_entries if e.list_type == "monitored"), None)
            if monitored_entry is not None:
                best_status = BL_SUSPECTED
                best_source = monitored_entry.source
                best_entry_date = _as_utc_iso(monitored_entry.date)
                best_reason = monitored_entry.reason or "Under monitoring in local intelligence"
                best_reliability = monitored_entry.reliability or "Medium"
                best_action = monitored_entry.previous_action

        if best_status is None and related_blacklisted:
            best_status = BL_SUSPECTED
            best_source = "Local Internal Intelligence (Related Infrastructure)"
            best_reason = f"Linked via related_domains to blacklisted indicator(s): {', '.join(related_blacklisted_labeled)}"
            best_reliability = "Medium"

        if best_status is None:
            lookalikes = _find_similar_domains(
                norm,
                brands_catalog=intel_ctx["brands_catalog"],
                intel_domains=intel_ctx["intel_domains"],
                whitelisted_domains=intel_ctx["whitelisted_domains"],
            )
            if lookalikes:
                best_status = BL_SUSPECTED
                best_source = f"Look-alike / Brand Match ({lookalikes[0]['source']})"
                best_reason = lookalikes[0]["reason"]
                best_reliability = "Medium"

        if best_status is None and previous_complaints > 0:
            plural = "s" if previous_complaints != 1 else ""
            best_status = BL_REPORTED
            best_source = "Internal NCRP Complaint History"
            best_reason = history_note or f"Seen in {previous_complaints} earlier complaint{plural}"
            best_reliability = "Medium"

    # Check optional external feeds configured in sources.yaml (disabled by default)
    external_uncertain = False
    active_urlhaus_key = (urlhaus_auth_key if urlhaus_auth_key is not None else settings.URLHAUS_AUTH_KEY).strip()
    urlhaus_caller = urlhaus_fn or _query_urlhaus_domain
    openphish_caller = openphish_fn or _query_openphish_feed

    for src in configured_sources:
        if not isinstance(src, dict):
            continue
        src_id = str(src.get("id") or "")
        if src_id == "local_intel_csv":
            continue
        src_name = str(src.get("name") or src_id)
        src_type = str(src.get("type") or "external_feed")
        enabled = bool(src.get("enabled", False))
        if not enabled:
            sources_checked.append(
                {
                    "id": src_id,
                    "name": src_name,
                    "type": src_type,
                    "enabled": False,
                    "status": "disabled",
                    "detail": "Disabled by default in config/sources.yaml",
                }
            )
            continue

        if src_id == "urlhaus":
            if not active_urlhaus_key:
                external_uncertain = True
                sources_checked.append(
                    {
                        "id": src_id,
                        "name": src_name,
                        "type": src_type,
                        "enabled": True,
                        "status": "missing_auth_key",
                        "detail": "Enabled in sources.yaml but URLHAUS_AUTH_KEY is missing in .env",
                    }
                )
                continue
            try:
                uh_data = urlhaus_caller(norm, active_urlhaus_key, str(src.get("url") or "https://urlhaus-api.abuse.ch/v1/"))
                if str(uh_data.get("query_status") or "").lower() == "ok" and (uh_data.get("urls") or uh_data.get("url_count", 0)):
                    sources_checked.append(
                        {"id": src_id, "name": src_name, "type": src_type, "enabled": True, "status": "matched", "detail": "Listed on URLhaus"}
                    )
                    if best_status != BL_CONFIRMED:
                        best_status = BL_CONFIRMED
                        best_source = src_name
                        best_reason = "Domain reported in URLhaus malware/phishing host feed"
                        best_reliability = str(src.get("reliability") or "High").title()
                else:
                    sources_checked.append(
                        {"id": src_id, "name": src_name, "type": src_type, "enabled": True, "status": "not_found", "detail": "No active URLhaus listing"}
                    )
            except Exception as exc:
                external_uncertain = True
                sources_checked.append(
                    {"id": src_id, "name": src_name, "type": src_type, "enabled": True, "status": "error", "detail": str(exc)}
                )
        elif src_id == "openphish":
            try:
                feed_urls = openphish_caller(str(src.get("url") or "https://openphish.com/feed.txt"))
                hit = any(normalize_domain(u) == norm for u in feed_urls)
                sources_checked.append(
                    {"id": src_id, "name": src_name, "type": src_type, "enabled": True, "status": "matched" if hit else "not_found", "detail": "Listed on OpenPhish" if hit else "Not in feed"}
                )
                if hit and best_status != BL_CONFIRMED:
                    best_status = BL_CONFIRMED
                    best_source = src_name
                    best_reason = "Domain matched OpenPhish feed"
                    best_reliability = str(src.get("reliability") or "Medium").title()
            except Exception as exc:
                external_uncertain = True
                sources_checked.append(
                    {"id": src_id, "name": src_name, "type": src_type, "enabled": True, "status": "error", "detail": str(exc)}
                )
        else:
            external_uncertain = True
            sources_checked.append(
                {
                    "id": src_id,
                    "name": src_name,
                    "type": src_type,
                    "enabled": True,
                    "status": "unsupported",
                    "detail": "External source adapter not configured",
                }
            )

    if best_status is None:
        if not local_enabled and not any(s["status"] in {"matched", "not_found"} for s in sources_checked):
            best_status = BL_UNKNOWN
            best_source = "config/sources.yaml"
            best_reason = "All blacklist sources are disabled or unavailable."
        elif external_uncertain:
            best_status = BL_UNKNOWN
            best_source = "External Feed Check"
            best_reason = "No local match; enabled external feed could not complete (missing Auth-Key or unreachable)."
        else:
            whitelisted_entry = next((e for e in local_entries if e.list_type == "whitelisted"), None)
            best_status = BL_NOT_FOUND
            if whitelisted_entry is not None:
                best_source = whitelisted_entry.source
                best_entry_date = _as_utc_iso(whitelisted_entry.date)
                wl_msg = f"Not blacklisted (listed on local whitelist: {whitelisted_entry.reason or 'benign'})."
                best_reason = f"{wl_msg} {history_note}" if (previous_complaints == 0 and later_complaints > 0 and history_note) else wl_msg
                best_reliability = whitelisted_entry.reliability or "High"
                best_action = whitelisted_entry.previous_action
            elif previous_complaints == 0 and later_complaints > 0 and history_note:
                best_source = "Internal NCRP Complaint History"
                best_reason = history_note
                best_reliability = "High"
            else:
                best_source = "Local Internal Intelligence"
                best_reason = "Domain not found in any configured blacklist or local threat intelligence."
                best_reliability = "High"

    return {
        "domain": norm,
        "status": best_status,
        "source": best_source,
        "checked_at": now,
        "entry_date": best_entry_date,
        "reason": best_reason,
        "source_reliability": best_reliability,
        "previous_internal_complaints": previous_complaints,
        "later_internal_complaints": later_complaints,
        "previous_action": best_action,
        "related_blacklisted_domains": related_blacklisted,
        "related_blacklisted_labeled": related_blacklisted_labeled,
        "sources_checked": sources_checked,
        "indicator_disclaimer": INDICATOR_DISCLAIMER,
    }
