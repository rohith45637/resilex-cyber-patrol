"""Phase 9 Passive Domain Monitoring agent and APScheduler wrapper (off by default)."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import hashlib
import html as html_lib
import io
import json
from pathlib import Path
import re
import threading
from typing import Any, Callable
from urllib.parse import urlparse

from apscheduler.schedulers.background import BackgroundScheduler
import httpx
from openpyxl import Workbook
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from agents.blacklist import check_domain_blacklist
from agents.correlation import normalize_domain
from agents.domain_intel import lookup_domain_intelligence
from agents.payment import analyze_scan_payments
from agents.reporting import sanitize_spreadsheet_cell
from agents.web_inspect import SSRFBlockedError, validate_url_for_inspection
from app.config import load_demo_hosts_config, settings
from models.inspection import DomainInfo, Scan
from models.monitoring import Alert, Monitor, MonitorSnapshot

_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_HREF_RE = re.compile(r"""(?:href|action)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_SCHEDULER_LOCK = threading.Lock()
_SCHEDULER: BackgroundScheduler | None = None

SCHEDULE_INTERVAL_SECONDS: dict[str, int] = {
    "hourly": 3600,
    "daily": 86400,
    "weekly": 604800,
}

EXPORT_COLUMNS = [
    "Alert ID",
    "Domain",
    "Change Type",
    "Alert Time (UTC)",
    "Acknowledged",
    "Details",
    "Latest Snapshot Hash",
    "Availability",
    "IP",
    "Hosting",
    "Registrar",
    "SSL Issuer",
    "Blacklist Status",
    "Payment Gateway",
    "Payment IDs",
    "Related Domains",
]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _html_to_text(raw_html: str) -> str:
    without_scripts = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", raw_html or "")
    stripped = _TAG_STRIP_RE.sub(" ", without_scripts)
    return re.sub(r"\s+", " ", html_lib.unescape(stripped)).strip()


def _extract_related_domains_from_html(base_domain: str, raw_html: str) -> list[str]:
    found: set[str] = set()
    for link in _HREF_RE.findall(raw_html or ""):
        cleaned = link.strip()
        if cleaned.startswith(("http://", "https://")):
            dom = normalize_domain(cleaned)
            if dom and dom != base_domain and dom not in {"127.0.0.1", "localhost"}:
                found.add(dom)
    return sorted(found)


def _read_demo_mock_page(domain: str) -> dict[str, Any] | None:
    """When DEMO_MODE=true and domain maps to a local mock site, read passive static HTML from disk."""
    if not settings.DEMO_MODE:
        return None
    demo_hosts = load_demo_hosts_config()
    meta = demo_hosts.get(domain)
    if not meta:
        return None
    site_slug = str(meta.get("site") or "").strip()
    if not site_slug:
        return None
    mock_file = (settings.resolved_mock_sites_dir / site_slug / "index.html").resolve()
    if not mock_file.is_relative_to(settings.resolved_mock_sites_dir.resolve()) or not mock_file.is_file():
        return {
            "availability": "page_unavailable",
            "http_status": 404,
            "html": "",
            "visible_text": "",
            "final_url": f"https://{domain}/",
            "is_demo_data": True,
        }
    raw_html = mock_file.read_text(encoding="utf-8", errors="replace")
    return {
        "availability": "reachable",
        "http_status": 200,
        "html": raw_html,
        "visible_text": _html_to_text(raw_html),
        "final_url": f"https://{domain}/",
        "is_demo_data": True,
    }


def _default_passive_page_fetch(domain: str) -> dict[str, Any]:
    """Passively inspect a domain's landing page (demo mock or SSRF-guarded HTTP GET only; never POST/forms/cookies)."""
    demo_res = _read_demo_mock_page(domain)
    if demo_res is not None:
        return demo_res

    if domain.endswith((".example", ".test", ".invalid", ".local")):
        return {
            "availability": "dns_failure",
            "http_status": None,
            "html": "",
            "visible_text": "",
            "final_url": f"https://{domain}/",
            "is_demo_data": True,
        }

    url = f"https://{domain}/"
    try:
        validate_url_for_inspection(url, demo_mode=settings.DEMO_MODE)
    except SSRFBlockedError as exc:
        return {
            "availability": "ssrf_blocked",
            "http_status": None,
            "html": "",
            "visible_text": str(exc),
            "final_url": url,
            "is_demo_data": False,
        }

    try:
        with httpx.Client(follow_redirects=True, timeout=6.0) as client:
            resp = client.get(url, headers={"User-Agent": "RESILEX-PassiveMonitor/1.0"})
        raw_html = resp.text or ""
        return {
            "availability": "reachable" if resp.status_code < 400 else f"http_{resp.status_code}",
            "http_status": resp.status_code,
            "html": raw_html,
            "visible_text": _html_to_text(raw_html),
            "final_url": str(resp.url),
            "is_demo_data": False,
        }
    except Exception:
        return {
            "availability": "page_unavailable",
            "http_status": None,
            "html": "",
            "visible_text": "",
            "final_url": url,
            "is_demo_data": False,
        }


def _domain_intel_to_dict(dom_intel: Any) -> dict[str, Any]:
    """Normalize either a DomainInfo ORM instance or dict to a plain dictionary."""
    if isinstance(dom_intel, dict):
        return dom_intel
    if dom_intel is None:
        return {}
    return {
        "domain_name": getattr(dom_intel, "domain_name", None),
        "ip": getattr(dom_intel, "ip", None),
        "nameservers": list(getattr(dom_intel, "nameservers", None) or []),
        "mx": list(getattr(dom_intel, "mx", None) or []),
        "hosting_org": getattr(dom_intel, "hosting_org", None),
        "asn": getattr(dom_intel, "asn", None),
        "registrar": getattr(dom_intel, "registrar", None),
        "ssl_issuer": getattr(dom_intel, "ssl_issuer", None),
        "ssl_valid_now": getattr(dom_intel, "ssl_valid_now", None),
        "is_demo_data": bool(getattr(dom_intel, "is_demo_data", False)),
    }


def build_snapshot_payload(
    db: Session,
    domain: str,
    *,
    page_fetcher: Callable[[str], dict[str, Any]] | None = None,
    intel_fetcher: Callable[[Session, str], Any] | None = None,
) -> tuple[dict[str, Any], bool]:
    """Capture a passive 11-dimension snapshot for a monitored domain."""
    norm_dom = normalize_domain(domain)
    page_data = (page_fetcher or _default_passive_page_fetch)(norm_dom)

    if intel_fetcher is not None:
        raw_intel = intel_fetcher(db, norm_dom)
    else:
        raw_intel = lookup_domain_intelligence(db, norm_dom, demo_mode=settings.DEMO_MODE)
    dom_intel = _domain_intel_to_dict(raw_intel)

    bl_res = check_domain_blacklist(db, norm_dom)

    raw_html = str(page_data.get("html") or "")
    vis_text = str(page_data.get("visible_text") or _html_to_text(raw_html))
    availability = str(page_data.get("availability") or "unknown")
    is_demo = bool(page_data.get("is_demo_data") or dom_intel.get("is_demo_data") or norm_dom.endswith(".example"))

    # Passively extract payment identifiers & gateway from captured text/HTML
    pay_res = analyze_scan_payments(
        db,
        domain=norm_dom,
        visible_text=vis_text,
        html_text=raw_html,
        persist=False,
    )
    extracted = pay_res.get("extracted_identifiers") or {}
    payment_ids = sorted(
        {
            *(str(u).strip().lower() for u in (extracted.get("upi_ids") or []) if u),
            *(str(w).strip() for w in (extracted.get("crypto_wallets") or []) if w),
            *(str(p).strip() for p in (extracted.get("payment_links") or []) if p),
        }
    )

    related_domains = sorted(
        {
            *_extract_related_domains_from_html(norm_dom, raw_html),
            *(str(r).strip().lower() for r in (bl_res.get("related_blacklisted_domains") or []) if r),
        }
    )

    # Also capture final redirect host if outside localhost mock
    final_url = str(page_data.get("final_url") or "")
    final_host = (urlparse(final_url).hostname or "").lower()
    if final_host and final_host not in {"127.0.0.1", "localhost", "::1"}:
        final_dom = normalize_domain(final_host)
        if final_dom and final_dom != norm_dom and final_dom not in related_domains:
            related_domains.append(final_dom)
            related_domains.sort()

    content_hash = hashlib.sha256(vis_text.encode("utf-8")).hexdigest() if vis_text else ""

    snapshot = {
        "ip": dom_intel.get("ip") or None,
        "dns_records": {
            "nameservers": sorted(str(n).lower() for n in (dom_intel.get("nameservers") or [])),
            "mx": sorted(str(m).lower() for m in (dom_intel.get("mx") or [])),
        },
        "hosting": " | ".join(
            part for part in (dom_intel.get("hosting_org"), dom_intel.get("asn")) if part
        ) or None,
        "registrar": dom_intel.get("registrar") or None,
        "ssl": {
            "issuer": dom_intel.get("ssl_issuer") or None,
            "valid_now": dom_intel.get("ssl_valid_now"),
        },
        "content_hash": content_hash,
        "payment_gateway": pay_res.get("gateway_domain") or pay_res.get("gateway_name") or None,
        "payment_ids": payment_ids,
        "related_domains": related_domains,
        "blacklist_status": bl_res.get("status") or "Unknown",
        "availability": availability,
    }
    return snapshot, is_demo


def compute_snapshot_hash(snapshot: dict[str, Any]) -> str:
    """Compute stable SHA-256 hash over canonical snapshot fields."""
    canonical = json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def diff_snapshots(prev: dict[str, Any], curr: dict[str, Any]) -> list[tuple[str, str]]:
    """Compare two snapshots across all 11 monitoring dimensions and return [(change_type, details)]."""
    changes: list[tuple[str, str]] = []
    comparisons = [
        ("ip", "ip_changed", "IP address"),
        ("dns_records", "dns_changed", "DNS records (NS/MX)"),
        ("hosting", "hosting_changed", "Hosting / ASN"),
        ("registrar", "registrar_changed", "Registrar"),
        ("ssl", "ssl_changed", "SSL certificate"),
        ("content_hash", "content_changed", "Page content hash"),
        ("payment_gateway", "payment_gateway_changed", "Payment gateway"),
        ("payment_ids", "payment_ids_changed", "Payment identifiers"),
        ("related_domains", "related_domains_changed", "Related domains"),
        ("blacklist_status", "blacklist_status_changed", "Blacklist status"),
        ("availability", "availability_changed", "Website availability"),
    ]
    for field, change_type, label in comparisons:
        old_val = prev.get(field)
        new_val = curr.get(field)
        if old_val != new_val:
            changes.append(
                (
                    change_type,
                    f"{label} changed from {json.dumps(old_val, ensure_ascii=False)} to {json.dumps(new_val, ensure_ascii=False)}.",
                )
            )
    return changes


def run_monitor_check(
    db: Session,
    monitor: Monitor,
    *,
    page_fetcher: Callable[[str], dict[str, Any]] | None = None,
    intel_fetcher: Callable[[Session, str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run a single passive check for a Monitor, store snapshot, and create Alerts on changes."""
    now = _utc_now()
    prev_snapshot_row = (
        db.execute(
            select(MonitorSnapshot)
            .where(MonitorSnapshot.monitor_id == monitor.id)
            .order_by(MonitorSnapshot.id.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )

    snapshot_data, is_demo = build_snapshot_payload(
        db,
        monitor.domain,
        page_fetcher=page_fetcher,
        intel_fetcher=intel_fetcher,
    )
    snap_hash = compute_snapshot_hash(snapshot_data)

    new_snap = MonitorSnapshot(
        monitor_id=monitor.id,
        domain=monitor.domain,
        snapshot_hash=snap_hash,
        snapshot_json=snapshot_data,
        availability=str(snapshot_data.get("availability") or "unknown"),
        is_demo_data=is_demo,
        captured_at=now,
    )
    db.add(new_snap)
    db.flush()

    raised_alerts: list[Alert] = []
    if prev_snapshot_row is not None and prev_snapshot_row.snapshot_hash != snap_hash:
        diffs = diff_snapshots(prev_snapshot_row.snapshot_json or {}, snapshot_data)
        for change_type, detail_msg in diffs:
            alert = Alert(
                monitor_id=monitor.id,
                domain=monitor.domain,
                change_type=change_type,
                alert_time=now,
                details=detail_msg,
                acknowledged=False,
            )
            db.add(alert)
            raised_alerts.append(alert)

    monitor.last_snapshot_hash = snap_hash
    monitor.last_checked_at = now
    db.commit()
    db.refresh(monitor)
    db.refresh(new_snap)
    for al in raised_alerts:
        db.refresh(al)

    return {
        "monitor": monitor,
        "snapshot": new_snap,
        "alerts": raised_alerts,
        "changes_detected": len(raised_alerts),
    }


def load_domain_monitoring_snapshots(db: Session, domain: str) -> list[dict[str, Any]]:
    """Load chronological snapshot dicts for risk/payment history flags (DOM_INFRA_CHANGE, DOM_DNS_CHURN, PAY_ID_CHANGES)."""
    norm_dom = normalize_domain(domain)
    if not norm_dom:
        return []
    rows = (
        db.execute(
            select(MonitorSnapshot)
            .where(MonitorSnapshot.domain == norm_dom)
            .order_by(MonitorSnapshot.id.asc())
        )
        .scalars()
        .all()
    )
    return [dict(r.snapshot_json or {}) for r in rows]


def _scheduled_job_runner(monitor_id: int, session_factory: sessionmaker[Session]) -> None:
    with session_factory() as db:
        mon = db.get(Monitor, monitor_id)
        if mon is not None and mon.is_active:
            run_monitor_check(db, mon)


def start_monitoring_scheduler(session_factory: sessionmaker[Session]) -> bool:
    """Start APScheduler BackgroundScheduler ONLY if MONITORING_ENABLED=true (off by default)."""
    if not settings.MONITORING_ENABLED:
        return False
    with _SCHEDULER_LOCK:
        global _SCHEDULER
        if _SCHEDULER is not None and _SCHEDULER.running:
            return True
        scheduler = BackgroundScheduler(timezone="UTC")
        with session_factory() as db:
            active_monitors = (
                db.execute(select(Monitor).where(Monitor.is_active.is_(True))).scalars().all()
            )
            for mon in active_monitors:
                interval_sec = SCHEDULE_INTERVAL_SECONDS.get(mon.schedule, 86400)
                scheduler.add_job(
                    _scheduled_job_runner,
                    "interval",
                    seconds=interval_sec,
                    args=[mon.id, session_factory],
                    id=f"monitor_{mon.id}",
                    replace_existing=True,
                )
        scheduler.start()
        _SCHEDULER = scheduler
        return True


def stop_monitoring_scheduler() -> None:
    """Shut down APScheduler cleanly if running."""
    with _SCHEDULER_LOCK:
        global _SCHEDULER
        if _SCHEDULER is not None:
            try:
                if _SCHEDULER.running:
                    _SCHEDULER.shutdown(wait=False)
            finally:
                _SCHEDULER = None


def scheduler_status() -> dict[str, Any]:
    """Return current APScheduler state without triggering background jobs."""
    with _SCHEDULER_LOCK:
        running = bool(_SCHEDULER is not None and _SCHEDULER.running)
        job_count = len(_SCHEDULER.get_jobs()) if running and _SCHEDULER is not None else 0
        return {
            "enabled": bool(settings.MONITORING_ENABLED),
            "running": running,
            "job_count": job_count,
        }


def build_monitoring_export_rows(db: Session, *, domain: str | None = None) -> list[list[Any]]:
    """Build formula-safe rows combining alerts and latest snapshot metadata for CSV/XLSX export."""
    stmt = select(Alert).order_by(Alert.id.desc())
    if domain and domain.strip():
        stmt = stmt.where(Alert.domain == normalize_domain(domain))
    alerts = db.execute(stmt).scalars().all()

    latest_snaps: dict[str, MonitorSnapshot] = {}
    for snap in (
        db.execute(select(MonitorSnapshot).order_by(MonitorSnapshot.id.desc())).scalars().all()
    ):
        latest_snaps.setdefault(snap.domain, snap)

    rows: list[list[Any]] = []
    for al in alerts:
        snap_row = latest_snaps.get(al.domain)
        snap = dict(snap_row.snapshot_json or {}) if snap_row else {}
        ssl_info = snap.get("ssl") if isinstance(snap.get("ssl"), dict) else {}
        alert_iso = (
            al.alert_time.replace(tzinfo=timezone.utc).isoformat()
            if al.alert_time.tzinfo is None
            else al.alert_time.astimezone(timezone.utc).isoformat()
        )
        raw_vals = [
            al.id,
            al.domain,
            al.change_type,
            alert_iso,
            "Yes" if al.acknowledged else "No",
            al.details or "",
            snap_row.snapshot_hash if snap_row else "",
            snap.get("availability") or "",
            snap.get("ip") or "",
            snap.get("hosting") or "",
            snap.get("registrar") or "",
            ssl_info.get("issuer") or "",
            snap.get("blacklist_status") or "",
            snap.get("payment_gateway") or "",
            ", ".join(snap.get("payment_ids") or []),
            ", ".join(snap.get("related_domains") or []),
        ]
        rows.append([sanitize_spreadsheet_cell(val) for val in raw_vals])
    return rows


def export_monitoring_csv_bytes(db: Session, *, domain: str | None = None) -> bytes:
    """Export monitoring alerts & snapshot summaries to formula-safe UTF-8 CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(EXPORT_COLUMNS)
    for row in build_monitoring_export_rows(db, domain=domain):
        writer.writerow(row)
    return buf.getvalue().encode("utf-8-sig")


def export_monitoring_xlsx_bytes(db: Session, *, domain: str | None = None) -> bytes:
    """Export monitoring alerts & snapshot summaries to formula-safe XLSX."""
    wb = Workbook()
    ws = wb.active
    ws.title = "Monitoring Alerts"
    ws.append(EXPORT_COLUMNS)
    for row in build_monitoring_export_rows(db, domain=domain):
        ws.append(row)
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()
