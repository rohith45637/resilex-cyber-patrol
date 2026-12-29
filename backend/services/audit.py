"""Tamper-evident hash-chained audit logging service and log privacy masking."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
import threading
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from models.monitoring import AuditLog

GENESIS_HASH = "0" * 64
_AUDIT_WRITE_LOCK = threading.RLock()

ACTION_LOGIN_SUCCESS = "LOGIN_SUCCESS"
ACTION_LOGIN_FAILED = "LOGIN_FAILED"
ACTION_LOGIN_LOCKOUT = "LOGIN_LOCKOUT"
ACTION_LOGOUT = "LOGOUT"
ACTION_VIEW = "VIEW"
ACTION_DECISION = "DECISION"
ACTION_EXPORT = "EXPORT"
ACTION_SETTING_CHANGE = "SETTING_CHANGE"
ACTION_SEED = "SEED"
ACTION_INTEL_IMPORT = "INTEL_IMPORT"
ACTION_INTEL_DELETE = "INTEL_DELETE"
ACTION_SCAN_RUN = "SCAN_RUN"
ACTION_EVIDENCE_VERIFY = "EVIDENCE_VERIFY"
ACTION_EVIDENCE_VIEW = "EVIDENCE_VIEW"
ACTION_DOMAIN_LOOKUP = "DOMAIN_LOOKUP"
ACTION_BLACKLIST_CHECK = "BLACKLIST_CHECK"
ACTION_RISK_SCORE = "RISK_SCORE"
ACTION_CLASSIFY = "CLASSIFY"
ACTION_NOTICE_GENERATE = "NOTICE_GENERATE"
ACTION_MONITOR_ADD = "MONITOR_ADD"
ACTION_MONITOR_UPDATE = "MONITOR_UPDATE"
ACTION_MONITOR_DELETE = "MONITOR_DELETE"
ACTION_MONITOR_CHECK = "MONITOR_CHECK"
ACTION_ALERT_ACK = "ALERT_ACK"

_EMAIL_RE = re.compile(
    r"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"
)
_PHONE_RE = re.compile(r"(?<!\d)(\+\d{1,3}[-\s]?)?(\d{3,5}[-\s]?\d{5,7}|\d{10,12})(?!\d)")
_ACCOUNT_RE = re.compile(r"(?<!\d)(\d{9,18})(?!\d)")
_SENSITIVE_SECRET_KEYS = {"password", "passwd", "secret", "token", "access_token", "secret_key"}
_SENSITIVE_PII_KEYS = {"phone", "mobile", "email", "account", "account_number", "bank_account"}


def _mask_digits_keep_last4(raw: str) -> str:
    digits_only = re.sub(r"\D", "", raw)
    if len(digits_only) <= 4:
        return "*" * len(raw)
    masked_count = len(digits_only) - 4
    out: list[str] = []
    seen = 0
    for ch in raw:
        if ch.isdigit():
            if seen < masked_count:
                out.append("*")
            else:
                out.append(ch)
            seen += 1
        else:
            out.append(ch)
    return "".join(out)


def mask_sensitive(value: Any) -> Any:
    """Mask phone numbers, account numbers, emails, and secrets for log privacy."""
    if value is None:
        return None

    if isinstance(value, dict):
        masked_dict: dict[str, Any] = {}
        for key, item in value.items():
            key_lower = str(key).lower()
            if key_lower in _SENSITIVE_SECRET_KEYS:
                masked_dict[key] = "[REDACTED]"
            elif key_lower in _SENSITIVE_PII_KEYS and isinstance(item, str):
                masked_dict[key] = mask_sensitive(item)
            else:
                masked_dict[key] = mask_sensitive(item)
        return masked_dict

    if isinstance(value, list):
        return [mask_sensitive(item) for item in value]

    if isinstance(value, tuple):
        return tuple(mask_sensitive(item) for item in value)

    if not isinstance(value, str):
        return value

    masked = _EMAIL_RE.sub(r"\1***\2", value)

    def _replace_phone(match: re.Match[str]) -> str:
        prefix = match.group(1) or ""
        number_part = match.group(2)
        return f"{prefix}{_mask_digits_keep_last4(number_part)}"

    masked = _PHONE_RE.sub(_replace_phone, masked)
    masked = _ACCOUNT_RE.sub(lambda m: _mask_digits_keep_last4(m.group(1)), masked)
    return masked


def normalize_utc_iso(dt: datetime) -> str:
    """Normalize a datetime to UTC ISO-8601 string for deterministic hashing."""
    utc_dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return utc_dt.isoformat()


def compute_entry_hash(
    *,
    time_iso: str,
    user: str,
    action: str,
    obj: str,
    details: str | None,
    previous_hash: str,
) -> str:
    """Compute canonical SHA-256 hash over an audit entry and its predecessor hash."""
    payload = {
        "time": time_iso,
        "user": user,
        "action": action,
        "object": obj,
        "details": details,
        "previous_hash": previous_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _serialize_details(details: str | dict[str, Any] | None) -> str | None:
    if details is None:
        return None
    masked = mask_sensitive(details)
    if isinstance(masked, str):
        return masked
    return json.dumps(masked, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def record_audit(
    db: Session,
    *,
    user: str,
    action: str,
    obj: str,
    details: str | dict[str, Any] | None = None,
    timestamp: datetime | None = None,
    commit: bool = True,
) -> AuditLog:
    """Append a hash-chained AuditLog entry linked to the latest stored entry."""
    raw_time = timestamp or datetime.now(timezone.utc)
    entry_time = (
        raw_time.replace(tzinfo=timezone.utc)
        if raw_time.tzinfo is None
        else raw_time.astimezone(timezone.utc)
    )
    serialized_details = _serialize_details(details)

    with _AUDIT_WRITE_LOCK:
        latest = db.execute(
            select(AuditLog).order_by(AuditLog.id.desc()).limit(1)
        ).scalar_one_or_none()
        previous_hash = latest.entry_hash if latest is not None else GENESIS_HASH

        entry_hash = compute_entry_hash(
            time_iso=normalize_utc_iso(entry_time),
            user=user,
            action=action,
            obj=obj,
            details=serialized_details,
            previous_hash=previous_hash,
        )

        entry = AuditLog(
            time=entry_time,
            user=user,
            action=action,
            object=obj,
            details=serialized_details,
            previous_hash=previous_hash,
            entry_hash=entry_hash,
        )
        db.add(entry)
        if commit:
            db.commit()
            db.refresh(entry)
        else:
            db.flush()
        return entry


def verify_chain(db: Session) -> dict[str, Any]:
    """Verify full audit_log hash chain integrity, returning first broken row ID if tampered."""
    entries = db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    total_entries = len(entries)
    if total_entries == 0:
        return {
            "valid": True,
            "total_entries": 0,
            "checked_entries": 0,
            "broken_at_id": None,
            "reason": None,
            "latest_hash": None,
        }

    expected_prev = GENESIS_HASH
    checked = 0
    for entry in entries:
        if entry.previous_hash != expected_prev:
            return {
                "valid": False,
                "total_entries": total_entries,
                "checked_entries": checked,
                "broken_at_id": entry.id,
                "reason": "previous_hash mismatch (missing, inserted, or reordered entry)",
                "latest_hash": entries[-1].entry_hash,
            }

        expected_hash = compute_entry_hash(
            time_iso=normalize_utc_iso(entry.time),
            user=entry.user,
            action=entry.action,
            obj=entry.object,
            details=entry.details,
            previous_hash=entry.previous_hash,
        )
        if entry.entry_hash != expected_hash:
            return {
                "valid": False,
                "total_entries": total_entries,
                "checked_entries": checked,
                "broken_at_id": entry.id,
                "reason": "entry_hash mismatch (entry fields or hash modified)",
                "latest_hash": entries[-1].entry_hash,
            }

        expected_prev = entry.entry_hash
        checked += 1

    return {
        "valid": True,
        "total_entries": total_entries,
        "checked_entries": checked,
        "broken_at_id": None,
        "reason": None,
        "latest_hash": expected_prev,
    }
