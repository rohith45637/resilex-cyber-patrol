"""Write-once evidence vault with SHA-256 manifest generation and tamper verification."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from models.inspection import Evidence, Scan


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def compute_sha256_bytes(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest for an in-memory byte buffer."""
    return hashlib.sha256(data).hexdigest()


def compute_sha256_file(file_path: Path) -> str:
    """Stream-compute lowercase hex SHA-256 digest for a file on disk."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def lock_file_readonly(file_path: Path) -> None:
    """Mark an evidence artifact or manifest read-only on disk."""
    os.chmod(file_path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)


def _write_readonly_file(file_path: Path, data: bytes) -> tuple[str, int]:
    """Write bytes to file_path, mark it read-only, and return (sha256, byte_length)."""
    if file_path.exists():
        os.chmod(file_path, stat.S_IWRITE | stat.S_IREAD)
    file_path.write_bytes(data)
    sha256 = compute_sha256_bytes(data)
    lock_file_readonly(file_path)
    return sha256, len(data)


def get_scan_evidence_dir(scan_id: int, evidence_root: Path | None = None) -> Path:
    """Return the per-scan evidence directory path: data/evidence/<scan-id>/."""
    root = Path(evidence_root) if evidence_root is not None else settings.resolved_evidence_dir
    return root / str(scan_id)


def save_scan_evidence(
    db: Session,
    *,
    scan: Scan,
    screenshot_bytes: bytes | None = None,
    html_text: str | None = None,
    visible_text: str | None = None,
    evidence_root: Path | None = None,
) -> dict[str, Any]:
    """Save scan artifacts under data/evidence/<scan-id>/, write manifest.json, lock read-only, and persist DB rows."""
    scan_dir = get_scan_evidence_dir(scan.id, evidence_root=evidence_root)
    scan_dir.mkdir(parents=True, exist_ok=True)

    manifest_artifacts: list[dict[str, Any]] = []
    created_rows: list[Evidence] = []

    artifact_specs: list[tuple[str, str, bytes | None]] = [
        ("screenshot", "screenshot.png", screenshot_bytes),
        (
            "html",
            "page.html",
            html_text.encode("utf-8") if html_text is not None else None,
        ),
        (
            "text",
            "visible_text.txt",
            visible_text.encode("utf-8") if visible_text is not None else None,
        ),
    ]

    for art_type, filename, payload in artifact_specs:
        if payload is None:
            continue
        target_path = (scan_dir / filename).resolve()
        sha256, size_bytes = _write_readonly_file(target_path, payload)

        if art_type == "text":
            scan.text_path = str(target_path)

        row = Evidence(
            scan_id=scan.id,
            file_path=str(target_path),
            sha256=sha256,
            type=art_type,
            locked=True,
        )
        db.add(row)
        created_rows.append(row)
        manifest_artifacts.append(
            {
                "type": art_type,
                "filename": filename,
                "file_path": str(target_path),
                "sha256": sha256,
                "size_bytes": size_bytes,
            }
        )

    accessed_iso = (
        scan.accessed_at.replace(tzinfo=timezone.utc).isoformat()
        if scan.accessed_at.tzinfo is None
        else scan.accessed_at.astimezone(timezone.utc).isoformat()
    )
    manifest_payload: dict[str, Any] = {
        "schema_version": "1.0",
        "scan_id": scan.id,
        "url": scan.url,
        "final_url": scan.final_url,
        "scheme": scan.scheme,
        "http_status": scan.http_status,
        "failure_reason": scan.failure_reason,
        "page_title": scan.page_title,
        "accessed_at": accessed_iso,
        "artifacts": manifest_artifacts,
    }
    manifest_path = (scan_dir / "manifest.json").resolve()
    manifest_bytes = json.dumps(manifest_payload, indent=2, ensure_ascii=False).encode("utf-8")
    manifest_sha256, _ = _write_readonly_file(manifest_path, manifest_bytes)

    db.flush()
    return {
        "scan_dir": str(scan_dir.resolve()),
        "manifest_path": str(manifest_path),
        "manifest_sha256": manifest_sha256,
        "evidence_rows": created_rows,
    }


def verify_scan_evidence(
    db: Session,
    scan: Scan,
    *,
    evidence_root: Path | None = None,
) -> dict[str, Any]:
    """Re-hash preserved evidence files on disk against DB records and manifest.json."""
    checked_at = _utc_now()
    scan_dir = get_scan_evidence_dir(scan.id, evidence_root=evidence_root)
    manifest_path = (scan_dir / "manifest.json").resolve()

    db_rows = (
        db.execute(select(Evidence).where(Evidence.scan_id == scan.id).order_by(Evidence.id.asc()))
        .scalars()
        .all()
    )

    manifest_present = manifest_path.is_file()
    manifest_by_path: dict[str, dict[str, Any]] = {}
    manifest_parse_error: str | None = None
    if manifest_present:
        try:
            manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
            for item in manifest_data.get("artifacts", []):
                if isinstance(item, dict) and item.get("file_path"):
                    manifest_by_path[str(Path(item["file_path"]).resolve())] = item
        except Exception as exc:
            manifest_parse_error = str(exc)

    file_results: list[dict[str, Any]] = []
    tampered_files: list[str] = []
    missing_files: list[str] = []
    seen_paths: set[str] = set()

    for row in db_rows:
        resolved = Path(row.file_path).resolve()
        resolved_key = str(resolved)
        seen_paths.add(resolved_key)
        manifest_entry = manifest_by_path.get(resolved_key)
        manifest_hash = manifest_entry.get("sha256") if manifest_entry else None

        if not resolved.is_file():
            missing_files.append(resolved.name)
            file_results.append(
                {
                    "evidence_id": row.id,
                    "type": row.type,
                    "filename": resolved.name,
                    "file_path": resolved_key,
                    "expected_sha256": row.sha256,
                    "actual_sha256": None,
                    "manifest_sha256": manifest_hash,
                    "locked": bool(row.locked),
                    "status": "missing",
                }
            )
            continue

        actual_hash = compute_sha256_file(resolved)
        if actual_hash != row.sha256 or (manifest_present and manifest_hash != row.sha256):
            status = "tampered" if actual_hash != row.sha256 else "manifest_mismatch"
            tampered_files.append(resolved.name)
        else:
            status = "ok"

        file_results.append(
            {
                "evidence_id": row.id,
                "type": row.type,
                "filename": resolved.name,
                "file_path": resolved_key,
                "expected_sha256": row.sha256,
                "actual_sha256": actual_hash,
                "manifest_sha256": manifest_hash,
                "locked": bool(row.locked),
                "status": status,
            }
        )

    # Check if manifest lists any extra artifact missing from DB
    for m_path_key, m_entry in manifest_by_path.items():
        if m_path_key not in seen_paths:
            m_file = Path(m_path_key)
            tampered_files.append(m_file.name)
            file_results.append(
                {
                    "evidence_id": None,
                    "type": str(m_entry.get("type") or "unknown"),
                    "filename": m_file.name,
                    "file_path": m_path_key,
                    "expected_sha256": str(m_entry.get("sha256") or ""),
                    "actual_sha256": compute_sha256_file(m_file) if m_file.is_file() else None,
                    "manifest_sha256": str(m_entry.get("sha256") or ""),
                    "locked": False,
                    "status": "manifest_mismatch",
                }
            )

    if not db_rows and not manifest_present:
        valid = True
        message = "No evidence files recorded for this failed/blocked scan."
    elif manifest_parse_error:
        valid = False
        tampered_files.append("manifest.json")
        message = f"manifest.json is corrupted or unreadable: {manifest_parse_error}"
    elif not manifest_present and db_rows:
        valid = False
        missing_files.append("manifest.json")
        message = "manifest.json is missing from the evidence folder."
    elif tampered_files or missing_files:
        valid = False
        message = (
            f"Evidence verification failed: {len(tampered_files)} tampered, "
            f"{len(missing_files)} missing."
        )
    else:
        valid = True
        message = f"All {len(file_results)} evidence file(s) and manifest.json passed SHA-256 verification."

    return {
        "scan_id": scan.id,
        "valid": valid,
        "manifest_present": manifest_present,
        "checked_at": checked_at,
        "files": file_results,
        "tampered_files": tampered_files,
        "missing_files": missing_files,
        "message": message,
    }


def verify_single_evidence_file(
    evidence: Evidence,
    *,
    evidence_root: Path | None = None,
) -> dict[str, Any]:
    """Re-verify SHA-256 of a single evidence artifact against DB and manifest.json before serving."""
    root = (Path(evidence_root) if evidence_root is not None else settings.resolved_evidence_dir).resolve()
    resolved = Path(evidence.file_path).resolve()
    if not resolved.is_relative_to(root) or not resolved.is_file():
        return {
            "valid": False,
            "reason": "Evidence file missing or outside evidence vault.",
            "expected_sha256": evidence.sha256,
            "actual_sha256": None,
        }

    actual_hash = compute_sha256_file(resolved)
    if actual_hash != evidence.sha256:
        return {
            "valid": False,
            "reason": "Evidence integrity check failed: file SHA-256 does not match stored hash.",
            "expected_sha256": evidence.sha256,
            "actual_sha256": actual_hash,
        }

    scan_dir = get_scan_evidence_dir(evidence.scan_id, evidence_root=root)
    manifest_path = (scan_dir / "manifest.json").resolve()
    if manifest_path.is_file():
        try:
            manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
            by_path = {
                str(Path(item["file_path"]).resolve()): item.get("sha256")
                for item in manifest_data.get("artifacts", [])
                if isinstance(item, dict) and item.get("file_path")
            }
            manifest_hash = by_path.get(str(resolved))
            if manifest_hash != evidence.sha256:
                return {
                    "valid": False,
                    "reason": "Evidence integrity check failed: manifest.json hash mismatch.",
                    "expected_sha256": evidence.sha256,
                    "actual_sha256": actual_hash,
                }
        except Exception as exc:
            return {
                "valid": False,
                "reason": f"Evidence integrity check failed: corrupted manifest.json ({exc}).",
                "expected_sha256": evidence.sha256,
                "actual_sha256": actual_hash,
            }

    return {
        "valid": True,
        "reason": "ok",
        "expected_sha256": evidence.sha256,
        "actual_sha256": actual_hash,
    }
