"""Safely restore RESILEX database, config, evidence vault, and notices from a verified backup.

Refuses to overwrite any existing target database, config, or evidence files unless --force is passed.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import zipfile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import settings  # noqa: E402


class RestoreConflictError(RuntimeError):
    """Raised when restore targets already contain data and force=False."""


class BackupVerificationError(RuntimeError):
    """Raised when backup_manifest.json is missing or any SHA-256 checksum fails."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_backup_directory(backup_dir: Path) -> dict[str, object]:
    """Verify every file listed in backup_manifest.json matches its SHA-256 checksum."""
    manifest_path = backup_dir / "backup_manifest.json"
    if not manifest_path.is_file():
        raise BackupVerificationError(f"Missing backup_manifest.json in {backup_dir}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files = manifest.get("files") or []
    for item in files:
        rel = str(item.get("relative_path") or "")
        expected = str(item.get("sha256") or "")
        candidate = (backup_dir / rel).resolve()
        if not candidate.is_relative_to(backup_dir.resolve()) or not candidate.is_file():
            raise BackupVerificationError(f"Missing backed-up file: {rel}")
        actual = _sha256_file(candidate)
        if actual != expected:
            raise BackupVerificationError(
                f"Checksum mismatch for {rel}: expected {expected}, got {actual}"
            )
    return manifest


def _sqlite_path_from_url(db_url: str) -> Path | None:
    if db_url.startswith("sqlite:///"):
        return Path(db_url[len("sqlite:///") :]).resolve()
    return None


def _copy_restore_tree(src_dir: Path, dst_dir: Path, *, lock_readonly: bool = False) -> int:
    if not src_dir.is_dir():
        return 0
    restored = 0
    for item in src_dir.rglob("*"):
        if item.is_dir():
            continue
        rel = item.relative_to(src_dir)
        target = dst_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        shutil.copy2(item, target)
        if lock_readonly:
            os.chmod(target, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)
        restored += 1
    return restored


def run_restore(
    *,
    backup_source: Path,
    db_path: Path | None = None,
    config_dir: Path | None = None,
    evidence_dir: Path | None = None,
    notices_dir: Path | None = None,
    force: bool = False,
) -> dict[str, object]:
    """Verify backup integrity and restore files cleanly. Refuses overwrites unless force=True."""
    src_path = Path(backup_source).resolve()
    resolved_db = Path(db_path).resolve() if db_path is not None else _sqlite_path_from_url(settings.resolved_database_url)
    resolved_cfg = Path(config_dir).resolve() if config_dir is not None else settings.resolved_config_dir.resolve()
    resolved_ev = Path(evidence_dir).resolve() if evidence_dir is not None else settings.resolved_evidence_dir.resolve()
    resolved_not = Path(notices_dir).resolve() if notices_dir is not None else settings.resolved_notices_dir.resolve()

    tmp_extract: tempfile.TemporaryDirectory[str] | None = None
    try:
        if src_path.is_file() and src_path.suffix.lower() == ".zip":
            tmp_extract = tempfile.TemporaryDirectory(prefix="resilex_restore_")
            backup_dir = Path(tmp_extract.name).resolve()
            with zipfile.ZipFile(src_path, "r") as zf:
                for member in zf.infolist():
                    dest = (backup_dir / member.filename).resolve()
                    if not dest.is_relative_to(backup_dir):
                        raise BackupVerificationError(f"Unsafe zip entry path: {member.filename}")
                zf.extractall(backup_dir)
        elif src_path.is_dir():
            backup_dir = src_path
        else:
            raise BackupVerificationError(f"Backup source not found: {src_path}")

        manifest = verify_backup_directory(backup_dir)

        existing_targets: list[str] = []
        if resolved_db is not None and resolved_db.is_file():
            existing_targets.append(f"database ({resolved_db})")
        if resolved_cfg.is_dir() and any(resolved_cfg.glob("*.yaml")):
            existing_targets.append(f"config ({resolved_cfg})")
        if resolved_ev.is_dir() and any(resolved_ev.iterdir()):
            existing_targets.append(f"evidence ({resolved_ev})")

        if existing_targets and not force:
            raise RestoreConflictError(
                "Refusing to overwrite existing data without explicit --force flag. Existing targets: "
                + ", ".join(existing_targets)
            )

        # Save a non-destructive pre-restore safety snapshot of existing DB if force=True
        pre_restore_snapshot: str | None = None
        if force and resolved_db is not None and resolved_db.is_file():
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            snap_dir = resolved_db.parent / "pre_restore_backups"
            snap_dir.mkdir(parents=True, exist_ok=True)
            snap_file = snap_dir / f"{resolved_db.stem}_pre_restore_{ts}{resolved_db.suffix}"
            shutil.copy2(resolved_db, snap_file)
            pre_restore_snapshot = str(snap_file)

        db_restored = False
        db_filename = manifest.get("database_filename")
        backup_db_dir = backup_dir / "database"
        if resolved_db is not None and backup_db_dir.is_dir():
            candidates = (
                [backup_db_dir / str(db_filename)]
                if db_filename and (backup_db_dir / str(db_filename)).is_file()
                else list(backup_db_dir.glob("*.db"))
            )
            if candidates:
                resolved_db.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(candidates[0], resolved_db)
                # Remove stale WAL/SHM sidecars from previous live state only after restoring clean DB snapshot
                for suffix in ("-wal", "-shm"):
                    sidecar = Path(f"{resolved_db}{suffix}")
                    if sidecar.exists():
                        sidecar.unlink()
                db_restored = True

        cfg_count = _copy_restore_tree(backup_dir / "config", resolved_cfg, lock_readonly=False)
        ev_count = _copy_restore_tree(backup_dir / "evidence", resolved_ev, lock_readonly=True)
        notices_count = _copy_restore_tree(backup_dir / "notices", resolved_not, lock_readonly=False)

        return {
            "status": "ok",
            "verified_files": len(manifest.get("files") or []),
            "database_restored": db_restored,
            "config_files_restored": cfg_count,
            "evidence_files_restored": ev_count,
            "notice_files_restored": notices_count,
            "pre_restore_db_snapshot": pre_restore_snapshot,
        }
    finally:
        if tmp_extract is not None:
            tmp_extract.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify and restore a RESILEX backup.")
    parser.add_argument("backup_source", type=Path, help="Path to backup folder or .zip archive.")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Explicitly allow overwriting existing database, config, and evidence files.",
    )
    args = parser.parse_args()

    try:
        result = run_restore(backup_source=args.backup_source, force=args.force)
    except RestoreConflictError as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 2
    except BackupVerificationError as exc:
        print(f"VERIFICATION FAILED: {exc}", file=sys.stderr)
        return 3

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
