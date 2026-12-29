"""Create a verified local backup of the RESILEX SQLite database, YAML config, evidence vault, and notices.

Usage:
    backend\\.venv\\Scripts\\python.exe scripts/backup_resilex.py [--output-dir <dir>] [--zip]
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import zipfile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import settings  # noqa: E402


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sqlite_path_from_url(db_url: str) -> Path | None:
    if db_url.startswith("sqlite:///"):
        return Path(db_url[len("sqlite:///") :]).resolve()
    return None


def _backup_sqlite_hot(src_db: Path, dst_db: Path) -> None:
    """Safely snapshot a live SQLite database (including WAL mode) using sqlite3.Connection.backup."""
    dst_db.parent.mkdir(parents=True, exist_ok=True)
    src_conn = sqlite3.connect(f"file:{src_db.as_posix()}?mode=ro", uri=True)
    dst_conn = sqlite3.connect(str(dst_db))
    try:
        src_conn.backup(dst_conn)
        dst_conn.commit()
    finally:
        dst_conn.close()
        src_conn.close()


def _copy_tree(src_dir: Path, dst_dir: Path) -> int:
    """Recursively copy files while stripping any restrictive read-only flag on the destination copy."""
    if not src_dir.is_dir():
        return 0
    copied = 0
    for item in src_dir.rglob("*"):
        if item.is_dir():
            continue
        rel = item.relative_to(src_dir)
        # Skip nested backup snapshots inside config/.backups or similar if desired; include config backups too
        target = dst_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(item, target)
        try:
            os.chmod(target, 0o644)
        except OSError:
            pass
        copied += 1
    return copied


def run_backup(
    *,
    db_path: Path | None = None,
    config_dir: Path | None = None,
    evidence_dir: Path | None = None,
    notices_dir: Path | None = None,
    backup_root: Path | None = None,
    output_dir: Path | None = None,
    make_zip: bool = False,
) -> dict[str, object]:
    """Back up database, YAML config, evidence vault, and notices with SHA-256 manifest."""
    resolved_db = Path(db_path).resolve() if db_path is not None else _sqlite_path_from_url(settings.resolved_database_url)
    resolved_cfg = Path(config_dir).resolve() if config_dir is not None else settings.resolved_config_dir.resolve()
    resolved_ev = Path(evidence_dir).resolve() if evidence_dir is not None else settings.resolved_evidence_dir.resolve()
    resolved_not = Path(notices_dir).resolve() if notices_dir is not None else settings.resolved_notices_dir.resolve()
    resolved_broot = Path(backup_root).resolve() if backup_root is not None else settings.resolved_backup_dir.resolve()

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest_dir = Path(output_dir).resolve() if output_dir is not None else (resolved_broot / f"resilex_backup_{ts}")
    if dest_dir.exists() and any(dest_dir.iterdir()):
        raise FileExistsError(f"Backup output directory already exists and is non-empty: {dest_dir}")
    dest_dir.mkdir(parents=True, exist_ok=True)

    db_backed_up = False
    if resolved_db is not None and resolved_db.is_file():
        _backup_sqlite_hot(resolved_db, dest_dir / "database" / resolved_db.name)
        db_backed_up = True

    cfg_count = _copy_tree(resolved_cfg, dest_dir / "config")
    ev_count = _copy_tree(resolved_ev, dest_dir / "evidence")
    notices_count = _copy_tree(resolved_not, dest_dir / "notices")

    manifest_files: list[dict[str, object]] = []
    for path in sorted(dest_dir.rglob("*")):
        if not path.is_file() or path.name == "backup_manifest.json":
            continue
        rel = path.relative_to(dest_dir).as_posix()
        manifest_files.append(
            {
                "relative_path": rel,
                "size_bytes": path.stat().st_size,
                "sha256": _sha256_file(path),
            }
        )

    manifest = {
        "schema_version": "1.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "database_backed_up": db_backed_up,
        "database_filename": resolved_db.name if resolved_db is not None else None,
        "counts": {
            "config_files": cfg_count,
            "evidence_files": ev_count,
            "notice_files": notices_count,
            "total_files": len(manifest_files),
        },
        "files": manifest_files,
    }
    manifest_path = dest_dir / "backup_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")

    zip_path: Path | None = None
    if make_zip:
        zip_path = dest_dir.with_suffix(".zip")
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in sorted(dest_dir.rglob("*")):
                if item.is_file():
                    zf.write(item, arcname=item.relative_to(dest_dir).as_posix())

    return {
        "status": "ok",
        "backup_dir": str(dest_dir),
        "zip_path": str(zip_path) if zip_path else None,
        "manifest_path": str(manifest_path),
        "database_backed_up": db_backed_up,
        "counts": manifest["counts"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a SHA-256 verified backup of RESILEX data.")
    parser.add_argument("--output-dir", type=Path, default=None, help="Explicit destination folder for backup.")
    parser.add_argument("--zip", action="store_true", help="Also bundle backup directory into a .zip archive.")
    args = parser.parse_args()

    result = run_backup(output_dir=args.output_dir, make_zip=args.zip)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
