"""Create a fresh seeded demo database while preserving and backing up any existing database.

Safety guarantees:
1. Never deletes the existing database file.
2. Uses sqlite3.Connection.backup() to write a verified hot backup first, then moves/archives
   the previous file (and any -wal/-shm sidecars) into the backup folder.
3. Initializes a brand new database schema, seeds the 3 demo roles from environment/.env,
   and verifies the new audit_log hash chain starts cleanly from genesis.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import sqlite3
import sys

from sqlalchemy.orm import sessionmaker

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import Settings, settings  # noqa: E402
from db.seed import seed_roles_and_users  # noqa: E402
from db.session import build_engine, init_db  # noqa: E402
from services.audit import verify_chain  # noqa: E402


def _sqlite_path_from_url(db_url: str) -> Path:
    if not db_url.startswith("sqlite:///"):
        raise ValueError(f"Fresh demo database script supports sqlite:/// URLs only (got {db_url}).")
    return Path(db_url[len("sqlite:///") :]).resolve()


def _hot_backup_and_verify(src_db: Path, backup_db: Path) -> None:
    backup_db.parent.mkdir(parents=True, exist_ok=True)
    src_conn = sqlite3.connect(f"file:{src_db.as_posix()}?mode=ro", uri=True)
    dst_conn = sqlite3.connect(str(backup_db))
    try:
        src_conn.backup(dst_conn)
        dst_conn.commit()
        check = dst_conn.execute("PRAGMA integrity_check").fetchone()
        if not check or str(check[0]).lower() != "ok":
            raise RuntimeError(f"Backup integrity check failed: {check}")
    finally:
        dst_conn.close()
        src_conn.close()


def create_fresh_demo_database(
    *,
    db_path: Path | None = None,
    backup_dir: Path | None = None,
    runtime_settings: Settings | None = None,
) -> dict[str, object]:
    """Back up and archive the current DB (without deleting it) and create a fresh seeded DB."""
    active_settings = runtime_settings or settings
    target_db = (
        Path(db_path).resolve()
        if db_path is not None
        else _sqlite_path_from_url(active_settings.resolved_database_url)
    )
    resolved_backup_dir = (
        Path(backup_dir).resolve()
        if backup_dir is not None
        else active_settings.resolved_backup_dir.resolve()
    )
    resolved_backup_dir.mkdir(parents=True, exist_ok=True)

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_copy_path: Path | None = None
    archived_original_path: Path | None = None

    if target_db.exists():
        # Step 1: Verified hot SQLite backup
        backup_copy_path = resolved_backup_dir / f"{target_db.stem}_backup_before_fresh_{ts}{target_db.suffix}"
        _hot_backup_and_verify(target_db, backup_copy_path)

        # Step 2: Move (never delete) existing file + sidecars into archive folder
        archive_dir = resolved_backup_dir / f"archived_{ts}"
        archive_dir.mkdir(parents=True, exist_ok=True)
        archived_original_path = archive_dir / target_db.name
        shutil.move(str(target_db), str(archived_original_path))
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{target_db}{suffix}")
            if sidecar.exists():
                shutil.move(str(sidecar), str(archive_dir / sidecar.name))

    # Step 3: Create brand new SQLite database, initialize tables, seed users, verify audit chain
    target_db.parent.mkdir(parents=True, exist_ok=True)
    db_url = f"sqlite:///{target_db.as_posix()}"
    engine = build_engine(db_url)
    try:
        init_db(target_engine=engine)
        SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
        with SessionLocal() as db:
            seed_summary = seed_roles_and_users(db, runtime_settings=active_settings)
            chain_result = verify_chain(db)
    finally:
        engine.dispose()

    return {
        "status": "ok",
        "database_path": str(target_db),
        "verified_backup_path": str(backup_copy_path) if backup_copy_path else None,
        "archived_original_path": str(archived_original_path) if archived_original_path else None,
        "seeded_users": seed_summary,
        "audit_chain": chain_result,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Back up and archive the current RESILEX DB (never deletes it) and create a fresh seeded demo DB."
    )
    parser.add_argument("--db", type=Path, default=None, help="Target SQLite database path.")
    parser.add_argument("--backup-dir", type=Path, default=None, help="Backup directory path.")
    args = parser.parse_args()

    result = create_fresh_demo_database(db_path=args.db, backup_dir=args.backup_dir)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
