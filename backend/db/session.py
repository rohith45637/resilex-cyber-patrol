"""Database-agnostic SQLAlchemy engine, session factory, and schema initialization."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

from sqlalchemy import Engine, create_engine, event, inspect, text
from sqlalchemy.orm import Session, sessionmaker

from app.config import settings
from db.base import Base


def _ensure_sqlite_parent_dir(database_url: str) -> None:
    """Create the parent directory for file-backed SQLite databases if needed."""
    prefix = "sqlite:///"
    if not database_url.startswith(prefix):
        return
    raw_path = database_url[len(prefix) :]
    if not raw_path or raw_path == ":memory:" or raw_path.startswith("file::memory:"):
        return
    db_file = Path(raw_path)
    db_file.parent.mkdir(parents=True, exist_ok=True)


def build_engine(database_url: str | None = None) -> Engine:
    """Create a SQLAlchemy engine for the configured database URL."""
    url = database_url or settings.resolved_database_url
    _ensure_sqlite_parent_dir(url)

    connect_args: dict[str, object] = {}
    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False

    db_engine = create_engine(url, connect_args=connect_args, future=True)

    if url.startswith("sqlite"):
        @event.listens_for(db_engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return db_engine


engine = build_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


def init_db(target_engine: Engine | None = None) -> None:
    """Import all ORM models so metadata is populated, create tables, and migrate Phase 1 columns."""
    import models  # noqa: F401

    active_engine = target_engine or engine
    Base.metadata.create_all(bind=active_engine)
    _ensure_sqlite_user_lockout_columns(active_engine)
    _ensure_sqlite_indicator_review_columns(active_engine)
    _ensure_sqlite_phase3_columns(active_engine)
    _ensure_sqlite_phase4_columns(active_engine)
    _ensure_sqlite_phase5_columns(active_engine)


def _ensure_sqlite_user_lockout_columns(active_engine: Engine) -> None:
    """Safely add failed_attempts and locked_until columns to an existing SQLite users table."""
    if active_engine.dialect.name != "sqlite":
        return

    inspector = inspect(active_engine)
    if "users" not in inspector.get_table_names():
        return

    existing_columns = {col["name"] for col in inspector.get_columns("users")}
    alter_statements: list[str] = []
    if "failed_attempts" not in existing_columns:
        alter_statements.append(
            "ALTER TABLE users ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0"
        )
    if "locked_until" not in existing_columns:
        alter_statements.append("ALTER TABLE users ADD COLUMN locked_until DATETIME")

    if alter_statements:
        with active_engine.begin() as conn:
            for stmt in alter_statements:
                conn.execute(text(stmt))


def _ensure_sqlite_phase5_columns(active_engine: Engine) -> None:
    """Safely add Phase 5 columns to an existing SQLite domain_info table."""
    if active_engine.dialect.name != "sqlite":
        return

    inspector = inspect(active_engine)
    if "domain_info" not in inspector.get_table_names():
        return

    cols = {col["name"] for col in inspector.get_columns("domain_info")}
    alter_statements: list[str] = []
    if "domain_name" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN domain_name VARCHAR(255)")
    if "domain_age_days" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN domain_age_days INTEGER")
    if "ssl_valid_now" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN ssl_valid_now BOOLEAN")
    if "is_demo_data" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN is_demo_data BOOLEAN NOT NULL DEFAULT 0")
    if "lookup_status" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN lookup_status VARCHAR(64) NOT NULL DEFAULT 'ok'")
    if "lookup_error" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN lookup_error TEXT")

    if alter_statements:
        with active_engine.begin() as conn:
            for stmt in alter_statements:
                conn.execute(text(stmt))


def _ensure_sqlite_phase4_columns(active_engine: Engine) -> None:
    """Safely add Phase 4 columns to an existing SQLite scans table."""
    if active_engine.dialect.name != "sqlite":
        return

    inspector = inspect(active_engine)
    if "scans" not in inspector.get_table_names():
        return

    scan_cols = {col["name"] for col in inspector.get_columns("scans")}
    alter_statements: list[str] = []
    if "complaint_id" not in scan_cols:
        alter_statements.append("ALTER TABLE scans ADD COLUMN complaint_id INTEGER REFERENCES complaints(id)")
    if "is_demo_mock" not in scan_cols:
        alter_statements.append("ALTER TABLE scans ADD COLUMN is_demo_mock BOOLEAN NOT NULL DEFAULT 0")

    if alter_statements:
        with active_engine.begin() as conn:
            for stmt in alter_statements:
                conn.execute(text(stmt))


def _ensure_sqlite_phase5_columns(active_engine: Engine) -> None:
    """Safely add Phase 5 columns to an existing SQLite domain_info table."""
    if active_engine.dialect.name != "sqlite":
        return

    inspector = inspect(active_engine)
    if "domain_info" not in inspector.get_table_names():
        return

    cols = {col["name"] for col in inspector.get_columns("domain_info")}
    alter_statements: list[str] = []
    if "domain_name" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN domain_name VARCHAR(255)")
    if "domain_age_days" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN domain_age_days INTEGER")
    if "ssl_valid_now" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN ssl_valid_now BOOLEAN")
    if "is_demo_data" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN is_demo_data BOOLEAN NOT NULL DEFAULT 0")
    if "lookup_status" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN lookup_status VARCHAR(64) NOT NULL DEFAULT 'ok'")
    if "lookup_error" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN lookup_error TEXT")

    if alter_statements:
        with active_engine.begin() as conn:
            for stmt in alter_statements:
                conn.execute(text(stmt))


def _ensure_sqlite_indicator_review_columns(active_engine: Engine) -> None:
    """Safely add needs_review and review_reason columns to an existing SQLite indicators table."""
    if active_engine.dialect.name != "sqlite":
        return

    inspector = inspect(active_engine)
    if "indicators" not in inspector.get_table_names():
        return

    existing_columns = {col["name"] for col in inspector.get_columns("indicators")}
    alter_statements: list[str] = []
    if "needs_review" not in existing_columns:
        alter_statements.append(
            "ALTER TABLE indicators ADD COLUMN needs_review BOOLEAN NOT NULL DEFAULT 0"
        )
    if "review_reason" not in existing_columns:
        alter_statements.append("ALTER TABLE indicators ADD COLUMN review_reason VARCHAR(255)")

    if alter_statements:
        with active_engine.begin() as conn:
            for stmt in alter_statements:
                conn.execute(text(stmt))


def _ensure_sqlite_phase5_columns(active_engine: Engine) -> None:
    """Safely add Phase 5 columns to an existing SQLite domain_info table."""
    if active_engine.dialect.name != "sqlite":
        return

    inspector = inspect(active_engine)
    if "domain_info" not in inspector.get_table_names():
        return

    cols = {col["name"] for col in inspector.get_columns("domain_info")}
    alter_statements: list[str] = []
    if "domain_name" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN domain_name VARCHAR(255)")
    if "domain_age_days" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN domain_age_days INTEGER")
    if "ssl_valid_now" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN ssl_valid_now BOOLEAN")
    if "is_demo_data" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN is_demo_data BOOLEAN NOT NULL DEFAULT 0")
    if "lookup_status" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN lookup_status VARCHAR(64) NOT NULL DEFAULT 'ok'")
    if "lookup_error" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN lookup_error TEXT")

    if alter_statements:
        with active_engine.begin() as conn:
            for stmt in alter_statements:
                conn.execute(text(stmt))


def _ensure_sqlite_phase4_columns(active_engine: Engine) -> None:
    """Safely add Phase 4 columns to an existing SQLite scans table."""
    if active_engine.dialect.name != "sqlite":
        return

    inspector = inspect(active_engine)
    if "scans" not in inspector.get_table_names():
        return

    scan_cols = {col["name"] for col in inspector.get_columns("scans")}
    alter_statements: list[str] = []
    if "complaint_id" not in scan_cols:
        alter_statements.append("ALTER TABLE scans ADD COLUMN complaint_id INTEGER REFERENCES complaints(id)")
    if "is_demo_mock" not in scan_cols:
        alter_statements.append("ALTER TABLE scans ADD COLUMN is_demo_mock BOOLEAN NOT NULL DEFAULT 0")

    if alter_statements:
        with active_engine.begin() as conn:
            for stmt in alter_statements:
                conn.execute(text(stmt))


def _ensure_sqlite_phase5_columns(active_engine: Engine) -> None:
    """Safely add Phase 5 columns to an existing SQLite domain_info table."""
    if active_engine.dialect.name != "sqlite":
        return

    inspector = inspect(active_engine)
    if "domain_info" not in inspector.get_table_names():
        return

    cols = {col["name"] for col in inspector.get_columns("domain_info")}
    alter_statements: list[str] = []
    if "domain_name" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN domain_name VARCHAR(255)")
    if "domain_age_days" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN domain_age_days INTEGER")
    if "ssl_valid_now" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN ssl_valid_now BOOLEAN")
    if "is_demo_data" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN is_demo_data BOOLEAN NOT NULL DEFAULT 0")
    if "lookup_status" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN lookup_status VARCHAR(64) NOT NULL DEFAULT 'ok'")
    if "lookup_error" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN lookup_error TEXT")

    if alter_statements:
        with active_engine.begin() as conn:
            for stmt in alter_statements:
                conn.execute(text(stmt))


def _ensure_sqlite_phase3_columns(active_engine: Engine) -> None:
    """Safely add Phase 3 columns to existing SQLite intel_entries and domains tables."""
    if active_engine.dialect.name != "sqlite":
        return

    inspector = inspect(active_engine)
    table_names = set(inspector.get_table_names())
    alter_statements: list[str] = []

    if "intel_entries" in table_names:
        intel_cols = {col["name"] for col in inspector.get_columns("intel_entries")}
        if "indicator_type" not in intel_cols:
            alter_statements.append(
                "ALTER TABLE intel_entries ADD COLUMN indicator_type VARCHAR(64) NOT NULL DEFAULT 'domain'"
            )

    if "domains" in table_names:
        domain_cols = {col["name"] for col in inspector.get_columns("domains")}
        if "rule_fired" not in domain_cols:
            alter_statements.append("ALTER TABLE domains ADD COLUMN rule_fired VARCHAR(64)")
        if "status_reason" not in domain_cols:
            alter_statements.append("ALTER TABLE domains ADD COLUMN status_reason TEXT")
        if "similar_domains" not in domain_cols:
            alter_statements.append("ALTER TABLE domains ADD COLUMN similar_domains JSON")

    if alter_statements:
        with active_engine.begin() as conn:
            for stmt in alter_statements:
                conn.execute(text(stmt))


def _ensure_sqlite_phase5_columns(active_engine: Engine) -> None:
    """Safely add Phase 5 columns to an existing SQLite domain_info table."""
    if active_engine.dialect.name != "sqlite":
        return

    inspector = inspect(active_engine)
    if "domain_info" not in inspector.get_table_names():
        return

    cols = {col["name"] for col in inspector.get_columns("domain_info")}
    alter_statements: list[str] = []
    if "domain_name" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN domain_name VARCHAR(255)")
    if "domain_age_days" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN domain_age_days INTEGER")
    if "ssl_valid_now" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN ssl_valid_now BOOLEAN")
    if "is_demo_data" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN is_demo_data BOOLEAN NOT NULL DEFAULT 0")
    if "lookup_status" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN lookup_status VARCHAR(64) NOT NULL DEFAULT 'ok'")
    if "lookup_error" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN lookup_error TEXT")

    if alter_statements:
        with active_engine.begin() as conn:
            for stmt in alter_statements:
                conn.execute(text(stmt))


def _ensure_sqlite_phase4_columns(active_engine: Engine) -> None:
    """Safely add Phase 4 columns to an existing SQLite scans table."""
    if active_engine.dialect.name != "sqlite":
        return

    inspector = inspect(active_engine)
    if "scans" not in inspector.get_table_names():
        return

    scan_cols = {col["name"] for col in inspector.get_columns("scans")}
    alter_statements: list[str] = []
    if "complaint_id" not in scan_cols:
        alter_statements.append("ALTER TABLE scans ADD COLUMN complaint_id INTEGER REFERENCES complaints(id)")
    if "is_demo_mock" not in scan_cols:
        alter_statements.append("ALTER TABLE scans ADD COLUMN is_demo_mock BOOLEAN NOT NULL DEFAULT 0")

    if alter_statements:
        with active_engine.begin() as conn:
            for stmt in alter_statements:
                conn.execute(text(stmt))


def _ensure_sqlite_phase5_columns(active_engine: Engine) -> None:
    """Safely add Phase 5 columns to an existing SQLite domain_info table."""
    if active_engine.dialect.name != "sqlite":
        return

    inspector = inspect(active_engine)
    if "domain_info" not in inspector.get_table_names():
        return

    cols = {col["name"] for col in inspector.get_columns("domain_info")}
    alter_statements: list[str] = []
    if "domain_name" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN domain_name VARCHAR(255)")
    if "domain_age_days" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN domain_age_days INTEGER")
    if "ssl_valid_now" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN ssl_valid_now BOOLEAN")
    if "is_demo_data" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN is_demo_data BOOLEAN NOT NULL DEFAULT 0")
    if "lookup_status" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN lookup_status VARCHAR(64) NOT NULL DEFAULT 'ok'")
    if "lookup_error" not in cols:
        alter_statements.append("ALTER TABLE domain_info ADD COLUMN lookup_error TEXT")

    if alter_statements:
        with active_engine.begin() as conn:
            for stmt in alter_statements:
                conn.execute(text(stmt))


def get_db() -> Generator[Session, None, None]:
    """Yield a scoped SQLAlchemy session and ensure it is closed after use."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
