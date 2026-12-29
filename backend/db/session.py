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


def _apply_sqlite_alters(active_engine: Engine, statements: list[str]) -> None:
    if statements:
        with active_engine.begin() as conn:
            for stmt in statements:
                conn.execute(text(stmt))


def _ensure_sqlite_columns(
    active_engine: Engine,
    table_columns: dict[str, list[tuple[str, str]]],
) -> None:
    """Safely add missing migration columns to existing SQLite tables."""
    if active_engine.dialect.name != "sqlite":
        return

    inspector = inspect(active_engine)
    existing_tables = set(inspector.get_table_names())
    alter_statements: list[str] = []

    for table_name, specs in table_columns.items():
        if table_name not in existing_tables:
            continue
        existing_cols = {col["name"] for col in inspector.get_columns(table_name)}
        for col_name, col_ddl in specs:
            if col_name not in existing_cols:
                alter_statements.append(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_ddl}")

    _apply_sqlite_alters(active_engine, alter_statements)


def init_db(target_engine: Engine | None = None) -> None:
    """Import all ORM models so metadata is populated, create tables, and migrate legacy SQLite columns."""
    import models  # noqa: F401

    active_engine = target_engine or engine
    Base.metadata.create_all(bind=active_engine)

    _ensure_sqlite_columns(
        active_engine,
        {
            "users": [
                ("failed_attempts", "INTEGER NOT NULL DEFAULT 0"),
                ("locked_until", "DATETIME"),
            ],
            "indicators": [
                ("needs_review", "BOOLEAN NOT NULL DEFAULT 0"),
                ("review_reason", "VARCHAR(255)"),
            ],
            "intel_entries": [
                ("indicator_type", "VARCHAR(64) NOT NULL DEFAULT 'domain'"),
            ],
            "domains": [
                ("rule_fired", "VARCHAR(64)"),
                ("status_reason", "TEXT"),
                ("similar_domains", "JSON"),
            ],
            "scans": [
                ("complaint_id", "INTEGER REFERENCES complaints(id)"),
                ("is_demo_mock", "BOOLEAN NOT NULL DEFAULT 0"),
            ],
            "domain_info": [
                ("domain_name", "VARCHAR(255)"),
                ("domain_age_days", "INTEGER"),
                ("ssl_valid_now", "BOOLEAN"),
                ("is_demo_data", "BOOLEAN NOT NULL DEFAULT 0"),
                ("lookup_status", "VARCHAR(64) NOT NULL DEFAULT 'ok'"),
                ("lookup_error", "TEXT"),
            ],
            "red_flags": [
                ("officer_status", "VARCHAR(32) NOT NULL DEFAULT 'Pending'"),
            ],
            "assessments": [
                ("review_status", "VARCHAR(64) NOT NULL DEFAULT 'Pending'"),
                ("final_category", "VARCHAR(128)"),
                ("classification_reasons", "JSON"),
                ("classification_inputs", "JSON"),
                ("triggered_count", "INTEGER NOT NULL DEFAULT 0"),
                ("applicable_count", "INTEGER NOT NULL DEFAULT 0"),
                ("weighted_score", "FLOAT NOT NULL DEFAULT 0.0"),
                ("applicable_weight_sum", "FLOAT NOT NULL DEFAULT 0.0"),
                ("data_completeness_note", "TEXT"),
                ("not_applicable_flags", "JSON"),
                ("recommendation_notice", "TEXT"),
                ("evaluated_at", "DATETIME"),
            ],
            "reviews": [
                ("supporting_evidence_ids", "JSON"),
                ("red_flag_decisions", "JSON"),
            ],
            "payment_findings": [
                ("details", "JSON"),
            ],
            "monitors": [
                ("last_checked_at", "DATETIME"),
                ("notes", "VARCHAR(255)"),
            ],
        },
    )


def get_db() -> Generator[Session, None, None]:
    """Yield a scoped SQLAlchemy session and ensure it is closed after use."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
