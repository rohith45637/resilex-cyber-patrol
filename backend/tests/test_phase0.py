"""Phase 0 verification tests for FastAPI skeleton, ORM models, YAML config, and GeoLite2 fallback."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import inspect

from app.config import (
    CONFIG_FILES,
    PROJECT_ROOT,
    Settings,
    is_config_loaded,
    load_all_configs,
    lookup_asn,
    settings,
)
from app.main import app
from db.session import build_engine, init_db

EXPECTED_TABLES = {
    "users",
    "roles",
    "complaints",
    "indicators",
    "domains",
    "intel_entries",
    "scans",
    "evidence",
    "domain_info",
    "payment_findings",
    "red_flags",
    "assessments",
    "reviews",
    "notices",
    "monitors",
    "alerts",
    "audit_log",
}


def test_settings_defaults() -> None:
    """Verify safe local-first defaults when environment overrides are absent."""
    fresh_settings = Settings(_env_file=None)
    assert fresh_settings.APP_HOST == "127.0.0.1"
    assert fresh_settings.APP_PORT == 8001
    assert fresh_settings.DEMO_MODE is False
    assert fresh_settings.resolved_database_url.startswith("sqlite:///")


def test_sqlalchemy_all_section_3_4_tables(tmp_path: Path) -> None:
    """Ensure init_db creates parent directory and all 17 PLAN.md section 3.4 tables."""
    db_file = tmp_path / "nested" / "db" / "test_resilex.db"
    test_engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    try:
        init_db(target_engine=test_engine)
        assert db_file.exists()

        inspector = inspect(test_engine)
        actual_tables = set(inspector.get_table_names())
        assert EXPECTED_TABLES.issubset(actual_tables)

        intel_cols = {col["name"] for col in inspector.get_columns("intel_entries")}
        assert {"indicator", "list", "source", "reason", "related_domains"}.issubset(intel_cols)

        audit_cols = {col["name"] for col in inspector.get_columns("audit_log")}
        assert {"time", "user", "action", "object", "previous_hash", "entry_hash"}.issubset(audit_cols)
    finally:
        test_engine.dispose()


def test_yaml_config_loader_temp_and_missing(tmp_path: Path) -> None:
    """Verify YAML loader parses full config dirs and handles missing files gracefully."""
    partial = load_all_configs(tmp_path)
    assert set(partial.keys()) == set(CONFIG_FILES.keys())
    assert all(value == {} for value in partial.values())
    assert is_config_loaded(tmp_path) is False

    (tmp_path / "rules.yaml").write_text("levels:\n  low: 0\n  critical: 75\n", encoding="utf-8")
    (tmp_path / "categories.yaml").write_text("categories:\n  - Phishing website\n", encoding="utf-8")
    (tmp_path / "sources.yaml").write_text("sources:\n  local_csv:\n    enabled: true\n", encoding="utf-8")
    (tmp_path / "brands.yaml").write_text("brands:\n  - sbi.co.in\n", encoding="utf-8")
    (tmp_path / "upi_handles.yaml").write_text("handles:\n  - ybl\n", encoding="utf-8")

    loaded = load_all_configs(tmp_path)
    assert loaded["rules"]["levels"]["critical"] == 75
    assert "Phishing website" in loaded["categories"]["categories"]
    assert is_config_loaded(tmp_path) is True


def test_yaml_config_loader_project_config_if_present() -> None:
    """Validate project /config YAML files when present in the workspace."""
    project_config = PROJECT_ROOT / "config"
    if not all((project_config / fname).is_file() for fname in CONFIG_FILES.values()):
        return

    loaded = load_all_configs(project_config)
    assert is_config_loaded(project_config) is True
    assert "levels" in loaded["rules"]
    assert bool(loaded["categories"])
    assert bool(loaded["sources"])
    assert bool(loaded["brands"])
    assert bool(loaded["upi_handles"])


def test_geolite2_missing_file_fallback(tmp_path: Path) -> None:
    """Return 'ASN unavailable' gracefully when GeoLite2-ASN.mmdb is absent."""
    missing_path = tmp_path / "GeoLite2-ASN.mmdb"
    assert lookup_asn("8.8.8.8", db_path=missing_path) == "ASN unavailable"
    assert lookup_asn("1.1.1.1") == "ASN unavailable"


def test_health_endpoint() -> None:
    """Verify GET /health returns expected status schema and database readiness."""
    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "resilex-api"
    assert payload["database"] == "ok"
    assert isinstance(payload["config_loaded"], bool)
    assert isinstance(payload["demo_mode"], bool)
    assert payload["demo_mode"] == settings.DEMO_MODE

    project_config = PROJECT_ROOT / "config"
    if all((project_config / fname).is_file() for fname in CONFIG_FILES.values()):
        assert payload["config_loaded"] is True
