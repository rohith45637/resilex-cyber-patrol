"""Application settings, YAML configuration loader, and offline GeoLite2 helpers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent

CONFIG_FILES: dict[str, str] = {
    "rules": "rules.yaml",
    "categories": "categories.yaml",
    "sources": "sources.yaml",
    "brands": "brands.yaml",
    "upi_handles": "upi_handles.yaml",
}


def resolve_project_path(raw_path: str | Path) -> Path:
    """Resolve a path relative to the project root if it is not already absolute."""
    path = Path(raw_path)
    if path.is_absolute():
        return path
    return (PROJECT_ROOT / path).resolve()


def resolve_database_url(database_url: str | None) -> str:
    """Resolve relative SQLite URLs against the project root while keeping other URLs intact."""
    if not database_url:
        db_path = PROJECT_ROOT / "data" / "db" / "resilex.db"
        return f"sqlite:///{db_path.as_posix()}"

    if database_url.startswith("sqlite:///./"):
        rel = database_url[len("sqlite:///./") :]
        return f"sqlite:///{(PROJECT_ROOT / rel).resolve().as_posix()}"

    if database_url.startswith("sqlite:///../"):
        rel = database_url[len("sqlite:///../") :]
        return f"sqlite:///{(PROJECT_ROOT / rel).resolve().as_posix()}"

    return database_url


class Settings(BaseSettings):
    """Runtime configuration loaded from environment variables and optional .env file."""

    APP_HOST: str = "127.0.0.1"
    APP_PORT: int = 8001
    DATABASE_URL: str = "sqlite:///../data/db/resilex.db"
    DEMO_MODE: bool = False
    GEOLITE2_ASN_PATH: str = "./data/feeds/GeoLite2-ASN.mmdb"
    CONFIG_DIR: str = "./config"
    TEMPLATES_DIR: str = "./config/templates"
    NOTICES_DIR: str = "./data/notices"
    EVIDENCE_DIR: str = "./data/evidence"
    MOCK_SITES_DIR: str = "./data/mock_sites"
    DEMO_HOSTS_PATH: str = "./config/demo_hosts.yaml"
    DEMO_DOMAIN_INTEL_PATH: str = "./config/demo_domain_intel.yaml"
    DOMAIN_LOOKUP_TIMEOUT_SEC: float = 8.0
    URLHAUS_AUTH_KEY: str = ""
    SANDBOX_IMAGE: str = "resilex-playwright-inspector:latest"
    SANDBOX_MEMORY_LIMIT: str = "768m"
    SANDBOX_PAGE_TIMEOUT_MS: int = 15000
    SANDBOX_CONTAINER_TIMEOUT_SEC: int = 45
    MAX_UPLOAD_MB: int = 20
    MAX_UPLOAD_ROWS: int = 10000
    MAX_XLSX_UNCOMPRESSED_MB: int = 50
    BACKUP_DIR: str = "./data/backups"
    WATCH_FOLDER_PATH: str = "./data/feeds/watch"
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_LOGIN_PER_MIN: int = 30
    RATE_LIMIT_HEAVY_PER_MIN: int = 30
    MONITORING_ENABLED: bool = False
    MONITORING_DEFAULT_INTERVAL_MINUTES: int = 1440
    OLLAMA_BASE_URL: str = "http://127.0.0.1:11434"
    OLLAMA_MODEL: str = "qwen2.5:7b-instruct"
    USE_LLM: str | None = None
    LLM_CONFIDENCE_THRESHOLD: float | None = None
    LLM_LONG_TEXT_CHARS: int | None = None
    SECRET_KEY: str = "change-me-in-local-env"

    @field_validator("USE_LLM", mode="before")
    @classmethod
    def _empty_use_llm_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("LLM_CONFIDENCE_THRESHOLD", "LLM_LONG_TEXT_CHARS", mode="before")
    @classmethod
    def _empty_numeric_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    # Phase 1 Authentication, Lockout & Seeding (passwords must come from environment/.env)
    SESSION_TIMEOUT_MINUTES: int = 30
    MAX_FAILED_LOGINS: int = 5
    LOCKOUT_MINUTES: int = 15
    SEED_ADMIN_USERNAME: str = "admin"
    SEED_ADMIN_PASSWORD: str = ""
    SEED_OFFICER_USERNAME: str = "officer"
    SEED_OFFICER_PASSWORD: str = ""
    SEED_VIEWER_USERNAME: str = "viewer"
    SEED_VIEWER_PASSWORD: str = ""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def resolved_database_url(self) -> str:
        """Return the database URL with relative SQLite paths anchored to project root."""
        return resolve_database_url(self.DATABASE_URL)

    @property
    def resolved_config_dir(self) -> Path:
        """Return the resolved path to the YAML config directory."""
        return resolve_project_path(self.CONFIG_DIR)

    @property
    def resolved_geolite2_path(self) -> Path:
        """Return the resolved path to the offline GeoLite2 ASN database."""
        return resolve_project_path(self.GEOLITE2_ASN_PATH)

    @property
    def resolved_watch_folder_path(self) -> Path:
        """Return the resolved path to the daily feed watch folder."""
        return resolve_project_path(self.WATCH_FOLDER_PATH)

    @property
    def resolved_evidence_dir(self) -> Path:
        """Return the resolved path to the write-once evidence vault root."""
        return resolve_project_path(self.EVIDENCE_DIR)

    @property
    def resolved_templates_dir(self) -> Path:
        """Return the resolved path to notice Jinja2 templates."""
        return resolve_project_path(self.TEMPLATES_DIR)

    @property
    def resolved_notices_dir(self) -> Path:
        """Return the resolved path to generated draft notice files."""
        return resolve_project_path(self.NOTICES_DIR)

    @property
    def resolved_mock_sites_dir(self) -> Path:
        """Return the resolved path to local static mock scam pages."""
        return resolve_project_path(self.MOCK_SITES_DIR)

    @property
    def resolved_demo_hosts_path(self) -> Path:
        """Return the resolved path to config/demo_hosts.yaml."""
        return resolve_project_path(self.DEMO_HOSTS_PATH)

    @property
    def resolved_demo_domain_intel_path(self) -> Path:
        """Return the resolved path to config/demo_domain_intel.yaml."""
        return resolve_project_path(self.DEMO_DOMAIN_INTEL_PATH)

    @property
    def resolved_backup_dir(self) -> Path:
        """Return the resolved path to local backup archives."""
        return resolve_project_path(self.BACKUP_DIR)


def is_localhost_host(host: str | None) -> bool:
    """Return True only for loopback hosts permitted for local-only network binding."""
    return str(host or "").strip().lower() in {"127.0.0.1", "localhost", "::1"}


settings = Settings()


def load_yaml_file(file_path: Path) -> dict[str, Any]:
    """Load a single YAML file as a dictionary, returning {} if missing or empty."""
    if not file_path.is_file():
        return {}
    with file_path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if data is None:
        return {}
    if not isinstance(data, dict):
        return {"items": data}
    return data


def load_all_configs(config_dir: Path | str | None = None) -> dict[str, dict[str, Any]]:
    """Load all expected YAML config files from config_dir, gracefully handling missing files."""
    target_dir = Path(config_dir) if config_dir is not None else settings.resolved_config_dir
    return {
        key: load_yaml_file(target_dir / filename)
        for key, filename in CONFIG_FILES.items()
    }


def load_demo_hosts_config(demo_hosts_path: Path | str | None = None) -> dict[str, dict[str, Any]]:
    """Load demo_hosts.yaml mapping fictional sample domains to local mock sites."""
    target = (
        resolve_project_path(demo_hosts_path)
        if demo_hosts_path is not None
        else settings.resolved_demo_hosts_path
    )
    raw = load_yaml_file(target)
    raw_hosts = raw.get("hosts")
    if not isinstance(raw_hosts, dict):
        return {}
    cleaned: dict[str, dict[str, Any]] = {}
    for host, meta in raw_hosts.items():
        norm_host = str(host or "").strip().lower()
        if norm_host.startswith("www."):
            norm_host = norm_host[4:]
        if norm_host and isinstance(meta, dict) and meta.get("site") and meta.get("mock_path"):
            cleaned[norm_host] = dict(meta)
    return cleaned


def load_demo_domain_intel_config(demo_intel_path: Path | str | None = None) -> dict[str, dict[str, Any]]:
    """Load demo_domain_intel.yaml mapping fictional .example domains to simulated domain intel."""
    target = (
        resolve_project_path(demo_intel_path)
        if demo_intel_path is not None
        else settings.resolved_demo_domain_intel_path
    )
    raw = load_yaml_file(target)
    raw_domains = raw.get("domains")
    if not isinstance(raw_domains, dict):
        return {}
    cleaned: dict[str, dict[str, Any]] = {}
    for dom, meta in raw_domains.items():
        norm_dom = str(dom or "").strip().lower()
        if norm_dom.startswith("www."):
            norm_dom = norm_dom[4:]
        if norm_dom and isinstance(meta, dict):
            cleaned[norm_dom] = dict(meta)
    return cleaned


def is_config_loaded(config_dir: Path | str | None = None) -> bool:
    """Return True when all core YAML configuration files exist and contain data."""
    configs = load_all_configs(config_dir)
    return all(bool(configs.get(key)) for key in CONFIG_FILES)


def get_extraction_config(config_dir: Path | str | None = None) -> dict[str, Any]:
    """Read extraction settings from rules.yaml with safe defaults and optional env overrides."""
    config: dict[str, Any] = {
        "use_llm": "auto",
        "llm_confidence_threshold": 0.85,
        "llm_long_text_chars": 300,
    }
    target_dir = Path(config_dir) if config_dir is not None else settings.resolved_config_dir
    rules = load_yaml_file(target_dir / CONFIG_FILES["rules"])
    raw_extraction = rules.get("extraction")
    if isinstance(raw_extraction, dict):
        raw_mode = raw_extraction.get("use_llm")
        if isinstance(raw_mode, str) and raw_mode.strip().lower() in {"auto", "never", "always"}:
            config["use_llm"] = raw_mode.strip().lower()

        raw_threshold = raw_extraction.get("llm_confidence_threshold")
        if raw_threshold is not None:
            try:
                config["llm_confidence_threshold"] = float(raw_threshold)
            except (TypeError, ValueError):
                pass

        raw_long_chars = raw_extraction.get("llm_long_text_chars")
        if raw_long_chars is not None:
            try:
                config["llm_long_text_chars"] = int(raw_long_chars)
            except (TypeError, ValueError):
                pass

    if config_dir is None:
        if settings.USE_LLM is not None:
            mode = settings.USE_LLM.strip().lower()
            if mode in {"auto", "never", "always"}:
                config["use_llm"] = mode
        if settings.LLM_CONFIDENCE_THRESHOLD is not None:
            config["llm_confidence_threshold"] = float(settings.LLM_CONFIDENCE_THRESHOLD)
        if settings.LLM_LONG_TEXT_CHARS is not None:
            config["llm_long_text_chars"] = int(settings.LLM_LONG_TEXT_CHARS)

    return config


def lookup_asn(ip_address: str, db_path: Path | str | None = None) -> str:
    """Look up ASN information for an IP using GeoLite2, falling back gracefully when missing."""
    candidate = resolve_project_path(db_path) if db_path is not None else settings.resolved_geolite2_path
    if not candidate.is_file():
        return "ASN unavailable"

    try:
        import geoip2.database  # type: ignore[import-not-found]
    except ImportError:
        return "ASN unavailable"

    try:
        with geoip2.database.Reader(str(candidate)) as reader:
            response = reader.asn(ip_address)
            org = response.autonomous_system_organization or "Unknown"
            return f"AS{response.autonomous_system_number} {org}".strip()
    except Exception:
        return "ASN unavailable"
