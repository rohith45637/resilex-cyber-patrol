"""Health-check endpoints verifying API, database, YAML config, Ollama, Docker, OCR, and GeoLite2."""

from __future__ import annotations

from datetime import datetime, timezone
import shutil
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from agents.web_inspect import check_docker_status
from app.config import is_config_loaded, settings
from auth.dependencies import require_roles
from db.session import get_db
from models.auth import User
from schemas.health import DetailedHealthResponse, HealthCheckItem, HealthResponse

router = APIRouter(tags=["health"])

_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def check_ollama_status(timeout_sec: float = 2.0) -> HealthCheckItem:
    """Verify local Ollama connectivity and configured model availability."""
    raw_url = (settings.OLLAMA_BASE_URL or "http://127.0.0.1:11434").strip().rstrip("/")
    parsed = urlparse(raw_url)
    host = (parsed.hostname or "").lower()
    if host not in _LOCAL_HOSTS:
        return HealthCheckItem(
            id="ollama",
            name="Ollama (Local LLM)",
            status="warning",
            message=f"Ollama URL must stay on localhost (got '{host or 'unknown'}').",
            detail=f"Configured model: {settings.OLLAMA_MODEL}",
        )

    try:
        resp = httpx.get(f"{raw_url}/api/tags", timeout=timeout_sec)
        if resp.status_code != 200:
            return HealthCheckItem(
                id="ollama",
                name="Ollama (Local LLM)",
                status="unavailable",
                message=f"Ollama returned HTTP {resp.status_code}. Check that the local Ollama service is healthy.",
                detail=f"Endpoint: {raw_url}",
            )
        payload = resp.json() if resp.content else {}
        models = payload.get("models") if isinstance(payload, dict) else []
        names = [
            str(m.get("name") or "")
            for m in (models or [])
            if isinstance(m, dict) and m.get("name")
        ]
        target_model = settings.OLLAMA_MODEL
        has_model = any(
            n == target_model or n.startswith(f"{target_model}:") or target_model.split(":")[0] == n.split(":")[0]
            for n in names
        )
        if has_model:
            return HealthCheckItem(
                id="ollama",
                name="Ollama (Local LLM)",
                status="ok",
                message=f"Ollama is running locally and model '{target_model}' is available.",
                detail=f"{len(names)} local model(s) ready",
            )
        return HealthCheckItem(
            id="ollama",
            name="Ollama (Local LLM)",
            status="warning",
            message=f"Ollama is running, but configured model '{target_model}' was not found. Pull it with: ollama pull {target_model}",
            detail=f"Found models: {', '.join(names[:5]) or 'none'}",
        )
    except Exception:
        return HealthCheckItem(
            id="ollama",
            name="Ollama (Local LLM)",
            status="unavailable",
            message=f"Ollama is not reachable on {raw_url}. Start Ollama for local LLM extraction and classification fallbacks; regex and rules continue to work.",
            detail=f"Configured model: {settings.OLLAMA_MODEL}",
        )


def check_ocr_status() -> HealthCheckItem:
    """Verify optional local Tesseract OCR binary and OpenCV QR decoder readiness."""
    cv2_ok = False
    try:
        import cv2  # noqa: F401

        cv2_ok = True
    except Exception:
        cv2_ok = False

    tesseract_cmd = shutil.which("tesseract")
    if tesseract_cmd and cv2_ok:
        return HealthCheckItem(
            id="ocr",
            name="OCR & QR Decoder",
            status="ok",
            message="Tesseract OCR and OpenCV QR decoder are both available.",
            detail=tesseract_cmd,
        )
    if cv2_ok and not tesseract_cmd:
        return HealthCheckItem(
            id="ocr",
            name="OCR & QR Decoder",
            status="warning",
            message="OCR unavailable (Tesseract binary not installed on PATH). OpenCV QR decoding remains active and scans continue safely.",
            detail="Optional: install Tesseract OCR if image text extraction is needed",
        )
    return HealthCheckItem(
        id="ocr",
        name="OCR & QR Decoder",
        status="unavailable",
        message="OCR unavailable and OpenCV QR decoder could not be loaded.",
        detail=None,
    )


def check_geolite2_status() -> HealthCheckItem:
    """Check whether the optional offline GeoLite2 ASN database is present."""
    geo_path = settings.resolved_geolite2_path
    if geo_path.is_file():
        return HealthCheckItem(
            id="geolite2",
            name="GeoLite2 ASN Database",
            status="ok",
            message="Offline GeoLite2 ASN database is loaded.",
            detail=str(settings.GEOLITE2_ASN_PATH),
        )
    return HealthCheckItem(
        id="geolite2",
        name="GeoLite2 ASN Database",
        status="warning",
        message="ASN unavailable: GeoLite2-ASN.mmdb file is missing. Domain intelligence falls back safely without ASN lookup.",
        detail=f"Expected path: {settings.GEOLITE2_ASN_PATH}",
    )


@router.get("/health", response_model=HealthResponse)
def health_check(db: Session = Depends(get_db)) -> HealthResponse:
    """Return service liveness, database connectivity, config status, and demo mode flag."""
    db_status = "ok"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_status = "error"

    config_loaded = is_config_loaded()
    overall_status = "ok" if db_status == "ok" else "degraded"

    return HealthResponse(
        status=overall_status,
        service="resilex-api",
        database=db_status,
        config_loaded=config_loaded,
        demo_mode=settings.DEMO_MODE,
    )


@router.get("/api/health/details", response_model=DetailedHealthResponse)
def detailed_health_check(
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> DetailedHealthResponse:
    """Return Phase 10 subsystem checks for Backend, Database, Ollama, Docker, OCR, and GeoLite2."""
    checks: list[HealthCheckItem] = []

    config_loaded = is_config_loaded()
    checks.append(
        HealthCheckItem(
            id="backend",
            name="Backend API & Config",
            status="ok" if config_loaded else "warning",
            message=(
                "RESILEX FastAPI backend is running and all YAML configs are loaded."
                if config_loaded
                else "RESILEX backend is running, but one or more YAML config files could not be loaded."
            ),
            detail=f"DEMO_MODE={'true' if settings.DEMO_MODE else 'false'}",
        )
    )

    try:
        db.execute(text("SELECT 1"))
        db_item = HealthCheckItem(
            id="database",
            name="SQLite Database",
            status="ok",
            message="Local database connection is healthy.",
            detail="SQLite WAL local store",
        )
    except Exception as exc:
        db_item = HealthCheckItem(
            id="database",
            name="SQLite Database",
            status="error",
            message="Database connection failed.",
            detail=str(exc)[:160],
        )
    checks.append(db_item)

    checks.append(check_ollama_status())

    docker_res = check_docker_status(timeout_sec=3)
    docker_ready = bool(docker_res.get("ready"))
    checks.append(
        HealthCheckItem(
            id="docker",
            name="Docker Sandbox",
            status="ok" if docker_ready else "unavailable",
            message=str(docker_res.get("message") or "Docker status unknown."),
            detail=(
                f"Engine {docker_res.get('server_version')}"
                if docker_res.get("server_version")
                else "Required for live sandboxed website scans"
            ),
        )
    )

    checks.append(check_ocr_status())
    checks.append(check_geolite2_status())

    statuses = {c.status for c in checks}
    if "error" in statuses or checks[1].status != "ok":
        overall = "error"
    elif "warning" in statuses or "unavailable" in statuses:
        overall = "degraded"
    else:
        overall = "ok"

    return DetailedHealthResponse(
        overall_status=overall,
        checked_at=datetime.now(timezone.utc),
        demo_mode=settings.DEMO_MODE,
        checks=checks,
    )
