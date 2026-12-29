"""RESILEX FastAPI application entry point."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import mimetypes

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response

from api.audit import router as audit_router
from api.auth import router as auth_router
from api.correlation import router as correlation_router
from api.domain_intel import router as domain_intel_router
from api.graph import router as graph_router
from api.health import router as health_router
from api.ingestion import router as ingestion_router
from api.intel import router as intel_router
from api.monitoring import router as monitoring_router
from api.notices import router as notices_router
from api.reviews import router as reviews_router
from api.risk import router as risk_router
from api.scans import router as scans_router
from api.settings import router as settings_router
from agents.monitoring import start_monitoring_scheduler, stop_monitoring_scheduler
from app.config import settings
from db.session import SessionLocal, init_db
from services.log_masking import install_log_masking


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize database schema on startup and start scheduler only if MONITORING_ENABLED=true."""
    init_db()
    start_monitoring_scheduler(SessionLocal)
    try:
        yield
    finally:
        stop_monitoring_scheduler()


def create_app() -> FastAPI:
    """Build and configure the FastAPI application instance."""
    install_log_masking()
    application = FastAPI(
        title="RESILEX Cyber Patrolling API",
        version="0.1.0",
        description="Local-first cyber patrolling and digital intelligence backend.",
        lifespan=lifespan,
    )

    @application.middleware("http")
    async def security_headers_middleware(request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    application.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    application.include_router(health_router)
    application.include_router(auth_router)
    application.include_router(audit_router)
    application.include_router(ingestion_router)
    application.include_router(intel_router)
    application.include_router(correlation_router)
    application.include_router(scans_router)
    application.include_router(domain_intel_router)
    application.include_router(risk_router)
    application.include_router(reviews_router)
    application.include_router(notices_router)
    application.include_router(settings_router)
    application.include_router(graph_router)
    application.include_router(monitoring_router)

    @application.get("/mock-sites/{site_slug}/{file_path:path}", include_in_schema=False)
    def serve_demo_mock_site(site_slug: str, file_path: str = "index.html") -> FileResponse:
        """Serve local static mock scam pages ONLY when DEMO_MODE=true."""
        if not settings.DEMO_MODE:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Demo mock sites are disabled.")
        mock_root = settings.resolved_mock_sites_dir.resolve()
        rel_file = (file_path or "index.html").strip("/") or "index.html"
        target = (mock_root / site_slug / rel_file).resolve()
        if not target.is_relative_to(mock_root) or not target.is_file():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Mock page not found.")
        guessed_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        media_type = "text/html; charset=utf-8" if guessed_type == "text/html" else guessed_type
        return FileResponse(path=str(target), media_type=media_type)

    return application


app = create_app()
