"""RESILEX FastAPI application entry point."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.audit import router as audit_router
from api.auth import router as auth_router
from api.correlation import router as correlation_router
from api.health import router as health_router
from api.ingestion import router as ingestion_router
from api.intel import router as intel_router
from db.session import init_db


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize database schema on application startup."""
    init_db()
    yield


def create_app() -> FastAPI:
    """Build and configure the FastAPI application instance."""
    application = FastAPI(
        title="RESILEX Cyber Patrolling API",
        version="0.1.0",
        description="Local-first cyber patrolling and digital intelligence backend.",
        lifespan=lifespan,
    )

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
    return application


app = create_app()
