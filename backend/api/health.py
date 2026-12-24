"""Health-check endpoint verifying API, database, and YAML config readiness."""

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import is_config_loaded, settings
from db.session import get_db
from schemas.health import HealthResponse

router = APIRouter(tags=["health"])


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
