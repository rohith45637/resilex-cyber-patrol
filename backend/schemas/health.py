"""Schema for the backend health-check endpoint."""

from pydantic import BaseModel


class HealthResponse(BaseModel):
    """Health status payload returned by GET /health."""

    status: str
    service: str
    database: str
    config_loaded: bool
    demo_mode: bool
