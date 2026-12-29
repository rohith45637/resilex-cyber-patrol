"""Phase 9 Infrastructure Graph API endpoint (read-only over stored DB data; no polling audit spam)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from auth.dependencies import require_roles
from db.session import get_db
from models.auth import User
from schemas.graph import InfrastructureGraphResponse
from services.graph import build_infrastructure_graph

router = APIRouter(prefix="/api/graph", tags=["phase9-graph"])


@router.get("", response_model=InfrastructureGraphResponse)
def get_infrastructure_graph(
    domain: str | None = Query(default=None),
    node_type: str | None = Query(default=None),
    search: str | None = Query(default=None),
    cluster_only: bool = Query(default=False),
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> InfrastructureGraphResponse:
    """Return NetworkX infrastructure graph linking complaints, domains, IPs, UPI IDs, phones, and handles."""
    data = build_infrastructure_graph(
        db,
        domain_filter=domain,
        node_type_filter=node_type,
        search=search,
        cluster_only=cluster_only,
    )
    return InfrastructureGraphResponse(**data)
