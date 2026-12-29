"""Pydantic schemas for the Phase 9 NetworkX Infrastructure Graph API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

GraphNodeType = Literal[
    "complaint",
    "domain",
    "ip",
    "nameserver",
    "ssl_cert",
    "registrar",
    "upi",
    "payment_gateway",
    "phone",
    "handle",
]


class GraphNodeItem(BaseModel):
    id: str
    type: GraphNodeType
    label: str
    cluster_id: str | None = None
    is_demo: bool = False
    degree: int = 0
    metadata: dict[str, Any] = Field(default_factory=dict)


class GraphEdgeItem(BaseModel):
    id: str
    source: str
    target: str
    relation: str
    label: str


class GraphClusterSummary(BaseModel):
    cluster_id: str
    node_count: int
    domain_count: int
    complaint_count: int
    shared_indicators: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    has_demo_data: bool = False


class GraphStats(BaseModel):
    total_nodes: int
    total_edges: int
    cluster_count: int
    linked_domains_count: int
    demo_nodes_count: int


class InfrastructureGraphResponse(BaseModel):
    nodes: list[GraphNodeItem] = Field(default_factory=list)
    edges: list[GraphEdgeItem] = Field(default_factory=list)
    clusters: list[GraphClusterSummary] = Field(default_factory=list)
    stats: GraphStats
