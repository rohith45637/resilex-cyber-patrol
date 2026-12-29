"""Pydantic schemas for Phase 6 Payment Risk table and Weighted Risk Scoring."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class ScoreRequest(BaseModel):
    """Optional request body for POST /api/scans/{scan_id}/score."""

    use_llm: str = "auto"


class RedFlagItemResponse(BaseModel):
    """Individual triggered or not-applicable red flag with weight and reason."""

    rule_id: str
    category: str
    weight: float
    status: str
    reason: str


class PaymentTableResponse(BaseModel):
    """Appendix B Payment Risk table plus extracted identifiers and QR/OCR metadata."""

    payment_mode: str
    detected_modes: list[str] = Field(default_factory=list)
    payment_gateway: str
    gateway_name: str | None = None
    gateway_domain: str | None = None
    beneficiary_visible: bool
    beneficiaries: list[str] = Field(default_factory=list)
    anonymous_payment: bool
    suspicious_payment: bool
    illegal_gateway: str
    international: bool = False
    image_only: bool = False
    payment_red_flags_count: int
    payment_applicable_count: int = 0
    payment_risk_percent: float
    ai_explanations: list[str] = Field(default_factory=list)
    human_verification: str = "Pending"
    extracted_identifiers: dict[str, Any] = Field(default_factory=dict)
    ocr_status: str = "OCR unavailable"
    ocr_text: str = ""
    qr_payloads: list[dict[str, Any]] = Field(default_factory=list)


class RiskAssessmentResponse(BaseModel):
    """Full weighted risk score, Why this score? breakdown, and Appendix B payment card."""

    assessment_id: int | None = None
    scan_id: int | None = None
    domain: str
    risk_percent: float
    payment_risk_percent: float
    level: str
    action_recommended: str
    confidence: str
    website_type: str | None = None
    fraud_type: str | None = None
    human_verification: str = "Pending"
    rules_version: str
    triggered_count: int
    applicable_count: int
    weighted_score: float
    applicable_weight_sum: float
    data_completeness_note: str
    recommendation_notice: str
    evaluated_at: datetime
    triggered_flags: list[RedFlagItemResponse] = Field(default_factory=list)
    not_applicable_flags: list[RedFlagItemResponse] = Field(default_factory=list)
    payment_table: PaymentTableResponse
