"""Pydantic schemas for Phase 6 Payment Risk table and Weighted Risk Scoring."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class ScoreRequest(BaseModel):
    """Optional request body for POST /api/scans/{scan_id}/score."""

    use_llm: str = "auto"


class RedFlagItemResponse(BaseModel):
    """Individual triggered or not-applicable red flag with weight, reason, and officer confirmation status."""

    rule_id: str
    category: str
    weight: float
    status: str
    reason: str
    officer_status: str = "Pending"
    confirmed_by_officer: bool = False


class ReviewItemResponse(BaseModel):
    """Saved officer verification review decision."""

    id: int
    assessment_id: int
    officer: str
    decision: str
    final_category: str | None = None
    remarks: str | None = None
    supporting_evidence: str | None = None
    supporting_evidence_ids: list[int] = Field(default_factory=list)
    red_flag_decisions: dict[str, str] = Field(default_factory=dict)
    reviewed_at: datetime


class ReviewCreateRequest(BaseModel):
    """Request body for POST /api/scans/{scan_id}/review."""

    action: str = Field(..., min_length=2, max_length=32)
    final_category: str | None = Field(default=None, max_length=128)
    remarks: str | None = Field(default=None, max_length=2000)
    supporting_evidence_ids: list[int] = Field(default_factory=list)
    flag_decisions: dict[str, str] = Field(default_factory=dict)


class CategoryItemResponse(BaseModel):
    id: str
    name: str
    is_benign: bool = False
    description: str = ""


class CategoryListResponse(BaseModel):
    total: int
    items: list[CategoryItemResponse]


class WebsiteRowResponse(BaseModel):
    """Row rendered on the Phase 7 Websites list screen."""

    scan_id: int
    assessment_id: int | None = None
    complaint_pk: int | None = None
    complaint_id: str | None = None
    url: str
    final_url: str | None = None
    domain: str
    risk_percent: float = 0.0
    risk_level: str = "Low"
    payment_risk_percent: float = 0.0
    website_type: str | None = None
    final_category: str | None = None
    fraud_type: str | None = None
    confidence: str = "Medium"
    correlation_status: str = "New"
    domain_age_days: int | None = None
    domain_age_label: str = "Unavailable"
    payment_mode: str = "Not Checked"
    review_status: str = "Pending"
    human_verification: str = "Pending"
    notice_enabled: bool = False
    language: str | None = None
    repeat_count: int = 1
    amount_lost: float = 0.0
    scan_count: int = 1
    prior_review_scan_id: int | None = None
    prior_review_status: str | None = None
    prior_review_category: str | None = None
    prior_review_note: str | None = None
    accessed_at: datetime


class WebsiteListResponse(BaseModel):
    total: int
    items: list[WebsiteRowResponse]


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
    ai_website_type: str | None = None
    fraud_type: str | None = None
    human_verification: str = "Pending"
    review_status: str = "Pending"
    final_category: str | None = None
    notice_enabled: bool = False
    classification_reasons: list[str] = Field(default_factory=list)
    classification_inputs: dict[str, Any] = Field(default_factory=dict)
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
    reviews: list[ReviewItemResponse] = Field(default_factory=list)
    payment_table: PaymentTableResponse
