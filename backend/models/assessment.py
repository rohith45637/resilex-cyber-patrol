"""Risk scoring, AI classification, officer review, and legal notice ORM models."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from db.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class RedFlag(Base):
    """Triggered risk or payment red flag with human-readable explanation."""

    __tablename__ = "red_flags"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    weight: Mapped[float] = mapped_column(Float, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    confirmed_by_officer: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    officer_status: Mapped[str] = mapped_column(String(32), nullable=False, default="Pending")


class Assessment(Base):
    """AI risk score and classification recommendation pending officer verification."""

    __tablename__ = "assessments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    risk_percent: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    payment_risk_percent: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    level: Mapped[str] = mapped_column(String(32), nullable=False, default="Low")
    website_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    fraud_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    confidence: Mapped[str | None] = mapped_column(String(32), nullable=True)
    action_recommended: Mapped[str | None] = mapped_column(String(64), nullable=True)
    human_verification: Mapped[str] = mapped_column(String(32), nullable=False, default="Pending")
    review_status: Mapped[str] = mapped_column(String(64), nullable=False, default="Pending")
    final_category: Mapped[str | None] = mapped_column(String(128), nullable=True)
    classification_reasons: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    classification_inputs: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    rules_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    triggered_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    applicable_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    weighted_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    applicable_weight_sum: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    data_completeness_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    not_applicable_flags: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True)
    recommendation_notice: Mapped[str | None] = mapped_column(Text, nullable=True)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)

    reviews: Mapped[list["Review"]] = relationship(
        back_populates="assessment", cascade="all, delete-orphan"
    )


class Review(Base):
    """Authorised officer verification decision overriding or confirming AI output."""

    __tablename__ = "reviews"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"), nullable=False, index=True)
    officer: Mapped[str] = mapped_column(String(64), nullable=False)
    decision: Mapped[str] = mapped_column(String(64), nullable=False)
    final_category: Mapped[str | None] = mapped_column(String(128), nullable=True)
    remarks: Mapped[str | None] = mapped_column(Text, nullable=True)
    supporting_evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    supporting_evidence_ids: Mapped[list[int] | None] = mapped_column(JSON, nullable=True)
    red_flag_decisions: Mapped[dict[str, str] | None] = mapped_column(JSON, nullable=True)
    reviewed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)

    assessment: Mapped[Assessment] = relationship(back_populates="reviews")
    notices: Mapped[list["Notice"]] = relationship(
        back_populates="review", cascade="all, delete-orphan"
    )


class Notice(Base):
    """Draft Section 79(3)(b) notice generated after human officer verification."""

    __tablename__ = "notices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    review_id: Mapped[int] = mapped_column(ForeignKey("reviews.id"), nullable=False, index=True)
    template: Mapped[str] = mapped_column(String(255), nullable=False)
    docx_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    pdf_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)

    review: Mapped[Review] = relationship(back_populates="notices")


class ClassificationCorrection(Base):
    """Officer classification decisions/corrections stored for agreement metrics and future training examples."""

    __tablename__ = "classification_corrections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"), nullable=False, index=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    review_id: Mapped[int] = mapped_column(ForeignKey("reviews.id"), nullable=False, index=True)
    domain: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    original_ai_type: Mapped[str] = mapped_column(String(128), nullable=False)
    final_type: Mapped[str] = mapped_column(String(128), nullable=False)
    decision: Mapped[str] = mapped_column(String(64), nullable=False)
    agreed_with_ai: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    counts_for_agreement: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    officer: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
