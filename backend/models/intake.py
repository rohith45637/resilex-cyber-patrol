"""Complaint ingestion, indicator extraction, and local intelligence ORM models."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from db.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Complaint(Base):
    """Ingested NCRP-style cybercrime complaint record."""

    __tablename__ = "complaints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    complaint_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    raw_text: Mapped[str] = mapped_column(Text, nullable=False)
    suspect_fields: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    amount: Mapped[float | None] = mapped_column(Float, nullable=True)
    upload_batch: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)

    indicators: Mapped[list["Indicator"]] = relationship(
        back_populates="complaint", cascade="all, delete-orphan"
    )


class Indicator(Base):
    """Digital indicator (URL, domain, UPI ID, phone, handle, etc.) extracted from a complaint."""

    __tablename__ = "indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    complaint_id: Mapped[int] = mapped_column(ForeignKey("complaints.id"), nullable=False, index=True)
    extraction_method: Mapped[str] = mapped_column(String(32), nullable=False, default="regex")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    needs_review: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    review_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)

    complaint: Mapped[Complaint] = relationship(back_populates="indicators")


class Domain(Base):
    """Tracked domain record with correlation status label."""

    __tablename__ = "domains"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    status_label: Mapped[str] = mapped_column(String(64), nullable=False, default="New")
    rule_fired: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    similar_domains: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    tld: Mapped[str | None] = mapped_column(String(32), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)


class IntelEntry(Base):
    """Local or authorised threat-intelligence entry (reported, blacklisted, whitelisted, monitored, actioned)."""

    __tablename__ = "intel_entries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    indicator_type: Mapped[str] = mapped_column(String(64), nullable=False, default="domain")
    list_type: Mapped[str] = mapped_column("list", String(32), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    reliability: Mapped[str | None] = mapped_column(String(32), nullable=True)
    previous_action: Mapped[str | None] = mapped_column(String(255), nullable=True)
    related_domains: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
