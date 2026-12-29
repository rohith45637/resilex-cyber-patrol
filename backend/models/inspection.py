"""Website inspection, evidence preservation, domain intelligence, and payment ORM models."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from db.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Scan(Base):
    """Controlled passive web-inspection result for a URL."""

    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int | None] = mapped_column(ForeignKey("domains.id"), nullable=True, index=True)
    complaint_id: Mapped[int | None] = mapped_column(ForeignKey("complaints.id"), nullable=True, index=True)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    final_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    scheme: Mapped[str | None] = mapped_column(String(16), nullable=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    redirects: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    accessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    failure_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    page_title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    text_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    page_elements: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    is_demo_mock: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    evidence_items: Mapped[list["Evidence"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    payment_findings: Mapped[list["PaymentFinding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class Evidence(Base):
    """Preserved evidence artifact (screenshot, HTML, QR image) with SHA-256 integrity hash."""

    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    locked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    payment_method_shown: Mapped[str | None] = mapped_column(String(255), nullable=True)
    intel_source_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="evidence_items")


class DomainInfo(Base):
    """Domain WHOIS/RDAP, DNS, hosting, ASN, and SSL snapshot record."""

    __tablename__ = "domain_info"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int | None] = mapped_column(ForeignKey("domains.id"), nullable=True, index=True)
    domain_name: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    scan_id: Mapped[int | None] = mapped_column(ForeignKey("scans.id"), nullable=True, index=True)
    registrar: Mapped[str | None] = mapped_column(String(255), nullable=True)
    registration_details: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    domain_age_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    domain_status: Mapped[str | None] = mapped_column(String(255), nullable=True)
    abuse_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    legal_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    dns_records: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    nameservers: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    mx: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    asn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    hosting_org: Mapped[str | None] = mapped_column(String(255), nullable=True)
    cdn_proxy: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ssl_issuer: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ssl_valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ssl_valid_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ssl_valid_now: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    is_demo_data: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    lookup_status: Mapped[str] = mapped_column(String(64), nullable=False, default="ok")
    lookup_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)


class PaymentFinding(Base):
    """Passively detected payment mechanism and infrastructure indicator."""

    __tablename__ = "payment_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    mode: Mapped[str] = mapped_column(String(64), nullable=False)
    gateway: Mapped[str | None] = mapped_column(String(128), nullable=True)
    gateway_domain: Mapped[str | None] = mapped_column(String(255), nullable=True)
    identifier: Mapped[str | None] = mapped_column(String(255), nullable=True)
    beneficiary_visible: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    image_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    anonymous: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    illegal_gateway: Mapped[str] = mapped_column(String(32), nullable=False, default="no")
    international: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    details: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="payment_findings")
