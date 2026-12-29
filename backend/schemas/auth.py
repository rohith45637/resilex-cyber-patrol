"""Pydantic request and response schemas for Phase 1 authentication and role endpoints."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field, Field


class LoginRequest(BaseModel):
    """Credentials payload for POST /api/auth/login."""

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class UserPermissions(BaseModel):
    """UI-friendly permission flags derived from the user's role."""

    can_view_dashboard: bool
    can_review: bool
    can_export: bool
    can_verify_audit: bool
    can_manage_settings: bool


class UserPublic(BaseModel):
    """Public representation of an authenticated user (never includes password hash)."""

    id: int
    username: str
    role: str
    is_active: bool
    last_login: datetime | None = None


class UserMeResponse(UserPublic):
    """Extended user profile returned by GET /api/auth/me."""

    permissions: UserPermissions


class LoginResponse(BaseModel):
    """Token and user payload returned after successful login."""

    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserPublic


class StatusMessageResponse(BaseModel):
    """Simple confirmation payload for logout and action audit endpoints."""

    status: str = "ok"
    message: str


class DashboardSummaryResponse(BaseModel):
    """Dashboard summary counts computed exclusively from stored database records."""

    complaints_count: int
    domains_count: int
    websites_scanned_count: int = 0
    scans_count: int
    assessments_count: int
    pending_reviews_count: int
    audit_entries_count: int
    critical_high_count: int = 0
    risk_level_counts: dict[str, int] = Field(
        default_factory=lambda: {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    )
    website_type_counts: dict[str, int] = Field(default_factory=dict)
    review_status_counts: dict[str, int] = Field(
        default_factory=lambda: {
            "Pending": 0,
            "Confirmed": 0,
            "Rejected": 0,
            "Needs further examination": 0,
            "Benign": 0,
        }
    )
    ai_agreement_agreed: int = 0
    ai_agreement_total: int = 0
    user_role: str


class OfficerCapabilitiesResponse(BaseModel):
    """Capabilities summary for officer/admin users."""

    role: str
    can_decide: bool
    can_export: bool
    can_verify_audit: bool


class DemoDecisionRequest(BaseModel):
    """Optional payload for Phase 1 demo decision audit recording."""

    case_id: str = Field(default="DEMO-CASE-001", max_length=64)
    decision: str = Field(default="accept", max_length=64)
    remarks: str | None = Field(default=None, max_length=500)


class DemoExportRequest(BaseModel):
    """Optional payload for Phase 1 demo export audit recording."""

    format: str = Field(default="csv", max_length=32)
    scope: str = Field(default="summary", max_length=64)


class ActionAuditResponse(BaseModel):
    """Response confirming an audited action."""

    status: str = "ok"
    action: str
    recorded_by: str
    object: str


class SettingsSummaryResponse(BaseModel):
    """Non-secret runtime settings summary for administrators."""

    session_timeout_minutes: int
    max_failed_logins: int
    lockout_minutes: int
    demo_mode: bool
    config_loaded: bool
    config_files: list[str]


class SettingsAuditTestRequest(BaseModel):
    """Optional payload for Phase 1 admin setting-change audit test."""

    setting_key: str = Field(default="risk_threshold", max_length=64)
    summary: str = Field(default="Verified admin setting-change audit trail", max_length=255)
