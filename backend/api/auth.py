"""Phase 1 authentication, dashboard summary, officer action, and admin settings endpoints."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Body, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import CONFIG_FILES, is_config_loaded, settings
from auth.dependencies import get_current_user, require_roles
from auth.security import create_session_token, verify_password
from db.session import get_db
from models.assessment import Assessment, ClassificationCorrection, Review
from models.auth import User
from models.inspection import Scan
from models.intake import Complaint, Domain
from models.monitoring import AuditLog
from schemas.auth import (
    ActionAuditResponse,
    DashboardSummaryResponse,
    DemoDecisionRequest,
    DemoExportRequest,
    LoginRequest,
    LoginResponse,
    OfficerCapabilitiesResponse,
    SettingsAuditTestRequest,
    SettingsSummaryResponse,
    StatusMessageResponse,
    UserMeResponse,
    UserPermissions,
    UserPublic,
)
from services.audit import (
    ACTION_DECISION,
    ACTION_EXPORT,
    ACTION_LOGIN_FAILED,
    ACTION_LOGIN_LOCKOUT,
    ACTION_LOGIN_SUCCESS,
    ACTION_LOGOUT,
    ACTION_SETTING_CHANGE,
    ACTION_VIEW,
    record_audit,
)

router = APIRouter(prefix="/api", tags=["auth", "rbac"])


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _permissions_for_role(role: str) -> UserPermissions:
    is_admin = role == "admin"
    is_officer_or_admin = role in ("admin", "officer")
    return UserPermissions(
        can_view_dashboard=True,
        can_review=is_officer_or_admin,
        can_export=is_officer_or_admin,
        can_verify_audit=is_officer_or_admin,
        can_manage_settings=is_admin,
    )


def _to_user_public(user: User) -> UserPublic:
    return UserPublic(
        id=user.id,
        username=user.username,
        role=user.role,
        is_active=user.is_active,
        last_login=_as_utc(user.last_login) if user.last_login else None,
    )


@router.post("/auth/login", response_model=LoginResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> LoginResponse:
    """Authenticate a user with Argon2, enforce account lockout, and issue a signed session token."""
    username = payload.username.strip()
    user = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
    now = datetime.now(timezone.utc)

    if user is not None and user.locked_until is not None:
        locked_until_utc = _as_utc(user.locked_until)
        if locked_until_utc > now:
            record_audit(
                db,
                user=user.username,
                action=ACTION_LOGIN_LOCKOUT,
                obj="auth:login",
                details={
                    "reason": "account_locked",
                    "locked_until": locked_until_utc.isoformat(),
                },
            )
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail=(
                    f"Account is locked until {locked_until_utc.isoformat()} "
                    "due to repeated failed login attempts."
                ),
            )
        user.locked_until = None
        user.failed_attempts = 0

    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        if user is not None:
            user.failed_attempts += 1
            if user.failed_attempts >= settings.MAX_FAILED_LOGINS:
                user.locked_until = now + timedelta(minutes=settings.LOCKOUT_MINUTES)
                db.commit()
                record_audit(
                    db,
                    user=user.username,
                    action=ACTION_LOGIN_LOCKOUT,
                    obj="auth:login",
                    details={
                        "failed_attempts": user.failed_attempts,
                        "lockout_minutes": settings.LOCKOUT_MINUTES,
                    },
                )
                raise HTTPException(
                    status_code=status.HTTP_423_LOCKED,
                    detail=(
                        f"Account locked after {user.failed_attempts} failed login attempts. "
                        f"Try again in {settings.LOCKOUT_MINUTES} minutes."
                    ),
                )
            db.commit()
            record_audit(
                db,
                user=user.username,
                action=ACTION_LOGIN_FAILED,
                obj="auth:login",
                details={"failed_attempts": user.failed_attempts},
            )
        else:
            record_audit(
                db,
                user=username or "unknown",
                action=ACTION_LOGIN_FAILED,
                obj="auth:login",
                details={"reason": "invalid_credentials"},
            )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user.failed_attempts = 0
    user.locked_until = None
    user.last_login = now
    db.commit()
    db.refresh(user)

    record_audit(
        db,
        user=user.username,
        action=ACTION_LOGIN_SUCCESS,
        obj="auth:session",
        details={"role": user.role},
    )

    token = create_session_token(user_id=user.id, username=user.username, role=user.role)
    return LoginResponse(
        access_token=token,
        token_type="bearer",
        expires_in_minutes=settings.SESSION_TIMEOUT_MINUTES,
        user=_to_user_public(user),
    )


@router.post("/auth/logout", response_model=StatusMessageResponse)
def logout(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> StatusMessageResponse:
    """Record user sign-out in the tamper-evident audit log."""
    record_audit(
        db,
        user=current_user.username,
        action=ACTION_LOGOUT,
        obj="auth:session",
        details={"role": current_user.role},
    )
    return StatusMessageResponse(status="ok", message="Signed out successfully.")


@router.get("/auth/me", response_model=UserMeResponse)
def read_me(current_user: User = Depends(get_current_user)) -> UserMeResponse:
    """Return the authenticated user's profile and derived role permissions."""
    return UserMeResponse(
        id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        is_active=current_user.is_active,
        last_login=_as_utc(current_user.last_login) if current_user.last_login else None,
        permissions=_permissions_for_role(current_user.role),
    )


@router.get("/dashboard/summary", response_model=DashboardSummaryResponse)
def dashboard_summary(
    current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> DashboardSummaryResponse:
    """Return Phase 1 summary metrics and record a VIEW audit entry."""
    complaints_count = db.execute(select(func.count(Complaint.id))).scalar_one()
    domains_count = db.execute(select(func.count(Domain.id))).scalar_one()
    scans_count = db.execute(select(func.count(Scan.id))).scalar_one()
    assessments_count = db.execute(select(func.count(Assessment.id))).scalar_one()
    pending_reviews_count = db.execute(
        select(func.count(Assessment.id)).where(
            Assessment.review_status.in_(["Pending", "Needs further examination"])
        )
    ).scalar_one()
    ai_agreement_total = db.execute(
        select(func.count(ClassificationCorrection.id)).where(
            ClassificationCorrection.counts_for_agreement.is_(True)
        )
    ).scalar_one()
    ai_agreement_agreed = db.execute(
        select(func.count(ClassificationCorrection.id)).where(
            ClassificationCorrection.counts_for_agreement.is_(True),
            ClassificationCorrection.agreed_with_ai.is_(True),
        )
    ).scalar_one()

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_VIEW,
        obj="dashboard:summary",
        details={"role": current_user.role},
    )
    audit_entries_count = db.execute(select(func.count(AuditLog.id))).scalar_one()

    return DashboardSummaryResponse(
        complaints_count=complaints_count,
        domains_count=domains_count,
        scans_count=scans_count,
        assessments_count=assessments_count,
        pending_reviews_count=pending_reviews_count,
        audit_entries_count=audit_entries_count,
        ai_agreement_agreed=ai_agreement_agreed,
        ai_agreement_total=ai_agreement_total,
        user_role=current_user.role,
    )


@router.get("/officer/capabilities", response_model=OfficerCapabilitiesResponse)
def officer_capabilities(
    current_user: User = Depends(require_roles("admin", "officer")),
) -> OfficerCapabilitiesResponse:
    """Return officer/admin action capabilities."""
    return OfficerCapabilitiesResponse(
        role=current_user.role,
        can_decide=True,
        can_export=True,
        can_verify_audit=True,
    )


@router.post("/officer/demo-decision", response_model=ActionAuditResponse)
def officer_demo_decision(
    payload: DemoDecisionRequest = Body(default_factory=DemoDecisionRequest),
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> ActionAuditResponse:
    """Record a Phase 1 officer decision event in the hash-chained audit log."""
    record_audit(
        db,
        user=current_user.username,
        action=ACTION_DECISION,
        obj=payload.case_id,
        details={"decision": payload.decision, "remarks": payload.remarks},
    )
    return ActionAuditResponse(
        action=ACTION_DECISION,
        recorded_by=current_user.username,
        object=payload.case_id,
    )


@router.post("/officer/demo-export", response_model=ActionAuditResponse)
def officer_demo_export(
    payload: DemoExportRequest = Body(default_factory=DemoExportRequest),
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> ActionAuditResponse:
    """Record a Phase 1 officer export event in the hash-chained audit log."""
    target = f"export:{payload.scope}"
    record_audit(
        db,
        user=current_user.username,
        action=ACTION_EXPORT,
        obj=target,
        details={"format": payload.format, "scope": payload.scope},
    )
    return ActionAuditResponse(
        action=ACTION_EXPORT,
        recorded_by=current_user.username,
        object=target,
    )


@router.get("/admin/settings-summary", response_model=SettingsSummaryResponse)
def admin_settings_summary(
    _current_user: User = Depends(require_roles("admin")),
) -> SettingsSummaryResponse:
    """Return non-secret security and configuration summary for admins only."""
    return SettingsSummaryResponse(
        session_timeout_minutes=settings.SESSION_TIMEOUT_MINUTES,
        max_failed_logins=settings.MAX_FAILED_LOGINS,
        lockout_minutes=settings.LOCKOUT_MINUTES,
        demo_mode=settings.DEMO_MODE,
        config_loaded=is_config_loaded(),
        config_files=list(CONFIG_FILES.values()),
    )


@router.post("/admin/settings-audit-test", response_model=ActionAuditResponse)
def admin_settings_audit_test(
    payload: SettingsAuditTestRequest = Body(default_factory=SettingsAuditTestRequest),
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> ActionAuditResponse:
    """Record an admin setting-change event in the hash-chained audit log."""
    record_audit(
        db,
        user=current_user.username,
        action=ACTION_SETTING_CHANGE,
        obj=payload.setting_key,
        details={"summary": payload.summary},
    )
    return ActionAuditResponse(
        action=ACTION_SETTING_CHANGE,
        recorded_by=current_user.username,
        object=payload.setting_key,
    )
