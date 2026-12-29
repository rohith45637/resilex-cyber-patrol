"""Phase 6 Payment Risk table and Weighted Risk Scoring API endpoints."""

from __future__ import annotations

from datetime import timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from agents.correlation import normalize_domain
from agents.risk import RECOMMENDATION_NOTICE, load_scoring_rules, score_scan_risk
from agents.web_inspect import SCANNER_ERROR_STATUS
from auth.dependencies import require_roles
from db.session import get_db
from models.assessment import Assessment, RedFlag
from models.auth import User
from models.inspection import PaymentFinding, Scan
from schemas.risk import PaymentTableResponse, RedFlagItemResponse, RiskAssessmentResponse, ScoreRequest
from services.audit import ACTION_RISK_SCORE, record_audit

router = APIRouter(tags=["risk-scoring"])


def _as_utc(dt):
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _serialize_stored_assessment(
    db: Session,
    scan: Scan,
    assessment: Assessment,
) -> RiskAssessmentResponse:
    flags = (
        db.execute(select(RedFlag).where(RedFlag.scan_id == scan.id).order_by(RedFlag.id.asc()))
        .scalars()
        .all()
    )
    payment_row = db.execute(
        select(PaymentFinding).where(PaymentFinding.scan_id == scan.id).order_by(PaymentFinding.id.desc())
    ).scalars().first()

    triggered_items = [
        RedFlagItemResponse(
            rule_id=f.rule_id,
            category=f.category,
            weight=f.weight,
            status="triggered",
            reason=f.reason,
        )
        for f in flags
    ]
    na_items = [
        RedFlagItemResponse(
            rule_id=str(item.get("rule_id") or ""),
            category=str(item.get("category") or "other"),
            weight=float(item.get("weight") or 0),
            status="not_applicable",
            reason=str(item.get("reason") or ""),
        )
        for item in (assessment.not_applicable_flags or [])
        if isinstance(item, dict)
    ]

    if payment_row and isinstance(payment_row.details, dict) and payment_row.details:
        payment_payload = dict(payment_row.details)
    else:
        payment_payload = {
            "payment_mode": payment_row.mode if payment_row else "Not Checked",
            "detected_modes": [],
            "payment_gateway": payment_row.gateway if payment_row and payment_row.gateway else "Not Identified",
            "gateway_name": None,
            "gateway_domain": payment_row.gateway_domain if payment_row else None,
            "beneficiary_visible": bool(payment_row.beneficiary_visible) if payment_row else False,
            "beneficiaries": [],
            "anonymous_payment": bool(payment_row.anonymous) if payment_row else False,
            "suspicious_payment": any(f.category == "payment" for f in flags),
            "illegal_gateway": payment_row.illegal_gateway if payment_row else "No",
            "international": bool(payment_row.international) if payment_row else False,
            "image_only": bool(payment_row.image_only) if payment_row else False,
            "payment_red_flags_count": sum(1 for f in flags if f.category == "payment"),
            "payment_applicable_count": 0,
            "payment_risk_percent": assessment.payment_risk_percent,
            "ai_explanations": [f"{f.rule_id}: {f.reason}" for f in flags if f.category == "payment"],
            "human_verification": assessment.human_verification or "Pending",
            "extracted_identifiers": {},
            "ocr_status": "OCR unavailable",
            "ocr_text": "",
            "qr_payloads": [],
        }

    rules_cfg = load_scoring_rules()
    return RiskAssessmentResponse(
        assessment_id=assessment.id,
        scan_id=scan.id,
        domain=normalize_domain(scan.url if scan.is_demo_mock else (scan.final_url or scan.url)),
        risk_percent=assessment.risk_percent,
        payment_risk_percent=assessment.payment_risk_percent,
        level=assessment.level,
        action_recommended=assessment.action_recommended or "Monitor",
        confidence=assessment.confidence or "Medium",
        website_type=assessment.website_type,
        fraud_type=assessment.fraud_type,
        human_verification=assessment.human_verification or "Pending",
        rules_version=assessment.rules_version or rules_cfg["version"],
        triggered_count=assessment.triggered_count,
        applicable_count=assessment.applicable_count,
        weighted_score=assessment.weighted_score,
        applicable_weight_sum=assessment.applicable_weight_sum,
        data_completeness_note=assessment.data_completeness_note or "",
        recommendation_notice=assessment.recommendation_notice or RECOMMENDATION_NOTICE,
        evaluated_at=_as_utc(assessment.evaluated_at),
        triggered_flags=triggered_items,
        not_applicable_flags=na_items,
        payment_table=PaymentTableResponse(**payment_payload),
    )


def _to_assessment_response(result: dict[str, Any]) -> RiskAssessmentResponse:
    return RiskAssessmentResponse(
        assessment_id=result["assessment_id"],
        scan_id=result["scan_id"],
        domain=result["domain"],
        risk_percent=result["risk_percent"],
        payment_risk_percent=result["payment_risk_percent"],
        level=result["level"],
        action_recommended=result["action_recommended"],
        confidence=result["confidence"],
        website_type=result["website_type"],
        fraud_type=result["fraud_type"],
        human_verification=result["human_verification"],
        rules_version=result["rules_version"],
        triggered_count=result["triggered_count"],
        applicable_count=result["applicable_count"],
        weighted_score=result["weighted_score"],
        applicable_weight_sum=result["applicable_weight_sum"],
        data_completeness_note=result["data_completeness_note"],
        recommendation_notice=result["recommendation_notice"],
        evaluated_at=_as_utc(result["evaluated_at"]),
        triggered_flags=[RedFlagItemResponse(**f) for f in result["triggered_flags"]],
        not_applicable_flags=[RedFlagItemResponse(**f) for f in result["not_applicable_flags"]],
        payment_table=PaymentTableResponse(**result["payment_table"]),
    )


@router.post("/api/scans/{scan_id}/score", response_model=RiskAssessmentResponse)
def score_or_rescore_scan(
    scan_id: int,
    payload: ScoreRequest | None = None,
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> RiskAssessmentResponse:
    """Evaluate or re-score a scan using current config/rules.yaml weights (admin & officer only)."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan '{scan_id}' not found.")
    if scan.failure_reason == SCANNER_ERROR_STATUS:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Scanner error scans are excluded from risk scoring. Start Docker Desktop and click Re-scan.",
        )

    use_llm = (payload.use_llm if payload else "auto").strip().lower()
    if use_llm not in {"auto", "always", "never"}:
        use_llm = "auto"

    result = score_scan_risk(db, scan=scan, use_llm=use_llm, persist=True)

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_RISK_SCORE,
        obj=f"scan:{scan.id}",
        details={
            "risk_percent": result["risk_percent"],
            "level": result["level"],
            "payment_risk_percent": result["payment_risk_percent"],
            "triggered_count": result["triggered_count"],
            "rules_version": result["rules_version"],
        },
    )
    return _to_assessment_response(result)


@router.get("/api/scans/{scan_id}/assessment", response_model=RiskAssessmentResponse)
def get_scan_assessment(
    scan_id: int,
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> RiskAssessmentResponse:
    """Return the latest persisted assessment (or compute cleanly if scan has not been scored yet)."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan '{scan_id}' not found.")
    if scan.failure_reason == SCANNER_ERROR_STATUS:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Scanner error scans are excluded from risk scoring. Start Docker Desktop and click Re-scan.",
        )

    existing = db.execute(
        select(Assessment).where(Assessment.scan_id == scan.id).order_by(Assessment.id.desc())
    ).scalars().first()
    if existing is not None:
        return _serialize_stored_assessment(db, scan, existing)

    result = score_scan_risk(db, scan=scan, use_llm="never", persist=True)
    return _to_assessment_response(result)


@router.get("/api/complaints/{complaint_pk}/risk")
def get_latest_complaint_risk(
    complaint_pk: int,
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return the latest scan assessment for a complaint, or {assessment: null} if unscanned."""
    latest_scan = db.execute(
        select(Scan)
        .where(
            Scan.complaint_id == complaint_pk,
            or_(Scan.failure_reason.is_(None), Scan.failure_reason != SCANNER_ERROR_STATUS),
        )
        .order_by(Scan.id.desc())
    ).scalars().first()
    if latest_scan is None:
        return {"assessment": None}

    existing = db.execute(
        select(Assessment).where(Assessment.scan_id == latest_scan.id).order_by(Assessment.id.desc())
    ).scalars().first()
    if existing is not None:
        return {"assessment": _serialize_stored_assessment(db, latest_scan, existing).model_dump(mode="json")}

    result = score_scan_risk(db, scan=latest_scan, use_llm="never", persist=True)
    return {"assessment": _to_assessment_response(result).model_dump(mode="json")}
