"""Phase 7 Classification categories, Websites list, and Officer Human Review endpoints."""

from __future__ import annotations

from datetime import timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from agents.classification import load_categories
from agents.correlation import normalize_domain
from agents.risk import score_scan_risk
from agents.web_inspect import SCANNER_ERROR_STATUS
from api.risk import _serialize_stored_assessment
from auth.dependencies import require_roles
from db.session import get_db
from models.assessment import Assessment, ClassificationCorrection, RedFlag, Review
from models.auth import User
from models.inspection import DomainInfo, Evidence, PaymentFinding, Scan
from models.intake import Complaint, Domain, Indicator
from schemas.risk import (
    CategoryItemResponse,
    CategoryListResponse,
    ReviewCreateRequest,
    RiskAssessmentResponse,
    WebsiteListResponse,
    WebsiteRowResponse,
)
from services.audit import ACTION_DECISION, record_audit

router = APIRouter(tags=["phase7-review"])

_VALID_ACTIONS = {
    "accept",
    "reject",
    "modify",
    "select_category",
    "needs_examination",
    "benign",
}

_PENDING_REVIEW_STATES = {"Pending", "Needs further examination"}


def _as_utc(dt):
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


@router.get("/api/categories", response_model=CategoryListResponse)
def list_categories(
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
) -> CategoryListResponse:
    """Return all website/fraud categories configured in config/categories.yaml."""
    cats = [CategoryItemResponse(**c) for c in load_categories()]
    return CategoryListResponse(total=len(cats), items=cats)


@router.get("/api/websites", response_model=WebsiteListResponse)
def list_websites(
    search: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    website_type: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    review_status: str | None = Query(default=None),
    language: str | None = Query(default=None),
    sort: str = Query(default="review_first"),
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> WebsiteListResponse:
    """List scanned websites with risk badge, type, correlation status, domain age, payment mode, and review status."""
    scans = (
        db.execute(
            select(Scan)
            .where(or_(Scan.failure_reason.is_(None), Scan.failure_reason != SCANNER_ERROR_STATUS))
            .order_by(Scan.id.desc())
        )
        .scalars()
        .all()
    )

    if not scans:
        return WebsiteListResponse(total=0, items=[])

    # Preload related records cleanly in batches to avoid N+1 overhead
    scan_ids = [s.id for s in scans]
    complaint_pks = {s.complaint_id for s in scans if s.complaint_id is not None}

    complaints_by_pk: dict[int, Complaint] = {}
    if complaint_pks:
        for comp in db.execute(select(Complaint).where(Complaint.id.in_(complaint_pks))).scalars().all():
            complaints_by_pk[comp.id] = comp

    assessments_by_scan: dict[int, Assessment] = {}
    for assess in (
        db.execute(select(Assessment).where(Assessment.scan_id.in_(scan_ids)).order_by(Assessment.id.desc()))
        .scalars()
        .all()
    ):
        assessments_by_scan.setdefault(assess.scan_id, assess)

    payments_by_scan: dict[int, PaymentFinding] = {}
    for pf in (
        db.execute(select(PaymentFinding).where(PaymentFinding.scan_id.in_(scan_ids)).order_by(PaymentFinding.id.desc()))
        .scalars()
        .all()
    ):
        payments_by_scan.setdefault(pf.scan_id, pf)

    domain_rows = {d.domain: d for d in db.execute(select(Domain)).scalars().all()}

    dom_info_by_domain: dict[str, DomainInfo] = {}
    for di in db.execute(select(DomainInfo).order_by(DomainInfo.checked_at.desc(), DomainInfo.id.desc())).scalars().all():
        if di.domain_name and di.domain_name not in dom_info_by_domain:
            dom_info_by_domain[di.domain_name] = di

    # Repeat complaint count per domain/url value from indicators
    domain_complaint_counts: dict[str, set[int]] = {}
    for ind_type, ind_val, comp_fk in db.execute(
        select(Indicator.type, Indicator.value, Indicator.complaint_id).where(Indicator.type.in_(["domain", "url"]))
    ).all():
        dom_key = normalize_domain(ind_val)
        if dom_key:
            domain_complaint_counts.setdefault(dom_key, set()).add(int(comp_fk))

    # Group non-Scanner-error scans by (complaint_id, normalized url) keeping the latest scan per group
    # while inspecting older scans in the group so any prior officer review is never lost silently.
    grouped_scans: dict[tuple[int | None, str], list[Scan]] = {}
    for scan in scans:
        url_key = (scan.url or "").strip().lower()
        group_key = (scan.complaint_id, url_key)
        grouped_scans.setdefault(group_key, []).append(scan)

    # Preload reviews for all assessments to detect reviewed older scans accurately
    reviews_by_assess: dict[int, list[Review]] = {}
    if assessments_by_scan:
        assess_ids = [a.id for a in assessments_by_scan.values()]
        for rv in (
            db.execute(
                select(Review)
                .where(Review.assessment_id.in_(assess_ids))
                .order_by(Review.reviewed_at.desc(), Review.id.desc())
            )
            .scalars()
            .all()
        ):
            reviews_by_assess.setdefault(rv.assessment_id, []).append(rv)

    search_q = (search or "").strip().lower()
    risk_q = (risk_level or "").strip().lower()
    type_q = (website_type or "").strip().lower()
    corr_q = (status_filter or "").strip().lower()
    rev_q = (review_status or "").strip().lower()
    lang_q = (language or "").strip().lower()

    rows_out: list[WebsiteRowResponse] = []
    for _group_key, group_scans in grouped_scans.items():
        scan = group_scans[0]  # latest non-Scanner-error scan (scans are ordered id.desc())
        older_scans = group_scans[1:]

        effective_dom = normalize_domain(scan.url if scan.is_demo_mock else (scan.final_url or scan.url))
        comp = complaints_by_pk.get(scan.complaint_id) if scan.complaint_id else None
        assess = assessments_by_scan.get(scan.id)
        pf = payments_by_scan.get(scan.id)
        dom_row = db.get(Domain, scan.domain_id) if scan.domain_id else domain_rows.get(effective_dom)
        dom_info = dom_info_by_domain.get(effective_dom)

        # Check if an earlier scan for this complaint + URL already has an officer review
        prior_review_scan_id: int | None = None
        prior_review_status: str | None = None
        prior_review_category: str | None = None
        prior_review_note: str | None = None
        for older in older_scans:
            old_assess = assessments_by_scan.get(older.id)
            if old_assess is None:
                continue
            old_reviews = reviews_by_assess.get(old_assess.id, [])
            old_rev_status = (old_assess.review_status or "Pending").strip()
            if old_reviews or old_rev_status != "Pending":
                latest_old_rv = old_reviews[0] if old_reviews else None
                prior_review_scan_id = older.id
                prior_review_status = (latest_old_rv.decision if latest_old_rv else old_rev_status)
                prior_review_category = (
                    (latest_old_rv.final_category if latest_old_rv else None)
                    or old_assess.final_category
                    or old_assess.website_type
                )
                cat_part = f" ({prior_review_category})" if prior_review_category else ""
                prior_review_note = f"Reviewed on older Scan #{older.id}: {prior_review_status}{cat_part}"
                break

        lang_val = None
        if comp and isinstance(comp.suspect_fields, dict):
            raw_lang = comp.suspect_fields.get("language")
            if raw_lang:
                lang_val = str(raw_lang).strip()

        age_days = dom_info.domain_age_days if dom_info else None
        age_label = f"{age_days} d" if age_days is not None else "Unavailable"

        pay_mode = pf.mode if pf else "Not Checked"
        corr_status = dom_row.status_label if dom_row else "New"
        r_level = assess.level if assess else "Low"
        r_pct = float(assess.risk_percent) if assess else 0.0
        p_pct = float(assess.payment_risk_percent) if assess else 0.0
        w_type = assess.website_type if assess else None
        final_cat = assess.final_category if assess else None
        f_type = assess.fraud_type if assess else None
        conf = assess.confidence if (assess and assess.confidence) else "Medium"
        rev_status = (assess.review_status if assess else None) or "Pending"
        hum_ver = (assess.human_verification if assess else None) or "Pending"
        notice_ok = rev_status == "Confirmed" and hum_ver == "Confirmed"

        repeat_cnt = len(domain_complaint_counts.get(effective_dom, set())) or (1 if comp else 0)
        amt_lost = float(comp.amount) if (comp and comp.amount is not None) else 0.0

        # Apply UI filters
        if search_q:
            hay = " ".join(
                str(x or "")
                for x in (
                    effective_dom,
                    scan.url,
                    comp.complaint_id if comp else "",
                    w_type,
                    final_cat,
                    f_type,
                )
            ).lower()
            if search_q not in hay:
                continue
        if risk_q and r_level.lower() != risk_q:
            continue
        if type_q and (final_cat or w_type or "").lower() != type_q:
            continue
        if corr_q and corr_status.lower() != corr_q:
            continue
        if rev_q and rev_status.lower() != rev_q:
            continue
        if lang_q and (lang_val or "").lower() != lang_q:
            continue

        rows_out.append(
            WebsiteRowResponse(
                scan_id=scan.id,
                assessment_id=assess.id if assess else None,
                complaint_pk=comp.id if comp else None,
                complaint_id=comp.complaint_id if comp else None,
                url=scan.url,
                final_url=scan.final_url,
                domain=effective_dom,
                risk_percent=r_pct,
                risk_level=r_level,
                payment_risk_percent=p_pct,
                website_type=w_type,
                final_category=final_cat,
                fraud_type=f_type,
                confidence=conf,
                correlation_status=corr_status,
                domain_age_days=age_days,
                domain_age_label=age_label,
                payment_mode=pay_mode,
                review_status=rev_status,
                human_verification=hum_ver,
                notice_enabled=notice_ok,
                language=lang_val,
                repeat_count=repeat_cnt,
                amount_lost=amt_lost,
                scan_count=len(group_scans),
                prior_review_scan_id=prior_review_scan_id,
                prior_review_status=prior_review_status,
                prior_review_category=prior_review_category,
                prior_review_note=prior_review_note,
                accessed_at=_as_utc(scan.accessed_at),
            )
        )

    sort_key = (sort or "review_first").strip().lower()
    if sort_key == "newest":
        rows_out.sort(key=lambda r: r.scan_id, reverse=True)
    elif sort_key == "risk_desc":
        rows_out.sort(key=lambda r: (r.risk_percent, r.repeat_count, r.amount_lost, r.scan_id), reverse=True)
    else:
        # "Review first": unreviewed cases first, ordered by risk_percent, repeat_count, amount_lost
        rows_out.sort(
            key=lambda r: (
                1 if r.review_status in _PENDING_REVIEW_STATES else 0,
                r.risk_percent,
                r.repeat_count,
                r.amount_lost,
                r.scan_id,
            ),
            reverse=True,
        )

    return WebsiteListResponse(total=len(rows_out), items=rows_out)


@router.get("/api/scans/{scan_id}/reviews", response_model=RiskAssessmentResponse)
def get_scan_reviews(
    scan_id: int,
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> RiskAssessmentResponse:
    """Return full assessment, review history, and red-flag confirmation statuses for a scan."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan '{scan_id}' not found.")
    if scan.failure_reason == SCANNER_ERROR_STATUS:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Scanner error scans do not support review.",
        )

    assess = db.execute(
        select(Assessment).where(Assessment.scan_id == scan.id).order_by(Assessment.id.desc())
    ).scalars().first()
    if assess is None:
        score_scan_risk(db, scan=scan, use_llm="never", persist=True)
        assess = db.execute(
            select(Assessment).where(Assessment.scan_id == scan.id).order_by(Assessment.id.desc())
        ).scalars().first()
    return _serialize_stored_assessment(db, scan, assess)


@router.post("/api/scans/{scan_id}/review", response_model=RiskAssessmentResponse)
def submit_officer_review(
    scan_id: int,
    payload: ReviewCreateRequest,
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> RiskAssessmentResponse:
    """Save an officer verification decision, update red-flag confirmations, log correction & audit entry."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan '{scan_id}' not found.")
    if scan.failure_reason == SCANNER_ERROR_STATUS:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Scanner error scans cannot be reviewed. Start Docker Desktop and click Re-scan.",
        )

    action = payload.action.strip().lower()
    if action not in _VALID_ACTIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported review action '{payload.action}'. Allowed: {sorted(_VALID_ACTIONS)}.",
        )

    assess = db.execute(
        select(Assessment).where(Assessment.scan_id == scan.id).order_by(Assessment.id.desc())
    ).scalars().first()
    if assess is None:
        score_scan_risk(db, scan=scan, use_llm="never", persist=True)
        assess = db.execute(
            select(Assessment).where(Assessment.scan_id == scan.id).order_by(Assessment.id.desc())
        ).scalars().first()

    categories = load_categories()
    cat_by_lookup: dict[str, dict[str, Any]] = {}
    for cat in categories:
        cat_by_lookup[cat["id"].lower()] = cat
        cat_by_lookup[cat["name"].lower()] = cat

    cls_inputs = dict(assess.classification_inputs or {})
    original_ai_type = str(cls_inputs.get("original_ai_type") or assess.website_type or "Suspicious website - category undetermined")

    benign_cat = next((c for c in categories if c.get("is_benign")), None)
    benign_name = benign_cat["name"] if benign_cat else "Benign/legitimate website"

    agreed_with_ai = True
    counts_for_agreement = True

    if action == "accept":
        final_cat_name = original_ai_type
        review_status = "Confirmed"
        human_verification = "Confirmed"
        agreed_with_ai = True
    elif action in {"modify", "select_category"}:
        req_cat = (payload.final_category or "").strip()
        if not req_cat:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Please select a category from config/categories.yaml when modifying classification.",
            )
        matched_cat = cat_by_lookup.get(req_cat.lower())
        if matched_cat is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown category '{req_cat}'. Must match config/categories.yaml.",
            )
        final_cat_name = matched_cat["name"]
        if matched_cat.get("is_benign"):
            review_status = "Benign"
            human_verification = "Rejected"
        else:
            review_status = "Confirmed"
            human_verification = "Confirmed"
        agreed_with_ai = final_cat_name.lower() == original_ai_type.lower()
    elif action == "reject":
        final_cat_name = (payload.final_category or "").strip() or "Rejected"
        review_status = "Rejected"
        human_verification = "Rejected"
        agreed_with_ai = False
    elif action == "needs_examination":
        final_cat_name = (payload.final_category or "").strip() or original_ai_type
        review_status = "Needs further examination"
        human_verification = "Pending"
        agreed_with_ai = False
        counts_for_agreement = False
    else:  # benign / false positive
        final_cat_name = benign_name
        review_status = "Benign"
        human_verification = "Rejected"
        agreed_with_ai = original_ai_type.lower() == benign_name.lower()

    # Validate supporting evidence artifacts belonging to this scan
    ev_rows = db.execute(select(Evidence).where(Evidence.scan_id == scan.id)).scalars().all()
    ev_by_id = {ev.id: ev for ev in ev_rows}
    selected_ev_ids: list[int] = []
    evidence_summaries: list[str] = []
    for raw_id in payload.supporting_evidence_ids:
        ev = ev_by_id.get(int(raw_id))
        if ev is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Evidence #{raw_id} does not belong to Scan #{scan.id}.",
            )
        if ev.id not in selected_ev_ids:
            selected_ev_ids.append(ev.id)
            evidence_summaries.append(f"{Path(ev.file_path).name} (sha256:{ev.sha256[:12]})")

    # Apply per-red-flag Confirm / Reject decisions
    clean_flag_decisions: dict[str, str] = {}
    for rule_id, st in (payload.flag_decisions or {}).items():
        norm_st = str(st or "").strip().title()
        if norm_st not in {"Confirmed", "Rejected", "Pending"}:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid flag status '{st}' for {rule_id}; expected Confirmed, Rejected, or Pending.",
            )
        clean_flag_decisions[str(rule_id)] = norm_st

    flag_rows = db.execute(select(RedFlag).where(RedFlag.scan_id == scan.id)).scalars().all()
    for rf in flag_rows:
        if rf.rule_id in clean_flag_decisions:
            st_val = clean_flag_decisions[rf.rule_id]
            rf.officer_status = st_val
            rf.confirmed_by_officer = st_val == "Confirmed"

    assess.review_status = review_status
    assess.human_verification = human_verification
    assess.final_category = final_cat_name

    # Keep stored PaymentFinding details human_verification aligned too
    pf = db.execute(
        select(PaymentFinding).where(PaymentFinding.scan_id == scan.id).order_by(PaymentFinding.id.desc())
    ).scalars().first()
    if pf is not None and isinstance(pf.details, dict):
        updated_details = dict(pf.details)
        updated_details["human_verification"] = human_verification
        pf.details = updated_details

    review_row = Review(
        assessment_id=assess.id,
        officer=current_user.username,
        decision=review_status,
        final_category=final_cat_name,
        remarks=(payload.remarks or "").strip() or None,
        supporting_evidence="; ".join(evidence_summaries) if evidence_summaries else None,
        supporting_evidence_ids=selected_ev_ids,
        red_flag_decisions=clean_flag_decisions,
    )
    db.add(review_row)
    db.flush()

    site_domain = normalize_domain(scan.url if scan.is_demo_mock else (scan.final_url or scan.url))
    correction = ClassificationCorrection(
        assessment_id=assess.id,
        scan_id=scan.id,
        review_id=review_row.id,
        domain=site_domain,
        original_ai_type=original_ai_type,
        final_type=final_cat_name,
        decision=action,
        agreed_with_ai=agreed_with_ai,
        counts_for_agreement=counts_for_agreement,
        reason=(payload.remarks or "").strip() or f"Officer selected {action}",
        officer=current_user.username,
    )
    db.add(correction)
    db.commit()

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_DECISION,
        obj=f"scan:{scan.id}",
        details={
            "assessment_id": assess.id,
            "review_id": review_row.id,
            "action": action,
            "review_status": review_status,
            "human_verification": human_verification,
            "original_ai_type": original_ai_type,
            "final_category": final_cat_name,
            "agreed_with_ai": agreed_with_ai,
            "evidence_count": len(selected_ev_ids),
            "flag_decisions_count": len(clean_flag_decisions),
        },
    )

    db.refresh(assess)
    return _serialize_stored_assessment(db, scan, assess)
