"""Phase 9 Domain Monitoring & Alerts API endpoints (RBAC + audited writes/exports only)."""

from __future__ import annotations

from datetime import timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from agents.correlation import normalize_domain
from agents.monitoring import (
    export_monitoring_csv_bytes,
    export_monitoring_xlsx_bytes,
    run_monitor_check,
    scheduler_status,
)
from auth.dependencies import require_roles
from db.session import get_db
from models.auth import User
from models.monitoring import Alert, Monitor, MonitorSnapshot
from schemas.monitoring import (
    AlertItemResponse,
    AlertListResponse,
    MonitorCheckResponse,
    MonitorCreateRequest,
    MonitorItemResponse,
    MonitorListResponse,
    MonitorSnapshotResponse,
    MonitorUpdateRequest,
)
from services.audit import (
    ACTION_ALERT_ACK,
    ACTION_EXPORT,
    ACTION_MONITOR_ADD,
    ACTION_MONITOR_CHECK,
    ACTION_MONITOR_DELETE,
    ACTION_MONITOR_UPDATE,
    record_audit,
)
from services.rate_limit import rate_limit_heavy

router = APIRouter(prefix="/api/monitoring", tags=["phase9-monitoring"])


def _as_utc(dt):
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _serialize_monitor(db: Session, mon: Monitor) -> MonitorItemResponse:
    alerts = db.execute(select(Alert).where(Alert.monitor_id == mon.id)).scalars().all()
    latest_snap = (
        db.execute(
            select(MonitorSnapshot)
            .where(MonitorSnapshot.monitor_id == mon.id)
            .order_by(MonitorSnapshot.id.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )
    is_demo = bool(latest_snap.is_demo_data) if latest_snap else mon.domain.endswith((".example", ".test"))
    return MonitorItemResponse(
        id=mon.id,
        domain=mon.domain,
        schedule=mon.schedule,
        last_snapshot_hash=mon.last_snapshot_hash,
        last_checked_at=_as_utc(mon.last_checked_at),
        notes=mon.notes,
        is_active=bool(mon.is_active),
        is_demo_data=is_demo,
        alerts_count=len(alerts),
        unacknowledged_alerts_count=sum(1 for a in alerts if not a.acknowledged),
        created_at=_as_utc(mon.created_at),
    )


def _serialize_alert(al: Alert) -> AlertItemResponse:
    return AlertItemResponse(
        id=al.id,
        monitor_id=al.monitor_id,
        domain=al.domain,
        change_type=al.change_type,
        alert_time=_as_utc(al.alert_time),
        details=al.details,
        acknowledged=bool(al.acknowledged),
    )


def _serialize_snapshot(snap: MonitorSnapshot) -> MonitorSnapshotResponse:
    return MonitorSnapshotResponse(
        id=snap.id,
        monitor_id=snap.monitor_id,
        domain=snap.domain,
        snapshot_hash=snap.snapshot_hash,
        availability=snap.availability,
        is_demo_data=bool(snap.is_demo_data),
        snapshot=dict(snap.snapshot_json or {}),
        captured_at=_as_utc(snap.captured_at),
    )


@router.get("/monitors", response_model=MonitorListResponse)
def list_monitors(
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> MonitorListResponse:
    """List monitored domains and APScheduler status (no audit spam on refresh/polling)."""
    monitors = db.execute(select(Monitor).order_by(Monitor.id.desc())).scalars().all()
    sched = scheduler_status()
    return MonitorListResponse(
        total=len(monitors),
        scheduler_enabled=bool(sched["enabled"]),
        scheduler_running=bool(sched["running"]),
        items=[_serialize_monitor(db, m) for m in monitors],
    )


@router.post("/monitors", response_model=MonitorItemResponse, status_code=status.HTTP_201_CREATED)
def add_monitor(
    payload: MonitorCreateRequest,
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> MonitorItemResponse:
    """Add a domain to passive monitoring (Admin/Officer only; audited)."""
    norm_dom = normalize_domain(payload.domain)
    if not norm_dom or "." not in norm_dom:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please provide a valid domain name (for example fastprofit-india.example).",
        )

    existing = db.execute(select(Monitor).where(Monitor.domain == norm_dom)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Domain '{norm_dom}' is already monitored.",
        )

    mon = Monitor(
        domain=norm_dom,
        schedule=payload.schedule,
        notes=payload.notes.strip() if payload.notes else None,
        is_active=True,
    )
    db.add(mon)
    db.commit()
    db.refresh(mon)

    if payload.run_initial_check:
        run_monitor_check(db, mon)

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_MONITOR_ADD,
        obj=f"monitor:{mon.domain}",
        details={"schedule": mon.schedule, "initial_check": payload.run_initial_check},
    )
    return _serialize_monitor(db, mon)


@router.patch("/monitors/{monitor_id}", response_model=MonitorItemResponse)
def update_monitor(
    monitor_id: int,
    payload: MonitorUpdateRequest,
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> MonitorItemResponse:
    """Pause, resume, or update schedule for a monitored domain (Admin/Officer only; audited)."""
    mon = db.get(Monitor, monitor_id)
    if mon is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Monitor not found.")

    changes: dict[str, object] = {}
    if payload.is_active is not None and payload.is_active != mon.is_active:
        mon.is_active = bool(payload.is_active)
        changes["is_active"] = mon.is_active
    if payload.schedule is not None and payload.schedule != mon.schedule:
        mon.schedule = payload.schedule
        changes["schedule"] = mon.schedule
    if payload.notes is not None:
        mon.notes = payload.notes.strip() or None
        changes["notes_updated"] = True

    db.commit()
    db.refresh(mon)

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_MONITOR_UPDATE,
        obj=f"monitor:{mon.domain}",
        details=changes,
    )
    return _serialize_monitor(db, mon)


@router.delete("/monitors/{monitor_id}")
def delete_monitor(
    monitor_id: int,
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Remove a domain from passive monitoring (Admin/Officer only; audited)."""
    mon = db.get(Monitor, monitor_id)
    if mon is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Monitor not found.")
    dom_name = mon.domain
    db.delete(mon)
    db.commit()

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_MONITOR_DELETE,
        obj=f"monitor:{dom_name}",
        details={"monitor_id": monitor_id},
    )
    return {"status": "ok", "deleted_domain": dom_name}


@router.post("/monitors/{monitor_id}/check", response_model=MonitorCheckResponse)
def check_monitor_now(
    monitor_id: int,
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> MonitorCheckResponse:
    """Run an immediate passive snapshot check and raise alerts for any detected changes (Admin/Officer only; audited)."""
    mon = db.get(Monitor, monitor_id)
    if mon is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Monitor not found.")

    res = run_monitor_check(db, mon)
    alerts_list = [_serialize_alert(al) for al in res["alerts"]]

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_MONITOR_CHECK,
        obj=f"monitor:{mon.domain}",
        details={
            "snapshot_id": res["snapshot"].id,
            "changes_detected": res["changes_detected"],
            "change_types": [al.change_type for al in res["alerts"]],
        },
    )

    msg = (
        f"Snapshot captured for {mon.domain}; {res['changes_detected']} change alert(s) raised."
        if res["changes_detected"]
        else f"Snapshot captured for {mon.domain}; no infrastructure or content changes detected."
    )
    return MonitorCheckResponse(
        monitor=_serialize_monitor(db, res["monitor"]),
        snapshot=_serialize_snapshot(res["snapshot"]),
        alerts_raised=alerts_list,
        changes_detected=res["changes_detected"],
        message=msg,
    )


@router.get("/monitors/{monitor_id}/snapshots", response_model=list[MonitorSnapshotResponse])
def list_monitor_snapshots(
    monitor_id: int,
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> list[MonitorSnapshotResponse]:
    """Return passive snapshot history for a monitored domain (no audit entry on read)."""
    mon = db.get(Monitor, monitor_id)
    if mon is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Monitor not found.")
    snaps = (
        db.execute(
            select(MonitorSnapshot)
            .where(MonitorSnapshot.monitor_id == monitor_id)
            .order_by(MonitorSnapshot.id.desc())
        )
        .scalars()
        .all()
    )
    return [_serialize_snapshot(s) for s in snaps]


@router.get("/alerts", response_model=AlertListResponse)
def list_monitoring_alerts(
    domain: str | None = Query(default=None),
    acknowledged: bool | None = Query(default=None),
    _current_user: User = Depends(require_roles("admin", "officer", "viewer")),
    db: Session = Depends(get_db),
) -> AlertListResponse:
    """List change-detection alerts (no audit entry on read/polling)."""
    stmt = select(Alert).order_by(Alert.id.desc())
    if domain and domain.strip():
        stmt = stmt.where(Alert.domain == normalize_domain(domain))
    if acknowledged is not None:
        stmt = stmt.where(Alert.acknowledged.is_(acknowledged))
    alerts = db.execute(stmt).scalars().all()
    unack = sum(1 for a in alerts if not a.acknowledged)
    return AlertListResponse(
        total=len(alerts),
        unacknowledged_count=unack,
        items=[_serialize_alert(a) for a in alerts],
    )


@router.post("/alerts/{alert_id}/acknowledge", response_model=AlertItemResponse)
def acknowledge_alert(
    alert_id: int,
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> AlertItemResponse:
    """Mark a monitoring alert as acknowledged by an officer or admin (audited)."""
    al = db.get(Alert, alert_id)
    if al is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    al.acknowledged = True
    db.commit()
    db.refresh(al)

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_ALERT_ACK,
        obj=f"alert:{al.id}",
        details={"domain": al.domain, "change_type": al.change_type},
    )
    return _serialize_alert(al)


@router.get("/export", dependencies=[Depends(rate_limit_heavy)])
def export_monitoring_report(
    file_format: str = Query(default="csv", alias="format"),
    domain: str | None = Query(default=None),
    current_user: User = Depends(require_roles("admin", "officer")),
    db: Session = Depends(get_db),
) -> Response:
    """Export monitoring alerts and latest snapshot details as formula-safe CSV or XLSX (Admin/Officer only)."""
    fmt = (file_format or "csv").strip().lower()
    if fmt not in {"csv", "xlsx"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Format must be 'csv' or 'xlsx'.")

    if fmt == "csv":
        payload = export_monitoring_csv_bytes(db, domain=domain)
        media_type = "text/csv; charset=utf-8"
        filename = "resilex_monitoring_alerts.csv"
    else:
        payload = export_monitoring_xlsx_bytes(db, domain=domain)
        media_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        filename = "resilex_monitoring_alerts.xlsx"

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_EXPORT,
        obj=f"monitoring:{fmt}",
        details={"format": fmt, "domain_filter": domain},
    )
    return Response(
        content=payload,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
