"""Phase 10 Admin Settings (YAML rules, categories, sources, users) & Sample Data endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import re
import shutil
import tempfile
from typing import Any
from urllib.parse import urlparse

import yaml
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import CONFIG_FILES, load_yaml_file, settings
from auth.dependencies import require_roles
from auth.security import hash_password
from db.session import get_db
from models.auth import User
from schemas.settings import (
    AdminSettingsResponse,
    CategoriesConfigUpdateRequest,
    ConfigSaveResponse,
    RulesConfigUpdateRequest,
    SampleLoadResponse,
    SettingsMetaInfo,
    SettingsUserCreateRequest,
    SettingsUserItem,
    SettingsUserListResponse,
    SettingsUserUpdateRequest,
    SourcesConfigUpdateRequest,
)
from services.audit import ACTION_SETTING_CHANGE, record_audit
from services.rate_limit import rate_limit_heavy
from services.sample_loader import load_sample_data

router = APIRouter(tags=["settings"])

_VALID_ID_RE = re.compile(r"^[a-z0-9_]+$")
_VALID_FLAG_ID_RE = re.compile(r"^[A-Z0-9_]+$")
_VALID_USER_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_VALID_ROLES = {"admin", "officer", "viewer"}


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _backup_yaml(target_path: Path, backups_dir: Path) -> str | None:
    """Copy the existing YAML file to `<config_dir>/.backups/<stem>.<ts>.yaml.bak`."""
    if not target_path.is_file():
        return None
    backups_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup_path = backups_dir / f"{target_path.stem}.{ts}.yaml.bak"
    shutil.copy2(target_path, backup_path)
    return str(backup_path)


def _atomic_write_yaml(target_path: Path, payload: dict[str, Any]) -> None:
    """Serialize payload cleanly to YAML and atomically replace target_path."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    dumped = yaml.safe_dump(
        payload,
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
    )
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target_path.stem}_", suffix=".yaml.tmp", dir=str(target_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(dumped)
        os.replace(tmp_name, target_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _sanitize_sources(raw_sources: dict[str, Any]) -> dict[str, Any]:
    """Return sources config ensuring no inline secret values are ever exposed."""
    items = raw_sources.get("sources") if isinstance(raw_sources.get("sources"), list) else []
    cleaned_items: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        cleaned = {
            k: v
            for k, v in item.items()
            if str(k).lower() not in {"api_key", "secret", "password", "token", "auth_key"}
        }
        cleaned_items.append(cleaned)
    return {
        "version": str(raw_sources.get("version") or "1.0"),
        "sources": cleaned_items,
    }


def _serialize_user(user: User) -> SettingsUserItem:
    return SettingsUserItem(
        id=user.id,
        username=user.username,
        role=user.role if user.role in _VALID_ROLES else "viewer",  # type: ignore[arg-type]
        is_active=bool(user.is_active),
        failed_attempts=int(user.failed_attempts or 0),
        locked_until=_as_utc(user.locked_until),
        last_login=_as_utc(user.last_login),
        created_at=_as_utc(user.created_at),
    )


@router.get("/api/settings", response_model=AdminSettingsResponse)
def get_admin_settings(
    _current_user: User = Depends(require_roles("admin")),
) -> AdminSettingsResponse:
    """Return editable non-secret YAML configurations (Admin only)."""
    cfg_dir = settings.resolved_config_dir
    rules_raw = load_yaml_file(cfg_dir / CONFIG_FILES["rules"])
    categories_raw = load_yaml_file(cfg_dir / CONFIG_FILES["categories"])
    sources_raw = load_yaml_file(cfg_dir / CONFIG_FILES["sources"])

    # Do NOT expose extraction settings as mutable; keep editable scoring rules focused
    rules_view = {
        "version": str(rules_raw.get("version") or "1.0"),
        "levels": rules_raw.get("levels") or {"low": 0, "medium": 25, "high": 50, "critical": 75},
        "actions": rules_raw.get("actions") or {"low": "Monitor", "medium": "Verify", "high": "Notice", "critical": "Block/Notice"},
        "flags": rules_raw.get("flags") or [],
    }
    categories_view = {
        "version": str(categories_raw.get("version") or "1.0"),
        "categories": categories_raw.get("categories") or [],
    }
    sources_view = _sanitize_sources(sources_raw)

    backups_dir = cfg_dir / ".backups"
    backups_count = len(list(backups_dir.glob("*.yaml.bak"))) if backups_dir.is_dir() else 0

    return AdminSettingsResponse(
        rules=rules_view,
        categories=categories_view,
        sources=sources_view,
        meta=SettingsMetaInfo(
            config_dir=str(cfg_dir),
            demo_mode=bool(settings.DEMO_MODE),
            config_files=list(CONFIG_FILES.values()),
            backups_count=backups_count,
        ),
    )


@router.put("/api/settings/rules", response_model=ConfigSaveResponse)
def update_rules_config(
    payload: RulesConfigUpdateRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> ConfigSaveResponse:
    """Validate and save risk levels, actions, and flag weights to config/rules.yaml (Admin only)."""
    lv = payload.levels
    if not (0 <= lv.low < lv.medium < lv.high < lv.critical <= 100):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Risk thresholds must strictly increase between 0 and 100 (low < medium < high < critical).",
        )

    seen_ids: set[str] = set()
    serialized_flags: list[dict[str, Any]] = []
    for item in payload.flags:
        fid = item.id.strip().upper()
        if not _VALID_FLAG_ID_RE.match(fid):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid rule flag ID '{item.id}'. Use uppercase letters, digits, and underscores only.",
            )
        if fid in seen_ids:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Duplicate flag ID '{fid}'.",
            )
        seen_ids.add(fid)
        entry: dict[str, Any] = {
            "id": fid,
            "category": item.category,
            "weight": int(item.weight) if float(item.weight).is_integer() else float(item.weight),
        }
        if item.weak_weight is not None:
            entry["weak_weight"] = (
                int(item.weak_weight) if float(item.weak_weight).is_integer() else float(item.weak_weight)
            )
        entry["text"] = item.text.strip()
        serialized_flags.append(entry)

    cfg_dir = settings.resolved_config_dir
    rules_path = cfg_dir / CONFIG_FILES["rules"]
    existing_raw = load_yaml_file(rules_path)
    backup_file = _backup_yaml(rules_path, cfg_dir / ".backups")

    new_doc: dict[str, Any] = {
        "version": payload.version.strip() or str(existing_raw.get("version") or "1.0"),
    }
    # Preserve Phase 2 FROZEN extraction section verbatim
    if "extraction" in existing_raw:
        new_doc["extraction"] = existing_raw["extraction"]

    new_doc["levels"] = {
        "low": int(lv.low) if float(lv.low).is_integer() else float(lv.low),
        "medium": int(lv.medium) if float(lv.medium).is_integer() else float(lv.medium),
        "high": int(lv.high) if float(lv.high).is_integer() else float(lv.high),
        "critical": int(lv.critical) if float(lv.critical).is_integer() else float(lv.critical),
    }
    new_doc["actions"] = {
        "low": payload.actions.low.strip(),
        "medium": payload.actions.medium.strip(),
        "high": payload.actions.high.strip(),
        "critical": payload.actions.critical.strip(),
    }
    new_doc["flags"] = serialized_flags

    _atomic_write_yaml(rules_path, new_doc)

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_SETTING_CHANGE,
        obj="config:rules.yaml",
        details={
            "flags_count": len(serialized_flags),
            "levels": new_doc["levels"],
            "backup_created": bool(backup_file),
        },
    )

    return ConfigSaveResponse(
        file="rules.yaml",
        backup_file=Path(backup_file).name if backup_file else None,
        message=f"Saved {len(serialized_flags)} flag weights and risk thresholds to rules.yaml.",
    )


@router.put("/api/settings/categories", response_model=ConfigSaveResponse)
def update_categories_config(
    payload: CategoriesConfigUpdateRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> ConfigSaveResponse:
    """Validate and save website/fraud classification categories to config/categories.yaml (Admin only)."""
    seen_ids: set[str] = set()
    seen_names: set[str] = set()
    serialized_cats: list[dict[str, Any]] = []

    for cat in payload.categories:
        cid = cat.id.strip().lower()
        cname = cat.name.strip()
        if not _VALID_ID_RE.match(cid):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid category ID '{cat.id}'. Use lowercase letters, digits, and underscores.",
            )
        if cid in seen_ids:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Duplicate category ID '{cid}'.")
        if cname.lower() in seen_names:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Duplicate category name '{cname}'.")
        seen_ids.add(cid)
        seen_names.add(cname.lower())
        serialized_cats.append(
            {
                "id": cid,
                "name": cname,
                "is_benign": bool(cat.is_benign),
                "description": cat.description.strip(),
            }
        )

    cfg_dir = settings.resolved_config_dir
    cat_path = cfg_dir / CONFIG_FILES["categories"]
    backup_file = _backup_yaml(cat_path, cfg_dir / ".backups")
    _atomic_write_yaml(
        cat_path,
        {
            "version": payload.version.strip() or "1.0",
            "categories": serialized_cats,
        },
    )

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_SETTING_CHANGE,
        obj="config:categories.yaml",
        details={
            "categories_count": len(serialized_cats),
            "backup_created": bool(backup_file),
        },
    )

    return ConfigSaveResponse(
        file="categories.yaml",
        backup_file=Path(backup_file).name if backup_file else None,
        message=f"Saved {len(serialized_cats)} classification categories to categories.yaml.",
    )


@router.put("/api/settings/sources", response_model=ConfigSaveResponse)
def update_sources_config(
    payload: SourcesConfigUpdateRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> ConfigSaveResponse:
    """Validate and save blacklist sources configuration to config/sources.yaml (Admin only)."""
    seen_ids: set[str] = set()
    serialized_sources: list[dict[str, Any]] = []

    for src in payload.sources:
        sid = src.id.strip().lower()
        if not _VALID_ID_RE.match(sid):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid source ID '{src.id}'. Use lowercase letters, digits, and underscores.",
            )
        if sid in seen_ids:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Duplicate source ID '{sid}'.")
        seen_ids.add(sid)

        entry: dict[str, Any] = {
            "id": sid,
            "name": src.name.strip(),
            "type": src.type,
            "enabled": bool(src.enabled),
        }
        if src.reliability:
            entry["reliability"] = src.reliability.strip()
        if src.path:
            cleaned_path = src.path.strip()
            if ".." in Path(cleaned_path).parts or Path(cleaned_path).is_absolute():
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Local source path '{cleaned_path}' must be a relative project path.",
                )
            entry["path"] = cleaned_path
        if src.url:
            cleaned_url = src.url.strip()
            parsed = urlparse(cleaned_url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Source URL '{cleaned_url}' must use http or https.",
                )
            entry["url"] = cleaned_url
        if src.auth_env:
            entry["auth_env"] = src.auth_env.strip()
        if src.notes:
            entry["notes"] = src.notes.strip()
        serialized_sources.append(entry)

    cfg_dir = settings.resolved_config_dir
    src_path = cfg_dir / CONFIG_FILES["sources"]
    backup_file = _backup_yaml(src_path, cfg_dir / ".backups")
    _atomic_write_yaml(
        src_path,
        {
            "version": payload.version.strip() or "1.0",
            "sources": serialized_sources,
        },
    )

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_SETTING_CHANGE,
        obj="config:sources.yaml",
        details={
            "sources_count": len(serialized_sources),
            "enabled_ids": [s["id"] for s in serialized_sources if s["enabled"]],
            "backup_created": bool(backup_file),
        },
    )

    return ConfigSaveResponse(
        file="sources.yaml",
        backup_file=Path(backup_file).name if backup_file else None,
        message=f"Saved {len(serialized_sources)} blacklist source settings to sources.yaml.",
    )


@router.get("/api/settings/users", response_model=SettingsUserListResponse)
def list_settings_users(
    _current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> SettingsUserListResponse:
    """List user accounts without exposing password hashes or secrets (Admin only)."""
    users = db.execute(select(User).order_by(User.id.asc())).scalars().all()
    return SettingsUserListResponse(
        total=len(users),
        items=[_serialize_user(u) for u in users],
    )


@router.post("/api/settings/users", response_model=SettingsUserItem, status_code=status.HTTP_201_CREATED)
def create_settings_user(
    payload: SettingsUserCreateRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> SettingsUserItem:
    """Create a new local user account with Argon2 password hash (Admin only)."""
    username = payload.username.strip()
    if not _VALID_USER_RE.match(username):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username may only contain letters, numbers, '.', '-', or '_'.",
        )
    existing = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username '{username}' already exists.",
        )

    user = User(
        username=username,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=bool(payload.is_active),
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_SETTING_CHANGE,
        obj=f"user:{user.username}",
        details={"operation": "create", "role": user.role, "is_active": user.is_active},
    )
    return _serialize_user(user)


@router.patch("/api/settings/users/{user_id}", response_model=SettingsUserItem)
def update_settings_user(
    user_id: int,
    payload: SettingsUserUpdateRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> SettingsUserItem:
    """Update a user's role, active state, lockout status, or password (Admin only)."""
    target = db.execute(select(User).where(User.id == user_id)).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    if target.id == current_user.id:
        if payload.is_active is False:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="You cannot deactivate your own currently signed-in admin account.",
            )
        if payload.role is not None and payload.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="You cannot change your own role away from admin.",
            )

    changed: dict[str, Any] = {"operation": "update"}
    if payload.role is not None and payload.role != target.role:
        changed["role_from"] = target.role
        changed["role_to"] = payload.role
        target.role = payload.role

    if payload.is_active is not None and payload.is_active != target.is_active:
        target.is_active = bool(payload.is_active)
        changed["is_active"] = target.is_active

    if payload.unlock:
        target.failed_attempts = 0
        target.locked_until = None
        changed["unlocked"] = True

    if payload.password is not None:
        target.password_hash = hash_password(payload.password)
        changed["password_reset"] = True

    db.commit()
    db.refresh(target)

    record_audit(
        db,
        user=current_user.username,
        action=ACTION_SETTING_CHANGE,
        obj=f"user:{target.username}",
        details=changed,
    )
    return _serialize_user(target)


@router.post("/api/demo/load-sample", response_model=SampleLoadResponse, dependencies=[Depends(rate_limit_heavy)])
def load_sample_demo_data(
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> SampleLoadResponse:
    """Load fictional sample complaints & intel idempotently without duplicating or deleting existing rows."""
    result = load_sample_data(db, actor=current_user.username)
    return SampleLoadResponse(**result)
