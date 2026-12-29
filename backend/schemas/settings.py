"""Pydantic schemas for Admin Settings (YAML rules/categories/sources, Users, and Sample Data)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class RulesLevelsPayload(BaseModel):
    low: float = Field(ge=0, le=100)
    medium: float = Field(ge=0, le=100)
    high: float = Field(ge=0, le=100)
    critical: float = Field(ge=0, le=100)


class RulesActionsPayload(BaseModel):
    low: str = Field(min_length=1, max_length=64)
    medium: str = Field(min_length=1, max_length=64)
    high: str = Field(min_length=1, max_length=64)
    critical: str = Field(min_length=1, max_length=64)


class RuleFlagItemPayload(BaseModel):
    id: str = Field(min_length=2, max_length=64)
    category: Literal["domain", "content", "payment", "intel"]
    weight: float = Field(ge=0, le=100)
    weak_weight: float | None = Field(default=None, ge=0, le=100)
    text: str = Field(min_length=3, max_length=300)


class RulesConfigUpdateRequest(BaseModel):
    version: str = Field(default="1.0", max_length=32)
    levels: RulesLevelsPayload
    actions: RulesActionsPayload
    flags: list[RuleFlagItemPayload] = Field(min_length=1)


class CategoryConfigItem(BaseModel):
    id: str = Field(min_length=2, max_length=80)
    name: str = Field(min_length=2, max_length=120)
    is_benign: bool = False
    description: str = Field(default="", max_length=400)


class CategoriesConfigUpdateRequest(BaseModel):
    version: str = Field(default="1.0", max_length=32)
    categories: list[CategoryConfigItem] = Field(min_length=1)


class SourceConfigItem(BaseModel):
    id: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=2, max_length=120)
    type: Literal["local_csv", "external_feed", "external_api"]
    enabled: bool = False
    reliability: str | None = Field(default=None, max_length=40)
    path: str | None = Field(default=None, max_length=255)
    url: str | None = Field(default=None, max_length=300)
    auth_env: str | None = Field(default=None, max_length=80)
    notes: str | None = Field(default=None, max_length=300)


class SourcesConfigUpdateRequest(BaseModel):
    version: str = Field(default="1.0", max_length=32)
    sources: list[SourceConfigItem] = Field(min_length=1)


class SettingsMetaInfo(BaseModel):
    config_dir: str
    demo_mode: bool
    config_files: list[str]
    backups_count: int


class AdminSettingsResponse(BaseModel):
    rules: dict[str, Any]
    categories: dict[str, Any]
    sources: dict[str, Any]
    meta: SettingsMetaInfo


class ConfigSaveResponse(BaseModel):
    status: str = "ok"
    file: str
    backup_file: str | None = None
    message: str


class SettingsUserItem(BaseModel):
    id: int
    username: str
    role: Literal["admin", "officer", "viewer"]
    is_active: bool
    failed_attempts: int = 0
    locked_until: datetime | None = None
    last_login: datetime | None = None
    created_at: datetime | None = None


class SettingsUserListResponse(BaseModel):
    total: int
    items: list[SettingsUserItem]


class SettingsUserCreateRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)
    role: Literal["admin", "officer", "viewer"] = "viewer"
    is_active: bool = True


class SettingsUserUpdateRequest(BaseModel):
    role: Literal["admin", "officer", "viewer"] | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=8, max_length=128)
    unlock: bool = False


class SampleLoadResponse(BaseModel):
    status: str = "ok"
    complaints_added: int
    complaints_skipped: int
    intel_added: int
    intel_skipped: int
    indicators_extracted: int
    correlated_domains: int
    message: str
