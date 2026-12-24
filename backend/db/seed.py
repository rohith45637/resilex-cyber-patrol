"""Database seeder for Phase 1 roles and demo user accounts.

Run from backend/: python -m db.seed
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from auth.security import hash_password
from db.session import SessionLocal, init_db
from models.auth import Role, User
from services.audit import ACTION_SEED, record_audit

ROLE_DEFINITIONS: tuple[tuple[str, str], ...] = (
    ("admin", "Cyber Crime Wing administrator managing rules, settings, and users"),
    ("officer", "Authorized officer reviewing cases, evidence, and draft notices"),
    ("viewer", "Read-only observer with dashboard and audit view access"),
)


def _require_seed_password(env_name: str, value: str) -> str:
    cleaned = (value or "").strip()
    if not cleaned:
        raise RuntimeError(
            f"Missing required environment variable '{env_name}' for user seeding. "
            "Configure it in .env before running python -m db.seed."
        )
    return cleaned


def seed_roles_and_users(
    db: Session,
    *,
    runtime_settings: Settings | None = None,
) -> dict[str, str]:
    """Create the 3 standard roles and 1 demo user per role using env-provided passwords."""
    cfg = runtime_settings or Settings()

    user_specs = (
        ("admin", cfg.SEED_ADMIN_USERNAME.strip(), _require_seed_password("SEED_ADMIN_PASSWORD", cfg.SEED_ADMIN_PASSWORD)),
        ("officer", cfg.SEED_OFFICER_USERNAME.strip(), _require_seed_password("SEED_OFFICER_PASSWORD", cfg.SEED_OFFICER_PASSWORD)),
        ("viewer", cfg.SEED_VIEWER_USERNAME.strip(), _require_seed_password("SEED_VIEWER_PASSWORD", cfg.SEED_VIEWER_PASSWORD)),
    )

    roles_by_name: dict[str, Role] = {}
    for role_name, description in ROLE_DEFINITIONS:
        role_obj = db.execute(select(Role).where(Role.name == role_name)).scalar_one_or_none()
        if role_obj is None:
            role_obj = Role(name=role_name, description=description)
            db.add(role_obj)
            db.flush()
        else:
            role_obj.description = description
        roles_by_name[role_name] = role_obj

    seeded_usernames: dict[str, str] = {}
    for role_name, username, plain_password in user_specs:
        if not username:
            raise RuntimeError(f"Missing username for role '{role_name}' during seeding.")
        role_obj = roles_by_name[role_name]
        password_hash = hash_password(plain_password)

        user_obj = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
        if user_obj is None:
            user_obj = User(
                username=username,
                password_hash=password_hash,
                role=role_name,
                role_id=role_obj.id,
                is_active=True,
                failed_attempts=0,
                locked_until=None,
            )
            db.add(user_obj)
        else:
            user_obj.password_hash = password_hash
            user_obj.role = role_name
            user_obj.role_id = role_obj.id
            user_obj.is_active = True
            user_obj.failed_attempts = 0
            user_obj.locked_until = None

        seeded_usernames[role_name] = username

    db.commit()

    record_audit(
        db,
        user="system",
        action=ACTION_SEED,
        obj="users:roles",
        details={
            "roles": [name for name, _ in ROLE_DEFINITIONS],
            "users": seeded_usernames,
        },
    )
    return seeded_usernames


def main() -> None:
    """Initialize database schema and seed Phase 1 roles and demo accounts."""
    init_db()
    db = SessionLocal()
    try:
        seeded = seed_roles_and_users(db)
        print(
            "Seeded RESILEX roles and demo users:",
            ", ".join(f"{role}={username}" for role, username in seeded.items()),
        )
    finally:
        db.close()


if __name__ == "__main__":
    main()
