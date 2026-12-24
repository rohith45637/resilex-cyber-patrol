"""Phase 1 tests: Argon2 auth, lockout, session timeout, RBAC, audit hash chain, and seeding."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings, settings
from app.main import app
from auth.security import (
    InvalidTokenError,
    TokenExpiredError,
    create_session_token,
    hash_password,
    verify_password,
    verify_session_token,
)
from db.seed import seed_roles_and_users
from db.session import build_engine, get_db, init_db
from models.auth import Role, User
from models.monitoring import AuditLog
from services.audit import (
    ACTION_DECISION,
    ACTION_EXPORT,
    ACTION_LOGIN_FAILED,
    ACTION_LOGIN_LOCKOUT,
    ACTION_LOGIN_SUCCESS,
    ACTION_LOGOUT,
    ACTION_SEED,
    ACTION_SETTING_CHANGE,
    ACTION_VIEW,
    GENESIS_HASH,
    mask_sensitive,
    record_audit,
    verify_chain,
)


@pytest.fixture()
def phase1_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide an isolated SQLite DB, seeded users, and TestClient for Phase 1 tests."""
    db_file = tmp_path / "phase1_test.db"
    test_engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine, future=True)
    init_db(target_engine=test_engine)

    monkeypatch.setattr(settings, "SECRET_KEY", "test-only-phase1-signing-secret")
    monkeypatch.setattr(settings, "SESSION_TIMEOUT_MINUTES", 30)
    monkeypatch.setattr(settings, "MAX_FAILED_LOGINS", 5)
    monkeypatch.setattr(settings, "LOCKOUT_MINUTES", 15)

    test_seed_cfg = Settings(
        _env_file=None,
        SEED_ADMIN_USERNAME="admin_test",
        SEED_ADMIN_PASSWORD="TestAdmin!Pass#1",
        SEED_OFFICER_USERNAME="officer_test",
        SEED_OFFICER_PASSWORD="TestOfficer!Pass#2",
        SEED_VIEWER_USERNAME="viewer_test",
        SEED_VIEWER_PASSWORD="TestViewer!Pass#3",
    )

    with TestSessionLocal() as seed_db:
        seed_roles_and_users(seed_db, runtime_settings=test_seed_cfg)

    def _override_get_db():
        db = TestSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as client:
            yield {
                "client": client,
                "session_factory": TestSessionLocal,
                "engine": test_engine,
                "credentials": {
                    "admin": ("admin_test", "TestAdmin!Pass#1"),
                    "officer": ("officer_test", "TestOfficer!Pass#2"),
                    "viewer": ("viewer_test", "TestViewer!Pass#3"),
                },
            }
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()


def _login_token(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_argon2_hashing_and_verification() -> None:
    """Verify Argon2id hashing produces distinct salted hashes and validates correctly."""
    pw = "StrongLocalPass!2026"
    h1 = hash_password(pw)
    h2 = hash_password(pw)
    assert h1.startswith("$argon2id$")
    assert h1 != h2
    assert verify_password(pw, h1) is True
    assert verify_password("WrongPass", h1) is False
    assert verify_password("", h1) is False


def test_init_db_migrates_legacy_sqlite_users_table(tmp_path: Path) -> None:
    """Ensure init_db safely adds missing lockout columns to an existing SQLite users table."""
    legacy_db = tmp_path / "legacy.db"
    legacy_engine = create_engine(f"sqlite:///{legacy_db.as_posix()}", future=True)
    with legacy_engine.begin() as conn:
        conn.execute(text("CREATE TABLE roles (id INTEGER PRIMARY KEY, name VARCHAR(32) UNIQUE NOT NULL)"))
        conn.execute(
            text(
                "CREATE TABLE users ("
                "id INTEGER PRIMARY KEY, "
                "username VARCHAR(64) UNIQUE NOT NULL, "
                "password_hash VARCHAR(255) NOT NULL, "
                "role VARCHAR(32) NOT NULL, "
                "role_id INTEGER, "
                "is_active BOOLEAN NOT NULL DEFAULT 1, "
                "last_login DATETIME, "
                "created_at DATETIME NOT NULL)"
            )
        )
    try:
        init_db(target_engine=legacy_engine)
        cols = {col["name"] for col in inspect(legacy_engine).get_columns("users")}
        assert {"failed_attempts", "locked_until"}.issubset(cols)
    finally:
        legacy_engine.dispose()


def test_seed_requires_env_passwords(tmp_path: Path) -> None:
    """Verify seed script refuses to run if any demo password env variable is missing."""
    db_file = tmp_path / "missing_seed.db"
    eng = build_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(target_engine=eng)
    SessionCls = sessionmaker(bind=eng, future=True)

    incomplete_cfg = Settings(
        _env_file=None,
        SEED_ADMIN_USERNAME="admin",
        SEED_ADMIN_PASSWORD="OnlyAdminPasswordSet",
        SEED_OFFICER_USERNAME="officer",
        SEED_OFFICER_PASSWORD="",
        SEED_VIEWER_USERNAME="viewer",
        SEED_VIEWER_PASSWORD="",
    )
    try:
        with SessionCls() as db:
            with pytest.raises(RuntimeError, match="SEED_OFFICER_PASSWORD"):
                seed_roles_and_users(db, runtime_settings=incomplete_cfg)
    finally:
        eng.dispose()


def test_seed_creates_three_roles_and_audit_entry(phase1_env) -> None:
    """Verify seeding creates admin, officer, viewer roles/users and an initial SEED audit entry."""
    SessionLocal = phase1_env["session_factory"]
    with SessionLocal() as db:
        roles = {r.name for r in db.query(Role).all()}
        users = {u.username: u for u in db.query(User).all()}
        assert roles == {"admin", "officer", "viewer"}
        assert set(users.keys()) == {"admin_test", "officer_test", "viewer_test"}
        for user in users.values():
            assert user.password_hash.startswith("$argon2id$")

        seed_logs = db.query(AuditLog).filter(AuditLog.action == ACTION_SEED).all()
        assert len(seed_logs) == 1
        assert seed_logs[0].previous_hash == GENESIS_HASH


def test_login_success_failure_and_lockout(phase1_env) -> None:
    """Verify login success, 401 failures, 423 lockout after MAX_FAILED_LOGINS, and recovery."""
    client: TestClient = phase1_env["client"]
    SessionLocal = phase1_env["session_factory"]
    username, password = phase1_env["credentials"]["officer"]

    # 4 wrong passwords -> 401 Unauthorized
    for attempt in range(1, 5):
        r = client.post("/api/auth/login", json={"username": username, "password": "wrong-password"})
        assert r.status_code == 401, f"Attempt {attempt} returned {r.status_code}"

    # 5th wrong password triggers 423 Locked
    r_lock = client.post("/api/auth/login", json={"username": username, "password": "wrong-password"})
    assert r_lock.status_code == 423
    assert "locked" in r_lock.json()["detail"].lower()

    # Even correct password is rejected while locked
    r_while_locked = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r_while_locked.status_code == 423

    # Simulate lockout expiry -> user can log in again and failed_attempts resets
    with SessionLocal() as db:
        user = db.query(User).filter(User.username == username).one()
        user.locked_until = datetime.now(timezone.utc) - timedelta(seconds=5)
        db.commit()

    r_ok = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["token_type"] == "bearer"
    assert body["user"]["username"] == username
    assert body["user"]["role"] == "officer"

    with SessionLocal() as db:
        actions = [row.action for row in db.query(AuditLog).order_by(AuditLog.id.asc()).all()]
        assert actions.count(ACTION_LOGIN_FAILED) == 4
        assert actions.count(ACTION_LOGIN_LOCKOUT) == 2
        assert ACTION_LOGIN_SUCCESS in actions


def test_session_timeout_and_tampered_token(phase1_env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify expired and tampered tokens are rejected with 401."""
    client: TestClient = phase1_env["client"]
    username, password = phase1_env["credentials"]["admin"]
    token = _login_token(client, username, password)

    # Direct unit test of expiration and tampering
    with pytest.raises(TokenExpiredError):
        verify_session_token(token, max_age_seconds=-1)
    with pytest.raises(InvalidTokenError):
        verify_session_token(token + "tamper")

    # API-level expiration check via SESSION_TIMEOUT_MINUTES
    monkeypatch.setattr(settings, "SESSION_TIMEOUT_MINUTES", -1)
    r_expired = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r_expired.status_code == 401
    assert "expired" in r_expired.json()["detail"].lower()

    # Restore timeout and check invalid token
    monkeypatch.setattr(settings, "SESSION_TIMEOUT_MINUTES", 30)
    r_bad = client.get("/api/auth/me", headers={"Authorization": "Bearer invalid.token.value"})
    assert r_bad.status_code == 401

    r_missing = client.get("/api/auth/me")
    assert r_missing.status_code == 401


def test_rbac_across_all_three_roles_and_audit_actions(phase1_env) -> None:
    """Verify admin, officer, and viewer RBAC enforcement and action audit logging."""
    client: TestClient = phase1_env["client"]
    SessionLocal = phase1_env["session_factory"]
    creds = phase1_env["credentials"]

    admin_token = _login_token(client, *creds["admin"])
    officer_token = _login_token(client, *creds["officer"])
    viewer_token = _login_token(client, *creds["viewer"])

    admin_hdr = {"Authorization": f"Bearer {admin_token}"}
    officer_hdr = {"Authorization": f"Bearer {officer_token}"}
    viewer_hdr = {"Authorization": f"Bearer {viewer_token}"}

    # Viewer permissions
    assert client.get("/api/auth/me", headers=viewer_hdr).json()["permissions"]["can_review"] is False
    assert client.get("/api/dashboard/summary", headers=viewer_hdr).status_code == 200
    assert client.get("/api/audit", headers=viewer_hdr).status_code == 200
    assert client.get("/api/audit/verify", headers=viewer_hdr).status_code == 403
    assert client.get("/api/officer/capabilities", headers=viewer_hdr).status_code == 403
    assert client.post("/api/officer/demo-decision", headers=viewer_hdr).status_code == 403
    assert client.post("/api/officer/demo-export", headers=viewer_hdr).status_code == 403
    assert client.get("/api/admin/settings-summary", headers=viewer_hdr).status_code == 403
    assert client.post("/api/admin/settings-audit-test", headers=viewer_hdr).status_code == 403

    # Officer permissions
    assert client.get("/api/dashboard/summary", headers=officer_hdr).status_code == 200
    assert client.get("/api/officer/capabilities", headers=officer_hdr).status_code == 200
    assert (
        client.post(
            "/api/officer/demo-decision",
            headers=officer_hdr,
            json={"case_id": "CASE-101", "decision": "accept", "remarks": "Contact victim@example.com +91-9876543210"},
        ).status_code
        == 200
    )
    assert client.post("/api/officer/demo-export", headers=officer_hdr, json={"format": "csv"}).status_code == 200
    assert client.get("/api/audit/verify", headers=officer_hdr).status_code == 200
    assert client.get("/api/admin/settings-summary", headers=officer_hdr).status_code == 403
    assert client.post("/api/admin/settings-audit-test", headers=officer_hdr).status_code == 403

    # Admin permissions
    assert client.get("/api/admin/settings-summary", headers=admin_hdr).status_code == 200
    assert client.post("/api/admin/settings-audit-test", headers=admin_hdr).status_code == 200
    assert client.post("/api/auth/logout", headers=admin_hdr).status_code == 200

    # Verify all expected action types were recorded and PII was masked in details
    with SessionLocal() as db:
        entries = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
        recorded_actions = {e.action for e in entries}
        assert {
            ACTION_SEED,
            ACTION_LOGIN_SUCCESS,
            ACTION_VIEW,
            ACTION_DECISION,
            ACTION_EXPORT,
            ACTION_SETTING_CHANGE,
            ACTION_LOGOUT,
        }.issubset(recorded_actions)

        decision_entry = next(e for e in entries if e.action == ACTION_DECISION)
        assert decision_entry.details is not None
        assert "victim@example.com" not in decision_entry.details
        assert "9876543210" not in decision_entry.details
        assert "3210" in decision_entry.details

        chain_status = verify_chain(db)
        assert chain_status["valid"] is True
        assert chain_status["broken_at_id"] is None

    verify_resp = client.get("/api/audit/verify", headers=admin_hdr)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True


def test_mask_sensitive_helper() -> None:
    """Verify phone numbers, emails, account numbers, and secrets are masked."""
    masked = mask_sensitive(
        {
            "email": "officer.chennai@tnpolice.gov.in",
            "phone": "+91-9876543210",
            "account_number": "12345678901234",
            "password": "SuperSecretValue",
            "note": "Call 9876501234 or mail alert@bank.example about 998877665544",
        }
    )
    assert masked["password"] == "[REDACTED]"
    assert "officer.chennai@" not in masked["email"]
    assert masked["email"].startswith("o***@")
    assert "9876543210" not in masked["phone"]
    assert masked["phone"].endswith("3210")
    assert "12345678901234" not in masked["account_number"]
    assert masked["account_number"].endswith("1234")
    assert "9876501234" not in masked["note"]
    assert "alert@bank.example" not in masked["note"]
    assert "998877665544" not in masked["note"]


def test_audit_chain_tamper_detection(tmp_path: Path) -> None:
    """Verify tampering (row edit, hash edit, middle deletion, first-row deletion) is detected."""
    def _fresh_db() -> tuple[Session, object]:
        db_path = tmp_path / f"chain_{datetime.now(timezone.utc).timestamp()}.db"
        eng = build_engine(f"sqlite:///{db_path.as_posix()}")
        init_db(target_engine=eng)
        Sess = sessionmaker(bind=eng, future=True)
        sess = Sess()
        record_audit(sess, user="admin", action=ACTION_LOGIN_SUCCESS, obj="auth:session")
        record_audit(sess, user="officer", action=ACTION_VIEW, obj="dashboard:summary")
        record_audit(sess, user="officer", action=ACTION_DECISION, obj="CASE-1", details="accept")
        return sess, eng

    # 1. Modify row content
    db, eng = _fresh_db()
    try:
        assert verify_chain(db)["valid"] is True
        row2 = db.query(AuditLog).filter(AuditLog.id == 2).one()
        row2.object = "tampered:object"
        db.commit()
        res = verify_chain(db)
        assert res["valid"] is False
        assert res["broken_at_id"] == 2
    finally:
        db.close()
        eng.dispose()

    # 2. Alter entry_hash
    db, eng = _fresh_db()
    try:
        row3 = db.query(AuditLog).filter(AuditLog.id == 3).one()
        row3.entry_hash = "f" * 64
        db.commit()
        res = verify_chain(db)
        assert res["valid"] is False
        assert res["broken_at_id"] == 3
    finally:
        db.close()
        eng.dispose()

    # 3. Delete middle row
    db, eng = _fresh_db()
    try:
        row2 = db.query(AuditLog).filter(AuditLog.id == 2).one()
        db.delete(row2)
        db.commit()
        res = verify_chain(db)
        assert res["valid"] is False
        assert res["broken_at_id"] == 3
    finally:
        db.close()
        eng.dispose()

    # 4. Delete first (genesis-linked) row
    db, eng = _fresh_db()
    try:
        row1 = db.query(AuditLog).filter(AuditLog.id == 1).one()
        db.delete(row1)
        db.commit()
        res = verify_chain(db)
        assert res["valid"] is False
        assert res["broken_at_id"] == 2
    finally:
        db.close()
        eng.dispose()
