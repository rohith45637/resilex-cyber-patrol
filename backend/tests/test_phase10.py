"""Phase 10 tests: Dashboard real-data stats, Admin YAML/Users settings with backups & audit, Health details, Idempotent sample loader, and i18n checks.

All tests run strictly against temporary copies of config/ and SQLite DBs in tmp_path.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from agents.risk import load_scoring_rules, score_scan_risk
from app.config import PROJECT_ROOT, Settings, load_yaml_file, settings
from app.main import app
from db.seed import seed_roles_and_users
from db.session import build_engine, get_db, init_db
from models.assessment import Assessment, ClassificationCorrection, RedFlag, Review
from models.inspection import Scan
from models.intake import Complaint, IntelEntry
from models.monitoring import AuditLog
from services.audit import ACTION_SEED, ACTION_SETTING_CHANGE, verify_chain


def _login_token(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def phase10_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide isolated SQLite DB, copied YAML config directory, seeded users, and TestClient."""
    tmp_config = tmp_path / "config"
    shutil.copytree(PROJECT_ROOT / "config", tmp_config)

    db_file = tmp_path / "phase10_test.db"
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    missing_geolite = tmp_path / "missing" / "GeoLite2-ASN.mmdb"

    test_engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine, future=True)
    init_db(target_engine=test_engine)

    monkeypatch.setattr(settings, "CONFIG_DIR", str(tmp_config))
    monkeypatch.setattr(settings, "EVIDENCE_DIR", str(evidence_dir))
    monkeypatch.setattr(settings, "GEOLITE2_ASN_PATH", str(missing_geolite))
    monkeypatch.setattr(settings, "SECRET_KEY", "test-only-phase10-signing-secret")
    monkeypatch.setattr(settings, "URLHAUS_AUTH_KEY", "super-secret-urlhaus-key-never-leak")
    monkeypatch.setattr(settings, "DEMO_MODE", True)

    seed_cfg = Settings(
        _env_file=None,
        DATABASE_URL=f"sqlite:///{db_file.as_posix()}",
        SEED_ADMIN_USERNAME="admin",
        SEED_ADMIN_PASSWORD="Admin#Phase10!Password",
        SEED_OFFICER_USERNAME="officer",
        SEED_OFFICER_PASSWORD="Officer#Phase10!Password",
        SEED_VIEWER_USERNAME="viewer",
        SEED_VIEWER_PASSWORD="Viewer#Phase10!Password",
    )
    with TestSessionLocal() as db:
        seed_roles_and_users(db, runtime_settings=seed_cfg)

    def _override_get_db():
        db = TestSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    client = TestClient(app)
    try:
        yield {
            "client": client,
            "SessionLocal": TestSessionLocal,
            "config_dir": tmp_config,
            "tmp_path": tmp_path,
            "creds": {
                "admin": ("admin", "Admin#Phase10!Password"),
                "officer": ("officer", "Officer#Phase10!Password"),
                "viewer": ("viewer", "Viewer#Phase10!Password"),
            },
        }
    finally:
        app.dependency_overrides.clear()


def test_dashboard_summary_real_data_breakdowns(phase10_env):
    client: TestClient = phase10_env["client"]
    SessionLocal = phase10_env["SessionLocal"]
    creds = phase10_env["creds"]

    officer_tok = _login_token(client, *creds["officer"])

    # Empty DB: all counts zero, no fake stats
    empty_res = client.get("/api/dashboard/summary", headers=_auth_headers(officer_tok))
    assert empty_res.status_code == 200
    empty_data = empty_res.json()
    assert empty_data["critical_high_count"] == 0
    assert empty_data["risk_level_counts"] == {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    assert empty_data["website_type_counts"] == {}
    assert empty_data["ai_agreement_agreed"] == 0
    assert empty_data["ai_agreement_total"] == 0

    # Insert real complaints, scans (including an older scan + a Scanner error scan), and assessments
    with SessionLocal() as db:
        c1 = Complaint(
            complaint_id="CMP-P10-001",
            raw_text="fake invest",
            suspect_fields={"suspect_url": "https://one.example"},
        )
        c2 = Complaint(
            complaint_id="CMP-P10-002",
            raw_text="fake bank",
            suspect_fields={"suspect_url": "https://two.example"},
        )
        db.add_all([c1, c2])
        db.commit()
        db.refresh(c1)
        db.refresh(c2)

        old_scan = Scan(
            complaint_id=c1.id,
            url="https://one.example",
            final_url="https://one.example",
            http_status=200,
            accessed_at=datetime.now(timezone.utc),
        )
        latest_scan_1 = Scan(
            complaint_id=c1.id,
            url="https://one.example",
            final_url="https://one.example",
            http_status=200,
            accessed_at=datetime.now(timezone.utc),
        )
        latest_scan_2 = Scan(
            complaint_id=c2.id,
            url="https://two.example",
            final_url="https://two.example",
            http_status=200,
            accessed_at=datetime.now(timezone.utc),
        )
        err_scan = Scan(
            complaint_id=c2.id,
            url="https://two.example",
            failure_reason="Scanner error",
            accessed_at=datetime.now(timezone.utc),
        )
        db.add_all([old_scan, latest_scan_1, latest_scan_2, err_scan])
        db.commit()
        for s in (old_scan, latest_scan_1, latest_scan_2, err_scan):
            db.refresh(s)

        # Older scan assessment must NOT inflate latest unique-website counts
        a_old = Assessment(
            scan_id=old_scan.id,
            risk_percent=20.0,
            level="Low",
            website_type="Fake website",
            review_status="Pending",
        )
        a1 = Assessment(
            scan_id=latest_scan_1.id,
            risk_percent=85.0,
            level="Critical",
            website_type="Fake investment/trading website",
            final_category="Fake investment/trading website",
            review_status="Confirmed",
        )
        a2 = Assessment(
            scan_id=latest_scan_2.id,
            risk_percent=60.0,
            level="High",
            website_type="Fake banking/financial website",
            review_status="Pending",
        )
        a_err = Assessment(
            scan_id=err_scan.id,
            risk_percent=99.0,
            level="Critical",
            website_type="Phishing website",
            review_status="Pending",
        )
        db.add_all([a_old, a1, a2, a_err])
        db.commit()
        db.refresh(a1)
        a1_id = a1.id
        scan1_id = latest_scan_1.id

        # Multiple review saves on the SAME complaint + URL must count only the latest decision
        for idx, (agreed_flag, dec_name, final_cat) in enumerate(
            [
                (False, "modify", "Fake website"),
                (True, "accept", "Fake investment/trading website"),
            ],
            start=1,
        ):
            rev = Review(
                assessment_id=a1_id,
                officer="officer",
                decision=dec_name,
                final_category=final_cat,
                remarks=f"save #{idx}",
            )
            db.add(rev)
            db.commit()
            db.refresh(rev)
            db.add(
                ClassificationCorrection(
                    assessment_id=a1_id,
                    scan_id=scan1_id,
                    review_id=rev.id,
                    original_ai_type="Fake investment/trading website",
                    final_type=final_cat,
                    decision=dec_name,
                    agreed_with_ai=agreed_flag,
                    counts_for_agreement=True,
                    officer="officer",
                )
            )
            db.commit()

    res = client.get("/api/dashboard/summary", headers=_auth_headers(officer_tok))
    assert res.status_code == 200
    data = res.json()
    assert data["complaints_count"] == 2
    assert data["websites_scanned_count"] == 2
    assert data["scans_count"] == 4
    assert data["assessments_count"] == 4
    # Pending Reviews card MUST match Review Status Breakdown (Pending=1, NOT raw 2 including old/err scans)
    assert data["pending_reviews_count"] == (
        data["review_status_counts"]["Pending"]
        + data["review_status_counts"]["Needs further examination"]
    ) == 1
    assert data["critical_high_count"] == 2
    assert data["risk_level_counts"] == {"Critical": 1, "High": 1, "Medium": 0, "Low": 0}
    assert data["website_type_counts"] == {
        "Fake banking/financial website": 1,
        "Fake investment/trading website": 1,
    }
    assert data["review_status_counts"]["Confirmed"] == 1
    assert data["review_status_counts"]["Pending"] == 1
    # Repeated reviews of the same case+URL count ONLY the latest decision (1 of 1, not 2 of 2)
    assert data["ai_agreement_agreed"] == 1
    assert data["ai_agreement_total"] == 1

    # Edge case: Accept followed later by 'Requires Further Examination' (counts_for_agreement=False)
    # must NOT leave the earlier Accept counted in AI agreement metrics.
    with SessionLocal() as db:
        rev_exam = Review(
            assessment_id=a1_id,
            officer="officer",
            decision="needs_examination",
            final_category="Fake investment/trading website",
            remarks="Re-opened for further check",
        )
        db.add(rev_exam)
        db.flush()
        a1_row = db.get(Assessment, a1_id)
        a1_row.review_status = "Needs further examination"
        db.add(
            ClassificationCorrection(
                assessment_id=a1_id,
                scan_id=scan1_id,
                review_id=rev_exam.id,
                original_ai_type="Fake investment/trading website",
                final_type="Fake investment/trading website",
                decision="needs_examination",
                agreed_with_ai=False,
                counts_for_agreement=False,
                officer="officer",
            )
        )
        db.commit()

    after_exam = client.get("/api/dashboard/summary", headers=_auth_headers(officer_tok)).json()
    assert after_exam["ai_agreement_agreed"] == 0
    assert after_exam["ai_agreement_total"] == 0
    assert after_exam["pending_reviews_count"] == 2


def test_dashboard_no_infinite_loop_dependency():
    dash_src = (PROJECT_ROOT / "frontend" / "src" / "pages" / "DashboardPage.jsx").read_text(
        encoding="utf-8"
    )
    assert "}, [activeNav, loadSummary])" in dash_src
    assert "}, [activeNav, loadSummary, summary])" not in dash_src


def test_settings_rbac_and_no_secrets_exposed(phase10_env):
    client: TestClient = phase10_env["client"]
    creds = phase10_env["creds"]

    admin_tok = _login_token(client, *creds["admin"])
    officer_tok = _login_token(client, *creds["officer"])
    viewer_tok = _login_token(client, *creds["viewer"])

    for tok in (officer_tok, viewer_tok):
        hdr = _auth_headers(tok)
        assert client.get("/api/settings", headers=hdr).status_code == 403
        assert client.put("/api/settings/rules", headers=hdr, json={}).status_code == 403
        assert client.put("/api/settings/categories", headers=hdr, json={}).status_code == 403
        assert client.put("/api/settings/sources", headers=hdr, json={}).status_code == 403
        assert client.get("/api/settings/users", headers=hdr).status_code == 403
        assert client.post("/api/settings/users", headers=hdr, json={}).status_code == 403
        assert client.patch("/api/settings/users/1", headers=hdr, json={}).status_code == 403
        assert client.post("/api/demo/load-sample", headers=hdr).status_code == 403

    settings_res = client.get("/api/settings", headers=_auth_headers(admin_tok))
    assert settings_res.status_code == 200
    raw_text = settings_res.text
    assert "super-secret-urlhaus-key-never-leak" not in raw_text
    assert "test-only-phase10-signing-secret" not in raw_text
    assert "extraction" not in settings_res.json()["rules"]

    users_res = client.get("/api/settings/users", headers=_auth_headers(admin_tok))
    assert users_res.status_code == 200
    assert "password_hash" not in users_res.text
    assert "$argon2" not in users_res.text


def test_settings_yaml_validation_backup_audit_and_rescore(phase10_env):
    client: TestClient = phase10_env["client"]
    SessionLocal = phase10_env["SessionLocal"]
    cfg_dir: Path = phase10_env["config_dir"]
    creds = phase10_env["creds"]

    admin_tok = _login_token(client, *creds["admin"])
    hdr = _auth_headers(admin_tok)

    before_rules = load_yaml_file(cfg_dir / "rules.yaml")
    original_extraction = before_rules["extraction"]

    cur = client.get("/api/settings", headers=hdr).json()
    rules_payload = cur["rules"]

    # Invalid threshold order (medium >= high) must fail 400 without overwriting YAML
    bad_rules = {
        **rules_payload,
        "levels": {"low": 0, "medium": 60, "high": 50, "critical": 75},
    }
    bad_res = client.put("/api/settings/rules", headers=hdr, json=bad_rules)
    assert bad_res.status_code == 400

    # Valid weight update: boost DOM_NEW to 40
    updated_flags = []
    for f in rules_payload["flags"]:
        copy_f = dict(f)
        if copy_f["id"] == "DOM_NEW":
            copy_f["weight"] = 40
        updated_flags.append(copy_f)

    ok_res = client.put(
        "/api/settings/rules",
        headers=hdr,
        json={**rules_payload, "flags": updated_flags},
    )
    assert ok_res.status_code == 200, ok_res.text
    assert ok_res.json()["backup_file"].endswith(".yaml.bak")

    backups = list((cfg_dir / ".backups").glob("rules.*.yaml.bak"))
    assert len(backups) == 1

    # Frozen Phase 2 extraction config must be preserved verbatim
    after_rules = load_yaml_file(cfg_dir / "rules.yaml")
    assert after_rules["extraction"] == original_extraction
    assert load_scoring_rules(cfg_dir)["flags"]["DOM_NEW"]["weight"] == 40

    # Categories & sources save + backup
    cats_payload = cur["categories"]
    cats_res = client.put("/api/settings/categories", headers=hdr, json=cats_payload)
    assert cats_res.status_code == 200
    assert list((cfg_dir / ".backups").glob("categories.*.yaml.bak"))

    srcs_payload = cur["sources"]
    # Reject path traversal in local_csv
    bad_srcs = {
        **srcs_payload,
        "sources": [{**srcs_payload["sources"][0], "path": "../../etc/passwd"}],
    }
    assert client.put("/api/settings/sources", headers=hdr, json=bad_srcs).status_code == 400

    ok_srcs = client.put("/api/settings/sources", headers=hdr, json=srcs_payload)
    assert ok_srcs.status_code == 200
    assert list((cfg_dir / ".backups").glob("sources.*.yaml.bak"))

    # Re-scoring uses updated YAML weight immediately
    with SessionLocal() as db:
        comp = Complaint(
            complaint_id="CMP-RESCORE-1",
            raw_text="Invest now at https://fastprofit-india.example",
            suspect_fields={"suspect_url": "https://fastprofit-india.example"},
        )
        db.add(comp)
        db.commit()
        db.refresh(comp)

        scan = Scan(
            complaint_id=comp.id,
            url="https://fastprofit-india.example",
            final_url="http://127.0.0.1:8001/mock-sites/fake_investment/index.html",
            is_demo_mock=True,
            http_status=200,
            page_title="FastProfit India",
            accessed_at=datetime.now(timezone.utc),
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)

        scan_id = scan.id

    score_res = client.post(
        f"/api/scans/{scan_id}/score",
        headers=hdr,
        json={"use_llm": "never"},
    )
    assert score_res.status_code == 200, score_res.text
    scored = score_res.json()
    dom_new_flag = next(f for f in scored["triggered_flags"] if f["rule_id"] == "DOM_NEW")
    assert dom_new_flag["weight"] == 40.0

    with SessionLocal() as db:
        # Audit log recorded SETTING_CHANGE and hash chain remains unbroken
        audit_rows = db.execute(
            select(AuditLog).where(AuditLog.action == ACTION_SETTING_CHANGE)
        ).scalars().all()
        assert len(audit_rows) >= 3
        chain_res = verify_chain(db)
        assert chain_res["valid"] is True, f"Broken audit chain: {chain_res}"


def test_settings_users_create_update_and_self_guard(phase10_env):
    client: TestClient = phase10_env["client"]
    SessionLocal = phase10_env["SessionLocal"]
    creds = phase10_env["creds"]

    admin_tok = _login_token(client, *creds["admin"])
    hdr = _auth_headers(admin_tok)

    # Create user
    new_user_pw = "Investigator#2026!"
    create_res = client.post(
        "/api/settings/users",
        headers=hdr,
        json={"username": "inspector_2", "password": new_user_pw, "role": "officer"},
    )
    assert create_res.status_code == 201, create_res.text
    created = create_res.json()
    assert created["username"] == "inspector_2"
    assert created["role"] == "officer"
    assert "password_hash" not in create_res.text

    # Created user can log in immediately
    new_tok = _login_token(client, "inspector_2", new_user_pw)
    assert new_tok

    # Admin cannot disable or demote own logged-in account
    users = client.get("/api/settings/users", headers=hdr).json()["items"]
    admin_row = next(u for u in users if u["username"] == "admin")
    assert (
        client.patch(
            f"/api/settings/users/{admin_row['id']}",
            headers=hdr,
            json={"is_active": False},
        ).status_code
        == 400
    )
    assert (
        client.patch(
            f"/api/settings/users/{admin_row['id']}",
            headers=hdr,
            json={"role": "viewer"},
        ).status_code
        == 400
    )

    # Disable inspector_2 -> login refused
    dis_res = client.patch(
        f"/api/settings/users/{created['id']}",
        headers=hdr,
        json={"is_active": False},
    )
    assert dis_res.status_code == 200
    assert dis_res.json()["is_active"] is False
    login_disabled = client.post(
        "/api/auth/login",
        json={"username": "inspector_2", "password": new_user_pw},
    )
    assert login_disabled.status_code in (401, 403)

    # Password never logged in plaintext inside AuditLog
    with SessionLocal() as db:
        all_details = [
            row.details or ""
            for row in db.execute(select(AuditLog)).scalars().all()
        ]
        assert all(new_user_pw not in blob for blob in all_details)


def test_health_details_checks_and_fallbacks(phase10_env, monkeypatch: pytest.MonkeyPatch):
    client: TestClient = phase10_env["client"]
    creds = phase10_env["creds"]

    assert client.get("/api/health/details").status_code == 401
    viewer_tok = _login_token(client, *creds["viewer"])
    hdr = _auth_headers(viewer_tok)

    import api.health as health_mod

    # Case 1: Ollama unreachable, Docker stopped, Tesseract missing, GeoLite2 missing
    def _ollama_down(*_args, **_kwargs):
        raise RuntimeError("Connection refused")

    monkeypatch.setattr(health_mod.httpx, "get", _ollama_down)
    monkeypatch.setattr(
        health_mod,
        "check_docker_status",
        lambda timeout_sec=3: {
            "ready": False,
            "status": "not_running",
            "server_version": None,
            "message": "Scan could not run: Docker is not running. Start Docker Desktop and click Re-scan.",
        },
    )
    monkeypatch.setattr(health_mod.shutil, "which", lambda _name: None)

    degraded_res = client.get("/api/health/details", headers=hdr)
    assert degraded_res.status_code == 200
    degraded = degraded_res.json()
    assert degraded["overall_status"] == "degraded"
    by_id = {c["id"]: c for c in degraded["checks"]}
    assert set(by_id) == {"backend", "database", "ollama", "docker", "ocr", "geolite2"}
    assert by_id["backend"]["status"] == "ok"
    assert by_id["database"]["status"] == "ok"
    assert by_id["ollama"]["status"] == "unavailable"
    assert by_id["docker"]["status"] == "unavailable"
    assert "Docker is not running" in by_id["docker"]["message"]
    assert by_id["ocr"]["status"] == "warning"
    assert "OCR unavailable" in by_id["ocr"]["message"]
    assert by_id["geolite2"]["status"] == "warning"
    assert "ASN unavailable" in by_id["geolite2"]["message"]

    # Case 2: Ollama reachable with configured model + Docker healthy + GeoLite2 file present + Tesseract found
    fake_mmdb = phase10_env["tmp_path"] / "GeoLite2-ASN.mmdb"
    fake_mmdb.write_bytes(b"placeholder")
    monkeypatch.setattr(settings, "GEOLITE2_ASN_PATH", str(fake_mmdb))
    monkeypatch.setattr(
        health_mod.httpx,
        "get",
        lambda *_args, **_kwargs: SimpleNamespace(
            status_code=200,
            content=b"{}",
            json=lambda: {"models": [{"name": settings.OLLAMA_MODEL}]},
        ),
    )
    monkeypatch.setattr(
        health_mod,
        "check_docker_status",
        lambda timeout_sec=3: {
            "ready": True,
            "status": "ok",
            "server_version": "27.1.0",
            "message": "Docker is running.",
        },
    )
    monkeypatch.setattr(health_mod.shutil, "which", lambda _name: "tesseract")

    ok_res = client.get("/api/health/details", headers=hdr)
    assert ok_res.status_code == 200
    assert ok_res.json()["overall_status"] == "ok"


def test_load_sample_data_idempotent_non_destructive(phase10_env):
    client: TestClient = phase10_env["client"]
    SessionLocal = phase10_env["SessionLocal"]
    creds = phase10_env["creds"]

    admin_tok = _login_token(client, *creds["admin"])
    hdr = _auth_headers(admin_tok)

    # Seed pre-existing custom records that MUST NOT be deleted or duplicated
    with SessionLocal() as db:
        db.add(
            Complaint(
                complaint_id="CUSTOM-KEEP-001",
                raw_text="Custom record mentioning custom-evil.example",
                suspect_fields={"suspect_url": "https://custom-evil.example"},
            )
        )
        db.add(
            IntelEntry(
                indicator="custom-evil.example",
                indicator_type="domain",
                list_type="blacklisted",
                source="Officer Manual",
            )
        )
        db.commit()

    first_res = client.post("/api/demo/load-sample", headers=hdr)
    assert first_res.status_code == 200, first_res.text
    first_data = first_res.json()
    assert first_data["complaints_added"] == 80
    assert first_data["intel_added"] > 0

    with SessionLocal() as db:
        total_complaints_after_1 = db.execute(select(func.count(Complaint.id))).scalar_one()
        total_intel_after_1 = db.execute(select(func.count(IntelEntry.id))).scalar_one()
        assert total_complaints_after_1 == 81
        assert (
            db.execute(
                select(Complaint).where(Complaint.complaint_id == "CUSTOM-KEEP-001")
            ).scalar_one_or_none()
            is not None
        )
        assert (
            db.execute(
                select(IntelEntry).where(IntelEntry.indicator == "custom-evil.example")
            ).scalar_one_or_none()
            is not None
        )

    # Second run must NOT duplicate or delete any record
    second_res = client.post("/api/demo/load-sample", headers=hdr)
    assert second_res.status_code == 200, second_res.text
    second_data = second_res.json()
    assert second_data["complaints_added"] == 0
    assert second_data["complaints_skipped"] == 80
    assert second_data["intel_added"] == 0

    with SessionLocal() as db:
        assert db.execute(select(func.count(Complaint.id))).scalar_one() == total_complaints_after_1
        assert db.execute(select(func.count(IntelEntry.id))).scalar_one() == total_intel_after_1
        seed_audits = db.execute(select(AuditLog).where(AuditLog.action == ACTION_SEED)).scalars().all()
        assert len(seed_audits) >= 2


def test_i18n_translations_and_english_red_flags():
    i18n_file = PROJECT_ROOT / "frontend" / "src" / "i18n" / "translations.js"
    text = i18n_file.read_text(encoding="utf-8")
    for key in (
        "'nav.dashboard'",
        "'nav.websites'",
        "'nav.settings'",
        "'nav.health'",
        "loadSampleData",
        "Blacklisted:",
        "Pending:",
        "Confirmed:",
        "Critical:",
    ):
        assert key in text, f"Missing i18n key {key}"

    # Verify red-flag descriptions in config/rules.yaml stay in English (ASCII printable text)
    rules_cfg = load_yaml_file(PROJECT_ROOT / "config" / "rules.yaml")
    for flag in rules_cfg.get("flags", []):
        desc = str(flag.get("text") or "")
        assert desc and desc.isascii(), f"Red flag {flag.get('id')} description must stay English"
