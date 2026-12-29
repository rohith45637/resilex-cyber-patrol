"""Phase 11 tests: Section 7 security controls, rate limits, log masking, upload hardening,
evidence re-verification on download, localhost binding, backup/restore, fresh demo DB script,
concurrent audit-chain integrity, and full temporary-DB end-to-end pipeline.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import io
import logging
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import sys
import zipfile

from fastapi.testclient import TestClient
from openpyxl import Workbook
import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from agents.ingestion import IngestionValidationError, parse_tabular_bytes
from app.config import PROJECT_ROOT, Settings, is_localhost_host, settings
from app.main import app
from db.seed import seed_roles_and_users
from db.session import build_engine, get_db, init_db
from models.inspection import Scan
from models.intake import Complaint
from models.monitoring import AuditLog
from services.audit import ACTION_EVIDENCE_VERIFY, ACTION_VIEW, record_audit, verify_chain
from services.evidence import save_scan_evidence
from services.log_masking import SensitiveLogFilter, mask_log_text
from services.rate_limit import rate_limiter

SCRIPTS_DIR = PROJECT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from backup_resilex import run_backup  # noqa: E402
from fresh_demo_db import create_fresh_demo_database  # noqa: E402
from restore_resilex import BackupVerificationError, RestoreConflictError, run_restore  # noqa: E402


def _login_token(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _make_xlsx_bytes(headers: list[str], rows: list[list[object]]) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.append(headers)
    for r in rows:
        ws.append(r)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


@pytest.fixture()
def phase11_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide isolated SQLite DB, copied config/, evidence/, notices/, and TestClient."""
    rate_limiter.reset()
    tmp_config = tmp_path / "config"
    shutil.copytree(PROJECT_ROOT / "config", tmp_config)

    db_file = tmp_path / "phase11_test.db"
    evidence_dir = tmp_path / "evidence"
    notices_dir = tmp_path / "notices"
    backup_dir = tmp_path / "backups"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    notices_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    test_engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine, future=True)
    init_db(target_engine=test_engine)

    monkeypatch.setattr(settings, "CONFIG_DIR", str(tmp_config))
    monkeypatch.setattr(settings, "EVIDENCE_DIR", str(evidence_dir))
    monkeypatch.setattr(settings, "NOTICES_DIR", str(notices_dir))
    monkeypatch.setattr(settings, "BACKUP_DIR", str(backup_dir))
    monkeypatch.setattr(settings, "SECRET_KEY", "test-only-phase11-signing-secret")
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_LOGIN_PER_MIN", 30)
    monkeypatch.setattr(settings, "RATE_LIMIT_HEAVY_PER_MIN", 30)

    seed_cfg = Settings(
        _env_file=None,
        DATABASE_URL=f"sqlite:///{db_file.as_posix()}",
        SEED_ADMIN_USERNAME="admin",
        SEED_ADMIN_PASSWORD="Admin#Phase11!Password",
        SEED_OFFICER_USERNAME="officer",
        SEED_OFFICER_PASSWORD="Officer#Phase11!Password",
        SEED_VIEWER_USERNAME="viewer",
        SEED_VIEWER_PASSWORD="Viewer#Phase11!Password",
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
    try:
        with TestClient(app) as client:
            yield {
                "client": client,
                "SessionLocal": TestSessionLocal,
                "engine": test_engine,
                "db_file": db_file,
                "config_dir": tmp_config,
                "evidence_dir": evidence_dir,
                "notices_dir": notices_dir,
                "backup_dir": backup_dir,
                "tmp_path": tmp_path,
                "creds": {
                    "admin": ("admin", "Admin#Phase11!Password"),
                    "officer": ("officer", "Officer#Phase11!Password"),
                    "viewer": ("viewer", "Viewer#Phase11!Password"),
                },
            }
    finally:
        rate_limiter.reset()
        app.dependency_overrides.clear()
        test_engine.dispose()


def test_rate_limits_login_and_heavy_endpoints(phase11_env, monkeypatch: pytest.MonkeyPatch):
    client: TestClient = phase11_env["client"]
    creds = phase11_env["creds"]

    monkeypatch.setattr(settings, "RATE_LIMIT_LOGIN_PER_MIN", 2)
    monkeypatch.setattr(settings, "RATE_LIMIT_HEAVY_PER_MIN", 2)
    rate_limiter.reset()

    # 1 & 2 login succeed; 3rd login rate-limited (429)
    tok = _login_token(client, *creds["officer"])
    assert tok
    assert client.post("/api/auth/login", json={"username": "officer", "password": "wrong"}).status_code == 401
    limited_login = client.post("/api/auth/login", json={"username": "officer", "password": creds["officer"][1]})
    assert limited_login.status_code == 429
    assert "Retry-After" in limited_login.headers

    # Heavy endpoint: consolidated export allowed twice, 3rd returns 429
    hdr = _auth_headers(tok)
    assert client.get("/api/exports/consolidated?format=csv", headers=hdr).status_code == 200
    assert client.get("/api/exports/consolidated?format=csv", headers=hdr).status_code == 200
    limited_export = client.get("/api/exports/consolidated?format=csv", headers=hdr)
    assert limited_export.status_code == 429
    assert "Retry-After" in limited_export.headers


def test_upload_hardening_macrosheets_headers_rows_and_zip_bomb(monkeypatch: pytest.MonkeyPatch):
    # 1. Reject xlsx with xl/macrosheets/ entry
    base_xlsx = _make_xlsx_bytes(["Complaint ID", "Crime Additional Information"], [["C-1", "test.example"]])
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(base_xlsx), "r") as zin, zipfile.ZipFile(buf, "w") as zout:
        for item in zin.infolist():
            zout.writestr(item, zin.read(item.filename))
        zout.writestr("xl/macrosheets/sheet1.xml", b"<worksheet/>")
    with pytest.raises(IngestionValidationError, match="macro"):
        parse_tabular_bytes("bad_macro.xlsx", buf.getvalue())

    # 2. Reject control char in CSV header & oversized XLSX header (>200 chars)
    with pytest.raises(IngestionValidationError, match="control characters"):
        parse_tabular_bytes("bad_hdr.csv", b"Bad\x07Header,Info\n1,text\n")

    oversized_hdr_xlsx = _make_xlsx_bytes(["H" * 205, "Info"], [["1", "text"]])
    with pytest.raises(IngestionValidationError, match="200 characters"):
        parse_tabular_bytes("long_hdr.xlsx", oversized_hdr_xlsx)

    # 3. Reject row count exceeding MAX_UPLOAD_ROWS
    monkeypatch.setattr(settings, "MAX_UPLOAD_ROWS", 2)
    many_rows_csv = b"Complaint ID,Crime Additional Information\nC-1,a\nC-2,b\nC-3,c\n"
    with pytest.raises(IngestionValidationError, match="MAX_UPLOAD_ROWS"):
        parse_tabular_bytes("too_many.csv", many_rows_csv)

    # 4. Reject zip-bomb uncompressed limit (2 MB uncompressed entry inside small compressed xlsx)
    monkeypatch.setattr(settings, "MAX_XLSX_UNCOMPRESSED_MB", 1)
    monkeypatch.setattr(settings, "MAX_UPLOAD_ROWS", 10000)
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(base_xlsx), "r") as zin, zipfile.ZipFile(
        bomb_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for item in zin.infolist():
            zout.writestr(item, zin.read(item.filename))
        zout.writestr("xl/sharedStrings.xml", b"<sst>" + (b"A" * (2 * 1024 * 1024)) + b"</sst>")
    with pytest.raises(IngestionValidationError, match="uncompressed"):
        parse_tabular_bytes("bomb.xlsx", bomb_buf.getvalue())


def test_application_log_masking_and_security_headers(phase11_env):
    client: TestClient = phase11_env["client"]

    # Security response headers
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "no-referrer"

    api_resp = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": phase11_env["creds"]["admin"][1]},
    )
    assert api_resp.headers.get("Cache-Control") == "no-store"

    # Log masking filter scrubs phone, bank account, email, bearer token, and password
    raw = (
        "Caller +91-9876543210 victim@example.com acct 12345678901234 "
        "Authorization: Bearer abc.def.ghi password=MySecretPassword123"
    )
    scrubbed = mask_log_text(raw)
    assert "9876543210" not in scrubbed
    assert "victim@example.com" not in scrubbed
    assert "12345678901234" not in scrubbed
    assert "abc.def.ghi" not in scrubbed
    assert "MySecretPassword123" not in scrubbed

    flt = SensitiveLogFilter()
    rec = logging.LogRecord(
        name="resilex.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="User %s phone %s",
        args=("victim@example.com", "+91-9876543210"),
        exc_info=None,
    )
    assert flt.filter(rec) is True
    rendered = rec.getMessage()
    assert "victim@example.com" not in rendered
    assert "9876543210" not in rendered


def test_evidence_reverification_blocks_tampered_file_on_download(phase11_env):
    client: TestClient = phase11_env["client"]
    SessionLocal = phase11_env["SessionLocal"]
    evidence_dir: Path = phase11_env["evidence_dir"]
    officer_tok = _login_token(client, *phase11_env["creds"]["officer"])
    hdr = _auth_headers(officer_tok)

    with SessionLocal() as db:
        scan = Scan(
            url="https://fastprofit-india.example/vip-join",
            final_url="http://127.0.0.1:8001/mock-sites/fake_investment/index.html",
            is_demo_mock=True,
            scheme="https",
            http_status=200,
            page_title="Mock Page",
            accessed_at=datetime.now(timezone.utc),
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)

        saved = save_scan_evidence(
            db,
            scan=scan,
            screenshot_bytes=b"\x89PNG\r\n\x1a\nORIGINAL_PNG",
            html_text="<html><body>Mock</body></html>",
            visible_text="Mock",
            evidence_root=evidence_dir,
        )
        db.commit()
        scan_id = scan.id
        shot_ev = next(e for e in saved["evidence_rows"] if e.type == "screenshot")
        shot_id = shot_ev.id
        shot_path = Path(shot_ev.file_path)

    # Unmodified artifact serves 200 OK
    ok_dl = client.get(f"/api/scans/{scan_id}/evidence/{shot_id}/file", headers=hdr)
    assert ok_dl.status_code == 200
    assert ok_dl.content == b"\x89PNG\r\n\x1a\nORIGINAL_PNG"

    # Tamper 1 byte on disk -> download MUST fail 409 Conflict and log audit verification failure
    os.chmod(shot_path, stat.S_IWRITE | stat.S_IREAD)
    shot_path.write_bytes(b"\x89PNG\r\n\x1a\nTAMPERED_PNG")
    os.chmod(shot_path, stat.S_IREAD)

    bad_dl = client.get(f"/api/scans/{scan_id}/evidence/{shot_id}/file", headers=hdr)
    assert bad_dl.status_code == 409
    assert "integrity" in bad_dl.json()["detail"].lower()

    with SessionLocal() as db:
        verify_logs = db.execute(
            select(AuditLog).where(AuditLog.action == ACTION_EVIDENCE_VERIFY)
        ).scalars().all()
        assert any("false" in (row.details or "").lower() for row in verify_logs)


def test_localhost_binding_configuration():
    assert is_localhost_host(settings.APP_HOST) is True
    assert is_localhost_host("0.0.0.0") is False
    vite_cfg = (PROJECT_ROOT / "frontend" / "vite.config.js").read_text(encoding="utf-8")
    assert "host: '127.0.0.1'" in vite_cfg
    run_bat = (PROJECT_ROOT / "run.bat").read_text(encoding="utf-8")
    assert "--host 127.0.0.1" in run_bat
    run_sh = (PROJECT_ROOT / "run.sh").read_text(encoding="utf-8")
    assert "--host 127.0.0.1" in run_sh


def test_backup_and_safe_restore_procedure(phase11_env):
    SessionLocal = phase11_env["SessionLocal"]
    db_file: Path = phase11_env["db_file"]
    cfg_dir: Path = phase11_env["config_dir"]
    ev_dir: Path = phase11_env["evidence_dir"]
    not_dir: Path = phase11_env["notices_dir"]
    backup_root: Path = phase11_env["backup_dir"]

    with SessionLocal() as db:
        db.add(Complaint(complaint_id="BACKUP-KEEP-001", raw_text="original complaint text"))
        db.commit()

    ev_sub = ev_dir / "1"
    ev_sub.mkdir(parents=True, exist_ok=True)
    ev_file = ev_sub / "visible_text.txt"
    ev_file.write_text("evidence payload", encoding="utf-8")
    os.chmod(ev_file, stat.S_IREAD)
    (not_dir / "notice_1.txt").write_text("notice draft", encoding="utf-8")

    b_res = run_backup(
        db_path=db_file,
        config_dir=cfg_dir,
        evidence_dir=ev_dir,
        notices_dir=not_dir,
        backup_root=backup_root,
        make_zip=True,
    )
    assert b_res["status"] == "ok"
    assert b_res["database_backed_up"] is True
    b_dir = Path(str(b_res["backup_dir"]))
    b_zip = Path(str(b_res["zip_path"]))
    assert b_zip.is_file()

    # Refuses overwrite without explicit force=True
    with pytest.raises(RestoreConflictError, match="--force"):
        run_restore(
            backup_source=b_dir,
            db_path=db_file,
            config_dir=cfg_dir,
            evidence_dir=ev_dir,
            notices_dir=not_dir,
            force=False,
        )

    # Corrupted backup file fails SHA-256 verification before touching targets
    tampered_cfg = b_dir / "config" / "rules.yaml"
    tampered_cfg.write_text("# tampered\n", encoding="utf-8")
    with pytest.raises(BackupVerificationError, match="Checksum mismatch"):
        run_restore(
            backup_source=b_dir,
            db_path=db_file,
            config_dir=cfg_dir,
            evidence_dir=ev_dir,
            notices_dir=not_dir,
            force=True,
        )

    # Modify live DB, then restore from verified ZIP with force=True -> restores original DB row + creates snapshot
    with SessionLocal() as db:
        db.add(Complaint(complaint_id="POST-BACKUP-ROW", raw_text="later row"))
        db.commit()

    # Release SQLite handles before overwriting db_file
    phase11_env["engine"].dispose()

    r_res = run_restore(
        backup_source=b_zip,
        db_path=db_file,
        config_dir=cfg_dir,
        evidence_dir=ev_dir,
        notices_dir=not_dir,
        force=True,
    )
    assert r_res["status"] == "ok"
    assert r_res["database_restored"] is True
    assert r_res["pre_restore_db_snapshot"] is not None
    assert Path(str(r_res["pre_restore_db_snapshot"])).is_file()

    conn = sqlite3.connect(str(db_file))
    cids = [row[0] for row in conn.execute("SELECT complaint_id FROM complaints").fetchall()]
    conn.close()
    assert cids == ["BACKUP-KEEP-001"]


def test_fresh_demo_database_script_backs_up_never_deletes(phase11_env):
    tmp_path: Path = phase11_env["tmp_path"]
    target_db = tmp_path / "demo_target.db"
    backup_dir = tmp_path / "fresh_backups"

    # Build an existing DB containing a sentinel complaint
    eng = build_engine(f"sqlite:///{target_db.as_posix()}")
    init_db(target_engine=eng)
    Sess = sessionmaker(autocommit=False, autoflush=False, bind=eng, future=True)
    with Sess() as db:
        db.add(Complaint(complaint_id="SENTINEL-KEEP-999", raw_text="must be preserved in backup"))
        db.commit()
    eng.dispose()

    seed_cfg = Settings(
        _env_file=None,
        DATABASE_URL=f"sqlite:///{target_db.as_posix()}",
        SEED_ADMIN_USERNAME="admin",
        SEED_ADMIN_PASSWORD="Admin#Fresh!Password",
        SEED_OFFICER_USERNAME="officer",
        SEED_OFFICER_PASSWORD="Officer#Fresh!Password",
        SEED_VIEWER_USERNAME="viewer",
        SEED_VIEWER_PASSWORD="Viewer#Fresh!Password",
    )

    res = create_fresh_demo_database(
        db_path=target_db,
        backup_dir=backup_dir,
        runtime_settings=seed_cfg,
    )
    assert res["status"] == "ok"
    assert res["audit_chain"]["valid"] is True

    # Old database MUST be backed up AND archived (never deleted)
    backup_file = Path(str(res["verified_backup_path"]))
    archived_file = Path(str(res["archived_original_path"]))
    assert backup_file.is_file()
    assert archived_file.is_file()

    old_conn = sqlite3.connect(str(backup_file))
    old_cids = [r[0] for r in old_conn.execute("SELECT complaint_id FROM complaints").fetchall()]
    old_conn.close()
    assert old_cids == ["SENTINEL-KEEP-999"]

    # New DB starts clean with 0 complaints & 3 seeded users
    new_conn = sqlite3.connect(str(target_db))
    new_complaints = new_conn.execute("SELECT COUNT(*) FROM complaints").fetchone()[0]
    new_users = [r[0] for r in new_conn.execute("SELECT username FROM users ORDER BY username").fetchall()]
    new_conn.close()
    assert new_complaints == 0
    assert new_users == ["admin", "officer", "viewer"]


def test_audit_log_concurrent_writes_maintain_valid_chain(tmp_path: Path):
    db_file = tmp_path / "concurrent_audit.db"
    eng = build_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(target_engine=eng)
    Sess = sessionmaker(autocommit=False, autoflush=False, bind=eng, future=True)

    def _worker(worker_idx: int) -> None:
        for i in range(4):
            with Sess() as db:
                record_audit(
                    db,
                    user=f"officer_{worker_idx}",
                    action=ACTION_VIEW,
                    obj=f"concurrent:{worker_idx}:{i}",
                )

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(_worker, idx) for idx in range(10)]
        for fut in futures:
            fut.result()

    with Sess() as db:
        rows = db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
        assert len(rows) == 40
        prev_hashes = [r.previous_hash for r in rows]
        assert len(set(prev_hashes)) == 40
        chain = verify_chain(db)
        assert chain["valid"] is True, chain
        assert chain["checked_entries"] == 40
    eng.dispose()


def test_end_to_end_pipeline_on_temp_database(phase11_env):
    client: TestClient = phase11_env["client"]
    SessionLocal = phase11_env["SessionLocal"]
    evidence_dir: Path = phase11_env["evidence_dir"]
    creds = phase11_env["creds"]

    admin_tok = _login_token(client, *creds["admin"])
    officer_tok = _login_token(client, *creds["officer"])
    admin_hdr = _auth_headers(admin_tok)
    officer_hdr = _auth_headers(officer_tok)

    # 1. Import intel CSV
    intel_csv = (PROJECT_ROOT / "data" / "sample" / "intel_sample.csv").read_bytes()
    imp_res = client.post(
        "/api/intel/import",
        headers=admin_hdr,
        files={"file": ("intel_sample.csv", intel_csv, "text/csv")},
    )
    assert imp_res.status_code == 200, imp_res.text

    # 2. Upload complaint XLSX mentioning fastprofit-india.example
    xlsx_bytes = _make_xlsx_bytes(
        ["Complaint ID", "Crime Additional Information", "Suspect URL", "Category", "Amount Lost"],
        [
            [
                "E2E-2026-0001",
                "Victims asked to deposit INR 50000 at https://fastprofit-india.example/vip-join via Telegram @fastprofit_vip",
                "https://fastprofit-india.example/vip-join",
                "Fake Investment",
                50000,
            ]
        ],
    )
    up_res = client.post(
        "/api/ingestion/upload",
        headers=officer_hdr,
        data={"use_llm": "never"},
        files={"file": ("e2e_complaint.xlsx", xlsx_bytes, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    assert up_res.status_code == 200, up_res.text
    job_id = up_res.json()["job_id"]

    job_status = client.get(f"/api/ingestion/jobs/{job_id}", headers=officer_hdr).json()
    assert job_status["status"] == "completed", job_status

    # 3. Correlate & confirm domain status
    corr_res = client.post("/api/correlation/run", headers=officer_hdr)
    assert corr_res.status_code == 200, corr_res.text
    assert corr_res.json()["correlated_domains"] >= 1
    comps = client.get("/api/complaints", headers=officer_hdr).json()["items"]
    assert len(comps) == 1
    comp_pk = comps[0]["id"]

    # 4. Attach stored scan fixture from mock_sites/fake_investment
    mock_html = (PROJECT_ROOT / "data" / "mock_sites" / "fake_investment" / "index.html").read_text(encoding="utf-8")
    with SessionLocal() as db:
        scan = Scan(
            complaint_id=comp_pk,
            url="https://fastprofit-india.example/vip-join",
            final_url="http://127.0.0.1:8001/mock-sites/fake_investment/index.html",
            is_demo_mock=True,
            scheme="https",
            http_status=200,
            page_title="FastProfit India VIP",
            accessed_at=datetime.now(timezone.utc),
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)

        saved = save_scan_evidence(
            db,
            scan=scan,
            screenshot_bytes=b"\x89PNG\r\n\x1a\nE2E_SHOT",
            html_text=mock_html,
            visible_text="FastProfit India guaranteed returns 300% VIP quota invest now",
            evidence_root=evidence_dir,
        )
        db.commit()
        scan_id = scan.id
        ev_ids = [row.id for row in saved["evidence_rows"]]

    # 5. Risk scoring & classification
    score_res = client.post(
        f"/api/scans/{scan_id}/score",
        headers=officer_hdr,
        json={"use_llm": "never"},
    )
    assert score_res.status_code == 200, score_res.text
    scored = score_res.json()
    assert scored["triggered_count"] >= 1
    flag_decisions = {f["rule_id"]: "Confirmed" for f in scored["triggered_flags"]}

    # 6. Officer Review (Confirm)
    rev_res = client.post(
        f"/api/scans/{scan_id}/review",
        headers=officer_hdr,
        json={
            "action": "accept",
            "remarks": "E2E officer confirmed investment fraud pattern",
            "supporting_evidence_ids": ev_ids,
            "red_flag_decisions": flag_decisions,
        },
    )
    assert rev_res.status_code == 200, rev_res.text
    assert rev_res.json()["notice_enabled"] is True

    # 7. Notice generation (DOCX & PDF)
    notice_res = client.post(f"/api/scans/{scan_id}/notice", headers=officer_hdr)
    assert notice_res.status_code == 200, notice_res.text
    assert "DRAFT" in notice_res.json()["draft_banner"]

    # 8. Exports (24-field CSV + Case ZIP)
    csv_res = client.get("/api/exports/consolidated?format=csv&verified_only=true", headers=officer_hdr)
    assert csv_res.status_code == 200
    assert "E2E-2026-0001" in csv_res.text

    zip_res = client.get(f"/api/scans/{scan_id}/case-zip", headers=officer_hdr)
    assert zip_res.status_code == 200
    with zipfile.ZipFile(io.BytesIO(zip_res.content), "r") as zf:
        names = zf.namelist()
        assert "evidence/manifest.json" in names
        assert any(name.startswith("notice/") and name.endswith(".pdf") for name in names)

    # 9. Audit chain verification
    verify_res = client.get("/api/audit/verify", headers=officer_hdr)
    assert verify_res.status_code == 200
    assert verify_res.json()["valid"] is True
