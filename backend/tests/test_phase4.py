"""Phase 4 tests: SSRF protection, Docker sandbox config, failure taxonomy, evidence vault, and mock sites."""

from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
from urllib.parse import urlparse

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import inspect, select, text
from sqlalchemy.orm import sessionmaker

from agents.web_inspect import (
    FAILURE_CATEGORIES,
    SCANNER_ERROR_STATUS,
    SSRFBlockedError,
    build_docker_run_command,
    inspect_url_and_save,
    run_container_inspection,
    validate_url_for_inspection,
)
from app.config import PROJECT_ROOT, Settings, load_demo_hosts_config, settings
from app.main import app
from db.seed import seed_roles_and_users
from db.session import build_engine, get_db, init_db
from models.assessment import Assessment, RedFlag
from models.inspection import Evidence, PaymentFinding, Scan
from models.intake import Complaint
from models.monitoring import AuditLog
from services.audit import ACTION_EVIDENCE_VERIFY, ACTION_EVIDENCE_VIEW, ACTION_SCAN_RUN, verify_chain
from services.evidence import verify_scan_evidence

INSPECTOR_SCRIPT = PROJECT_ROOT / "docker" / "playwright-inspector" / "inspect_page.py"


def _load_inspector_module():
    spec = importlib.util.spec_from_file_location("resilex_inspect_page", INSPECTOR_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _login_token(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def phase4_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide isolated SQLite DB, isolated evidence vault, seeded users, and TestClient."""
    db_file = tmp_path / "phase4_test.db"
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    test_engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine, future=True)
    init_db(target_engine=test_engine)

    monkeypatch.setattr(settings, "SECRET_KEY", "test-only-phase4-signing-secret")
    monkeypatch.setattr(settings, "SESSION_TIMEOUT_MINUTES", 30)
    monkeypatch.setattr(settings, "EVIDENCE_DIR", str(evidence_dir))

    seed_cfg = Settings(
        _env_file=None,
        SEED_ADMIN_USERNAME="p4_admin",
        SEED_ADMIN_PASSWORD="TestAdmin!Pass#4",
        SEED_OFFICER_USERNAME="p4_officer",
        SEED_OFFICER_PASSWORD="TestOfficer!Pass#4",
        SEED_VIEWER_USERNAME="p4_viewer",
        SEED_VIEWER_PASSWORD="TestViewer!Pass#4",
    )
    with TestSessionLocal() as seed_db:
        seed_roles_and_users(seed_db, runtime_settings=seed_cfg)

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
                "evidence_dir": evidence_dir,
                "credentials": {
                    "admin": ("p4_admin", "TestAdmin!Pass#4"),
                    "officer": ("p4_officer", "TestOfficer!Pass#4"),
                    "viewer": ("p4_viewer", "TestViewer!Pass#4"),
                },
            }
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()


def test_sqlite_phase4_scan_columns_migration(tmp_path: Path) -> None:
    """Verify init_db() safely adds complaint_id and is_demo_mock to legacy SQLite scans table."""
    legacy_db = tmp_path / "legacy_pre_phase4.db"
    eng = build_engine(f"sqlite:///{legacy_db.as_posix()}")
    with eng.begin() as conn:
        conn.execute(text("CREATE TABLE domains (id INTEGER PRIMARY KEY AUTOINCREMENT, domain VARCHAR(255))"))
        conn.execute(text("CREATE TABLE complaints (id INTEGER PRIMARY KEY AUTOINCREMENT, complaint_id VARCHAR(128))"))
        conn.execute(
            text(
                "CREATE TABLE scans ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "domain_id INTEGER, "
                "url VARCHAR(2048) NOT NULL, "
                "accessed_at DATETIME NOT NULL)"
            )
        )

    init_db(target_engine=eng)
    cols = {c["name"] for c in inspect(eng).get_columns("scans")}
    eng.dispose()
    assert {"complaint_id", "is_demo_mock"}.issubset(cols)


def test_ssrf_blocks_private_loopback_link_local_and_bad_schemes_when_demo_off() -> None:
    """With DEMO_MODE=false, all loopback, private, link-local, non-http schemes, and mock URLs must be blocked."""
    blocked_urls = [
        "file:///etc/passwd",
        "ftp://fastprofit-india.example/file",
        "javascript:alert(1)",
        "http://user:pass@public.example/",
        "http://127.0.0.1:8001/health",
        "http://127.0.0.1:8001/mock-sites/fake_investment/index.html",
        "http://localhost:8001/mock-sites/fake_investment/index.html",
        "http://[::1]/",
        "http://10.0.0.1/admin",
        "http://172.16.0.1/internal",
        "http://172.31.255.254/internal",
        "http://192.168.1.1/router",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.internal/computeMetadata",
    ]
    for bad_url in blocked_urls:
        with pytest.raises(SSRFBlockedError):
            validate_url_for_inspection(bad_url, demo_mode=False)

    # DNS resolution returning private or IPv4-mapped loopback IP must also be refused
    for private_ip in ("127.0.0.1", "10.20.30.40", "172.20.0.5", "192.168.0.10", "169.254.169.254", "::ffff:127.0.0.1"):
        with pytest.raises(SSRFBlockedError):
            validate_url_for_inspection(
                "https://rebind-test.example/login",
                demo_mode=False,
                resolver=lambda _h, _p, ip=private_ip: [ip],
            )

    # Fictional .example domains fail DNS resolution cleanly when DEMO_MODE=false
    def _fail_dns(_host: str, _port: int) -> list[str]:
        raise socket.gaierror("Name or service not known")

    target = validate_url_for_inspection(
        "https://fastprofit-india.example",
        demo_mode=False,
        resolver=_fail_dns,
    )
    assert target.dns_failed is True
    assert target.is_demo_mock is False


def test_ssrf_demo_mode_allowlist_permits_only_mock_sites() -> None:
    """With DEMO_MODE=true, ONLY configured local mock sites are allowed; other local/private addresses stay blocked."""
    # Allowed demo domains & explicit mock paths
    demo_target = validate_url_for_inspection("https://fastprofit-india.example", demo_mode=True, app_port=8001)
    assert demo_target.is_demo_mock is True
    assert demo_target.dns_failed is False
    assert demo_target.host_target_url == "http://127.0.0.1:8001/mock-sites/fake_investment/index.html"
    assert demo_target.container_target_url == "http://host.docker.internal:8001/mock-sites/fake_investment/index.html"

    direct_mock = validate_url_for_inspection(
        "http://127.0.0.1:8001/mock-sites/fake_bank_login/index.html",
        demo_mode=True,
        app_port=8001,
    )
    assert direct_mock.is_demo_mock is True

    # Non-mock localhost APIs/ports and private networks MUST STILL BE BLOCKED even when DEMO_MODE=true
    still_blocked = [
        "http://127.0.0.1:8001/api/audit",
        "http://127.0.0.1:11434/api/tags",
        "http://localhost:5173/",
        "http://127.0.0.1:8001/mock-sites/unknown_site/index.html",
        "http://127.0.0.1:8001/mock-sites/fake_investment/../../.env",
        "http://10.0.0.1/",
        "http://172.16.5.5/",
        "http://192.168.1.50/",
        "http://169.254.169.254/latest/meta-data/",
    ]
    for bad_url in still_blocked:
        with pytest.raises(SSRFBlockedError):
            validate_url_for_inspection(bad_url, demo_mode=True, app_port=8001)


def test_mock_sites_and_demo_hosts_yaml_gating(phase4_env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify all 4 mock sites have DEMO MOCK footer and are served only when DEMO_MODE=true."""
    client: TestClient = phase4_env["client"]
    demo_hosts = load_demo_hosts_config()
    assert "fastprofit-india.example" in demo_hosts
    assert "sbi-kyc-helpdesk.example" in demo_hosts
    assert "kuber-cash-loan.example" in demo_hosts
    assert "bharat-usdt-desk.example" in demo_hosts

    for slug in ("fake_investment", "fake_bank_login", "fake_loan_app", "crypto_payment"):
        html_file = PROJECT_ROOT / "data" / "mock_sites" / slug / "index.html"
        assert html_file.is_file(), f"Missing mock site: {html_file}"
        text_body = html_file.read_text(encoding="utf-8")
        assert "DEMO MOCK" in text_body

        monkeypatch.setattr(settings, "DEMO_MODE", False)
        resp_off = client.get(f"/mock-sites/{slug}/index.html")
        assert resp_off.status_code == 404

        monkeypatch.setattr(settings, "DEMO_MODE", True)
        resp_on = client.get(f"/mock-sites/{slug}/index.html")
        assert resp_on.status_code == 200
        assert "DEMO MOCK" in resp_on.text


def test_all_ten_failure_classifications_covered() -> None:
    """Verify all 10 failure categories are classified accurately by the inspector helper."""
    inspector_mod = _load_inspector_module()
    classify = inspector_mod._classify_failure

    cases = [
        ({"http_status": 404, "title": "Not Found", "visible_text": "404", "error_message": "", "final_url": "https://a.example"}, "page unavailable"),
        ({"http_status": 401, "title": "Login", "visible_text": "Sign in to continue", "error_message": "", "final_url": "https://a.example/login"}, "login required"),
        ({"http_status": 200, "title": "Profile", "visible_text": "This account is private. Follow to see photos.", "error_message": "", "final_url": "https://a.example/u"}, "private profile"),
        ({"http_status": 200, "title": "Suspended", "visible_text": "Account has been suspended for policy violations.", "error_message": "", "final_url": "https://a.example/u"}, "account suspended"),
        ({"http_status": 403, "title": "Forbidden", "visible_text": "403 Forbidden - Access Denied", "error_message": "", "final_url": "https://a.example"}, "access denied"),
        ({"http_status": 403, "title": "Just a moment...", "visible_text": "Verify you are human before continuing", "error_message": "", "final_url": "https://a.example"}, "CAPTCHA or bot protection"),
        ({"http_status": 451, "title": "Unavailable", "visible_text": "This service is not available in your country.", "error_message": "", "final_url": "https://a.example"}, "geo-blocked"),
        ({"http_status": None, "title": "", "visible_text": "", "error_message": "timeout: Page.goto Timeout 15000ms exceeded", "final_url": "https://a.example"}, "timeout"),
        ({"http_status": 200, "title": "Expired", "visible_text": "This domain has expired. Renew this domain now.", "error_message": "", "final_url": "https://a.example"}, "domain expired"),
        ({"http_status": None, "title": "", "visible_text": "", "error_message": "net::ERR_NAME_NOT_RESOLVED at https://a.example", "final_url": "https://a.example"}, "DNS resolution failure"),
    ]
    seen_labels = set()
    for kwargs, expected in cases:
        actual = classify(**kwargs)
        assert actual == expected, f"Expected {expected}, got {actual} for {kwargs}"
        seen_labels.add(actual)

    assert set(FAILURE_CATEGORIES) == seen_labels


def test_docker_sandbox_command_and_inspector_passive_guards() -> None:
    """Verify Docker container hardening flags and passive read-only Playwright guards."""
    target = validate_url_for_inspection("https://fastprofit-india.example", demo_mode=True, app_port=8001)
    cmd = build_docker_run_command(
        container_name="resilex-scan-test",
        target=target,
        staging_dir=Path("."),
    )
    assert "--rm" in cmd
    assert "--memory" in cmd
    assert "--cap-drop" in cmd and "ALL" in cmd
    assert "no-new-privileges:true" in cmd
    assert "--pids-limit" in cmd

    inspector_src = INSPECTOR_SCRIPT.read_text(encoding="utf-8")
    assert "accept_downloads=False" in inspector_src
    assert 'method not in {"GET", "HEAD"}' in inspector_src
    assert "HTMLFormElement.prototype.submit" in inspector_src


def test_evidence_vault_readonly_manifest_tamper_detection_and_api_rbac(
    phase4_env,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify write-once evidence locking, manifest SHA-256 verification, tamper detection, and API RBAC."""
    client: TestClient = phase4_env["client"]
    SessionLocal = phase4_env["session_factory"]
    admin_tok = _login_token(client, *phase4_env["credentials"]["admin"])
    officer_tok = _login_token(client, *phase4_env["credentials"]["officer"])
    viewer_tok = _login_token(client, *phase4_env["credentials"]["viewer"])

    monkeypatch.setattr(settings, "DEMO_MODE", True)

    with SessionLocal() as db:
        comp = Complaint(complaint_id="P4-CASE-001", raw_text="Visit https://fastprofit-india.example", suspect_fields={})
        db.add(comp)
        db.commit()
        comp_pk = comp.id

    def _fake_runner(target):
        return {
            "final_url": target.host_target_url,
            "scheme": "https",
            "http_status": 200,
            "redirects": ["https://fastprofit-india.example", target.host_target_url],
            "page_title": "FastProfit India VIP Desk - Guaranteed 400% Monthly Returns",
            "visible_text": "Guaranteed returns! Register & Pay Now via UPI fastprofit.desk@ybl DEMO MOCK",
            "html": "<html><body><h1>DEMO MOCK</h1></body></html>",
            "page_elements": {
                "registration_form": True,
                "login_page": True,
                "payment_page": True,
                "contact_info": True,
                "contact_samples": ["fastprofit.desk@ybl"],
                "suspicious_claims": ["guaranteed returns"],
                "form_count": 1,
            },
            "failure_reason": None,
            "screenshot_bytes": b"\x89PNG\r\n\x1a\nFAKE_PNG_DATA_FOR_VAULT_TEST",
        }

    monkeypatch.setattr("agents.web_inspect.run_container_inspection", _fake_runner)

    # Viewer cannot start a scan
    v_post = client.post(
        "/api/scans",
        headers=_auth_headers(viewer_tok),
        json={"url": "https://fastprofit-india.example", "complaint_id": comp_pk},
    )
    assert v_post.status_code == 403

    # Officer runs scan
    o_post = client.post(
        "/api/scans",
        headers=_auth_headers(officer_tok),
        json={"url": "https://fastprofit-india.example", "complaint_id": comp_pk},
    )
    assert o_post.status_code == 200, o_post.text
    scan_data = o_post.json()
    scan_id = scan_data["id"]
    assert scan_data["is_demo_mock"] is True
    assert scan_data["http_status"] == 200
    assert scan_data["page_elements"]["payment_page"] is True
    assert len(scan_data["evidence_items"]) == 3

    screenshot_ev = next(ev for ev in scan_data["evidence_items"] if ev["type"] == "screenshot")
    screenshot_path = Path(screenshot_ev["file_path"])
    manifest_path = screenshot_path.parent / "manifest.json"
    assert screenshot_path.is_file()
    assert manifest_path.is_file()

    # Read-only attribute must be set on evidence & manifest
    assert not (screenshot_path.stat().st_mode & stat.S_IWRITE)
    assert not (manifest_path.stat().st_mode & stat.S_IWRITE)

    # Viewer cannot download evidence file or verify evidence
    assert client.get(f"/api/scans/{scan_id}/evidence/{screenshot_ev['id']}/file", headers=_auth_headers(viewer_tok)).status_code == 403
    assert client.post(f"/api/scans/{scan_id}/verify", headers=_auth_headers(viewer_tok)).status_code == 403

    # Officer can fetch screenshot and verify evidence cleanly
    img_resp = client.get(f"/api/scans/{scan_id}/evidence/{screenshot_ev['id']}/file", headers=_auth_headers(officer_tok))
    assert img_resp.status_code == 200
    assert img_resp.content.startswith(b"\x89PNG")

    ver_ok = client.post(f"/api/scans/{scan_id}/verify", headers=_auth_headers(admin_tok))
    assert ver_ok.status_code == 200
    assert ver_ok.json()["valid"] is True
    assert ver_ok.json()["tampered_files"] == []

    # SSRF block via API returns 400
    ssrf_resp = client.post(
        "/api/scans",
        headers=_auth_headers(officer_tok),
        json={"url": "http://169.254.169.254/latest/meta-data/"},
    )
    assert ssrf_resp.status_code == 400

    # DNS resolution failure for fictional .example when DEMO_MODE=false is recorded cleanly
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr("agents.web_inspect._default_resolver", lambda _h, _p: (_ for _ in ()).throw(socket.gaierror("not found")))
    dns_resp = client.post(
        "/api/scans",
        headers=_auth_headers(officer_tok),
        json={"url": "https://unknown-scam-site.example", "complaint_id": comp_pk},
    )
    assert dns_resp.status_code == 200
    assert dns_resp.json()["failure_reason"] == "DNS resolution failure"

    # Tamper test: temporarily unlock screenshot.png, modify bytes, and verify tamper is caught
    os.chmod(screenshot_path, stat.S_IWRITE | stat.S_IREAD)
    screenshot_path.write_bytes(b"TAMPERED_BYTES")
    ver_bad = client.post(f"/api/scans/{scan_id}/verify", headers=_auth_headers(admin_tok))
    assert ver_bad.status_code == 200
    ver_bad_json = ver_bad.json()
    assert ver_bad_json["valid"] is False
    assert "screenshot.png" in ver_bad_json["tampered_files"]

    # Check audit log entries and hash chain integrity
    with SessionLocal() as db:
        actions = [row.action for row in db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()]
        assert ACTION_SCAN_RUN in actions
        assert ACTION_EVIDENCE_VIEW in actions
        assert ACTION_EVIDENCE_VERIFY in actions
        assert verify_chain(db)["valid"] is True


def test_real_docker_playwright_scan_against_local_mock_site(phase4_env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run a real ephemeral Docker Playwright scan against a local mock-sites HTTP server."""
    import http.server
    import threading

    mock_root = PROJECT_ROOT / "data" / "mock_sites"

    class _MockSiteHandler(http.server.SimpleHTTPRequestHandler):
        def translate_path(self, path: str) -> str:
            parsed_path = urlparse(path).path
            if parsed_path.startswith("/mock-sites/"):
                rel = parsed_path[len("/mock-sites/") :].lstrip("/")
                return str((mock_root / rel).resolve())
            return str((mock_root / "nonexistent").resolve())

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), _MockSiteHandler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        monkeypatch.setattr(settings, "DEMO_MODE", True)
        monkeypatch.setattr(settings, "APP_PORT", port)
        target = validate_url_for_inspection("https://fastprofit-india.example", demo_mode=True, app_port=port)
        outcome = run_container_inspection(target)

        assert outcome["http_status"] == 200
        assert outcome["failure_reason"] is None
        assert "FastProfit India" in (outcome["page_title"] or "")
        assert "DEMO MOCK" in (outcome["visible_text"] or "")
        assert outcome["screenshot_bytes"] is not None and outcome["screenshot_bytes"].startswith(b"\x89PNG")
        assert outcome["page_elements"]["registration_form"] is True
        assert outcome["page_elements"]["payment_page"] is True
        assert "guaranteed returns" in outcome["page_elements"]["suspicious_claims"]
    finally:
        server.shutdown()
        server.server_close()


def test_scanner_error_stopped_docker_and_missing_cli(
    phase4_env,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stopped Docker daemon or missing CLI produces Scanner error, no evidence files, and no risk scoring."""
    client: TestClient = phase4_env["client"]
    SessionLocal = phase4_env["session_factory"]
    evidence_root: Path = phase4_env["evidence_dir"]
    officer_tok = _login_token(client, *phase4_env["credentials"]["officer"])

    monkeypatch.setattr(settings, "DEMO_MODE", True)

    with SessionLocal() as db:
        comp = Complaint(complaint_id="P4-ERR-001", raw_text="Visit https://fastprofit-india.example", suspect_fields={})
        db.add(comp)
        db.commit()
        comp_pk = comp.id

    def _stopped_docker_run(cmd, **kwargs):
        if cmd[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
        return subprocess.CompletedProcess(
            cmd,
            125,
            stdout="",
            stderr="docker: error during connect: open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.",
        )

    monkeypatch.setattr("agents.web_inspect.subprocess.run", _stopped_docker_run)

    resp = client.post(
        "/api/scans",
        headers=_auth_headers(officer_tok),
        json={"url": "https://fastprofit-india.example", "complaint_id": comp_pk},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["failure_reason"] == SCANNER_ERROR_STATUS
    assert body["failure_reason"] != "page unavailable"
    assert "Docker is not running" in (body["scanner_error_message"] or "")
    assert body["visible_text_preview"] is None
    assert body["evidence_items"] == []
    assert not (evidence_root / str(body["id"])).exists()

    # Risk scoring and failure statistics must exclude Scanner error
    score_resp = client.post(f"/api/scans/{body['id']}/score", headers=_auth_headers(officer_tok))
    assert score_resp.status_code == 409
    comp_risk = client.get(f"/api/complaints/{comp_pk}/risk", headers=_auth_headers(officer_tok))
    assert comp_risk.status_code == 200
    assert comp_risk.json()["assessment"] is None

    scans_list = client.get(f"/api/scans?complaint_id={comp_pk}", headers=_auth_headers(officer_tok))
    assert scans_list.status_code == 200
    list_json = scans_list.json()
    assert list_json["total"] == 1
    assert list_json["website_failures_count"] == 0
    assert list_json["failure_counts"] == {}

    with SessionLocal() as db:
        assert db.execute(select(Evidence)).scalars().all() == []
        assert db.execute(select(Assessment)).scalars().all() == []
        assert db.execute(select(RedFlag)).scalars().all() == []
        assert db.execute(select(PaymentFinding)).scalars().all() == []

    # Missing Docker CLI also records Scanner error rather than crashing or faking page unavailable
    def _missing_docker_cli(cmd, **kwargs):
        raise FileNotFoundError("docker not found")

    monkeypatch.setattr("agents.web_inspect.subprocess.run", _missing_docker_cli)
    resp_cli = client.post(
        "/api/scans",
        headers=_auth_headers(officer_tok),
        json={"url": "https://fastprofit-india.example", "complaint_id": comp_pk},
    )
    assert resp_cli.status_code == 200
    cli_body = resp_cli.json()
    assert cli_body["failure_reason"] == SCANNER_ERROR_STATUS
    assert "Docker CLI is not installed" in (cli_body["scanner_error_message"] or "")
    assert cli_body["evidence_items"] == []


def test_real_page_unavailable_distinct_from_scanner_error(
    phase4_env,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When Docker runs cleanly and the site returns HTTP 404, keep classifying it as 'page unavailable'."""
    client: TestClient = phase4_env["client"]
    SessionLocal = phase4_env["session_factory"]
    officer_tok = _login_token(client, *phase4_env["credentials"]["officer"])

    monkeypatch.setattr(settings, "DEMO_MODE", True)

    with SessionLocal() as db:
        comp = Complaint(complaint_id="P4-UNAVAIL-001", raw_text="Visit https://fastprofit-india.example", suspect_fields={})
        db.add(comp)
        db.commit()
        comp_pk = comp.id

    def _container_404_run(cmd, **kwargs):
        if cmd[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        payload = {
            "final_url": "http://host.docker.internal:8001/mock-sites/fake_investment.html",
            "scheme": "https",
            "http_status": 404,
            "redirects": [],
            "page_title": "404 Not Found",
            "visible_text": "HTTP 404 Page Not Found on server.",
            "html": "<html><title>404 Not Found</title><body>Page Not Found</body></html>",
            "page_elements": {
                "registration_form": False,
                "login_page": False,
                "payment_page": False,
                "contact_info": False,
                "contact_samples": [],
                "suspicious_claims": [],
                "form_count": 0,
            },
            "failure_reason": "page unavailable",
        }
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")

    monkeypatch.setattr("agents.web_inspect.subprocess.run", _container_404_run)

    resp = client.post(
        "/api/scans",
        headers=_auth_headers(officer_tok),
        json={"url": "https://fastprofit-india.example", "complaint_id": comp_pk},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["failure_reason"] == "page unavailable"
    assert body["scanner_error_message"] is None
    assert body["http_status"] == 404
    assert len(body["evidence_items"]) >= 2

    scans_list = client.get(f"/api/scans?complaint_id={comp_pk}", headers=_auth_headers(officer_tok))
    list_json = scans_list.json()
    assert list_json["website_failures_count"] == 1
    assert list_json["failure_counts"] == {"page unavailable": 1}

    comp_risk = client.get(f"/api/complaints/{comp_pk}/risk", headers=_auth_headers(officer_tok))
    assert comp_risk.status_code == 200
    assert comp_risk.json()["assessment"] is not None


def test_docker_preflight_endpoint_states(
    phase4_env,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify GET /api/scans/preflight reports running, stopped daemon, and missing CLI cleanly."""
    client: TestClient = phase4_env["client"]
    officer_tok = _login_token(client, *phase4_env["credentials"]["officer"])

    monkeypatch.setattr(
        "agents.web_inspect.subprocess.run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="27.3.1\n", stderr=""),
    )
    ok = client.get("/api/scans/preflight", headers=_auth_headers(officer_tok))
    assert ok.status_code == 200
    assert ok.json()["ready"] is True
    assert ok.json()["status"] == "running"
    assert ok.json()["server_version"] == "27.3.1"

    monkeypatch.setattr(
        "agents.web_inspect.subprocess.run",
        lambda cmd, **kw: subprocess.CompletedProcess(
            cmd,
            1,
            stdout="",
            stderr="Cannot connect to the Docker daemon at npipe:////./pipe/dockerDesktopLinuxEngine.",
        ),
    )
    stopped = client.get("/api/scans/preflight", headers=_auth_headers(officer_tok))
    assert stopped.status_code == 200
    assert stopped.json()["ready"] is False
    assert stopped.json()["status"] == "not_running"
    assert "Docker is not running" in stopped.json()["message"]

    def _no_cli(cmd, **kw):
        raise FileNotFoundError("docker not found")

    monkeypatch.setattr("agents.web_inspect.subprocess.run", _no_cli)
    missing = client.get("/api/scans/preflight", headers=_auth_headers(officer_tok))
    assert missing.status_code == 200
    assert missing.json()["ready"] is False
    assert missing.json()["status"] == "not_installed"
