"""Phase 5 tests: Domain Intelligence, Blacklist agent, DEMO DATA, GeoLite2 fallback, and Phase 4 email-handle fix."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path
import socket

import dns.exception
from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import inspect, select, text
from sqlalchemy.orm import sessionmaker

from agents.blacklist import (
    BL_CONFIRMED,
    BL_NOT_FOUND,
    BL_REPORTED,
    BL_SUSPECTED,
    BL_UNKNOWN,
    INDICATOR_DISCLAIMER,
    check_domain_blacklist,
)
from agents.domain_intel import lookup_domain_intelligence
from app.config import PROJECT_ROOT, Settings, settings
from app.main import app
from db.seed import seed_roles_and_users
from db.session import build_engine, get_db, init_db
from models.inspection import DomainInfo
from models.intake import Complaint, Indicator, IntelEntry
from models.monitoring import AuditLog
from services.audit import ACTION_BLACKLIST_CHECK, ACTION_DOMAIN_LOOKUP, verify_chain

INSPECTOR_SCRIPT = PROJECT_ROOT / "docker" / "playwright-inspector" / "inspect_page.py"


def _load_inspector_module():
    spec = importlib.util.spec_from_file_location("resilex_inspect_page_p5", INSPECTOR_SCRIPT)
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
def phase5_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide isolated SQLite DB, seeded users, and TestClient for Phase 5 tests."""
    db_file = tmp_path / "phase5_test.db"
    test_engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine, future=True)
    init_db(target_engine=test_engine)

    monkeypatch.setattr(settings, "SECRET_KEY", "test-only-phase5-signing-secret")
    monkeypatch.setattr(settings, "SESSION_TIMEOUT_MINUTES", 30)
    monkeypatch.setattr(settings, "GEOLITE2_ASN_PATH", str(tmp_path / "missing-GeoLite2-ASN.mmdb"))

    seed_cfg = Settings(
        _env_file=None,
        SEED_ADMIN_USERNAME="p5_admin",
        SEED_ADMIN_PASSWORD="TestAdmin!Pass#5",
        SEED_OFFICER_USERNAME="p5_officer",
        SEED_OFFICER_PASSWORD="TestOfficer!Pass#5",
        SEED_VIEWER_USERNAME="p5_viewer",
        SEED_VIEWER_PASSWORD="TestViewer!Pass#5",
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
                "tmp_path": tmp_path,
                "credentials": {
                    "admin": ("p5_admin", "TestAdmin!Pass#5"),
                    "officer": ("p5_officer", "TestOfficer!Pass#5"),
                    "viewer": ("p5_viewer", "TestViewer!Pass#5"),
                },
            }
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()


def test_phase4_contact_detector_ignores_at_inside_email() -> None:
    """Ensure Phase 4 contact detector does not extract @domain from email addresses."""
    mod = _load_inspector_module()

    class _FakePage:
        def evaluate(self, _script: str):
            return {
                "form_count": 1,
                "has_password": False,
                "input_meta": "",
                "button_meta": "",
            }

    visible_text = (
        "Support Email: vipdesk@fastprofit-india.example | "
        "Official Telegram: @vip_fastprofit_demo | Phone: +91 98400 11223"
    )
    elements = mod._detect_page_elements(_FakePage(), visible_text)
    samples = elements["contact_samples"]
    assert "vipdesk@fastprofit-india.example" in samples
    assert "@vip_fastprofit_demo" in samples
    assert "@fastprofit" not in samples
    assert "@fastprofit-india" not in samples


def test_sqlite_phase5_domain_info_migration(tmp_path: Path) -> None:
    """Verify init_db() safely adds Phase 5 columns to an existing SQLite domain_info table."""
    legacy_db = tmp_path / "legacy_pre_phase5.db"
    eng = build_engine(f"sqlite:///{legacy_db.as_posix()}")
    with eng.begin() as conn:
        conn.execute(text("CREATE TABLE domains (id INTEGER PRIMARY KEY AUTOINCREMENT, domain VARCHAR(255))"))
        conn.execute(text("CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, url VARCHAR(2048) NOT NULL, accessed_at DATETIME NOT NULL)"))
        conn.execute(
            text(
                "CREATE TABLE domain_info ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "domain_id INTEGER, "
                "scan_id INTEGER, "
                "registrar VARCHAR(255), "
                "checked_at DATETIME NOT NULL)"
            )
        )

    init_db(target_engine=eng)
    cols = {c["name"] for c in inspect(eng).get_columns("domain_info")}
    eng.dispose()
    assert {"domain_name", "domain_age_days", "ssl_valid_now", "is_demo_data", "lookup_status", "lookup_error"}.issubset(cols)


def test_demo_domain_intel_lookup_shared_infra_missing_geolite2_and_history(phase5_env) -> None:
    """Verify DEMO_MODE=true loads demo_domain_intel.yaml, shares infra, falls back ASN, and keeps snapshot history."""
    SessionLocal = phase5_env["session_factory"]
    missing_mmdb = phase5_env["tmp_path"] / "nonexistent.mmdb"

    with SessionLocal() as db:
        snap1 = lookup_domain_intelligence(
            db,
            "fastprofit-india.example",
            demo_mode=True,
            geolite2_path=missing_mmdb,
        )
        snap2 = lookup_domain_intelligence(
            db,
            "tn-wealthclub.example",
            demo_mode=True,
            geolite2_path=missing_mmdb,
        )
        snap1_second = lookup_domain_intelligence(
            db,
            "fastprofit-india.example",
            demo_mode=True,
            geolite2_path=missing_mmdb,
        )

        assert snap1.is_demo_data is True
        assert snap1.lookup_status == "demo"
        assert snap1.asn == "ASN unavailable"
        assert snap1.domain_age_days is not None and snap1.domain_age_days < 30
        assert snap1.registration_details["privacy_protected"] is True
        assert snap1.ssl_valid_now is True
        assert "Let's Encrypt" in (snap1.ssl_issuer or "")

        # Shared IP & nameservers between related scam domains for Phase 7 graph
        assert snap1.ip == snap2.ip == "198.51.100.42"
        assert snap1.nameservers == snap2.nameservers

        # Second lookup creates a new timestamped snapshot row (does not overwrite first)
        assert snap1_second.id != snap1.id
        all_fastprofit = db.execute(
            select(DomainInfo).where(DomainInfo.domain_name == "fastprofit-india.example")
        ).scalars().all()
        assert len(all_fastprofit) == 2


def test_blocked_tlds_private_ips_and_privacy_only_domain_sent(phase5_env) -> None:
    """Verify reserved TLDs / private IPs never trigger outbound lookups and only bare domain leaves machine."""
    SessionLocal = phase5_env["session_factory"]
    called_inputs: list[str] = []

    def _spy_rdap(dom: str, _timeout: float):
        called_inputs.append(dom)
        now = datetime.now(timezone.utc)
        return {
            "source": "rdap",
            "registrar": "Example Registrar",
            "created": now - timedelta(days=500),
            "expires": now + timedelta(days=300),
            "domain_status": "ok",
            "abuse_email": "abuse@example.org",
            "legal_email": "legal@example.org",
            "nameservers": ["ns1.public-example.org"],
            "registration_details": {"privacy_protected": False},
        }

    def _spy_dns(dom: str, _timeout: float):
        called_inputs.append(dom)
        return {
            "dns_records": {"A": ["93.184.216.34"], "AAAA": [], "NS": ["ns1.public-example.org"], "MX": [], "TXT": [], "CNAME": []},
            "nameservers": ["ns1.public-example.org"],
            "mx": [],
            "ip": "93.184.216.34",
            "timed_out": False,
        }

    def _spy_ssl(dom: str, _timeout: float):
        called_inputs.append(dom)
        now = datetime.now(timezone.utc)
        return {
            "ssl_issuer": "DigiCert Inc",
            "ssl_valid_from": now - timedelta(days=30),
            "ssl_valid_to": now + timedelta(days=60),
            "ssl_valid_now": True,
        }

    with SessionLocal() as db:
        for blocked in (
            "fastprofit-india.example",  # blocked when DEMO_MODE=false
            "sandbox.test",
            "broken.invalid",
            "printer.local",
            "intranet.internal",
            "192.168.1.10",
            "127.0.0.1",
            "10.0.0.5",
        ):
            snap = lookup_domain_intelligence(
                db,
                blocked,
                demo_mode=False,
                rdap_fn=_spy_rdap,
                dns_fn=_spy_dns,
                ssl_fn=_spy_ssl,
            )
            assert snap.lookup_status == "blocked"
            assert snap.is_demo_data is False
            assert "lookup failed" in (snap.lookup_error or "")
        assert called_inputs == []

        # Privacy test: passing URL with victim path/query must send ONLY bare domain name
        snap_pub = lookup_domain_intelligence(
            db,
            "https://public-benign.org/victim-complaint/aadhaar-9999?phone=9876543210",
            demo_mode=False,
            rdap_fn=_spy_rdap,
            dns_fn=_spy_dns,
            ssl_fn=_spy_ssl,
        )
        assert snap_pub.lookup_status == "ok"
        assert snap_pub.domain_age_days >= 499
        assert called_inputs == ["public-benign.org", "public-benign.org", "public-benign.org"]


def test_whois_fallback_lookup_timeout_and_failure_states(phase5_env) -> None:
    """Verify WHOIS fallback when RDAP fails, plus graceful timeout and lookup_failed states."""
    SessionLocal = phase5_env["session_factory"]
    now = datetime.now(timezone.utc)

    with SessionLocal() as db:
        # 1. RDAP fails -> WHOIS fallback succeeds
        snap_fb = lookup_domain_intelligence(
            db,
            "whois-fallback.org",
            demo_mode=False,
            rdap_fn=lambda _d, _t: (_ for _ in ()).throw(RuntimeError("RDAP 404")),
            whois_fn=lambda _d, _t: {
                "source": "whois",
                "registrar": "Fallback WHOIS Registrar",
                "created": now - timedelta(days=120),
                "expires": now + timedelta(days=245),
                "domain_status": "ok",
                "abuse_email": "abuse@fallback-reg.org",
                "legal_email": None,
                "nameservers": ["ns1.fallback.org"],
                "registration_details": {"source": "whois", "privacy_protected": False},
            },
            dns_fn=lambda _d, _t: {"dns_records": {"A": ["93.184.216.34"]}, "nameservers": ["ns1.fallback.org"], "mx": [], "ip": "93.184.216.34", "timed_out": False},
            ssl_fn=lambda _d, _t: {"ssl_issuer": None, "ssl_valid_from": None, "ssl_valid_to": None, "ssl_valid_now": None},
        )
        assert snap_fb.lookup_status == "ok"
        assert snap_fb.registrar == "Fallback WHOIS Registrar"
        assert snap_fb.asn == "ASN unavailable"

        # 2. Timeout across lookup channels -> graceful timeout state
        snap_to = lookup_domain_intelligence(
            db,
            "slow-timeout.org",
            demo_mode=False,
            rdap_fn=lambda _d, _t: (_ for _ in ()).throw(httpx.ReadTimeout("RDAP timed out")),
            whois_fn=lambda _d, _t: (_ for _ in ()).throw(TimeoutError("WHOIS timed out")),
            dns_fn=lambda _d, _t: (_ for _ in ()).throw(dns.exception.Timeout()),
            ssl_fn=lambda _d, _t: {"timed_out": True, "ssl_error": "SSL timeout"},
        )
        assert snap_to.lookup_status == "timeout"
        assert "lookup failed" in (snap_to.lookup_error or "")

        # 3. Non-timeout total failure -> graceful lookup_failed state
        snap_fail = lookup_domain_intelligence(
            db,
            "unresolvable-nonexistent.org",
            demo_mode=False,
            rdap_fn=lambda _d, _t: (_ for _ in ()).throw(RuntimeError("No RDAP")),
            whois_fn=lambda _d, _t: (_ for _ in ()).throw(RuntimeError("No WHOIS")),
            dns_fn=lambda _d, _t: {"dns_records": {}, "nameservers": [], "mx": [], "ip": None, "timed_out": False},
            ssl_fn=lambda _d, _t: {"ssl_error": "Connection failed"},
        )
        assert snap_fail.lookup_status == "lookup_failed"
        assert "lookup failed" in (snap_fail.lookup_error or "")


def test_live_benign_domain_lookup_skips_when_offline(phase5_env) -> None:
    """Prove live RDAP/WHOIS/DNS/SSL lookup works on google.com when online; skip automatically when offline."""
    try:
        sock = socket.create_connection(("google.com", 443), timeout=3.0)
        sock.close()
    except OSError:
        pytest.skip("Offline — skipping live google.com domain intelligence test.")

    SessionLocal = phase5_env["session_factory"]
    with SessionLocal() as db:
        snap = lookup_domain_intelligence(db, "google.com", demo_mode=False, timeout_sec=10.0)
        if snap.lookup_status == "timeout":
            pytest.skip("Network timed out during live google.com lookup.")

        assert snap.lookup_status == "ok"
        assert snap.is_demo_data is False
        assert snap.ip is not None
        assert len(snap.nameservers or []) > 0
        assert snap.ssl_issuer is not None
        assert snap.ssl_valid_now is True
        assert snap.asn == "ASN unavailable"  # GeoLite2 file absent in phase5_env


def test_blacklist_all_five_statuses_and_sources_yaml(phase5_env) -> None:
    """Verify all 5 blacklist statuses, sources.yaml handling, URLhaus Auth-Key check, and disclaimer."""
    SessionLocal = phase5_env["session_factory"]
    tmp_path = phase5_env["tmp_path"]

    with SessionLocal() as db:
        c1 = Complaint(complaint_id="BL-COMP-1", raw_text="Reported domain", suspect_fields={})
        db.add(c1)
        db.flush()
        db.add(Indicator(type="domain", value="prior-complaint-only.org", complaint_id=c1.id))

        db.add_all(
            [
                IntelEntry(
                    indicator="bl-confirmed.example",
                    indicator_type="domain",
                    list_type="blacklisted",
                    source="TN Cyber Crime Feed",
                    reason="Phishing portal",
                    reliability="High",
                    previous_action="Registrar takedown requested",
                    related_domains=["infra-helper.example"],
                ),
                IntelEntry(
                    indicator="rep-feed.example",
                    indicator_type="domain",
                    list_type="reported",
                    source="District Cell",
                    reason="Victim reports",
                    reliability="Medium",
                ),
                IntelEntry(
                    indicator="mon-suspect.example",
                    indicator_type="domain",
                    list_type="monitored",
                    source="Patrol Watchlist",
                    reason="Suspicious portal",
                    reliability="Medium",
                ),
                IntelEntry(
                    indicator="clean-benign.org",
                    indicator_type="domain",
                    list_type="whitelisted",
                    source="RBI Registry",
                    reason="Official site",
                    reliability="High",
                ),
            ]
        )
        db.commit()

        # 1. Confirmed Blacklisted (local)
        res_conf = check_domain_blacklist(db, "bl-confirmed.example")
        assert res_conf["status"] == BL_CONFIRMED
        assert res_conf["previous_action"] == "Registrar takedown requested"
        assert res_conf["indicator_disclaimer"] == INDICATOR_DISCLAIMER

        # 2. Reported (local intel OR prior complaint)
        res_rep_intel = check_domain_blacklist(db, "rep-feed.example")
        assert res_rep_intel["status"] == BL_REPORTED
        res_rep_comp = check_domain_blacklist(db, "prior-complaint-only.org")
        assert res_rep_comp["status"] == BL_REPORTED
        assert res_rep_comp["previous_internal_complaints"] == 1

        # 3. Suspected (monitored OR related_domains to blacklisted OR brand look-alike)
        res_sus_mon = check_domain_blacklist(db, "mon-suspect.example")
        assert res_sus_mon["status"] == BL_SUSPECTED
        res_sus_rel = check_domain_blacklist(db, "infra-helper.example")
        assert res_sus_rel["status"] == BL_SUSPECTED
        assert "bl-confirmed.example" in res_sus_rel["related_blacklisted_domains"]
        res_sus_look = check_domain_blacklist(db, "sb1-online-verify.example")
        assert res_sus_look["status"] == BL_SUSPECTED

        # 4. Not Found (clean or whitelisted)
        res_nf = check_domain_blacklist(db, "completely-clean-site.org")
        assert res_nf["status"] == BL_NOT_FOUND
        res_wl = check_domain_blacklist(db, "clean-benign.org")
        assert res_wl["status"] == BL_NOT_FOUND

        # 5. Unknown (URLhaus enabled in sources.yaml without Auth-Key -> Unknown; with key + mock hit -> Confirmed)
        custom_sources = tmp_path / "sources_urlhaus.yaml"
        custom_sources.write_text(
            "version: '1.0'\n"
            "sources:\n"
            "  - id: local_intel_csv\n"
            "    name: Local CSV\n"
            "    type: local_csv\n"
            "    enabled: true\n"
            "  - id: urlhaus\n"
            "    name: URLhaus\n"
            "    type: external_feed\n"
            "    enabled: true\n"
            "    url: https://urlhaus-api.abuse.ch/v1/\n",
            encoding="utf-8",
        )
        res_unk = check_domain_blacklist(
            db,
            "unknown-external.org",
            sources_path=custom_sources,
            urlhaus_auth_key="",
        )
        assert res_unk["status"] == BL_UNKNOWN

        res_uh_hit = check_domain_blacklist(
            db,
            "unknown-external.org",
            sources_path=custom_sources,
            urlhaus_auth_key="demo-key-123",
            urlhaus_fn=lambda dom, _k, _u: {"query_status": "ok", "urls": [f"https://{dom}/payload"]},
        )
        assert res_uh_hit["status"] == BL_CONFIRMED
        assert res_uh_hit["source"] == "URLhaus"


def test_phase5_api_endpoints_rbac_and_audit(phase5_env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify POST/GET /api/domain-intel and POST /api/blacklist/check RBAC, snapshot history, and audit log."""
    client: TestClient = phase5_env["client"]
    SessionLocal = phase5_env["session_factory"]
    admin_tok = _login_token(client, *phase5_env["credentials"]["admin"])
    officer_tok = _login_token(client, *phase5_env["credentials"]["officer"])
    viewer_tok = _login_token(client, *phase5_env["credentials"]["viewer"])

    monkeypatch.setattr(settings, "DEMO_MODE", True)

    # Viewer cannot run lookup or blacklist check
    assert (
        client.post(
            "/api/domain-intel/lookup",
            headers=_auth_headers(viewer_tok),
            json={"domain": "fastprofit-india.example"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/blacklist/check",
            headers=_auth_headers(viewer_tok),
            json={"domain": "fastprofit-india.example"},
        ).status_code
        == 403
    )

    # Officer runs lookup
    r_lookup = client.post(
        "/api/domain-intel/lookup",
        headers=_auth_headers(officer_tok),
        json={"domain": "fastprofit-india.example"},
    )
    assert r_lookup.status_code == 200, r_lookup.text
    body = r_lookup.json()
    assert body["domain"] == "fastprofit-india.example"
    assert body["latest_snapshot"]["is_demo_data"] is True
    assert body["latest_snapshot"]["asn"] == "ASN unavailable"
    assert body["blacklist"]["indicator_disclaimer"] == INDICATOR_DISCLAIMER

    # Viewer can inspect stored snapshot history via GET
    r_get = client.get("/api/domain-intel/fastprofit-india.example", headers=_auth_headers(viewer_tok))
    assert r_get.status_code == 200
    assert len(r_get.json()["history"]) == 1

    # Admin runs blacklist check directly
    r_bl = client.post(
        "/api/blacklist/check",
        headers=_auth_headers(admin_tok),
        json={"domain": "fastprofit-india.example"},
    )
    assert r_bl.status_code == 200

    with SessionLocal() as db:
        actions = [row.action for row in db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()]
        assert ACTION_DOMAIN_LOOKUP in actions
        assert ACTION_BLACKLIST_CHECK in actions
        assert verify_chain(db)["valid"] is True


def test_blacklist_counts_only_earlier_complaints_and_matches_correlation_new(phase5_env) -> None:
    """Verify Blacklist counts only earlier complaints and reports Not Found + First seen note on first complaint."""
    client: TestClient = phase5_env["client"]
    SessionLocal = phase5_env["session_factory"]
    admin_tok = _login_token(client, *phase5_env["credentials"]["admin"])

    with SessionLocal() as db:
        c1 = Complaint(complaint_id="BL-HIST-1", raw_text="Visit https://first-seen-bl.org/a", suspect_fields={})
        c2 = Complaint(complaint_id="BL-HIST-2", raw_text="Visit https://first-seen-bl.org/b", suspect_fields={})
        c3 = Complaint(complaint_id="BL-HIST-3", raw_text="Visit https://first-seen-bl.org/c", suspect_fields={})
        db.add_all([c1, c2, c3])
        db.flush()
        for comp in (c1, c2, c3):
            db.add(Indicator(type="domain", value="first-seen-bl.org", complaint_id=comp.id))
        db.commit()
        pks = (c1.id, c2.id, c3.id)

    # First complaint: Correlation is New, Blacklist is Not Found with 0 previous complaints and exact first-seen note
    corr_1 = client.get(f"/api/complaints/{pks[0]}", headers=_auth_headers(admin_tok)).json()
    assert corr_1["indicators"][0]["correlation_status"] == "New"

    bl_1 = client.get(
        f"/api/domain-intel/first-seen-bl.org?complaint_id={pks[0]}",
        headers=_auth_headers(admin_tok),
    ).json()["blacklist"]
    assert bl_1["status"] == BL_NOT_FOUND
    assert bl_1["previous_internal_complaints"] == 0
    assert bl_1["later_internal_complaints"] == 2
    assert bl_1["reason"] == "First seen in this complaint; appears in 2 later complaints"

    # Second complaint: 1 earlier, 1 later -> Reported
    bl_2 = client.get(
        f"/api/domain-intel/first-seen-bl.org?complaint_id={pks[1]}",
        headers=_auth_headers(admin_tok),
    ).json()["blacklist"]
    assert bl_2["status"] == BL_REPORTED
    assert bl_2["previous_internal_complaints"] == 1
    assert bl_2["later_internal_complaints"] == 1
    assert "Seen in 1 earlier complaint" in (bl_2["reason"] or "")
    assert "appears in 1 later complaint" in (bl_2["reason"] or "")

    # Third complaint: 2 earlier, 0 later -> Reported
    bl_3 = client.get(
        f"/api/domain-intel/first-seen-bl.org?complaint_id={pks[2]}",
        headers=_auth_headers(admin_tok),
    ).json()["blacklist"]
    assert bl_3["status"] == BL_REPORTED
    assert bl_3["previous_internal_complaints"] == 2
    assert bl_3["later_internal_complaints"] == 0
    assert bl_3["reason"] == "Seen in 2 earlier complaints"
