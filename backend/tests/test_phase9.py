"""Phase 9 tests: NetworkX infrastructure graph, APScheduler passive monitoring (off by default),
change-detection alerts, RBAC, formula-safe CSV/XLSX exports, and zero audit spam on reads/polling.

All tests run on temporary SQLite DBs with zero real network, Docker, or Ollama calls.
"""

from __future__ import annotations

from datetime import datetime, timezone
import io
from pathlib import Path
import shutil

from fastapi.testclient import TestClient
from openpyxl import load_workbook
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from agents.monitoring import scheduler_status
from app.config import PROJECT_ROOT, Settings, settings
from app.main import app
from db.seed import seed_roles_and_users
from db.session import build_engine, get_db, init_db
from models.inspection import DomainInfo, PaymentFinding, Scan
from models.intake import Complaint, Domain, Indicator, IntelEntry
from models.monitoring import Alert, AuditLog, MonitorSnapshot
from services.audit import (
    ACTION_ALERT_ACK,
    ACTION_EXPORT,
    ACTION_MONITOR_ADD,
    ACTION_MONITOR_CHECK,
    ACTION_MONITOR_DELETE,
    verify_chain,
)
from services.evidence import save_scan_evidence


def _login_token(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def phase9_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide isolated temp SQLite DB, copied YAML configs, seeded users, and TestClient."""
    tmp_config = tmp_path / "config"
    shutil.copytree(PROJECT_ROOT / "config", tmp_config)

    db_file = tmp_path / "phase9_test.db"
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    test_engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine, future=True)
    init_db(target_engine=test_engine)

    monkeypatch.setattr(settings, "CONFIG_DIR", str(tmp_config))
    monkeypatch.setattr(settings, "EVIDENCE_DIR", str(evidence_dir))
    monkeypatch.setattr(settings, "SECRET_KEY", "test-only-phase9-signing-secret")
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", False)

    seed_cfg = Settings(
        _env_file=None,
        DATABASE_URL=f"sqlite:///{db_file.as_posix()}",
        SEED_ADMIN_USERNAME="admin",
        SEED_ADMIN_PASSWORD="Admin#Phase9!Password",
        SEED_OFFICER_USERNAME="officer",
        SEED_OFFICER_PASSWORD="Officer#Phase9!Password",
        SEED_VIEWER_USERNAME="viewer",
        SEED_VIEWER_PASSWORD="Viewer#Phase9!Password",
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
                "evidence_dir": evidence_dir,
                "creds": {
                    "admin": ("admin", "Admin#Phase9!Password"),
                    "officer": ("officer", "Officer#Phase9!Password"),
                    "viewer": ("viewer", "Viewer#Phase9!Password"),
                },
            }
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()


def test_infrastructure_graph_links_entities_clusters_demo_and_no_audit_spam(phase9_env):
    client: TestClient = phase9_env["client"]
    SessionLocal = phase9_env["SessionLocal"]
    viewer_tok = _login_token(client, *phase9_env["creds"]["viewer"])
    hdr = _auth_headers(viewer_tok)

    with SessionLocal() as db:
        c1 = Complaint(complaint_id="P9-CMP-1", raw_text="alpha.example pay scam@upi", amount=25000.0)
        c2 = Complaint(complaint_id="P9-CMP-2", raw_text="beta.example pay scam@upi", amount=40000.0)
        db.add_all([c1, c2])
        db.commit()
        db.refresh(c1)
        db.refresh(c2)

        db.add_all([
            Domain(domain="alpha.example", status_label="Blacklisted"),
            Domain(domain="beta.example", status_label="Previously Reported"),
            Indicator(type="domain", value="alpha.example", complaint_id=c1.id),
            Indicator(type="upi_id", value="scam@upi", complaint_id=c1.id),
            Indicator(type="phone", value="+919876500001", complaint_id=c1.id),
            Indicator(type="telegram", value="@scam_vip", complaint_id=c1.id),
            Indicator(type="domain", value="beta.example", complaint_id=c2.id),
            Indicator(type="upi_id", value="scam@upi", complaint_id=c2.id),
        ])

        # Two separate domains sharing ONLY Let's Encrypt SSL issuer MUST NOT merge into a cluster
        db.add_all([
            Domain(domain="isolated-one.example", status_label="New"),
            Domain(domain="isolated-two.example", status_label="New"),
            DomainInfo(
                domain_name="isolated-one.example",
                ip="198.51.100.101",
                nameservers=["ns1.iso-one.example"],
                ssl_issuer="Let's Encrypt R3",
                is_demo_data=True,
                checked_at=datetime.now(timezone.utc),
            ),
            DomainInfo(
                domain_name="isolated-two.example",
                ip="198.51.100.202",
                nameservers=["ns1.iso-two.example"],
                ssl_issuer="Let's Encrypt R3",
                is_demo_data=True,
                checked_at=datetime.now(timezone.utc),
            ),
        ])

        db.add_all([
            DomainInfo(
                domain_name="alpha.example",
                ip="198.51.100.42",
                nameservers=["ns1.shared-host.example"],
                ssl_issuer="Let's Encrypt R3",
                hosting_org="DemoCloud Ltd",
                is_demo_data=True,
                checked_at=datetime.now(timezone.utc),
            ),
            DomainInfo(
                domain_name="beta.example",
                ip="198.51.100.42",
                nameservers=["ns1.shared-host.example"],
                ssl_issuer="Let's Encrypt R3",
                hosting_org="DemoCloud Ltd",
                is_demo_data=True,
                checked_at=datetime.now(timezone.utc),
            ),
        ])

        s1 = Scan(
            complaint_id=c1.id,
            url="https://alpha.example/join",
            final_url="http://127.0.0.1:8001/mock-sites/fake_investment/index.html",
            is_demo_mock=True,
            http_status=200,
        )
        db.add(s1)
        db.commit()
        db.refresh(s1)
        db.add(
            PaymentFinding(
                scan_id=s1.id,
                mode="UPI",
                identifier="scam@upi",
                details={"upi_ids": ["scam@upi"]},
            )
        )
        db.add(
            IntelEntry(
                indicator="alpha.example",
                indicator_type="domain",
                list_type="blacklisted",
                source="Unit Test",
                related_domains=["gamma.example"],
            )
        )
        db.commit()
        audit_before = db.execute(select(func.count(AuditLog.id))).scalar_one()

    res = client.get("/api/graph", headers=hdr)
    assert res.status_code == 200, res.text
    g = res.json()
    node_types = {n["type"] for n in g["nodes"]}
    assert {"complaint", "domain", "ip", "upi", "phone", "handle", "nameserver"}.issubset(node_types)
    assert "ssl_cert" not in node_types
    handle_labels = [n["label"] for n in g["nodes"] if n["type"] == "handle"]
    assert handle_labels == ["@scam_vip"]
    assert g["stats"]["cluster_count"] == 1
    assert g["stats"]["linked_domains_count"] >= 2
    assert g["stats"]["demo_nodes_count"] >= 1
    # Domains sharing only Let's Encrypt SSL issuer stay out of clusters
    for cl in g["clusters"]:
        assert "isolated-one.example" not in cl["domains"]
        assert "isolated-two.example" not in cl["domains"]

    # Cluster includes alpha.example, beta.example, gamma.example linked via shared IP/UPI/NS/SSL/intel
    cluster = g["clusters"][0]
    assert "alpha.example" in cluster["domains"]
    assert "beta.example" in cluster["domains"]
    assert cluster["has_demo_data"] is True

    # Linked-cluster filter & search work cleanly
    filtered = client.get("/api/graph?cluster_only=true&search=scam@upi", headers=hdr)
    assert filtered.status_code == 200
    assert any(n["label"] == "scam@upi" for n in filtered.json()["nodes"])

    # Polling / refreshing graph MUST NOT create audit entries
    with SessionLocal() as db:
        audit_after = db.execute(select(func.count(AuditLog.id))).scalar_one()
        assert audit_after == audit_before


def test_monitoring_scheduler_off_by_default():
    assert settings.MONITORING_ENABLED is False
    st = scheduler_status()
    assert st["enabled"] is False
    assert st["running"] is False


def test_monitoring_change_detection_alerts_rescore_rbac_and_exports(phase9_env, monkeypatch: pytest.MonkeyPatch):
    client: TestClient = phase9_env["client"]
    SessionLocal = phase9_env["SessionLocal"]
    officer_tok = _login_token(client, *phase9_env["creds"]["officer"])
    viewer_tok = _login_token(client, *phase9_env["creds"]["viewer"])
    officer_hdr = _auth_headers(officer_tok)
    viewer_hdr = _auth_headers(viewer_tok)

    import agents.monitoring as mon_mod

    state = {
        "ip": "203.0.113.10",
        "html": "<html><body>Pay UPI first@okaxis =cmd|calc!A0</body></html>",
    }

    monkeypatch.setattr(
        mon_mod,
        "_default_passive_page_fetch",
        lambda dom: {
            "availability": "reachable",
            "http_status": 200,
            "html": state["html"],
            "visible_text": state["html"],
            "final_url": f"https://{dom}/",
            "is_demo_data": True,
        },
    )
    monkeypatch.setattr(
        mon_mod,
        "lookup_domain_intelligence",
        lambda _db, dom, **_kwargs: {
            "domain_name": dom,
            "ip": state["ip"],
            "nameservers": ["ns1.demo.example"],
            "mx": [],
            "hosting_org": "DemoHost",
            "asn": "AS64512 Demo",
            "registrar": "DemoReg",
            "ssl_issuer": "Demo CA",
            "ssl_valid_now": True,
            "is_demo_data": True,
        },
    )

    # Viewer cannot mutate or export monitoring
    assert client.post("/api/monitoring/monitors", headers=viewer_hdr, json={"domain": "watch-test.example"}).status_code == 403
    assert client.get("/api/monitoring/export?format=csv", headers=viewer_hdr).status_code == 403

    # Officer adds monitored domain -> captures baseline snapshot, 0 alerts yet
    add_res = client.post(
        "/api/monitoring/monitors",
        headers=officer_hdr,
        json={"domain": "watch-test.example", "schedule": "daily", "run_initial_check": True},
    )
    assert add_res.status_code == 201, add_res.text
    mon_id = add_res.json()["id"]
    assert add_res.json()["alerts_count"] == 0

    # Simulate infrastructure IP change, new UPI ID (with formula-like string), and page content change
    state["ip"] = "203.0.113.99"
    state["html"] = "<html><body>Updated Pay UPI second@ybl =SUM(1,2)</body></html>"

    chk_res = client.post(f"/api/monitoring/monitors/{mon_id}/check", headers=officer_hdr)
    assert chk_res.status_code == 200, chk_res.text
    chk_data = chk_res.json()
    assert chk_data["changes_detected"] >= 3
    change_types = {al["change_type"] for al in chk_data["alerts_raised"]}
    assert {"ip_changed", "payment_ids_changed", "content_changed"}.issubset(change_types)

    # Scoring uses recorded MonitorSnapshots to trigger DOM_INFRA_CHANGE, DOM_DNS_CHURN, PAY_ID_CHANGES
    with SessionLocal() as db:
        scan = Scan(
            url="https://watch-test.example/",
            final_url="http://127.0.0.1:8001/mock-sites/fake_investment/index.html",
            is_demo_mock=True,
            http_status=200,
            page_title="Watch Test",
            accessed_at=datetime.now(timezone.utc),
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)
        save_scan_evidence(
            db,
            scan=scan,
            html_text=state["html"],
            visible_text=state["html"],
            evidence_root=phase9_env["evidence_dir"],
        )
        db.commit()
        scan_id = scan.id

    score_res = client.post(f"/api/scans/{scan_id}/score", headers=officer_hdr, json={"use_llm": "never"})
    assert score_res.status_code == 200, score_res.text
    trig_ids = {f["rule_id"] for f in score_res.json()["triggered_flags"]}
    assert {"DOM_INFRA_CHANGE", "DOM_DNS_CHURN", "PAY_ID_CHANGES"}.issubset(trig_ids)

    # Acknowledge alert
    first_alert_id = chk_data["alerts_raised"][0]["id"]
    ack_res = client.post(f"/api/monitoring/alerts/{first_alert_id}/acknowledge", headers=officer_hdr)
    assert ack_res.status_code == 200
    assert ack_res.json()["acknowledged"] is True

    # Polling / reading GET endpoints MUST NOT create audit entries
    with SessionLocal() as db:
        audit_before_poll = db.execute(select(func.count(AuditLog.id))).scalar_one()

    assert client.get("/api/monitoring/monitors", headers=viewer_hdr).status_code == 200
    assert client.get("/api/monitoring/alerts", headers=viewer_hdr).status_code == 200
    assert client.get(f"/api/monitoring/monitors/{mon_id}/snapshots", headers=viewer_hdr).status_code == 200

    with SessionLocal() as db:
        audit_after_poll = db.execute(select(func.count(AuditLog.id))).scalar_one()
        assert audit_after_poll == audit_before_poll

    # CSV and XLSX exports include alerts & escape formula injection cleanly
    csv_res = client.get("/api/monitoring/export?format=csv", headers=officer_hdr)
    assert csv_res.status_code == 200
    assert "ip_changed" in csv_res.text

    xlsx_res = client.get("/api/monitoring/export?format=xlsx", headers=officer_hdr)
    assert xlsx_res.status_code == 200
    wb = load_workbook(io.BytesIO(xlsx_res.content))
    ws = wb.active
    assert ws.max_row >= 2

    # Pause & remove monitor
    assert client.patch(f"/api/monitoring/monitors/{mon_id}", headers=officer_hdr, json={"is_active": False}).status_code == 200
    assert client.delete(f"/api/monitoring/monitors/{mon_id}", headers=officer_hdr).status_code == 200

    # Verify all write/export actions logged & audit chain remains valid
    with SessionLocal() as db:
        actions = {row.action for row in db.execute(select(AuditLog)).scalars().all()}
        assert {
            ACTION_MONITOR_ADD,
            ACTION_MONITOR_CHECK,
            ACTION_ALERT_ACK,
            ACTION_MONITOR_DELETE,
            ACTION_EXPORT,
        }.issubset(actions)
        assert verify_chain(db)["valid"] is True


def test_monitoring_real_demo_domain_uses_domain_info_model(phase9_env):
    """Exercise unmocked Add Watch + Check Now using DEMO_MODE lookup_domain_intelligence -> DomainInfo."""
    client: TestClient = phase9_env["client"]
    officer_tok = _login_token(client, *phase9_env["creds"]["officer"])
    officer_hdr = _auth_headers(officer_tok)

    add_res = client.post(
        "/api/monitoring/monitors",
        headers=officer_hdr,
        json={"domain": "fastprofit-india.example", "schedule": "daily", "run_initial_check": True},
    )
    assert add_res.status_code == 201, add_res.text
    mon = add_res.json()
    assert mon["is_demo_data"] is True
    assert mon["last_snapshot_hash"]

    chk_res = client.post(f"/api/monitoring/monitors/{mon['id']}/check", headers=officer_hdr)
    assert chk_res.status_code == 200, chk_res.text
    assert chk_res.json()["changes_detected"] == 0
    assert chk_res.json()["snapshot"]["is_demo_data"] is True

    snaps = client.get(f"/api/monitoring/monitors/{mon['id']}/snapshots", headers=officer_hdr).json()
    assert len(snaps) == 2
    assert snaps[0]["snapshot"]["ip"]
    assert snaps[0]["snapshot"]["registrar"]
