"""Phase 3 tests: local intelligence CSV import, correlation statuses, priority order, look-alikes, and repeat tracking."""

from __future__ import annotations

import io
from pathlib import Path

from fastapi.testclient import TestClient
from openpyxl import load_workbook
import pytest
from sqlalchemy import inspect, select, text
from sqlalchemy.orm import sessionmaker

from agents.correlation import (
    STATUS_BLACKLISTED,
    STATUS_NEW,
    STATUS_PREVIOUSLY_ACTIONED,
    STATUS_PREVIOUSLY_REPORTED,
    STATUS_UNDER_MONITORING,
    STATUS_WHITELISTED,
    correlate_all_domains,
    correlate_domain,
    get_indicator_repeat_counts,
)
from agents.ingestion import ParsedTable, ingest_parsed_table
from app.config import PROJECT_ROOT, Settings, settings
from app.main import app
from db.seed import seed_roles_and_users
from db.session import build_engine, get_db, init_db
from models.intake import Complaint, Domain, Indicator, IntelEntry
from models.monitoring import AuditLog
from services.audit import ACTION_INTEL_DELETE, ACTION_INTEL_IMPORT, verify_chain

SAMPLE_XLSX_PATH = PROJECT_ROOT / "data" / "sample" / "complaints.xlsx"
SAMPLE_INTEL_CSV_PATH = PROJECT_ROOT / "data" / "sample" / "intel_sample.csv"


def _login_token(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def phase3_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide an isolated SQLite DB, seeded users, and TestClient for Phase 3 tests."""
    db_file = tmp_path / "phase3_test.db"
    test_engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine, future=True)
    init_db(target_engine=test_engine)

    monkeypatch.setattr(settings, "SECRET_KEY", "test-only-phase3-signing-secret")
    monkeypatch.setattr(settings, "SESSION_TIMEOUT_MINUTES", 30)
    monkeypatch.setattr(settings, "MAX_UPLOAD_MB", 20)

    seed_cfg = Settings(
        _env_file=None,
        SEED_ADMIN_USERNAME="p3_admin",
        SEED_ADMIN_PASSWORD="TestAdmin!Pass#3",
        SEED_OFFICER_USERNAME="p3_officer",
        SEED_OFFICER_PASSWORD="TestOfficer!Pass#3",
        SEED_VIEWER_USERNAME="p3_viewer",
        SEED_VIEWER_PASSWORD="TestViewer!Pass#3",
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
                "credentials": {
                    "admin": ("p3_admin", "TestAdmin!Pass#3"),
                    "officer": ("p3_officer", "TestOfficer!Pass#3"),
                    "viewer": ("p3_viewer", "TestViewer!Pass#3"),
                },
            }
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()


# ---------------------------------------------------------------------------
# 1. SQLite Migration Compatibility
# ---------------------------------------------------------------------------


def test_sqlite_phase3_column_migration(tmp_path: Path) -> None:
    """Verify init_db() safely adds Phase 3 columns to pre-existing SQLite tables."""
    legacy_db = tmp_path / "legacy_pre_phase3.db"
    eng = build_engine(f"sqlite:///{legacy_db.as_posix()}")
    with eng.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE intel_entries ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "indicator VARCHAR(512) NOT NULL, "
                "list VARCHAR(32) NOT NULL, "
                "source VARCHAR(128) NOT NULL, "
                "date DATETIME, "
                "reason TEXT, "
                "reliability VARCHAR(32), "
                "previous_action VARCHAR(255), "
                "related_domains JSON)"
            )
        )
        conn.execute(
            text(
                "CREATE TABLE domains ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "domain VARCHAR(255) NOT NULL UNIQUE, "
                "status_label VARCHAR(64) NOT NULL DEFAULT 'New', "
                "first_seen DATETIME NOT NULL, "
                "last_seen DATETIME NOT NULL, "
                "tld VARCHAR(32), "
                "notes TEXT)"
            )
        )

    init_db(target_engine=eng)
    insp = inspect(eng)
    intel_cols = {c["name"] for c in insp.get_columns("intel_entries")}
    domain_cols = {c["name"] for c in insp.get_columns("domains")}
    eng.dispose()

    assert "indicator_type" in intel_cols
    assert {"rule_fired", "status_reason", "similar_domains"}.issubset(domain_cols)


# ---------------------------------------------------------------------------
# 2. All 6 Statuses & Exact Priority Order
# ---------------------------------------------------------------------------


def test_all_six_statuses_and_priority_order(phase3_env) -> None:
    """Verify each of the 6 status labels and priority precedence when multiple rules match."""
    SessionLocal = phase3_env["session_factory"]
    with SessionLocal() as db:
        # Insert one complaint per test domain
        c1 = Complaint(complaint_id="P3-001", raw_text="First complaint", suspect_fields={})
        c2 = Complaint(complaint_id="P3-002", raw_text="Second complaint", suspect_fields={})
        db.add_all([c1, c2])
        db.flush()

        for dom in (
            "brand-new-scam.example",
            "repeat-scam.example",
            "bl-scam.example",
            "mon-scam.example",
            "act-scam.example",
            "benign-partner.example",
            "multi-priority.example",
        ):
            db.add(Indicator(type="domain", value=dom, complaint_id=c1.id))

        # Add repeat-scam.example and multi-priority.example to c2 as well
        db.add(Indicator(type="domain", value="repeat-scam.example", complaint_id=c2.id))
        db.add(Indicator(type="domain", value="multi-priority.example", complaint_id=c2.id))

        # Populate intel_entries
        db.add_all(
            [
                IntelEntry(indicator="bl-scam.example", indicator_type="domain", list_type="blacklisted", source="FeedA"),
                IntelEntry(indicator="mon-scam.example", indicator_type="domain", list_type="monitored", source="FeedA"),
                IntelEntry(indicator="act-scam.example", indicator_type="domain", list_type="actioned", source="FeedA"),
                IntelEntry(indicator="benign-partner.example", indicator_type="domain", list_type="whitelisted", source="FeedA"),
                # multi-priority.example matches whitelisted, reported, monitored, actioned, blacklisted -> Blacklisted must win
                IntelEntry(indicator="multi-priority.example", indicator_type="domain", list_type="whitelisted", source="S1"),
                IntelEntry(indicator="multi-priority.example", indicator_type="domain", list_type="reported", source="S2"),
                IntelEntry(indicator="multi-priority.example", indicator_type="domain", list_type="monitored", source="S3"),
                IntelEntry(indicator="multi-priority.example", indicator_type="domain", list_type="actioned", source="S4"),
                IntelEntry(indicator="multi-priority.example", indicator_type="domain", list_type="blacklisted", source="S5"),
                # actioned > monitored > reported > whitelisted check
                IntelEntry(indicator="act-over-mon.example", indicator_type="domain", list_type="monitored", source="S1"),
                IntelEntry(indicator="act-over-mon.example", indicator_type="domain", list_type="actioned", source="S2"),
                # monitored > reported > whitelisted check
                IntelEntry(indicator="mon-over-rep.example", indicator_type="domain", list_type="reported", source="S1"),
                IntelEntry(indicator="mon-over-rep.example", indicator_type="domain", list_type="whitelisted", source="S2"),
                IntelEntry(indicator="mon-over-rep.example", indicator_type="domain", list_type="monitored", source="S3"),
                # reported > whitelisted check
                IntelEntry(indicator="rep-over-wl.example", indicator_type="domain", list_type="whitelisted", source="S1"),
                IntelEntry(indicator="rep-over-wl.example", indicator_type="domain", list_type="reported", source="S2"),
            ]
        )
        db.commit()

        assert correlate_domain(db, "brand-new-scam.example")["status_label"] == STATUS_NEW
        rep_res = correlate_domain(db, "repeat-scam.example")
        assert rep_res["status_label"] == STATUS_PREVIOUSLY_REPORTED
        assert "1 earlier complaint" in rep_res["status_reason"]

        assert correlate_domain(db, "bl-scam.example")["status_label"] == STATUS_BLACKLISTED
        assert correlate_domain(db, "mon-scam.example")["status_label"] == STATUS_UNDER_MONITORING
        assert correlate_domain(db, "act-scam.example")["status_label"] == STATUS_PREVIOUSLY_ACTIONED
        assert correlate_domain(db, "benign-partner.example")["status_label"] == STATUS_WHITELISTED

        assert correlate_domain(db, "multi-priority.example")["status_label"] == STATUS_BLACKLISTED
        assert correlate_domain(db, "act-over-mon.example")["status_label"] == STATUS_PREVIOUSLY_ACTIONED
        assert correlate_domain(db, "mon-over-rep.example")["status_label"] == STATUS_UNDER_MONITORING
        assert correlate_domain(db, "rep-over-wl.example")["status_label"] == STATUS_PREVIOUSLY_REPORTED


# ---------------------------------------------------------------------------
# 3. Look-alike, TLD Variant, Typo Variant & Whitelist Non-Self-Flagging
# ---------------------------------------------------------------------------


def test_lookalike_tld_typo_and_whitelist_protection(phase3_env) -> None:
    """Verify dnstwist/rapidfuzz look-alikes, TLD variants, typos, and whitelisted domain protection."""
    SessionLocal = phase3_env["session_factory"]
    with SessionLocal() as db:
        db.add_all(
            [
                IntelEntry(indicator="sbi.co.in", indicator_type="domain", list_type="whitelisted", source="RBI"),
                IntelEntry(indicator="google.com", indicator_type="domain", list_type="whitelisted", source="Allowlist"),
                IntelEntry(indicator="hdfcbank.com", indicator_type="domain", list_type="whitelisted", source="RBI"),
                IntelEntry(indicator="fastprofit-india.example", indicator_type="domain", list_type="blacklisted", source="Feed"),
            ]
        )
        db.commit()

        # 1. Whitelisted real domains must NOT be flagged as look-alikes of themselves
        for safe_dom in ("sbi.co.in", "google.com", "hdfcbank.com"):
            res = correlate_domain(db, safe_dom)
            assert res["status_label"] == STATUS_WHITELISTED
            assert res["similar_domains"] == [], f"{safe_dom} must not flag itself as look-alike"

        # 2. TLD variant against official brand & intel domain
        tld_res = correlate_domain(db, "hdfcbank.xyz")
        assert any(m["match_type"] == "tld_variant" and m["target"] == "hdfcbank.com" for m in tld_res["similar_domains"])

        intel_tld_res = correlate_domain(db, "fastprofit-india.com")
        assert any(
            m["match_type"] == "tld_variant" and m["target"] == "fastprofit-india.example"
            for m in intel_tld_res["similar_domains"]
        )

        # 3. Typographical variant (dnstwist / rapidfuzz)
        typo_res = correlate_domain(db, "hdfcbnk.com")
        assert any(m["match_type"] == "typo_variant" and m["target"] == "hdfcbank.com" for m in typo_res["similar_domains"])

        # 4. Look-alike / homoglyph brand impersonation
        look_res = correlate_domain(db, "sb1-kyc-update.example")
        assert look_res["status_label"] == STATUS_NEW
        assert look_res["rule_fired"] == "DOM_LOOKALIKE"
        assert any("sbi.co.in" in m["target"] for m in look_res["similar_domains"])


# ---------------------------------------------------------------------------
# 4. Repeated Indicators Across Complaints & related_domains Infra Linking
# ---------------------------------------------------------------------------


def test_repeated_indicators_and_related_domains_linking(phase3_env) -> None:
    """Verify repeated UPI/URL/Telegram counts and related_domains cybercrime infra linking."""
    client: TestClient = phase3_env["client"]
    SessionLocal = phase3_env["session_factory"]
    admin_token = _login_token(client, *phase3_env["credentials"]["admin"])

    with SessionLocal() as db:
        db.add(
            IntelEntry(
                indicator="hub-scam.example",
                indicator_type="domain",
                list_type="blacklisted",
                source="TN Cyber Feed",
                related_domains=["mirror-node.example", "linked-pay.example"],
            )
        )
        c1 = Complaint(complaint_id="REP-001", raw_text="Complaint 1", suspect_fields={})
        c2 = Complaint(complaint_id="REP-002", raw_text="Complaint 2", suspect_fields={})
        c3 = Complaint(complaint_id="REP-003", raw_text="Complaint 3", suspect_fields={})
        db.add_all([c1, c2, c3])
        db.flush()

        for comp in (c1, c2, c3):
            db.add_all(
                [
                    Indicator(type="upi_id", value="scammer99@ybl", complaint_id=comp.id),
                    Indicator(type="url", value="https://mirror-node.example/pay", complaint_id=comp.id),
                    Indicator(type="domain", value="mirror-node.example", complaint_id=comp.id),
                    Indicator(type="telegram", value="@fraud_vip_demo", complaint_id=comp.id),
                ]
            )
        db.commit()

        c3_inds = db.execute(select(Indicator).where(Indicator.complaint_id == c3.id)).scalars().all()
        repeats = get_indicator_repeat_counts(db, c3.id, c3_inds)
        assert repeats[("upi_id", "scammer99@ybl")]["earlier_complaints_count"] == 2
        assert repeats[("upi_id", "scammer99@ybl")]["seen_in_complaints"] == 3
        assert "Seen in 2 earlier complaints" in (repeats[("upi_id", "scammer99@ybl")]["repeat_note"] or "")

        linked_corr = correlate_domain(db, "linked-pay.example")
        assert linked_corr["status_label"] == STATUS_PREVIOUSLY_REPORTED
        assert linked_corr["rule_fired"] == "INTEL_RELATED_INFRA"
        assert any(
            m["match_type"] == "related_infra" and m["target"] == "hub-scam.example"
            for m in linked_corr["similar_domains"]
        )
        c3_pk = c3.id

    detail_resp = client.get(f"/api/complaints/{c3_pk}", headers=_auth_headers(admin_token))
    assert detail_resp.status_code == 200, detail_resp.text
    inds = {(i["type"], i["value"]): i for i in detail_resp.json()["indicators"]}

    assert inds[("upi_id", "scammer99@ybl")]["correlation_status"] == STATUS_PREVIOUSLY_REPORTED
    assert inds[("upi_id", "scammer99@ybl")]["earlier_complaints_count"] == 2
    assert "Seen in 2 earlier complaints" in (inds[("upi_id", "scammer99@ybl")]["correlation_reason"] or "")

    assert inds[("telegram", "@fraud_vip_demo")]["earlier_complaints_count"] == 2
    assert inds[("url", "https://mirror-node.example/pay")]["earlier_complaints_count"] == 2
    assert any(
        m["match_type"] == "related_infra" for m in inds[("domain", "mirror-node.example")]["similar_domains"]
    )


# ---------------------------------------------------------------------------
# 5. Admin-Only Intel CSV Import, RBAC, Idempotency, Delete & Audit Log
# ---------------------------------------------------------------------------


def test_intel_api_rbac_import_idempotency_delete_and_audit(phase3_env) -> None:
    """Verify Admin-only /api/intel endpoints, 403 for officer/viewer, idempotent CSV import, and audit chain."""
    client: TestClient = phase3_env["client"]
    SessionLocal = phase3_env["session_factory"]
    admin_tok = _login_token(client, *phase3_env["credentials"]["admin"])
    officer_tok = _login_token(client, *phase3_env["credentials"]["officer"])
    viewer_tok = _login_token(client, *phase3_env["credentials"]["viewer"])

    csv_bytes = (
        "indicator,indicator type,list,source,date,reason or category,source reliability,previous action taken,related domains\n"
        "bad-portal.example,domain,blacklisted,Cyber Cell,2026-12-10,Phishing site,High,Blocked,helper1.example;helper2.example\n"
        "safe-gov.example,domain,whitelisted,Registry,2026-12-10,Benign portal,High,Allowlisted,\n"
    ).encode("utf-8")

    # Non-admin roles must receive 403
    for tok in (officer_tok, viewer_tok):
        r_imp = client.post(
            "/api/intel/import",
            headers=_auth_headers(tok),
            files={"file": ("intel.csv", io.BytesIO(csv_bytes), "text/csv")},
        )
        assert r_imp.status_code == 403
        assert client.get("/api/intel", headers=_auth_headers(tok)).status_code == 403
        assert client.delete("/api/intel/1", headers=_auth_headers(tok)).status_code == 403

    # Admin import
    imp1 = client.post(
        "/api/intel/import",
        headers=_auth_headers(admin_tok),
        files={"file": ("intel.csv", io.BytesIO(csv_bytes), "text/csv")},
    )
    assert imp1.status_code == 200, imp1.text
    d1 = imp1.json()
    assert d1["created"] == 2
    assert d1["updated"] == 0
    assert d1["errors"] == []

    # Re-import must be idempotent (0 created, 2 skipped)
    imp2 = client.post(
        "/api/intel/import",
        headers=_auth_headers(admin_tok),
        files={"file": ("intel.csv", io.BytesIO(csv_bytes), "text/csv")},
    )
    assert imp2.status_code == 200, imp2.text
    d2 = imp2.json()
    assert d2["created"] == 0
    assert d2["skipped"] == 2

    # List & filter
    list_resp = client.get("/api/intel?list_type=blacklisted", headers=_auth_headers(admin_tok))
    assert list_resp.status_code == 200
    list_data = list_resp.json()
    assert list_data["total"] == 1
    assert list_data["counts"]["blacklisted"] == 1
    assert list_data["counts"]["whitelisted"] == 1
    entry_id = list_data["items"][0]["id"]
    assert list_data["items"][0]["related_domains"] == ["helper1.example", "helper2.example"]

    # Delete entry
    del_resp = client.delete(f"/api/intel/{entry_id}", headers=_auth_headers(admin_tok))
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted_id"] == entry_id

    # Verify audit entries and hash chain integrity
    with SessionLocal() as db:
        actions = [row.action for row in db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()]
        assert ACTION_INTEL_IMPORT in actions
        assert ACTION_INTEL_DELETE in actions
        assert verify_chain(db)["valid"] is True


# ---------------------------------------------------------------------------
# 6. Sample Dataset Integration: intel_sample.csv + complaints.xlsx
# ---------------------------------------------------------------------------


def test_sample_intel_and_complaints_cover_all_six_statuses(phase3_env) -> None:
    """Ingest intel_sample.csv + complaints.xlsx and verify all 6 statuses appear >= 2 times."""
    client: TestClient = phase3_env["client"]
    SessionLocal = phase3_env["session_factory"]
    admin_tok = _login_token(client, *phase3_env["credentials"]["admin"])

    assert SAMPLE_INTEL_CSV_PATH.is_file(), f"Missing {SAMPLE_INTEL_CSV_PATH}"
    assert SAMPLE_XLSX_PATH.is_file(), f"Missing {SAMPLE_XLSX_PATH}"

    # 1. Import data/sample/intel_sample.csv via API
    imp_resp = client.post(
        "/api/intel/import",
        headers=_auth_headers(admin_tok),
        files={
            "file": (
                "intel_sample.csv",
                io.BytesIO(SAMPLE_INTEL_CSV_PATH.read_bytes()),
                "text/csv",
            )
        },
    )
    assert imp_resp.status_code == 200, imp_resp.text
    imp_json = imp_resp.json()
    assert imp_json["errors"] == []
    assert imp_json["created"] >= 25

    # Load complaints.xlsx rows
    wb = load_workbook(SAMPLE_XLSX_PATH, read_only=True, data_only=True)
    ws = wb.active
    raw_rows = list(ws.iter_rows(values_only=True))
    wb.close()
    headers = [str(c) for c in raw_rows[0]]
    all_rows = [{headers[i]: row[i] for i in range(len(headers))} for row in raw_rows[1:]]

    # First verify: loading first-seen row for each of the 25 unique URLs produces all 6 statuses >= 2 times in Domain table
    seen_urls: set[str] = set()
    first_seen_rows: list[dict[str, object]] = []
    for r in all_rows:
        u = str(r["Suspect Website/URL"])
        if u not in seen_urls:
            seen_urls.add(u)
            first_seen_rows.append(r)
    assert len(first_seen_rows) == 25

    with SessionLocal() as db:
        ingest_parsed_table(
            db,
            ParsedTable(filename="first_seen.xlsx", file_type="xlsx", headers=headers, rows=first_seen_rows),
            use_llm="never",
        )

    corr_resp = client.get("/api/correlation/domains?limit=100", headers=_auth_headers(admin_tok))
    assert corr_resp.status_code == 200, corr_resp.text
    status_counts = corr_resp.json()["status_counts"]
    for expected_status in (
        STATUS_BLACKLISTED,
        STATUS_PREVIOUSLY_ACTIONED,
        STATUS_UNDER_MONITORING,
        STATUS_PREVIOUSLY_REPORTED,
        STATUS_WHITELISTED,
        STATUS_NEW,
    ):
        assert status_counts.get(expected_status, 0) >= 2, (
            f"Expected >= 2 domains with status '{expected_status}', got {status_counts}"
        )

    # Now ingest ALL remaining rows of complaints.xlsx and verify per-complaint indicators also cover all 6 statuses >= 2 times
    remaining_ids = {r["Complaint ID"] for r in first_seen_rows}
    remaining_rows = [r for r in all_rows if r["Complaint ID"] not in remaining_ids]
    with SessionLocal() as db:
        ingest_parsed_table(
            db,
            ParsedTable(filename="complaints.xlsx", file_type="xlsx", headers=headers, rows=remaining_rows),
            use_llm="never",
        )
        complaint_pks = [
            row[0] for row in db.execute(select(Complaint.id).order_by(Complaint.id.asc())).all()
        ]

    assert len(complaint_pks) == 80

    # Check GET /api/complaints/{id} across first-seen complaints + re-run correlation endpoint
    run_resp = client.post("/api/correlation/run", headers=_auth_headers(admin_tok))
    assert run_resp.status_code == 200, run_resp.text
    assert run_resp.json()["correlated_domains"] == 25

    observed_domain_statuses: dict[str, int] = {}
    for pk in complaint_pks[:25]:
        det = client.get(f"/api/complaints/{pk}", headers=_auth_headers(admin_tok))
        assert det.status_code == 200
        for ind in det.json()["indicators"]:
            if ind["type"] == "domain":
                st = ind["correlation_status"]
                observed_domain_statuses[st] = observed_domain_statuses.get(st, 0) + 1

    for expected_status in (
        STATUS_BLACKLISTED,
        STATUS_PREVIOUSLY_ACTIONED,
        STATUS_UNDER_MONITORING,
        STATUS_PREVIOUSLY_REPORTED,
        STATUS_WHITELISTED,
        STATUS_NEW,
    ):
        assert observed_domain_statuses.get(expected_status, 0) >= 2, (
            f"Expected >= 2 complaint domain indicators with status '{expected_status}', got {observed_domain_statuses}"
        )


# ---------------------------------------------------------------------------
# 7. Phase 3 Fixes: social_handle Cross-Platform, First-Seen Wording, Dedupe
# ---------------------------------------------------------------------------


def test_social_handle_cross_platform_intel_matching(phase3_env) -> None:
    """Verify social_handle matches intel across any social platform while preserving needs_review & priority."""
    client: TestClient = phase3_env["client"]
    SessionLocal = phase3_env["session_factory"]
    admin_tok = _login_token(client, *phase3_env["credentials"]["admin"])

    with SessionLocal() as db:
        db.add_all(
            [
                IntelEntry(
                    indicator="@vip_scam_desk",
                    indicator_type="telegram",
                    list_type="blacklisted",
                    source="Social Patrol Feed",
                    reason="Telegram investment scam channel",
                ),
                IntelEntry(
                    indicator="promo_desk",
                    indicator_type="instagram",
                    list_type="monitored",
                    source="Brand Watchlist",
                    reason="Suspected Instagram lure handle",
                ),
                IntelEntry(
                    indicator="@conflict_handle",
                    indicator_type="instagram",
                    list_type="whitelisted",
                    source="Allowlist",
                ),
                IntelEntry(
                    indicator="conflict_handle",
                    indicator_type="telegram",
                    list_type="blacklisted",
                    source="Threat Feed",
                ),
            ]
        )
        comp = Complaint(
            complaint_id="P3-HANDLE-001",
            raw_text="Contact @VIP_SCAM_DESK, @promo_desk, and @CONFLICT_HANDLE.",
            suspect_fields={},
        )
        db.add(comp)
        db.flush()
        db.add_all(
            [
                Indicator(
                    type="social_handle",
                    value="@VIP_SCAM_DESK",
                    complaint_id=comp.id,
                    needs_review=True,
                    review_reason="Platform not stated in complaint",
                ),
                Indicator(
                    type="social_handle",
                    value="promo_desk",
                    complaint_id=comp.id,
                    needs_review=True,
                    review_reason="Platform not stated in complaint",
                ),
                Indicator(
                    type="social_handle",
                    value="CONFLICT_HANDLE",
                    complaint_id=comp.id,
                    needs_review=True,
                    review_reason="Platform not stated in complaint",
                ),
            ]
        )
        db.commit()
        comp_pk = comp.id

    resp = client.get(f"/api/complaints/{comp_pk}", headers=_auth_headers(admin_tok))
    assert resp.status_code == 200, resp.text
    by_val = {item["value"]: item for item in resp.json()["indicators"]}

    tg_match = by_val["@VIP_SCAM_DESK"]
    assert tg_match["correlation_status"] == STATUS_BLACKLISTED
    assert tg_match["needs_review"] is True
    assert "Platform not stated in the complaint; intel lists it as Telegram. Officer to confirm." in (
        tg_match["correlation_reason"] or ""
    )

    ig_match = by_val["promo_desk"]
    assert ig_match["correlation_status"] == STATUS_UNDER_MONITORING
    assert ig_match["needs_review"] is True
    assert "Platform not stated in the complaint; intel lists it as Instagram. Officer to confirm." in (
        ig_match["correlation_reason"] or ""
    )

    conflict_match = by_val["CONFLICT_HANDLE"]
    assert conflict_match["correlation_status"] == STATUS_BLACKLISTED
    assert conflict_match["needs_review"] is True


def test_first_seen_earlier_and_later_complaint_wording(phase3_env) -> None:
    """Verify New/first-seen wording for later complaints, earlier-only wording, and both counts."""
    client: TestClient = phase3_env["client"]
    SessionLocal = phase3_env["session_factory"]
    admin_tok = _login_token(client, *phase3_env["credentials"]["admin"])

    with SessionLocal() as db:
        c1 = Complaint(complaint_id="ORD-001", raw_text="First complaint", suspect_fields={})
        c2 = Complaint(complaint_id="ORD-002", raw_text="Second complaint", suspect_fields={})
        c3 = Complaint(complaint_id="ORD-003", raw_text="Third complaint", suspect_fields={})
        db.add_all([c1, c2, c3])
        db.flush()

        for comp in (c1, c2, c3):
            db.add_all(
                [
                    Indicator(type="domain", value="fresh-chain.example", complaint_id=comp.id),
                    Indicator(type="url", value="https://fresh-chain.example/pay", complaint_id=comp.id),
                    Indicator(type="social_handle", value="@fresh_chain_demo", complaint_id=comp.id, needs_review=True),
                    Indicator(type="upi_id", value="fresh.chain@ybl", complaint_id=comp.id),
                ]
            )
        db.commit()
        pks = (c1.id, c2.id, c3.id)

    # First complaint: New + First seen in this complaint; appears in 2 later complaints
    r1 = client.get(f"/api/complaints/{pks[0]}", headers=_auth_headers(admin_tok))
    assert r1.status_code == 200
    for ind in r1.json()["indicators"]:
        assert ind["correlation_status"] == STATUS_NEW
        assert ind["earlier_complaints_count"] == 0
        assert ind["later_complaints_count"] == 2
        assert ind["correlation_reason"] == "First seen in this complaint; appears in 2 later complaints"
        assert ind["repeat_note"] == "First seen in this complaint; appears in 2 later complaints"
        assert "Repeated across" not in (ind["repeat_note"] or "")
        assert "No prior complaints" not in (ind["correlation_reason"] or "")

    # Middle complaint: both earlier and later counts shown
    r2 = client.get(f"/api/complaints/{pks[1]}", headers=_auth_headers(admin_tok))
    assert r2.status_code == 200
    for ind in r2.json()["indicators"]:
        assert ind["correlation_status"] == STATUS_PREVIOUSLY_REPORTED
        assert ind["earlier_complaints_count"] == 1
        assert ind["later_complaints_count"] == 1
        assert "Seen in 1 earlier complaint" in (ind["repeat_note"] or "")
        assert "appears in 1 later complaint" in (ind["repeat_note"] or "")
        assert "Seen in 1 earlier complaint" in (ind["correlation_reason"] or "")
        assert "appears in 1 later complaint" in (ind["correlation_reason"] or "")

    # Final complaint: Seen in 2 earlier complaints
    r3 = client.get(f"/api/complaints/{pks[2]}", headers=_auth_headers(admin_tok))
    assert r3.status_code == 200
    for ind in r3.json()["indicators"]:
        assert ind["correlation_status"] == STATUS_PREVIOUSLY_REPORTED
        assert ind["earlier_complaints_count"] == 2
        assert ind["later_complaints_count"] == 0
        assert ind["repeat_note"] == "Seen in 2 earlier complaints"


def test_similar_domains_deduplication_across_url_and_domain(phase3_env) -> None:
    """Verify a URL and its domain with the same host do not emit duplicate Similar domains matches."""
    client: TestClient = phase3_env["client"]
    SessionLocal = phase3_env["session_factory"]
    admin_tok = _login_token(client, *phase3_env["credentials"]["admin"])

    with SessionLocal() as db:
        comp = Complaint(
            complaint_id="DEDUPE-001",
            raw_text="Visit https://sb1-kyc-update.example/login/otp?step=2",
            suspect_fields={},
        )
        db.add(comp)
        db.flush()
        db.add_all(
            [
                Indicator(type="domain", value="sb1-kyc-update.example", complaint_id=comp.id),
                Indicator(type="url", value="https://sb1-kyc-update.example/login/otp?step=2", complaint_id=comp.id),
            ]
        )
        db.commit()
        comp_pk = comp.id

    resp = client.get(f"/api/complaints/{comp_pk}", headers=_auth_headers(admin_tok))
    assert resp.status_code == 200, resp.text
    data = resp.json()

    domain_ind = next(i for i in data["indicators"] if i["type"] == "domain")
    url_ind = next(i for i in data["indicators"] if i["type"] == "url")
    assert len(domain_ind["similar_domains"]) > 0
    assert len(url_ind["similar_domains"]) == len(domain_ind["similar_domains"])
    assert len(data["similar_domains"]) == len(domain_ind["similar_domains"])
    seen_keys = {
        (m["domain"], m["match_type"], m["target"], m["reason"]) for m in data["similar_domains"]
    }
    assert len(seen_keys) == len(data["similar_domains"])
