"""Phase 8 tests: Section 79(3)(b) Jinja2 DOCX/PDF notices, Confirmed review gate, Tamil support, 24-field CSV/XLSX formula-safe exports, Case ZIP integrity, RBAC, and audit log."""

from __future__ import annotations

import csv
import io
import os
from pathlib import Path
import stat
import zipfile

import docx
from fastapi.testclient import TestClient
from openpyxl import load_workbook
import pypdf
import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from agents.reporting import (
    APPENDIX_E_COLUMNS,
    DEMO_MOCK_FINAL_URL_LABEL,
    DRAFT_BANNER,
    find_tamil_font_path,
    generate_draft_notice,
    sanitize_spreadsheet_cell,
)
from agents.risk import score_scan_risk
from app.config import PROJECT_ROOT, Settings, settings
from app.main import app
from db.seed import seed_roles_and_users
from db.session import build_engine, get_db, init_db
from models.assessment import Assessment, Notice, RedFlag
from models.inspection import DomainInfo, Scan
from models.intake import Complaint, IntelEntry
from models.monitoring import AuditLog
from services.audit import ACTION_EXPORT, ACTION_NOTICE_GENERATE, verify_chain
from services.evidence import compute_sha256_file, save_scan_evidence, verify_scan_evidence


def _login_token(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def phase8_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide isolated SQLite DB, evidence dir, notices dir, seeded users, and TestClient for Phase 8 tests."""
    db_file = tmp_path / "phase8_test.db"
    evidence_dir = tmp_path / "evidence"
    notices_dir = tmp_path / "notices"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    notices_dir.mkdir(parents=True, exist_ok=True)

    test_engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine, future=True)
    init_db(target_engine=test_engine)

    monkeypatch.setattr(settings, "SECRET_KEY", "test-only-phase8-signing-secret")
    monkeypatch.setattr(settings, "SESSION_TIMEOUT_MINUTES", 30)
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "EVIDENCE_DIR", str(evidence_dir))
    monkeypatch.setattr(settings, "NOTICES_DIR", str(notices_dir))

    seed_cfg = Settings(
        _env_file=None,
        SEED_ADMIN_USERNAME="p8_admin",
        SEED_ADMIN_PASSWORD="TestAdmin!Pass#8",
        SEED_OFFICER_USERNAME="p8_officer",
        SEED_OFFICER_PASSWORD="TestOfficer!Pass#8",
        SEED_VIEWER_USERNAME="p8_viewer",
        SEED_VIEWER_PASSWORD="TestViewer!Pass#8",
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
                "evidence_dir": evidence_dir,
                "notices_dir": notices_dir,
                "credentials": {
                    "admin": ("p8_admin", "TestAdmin!Pass#8"),
                    "officer": ("p8_officer", "TestOfficer!Pass#8"),
                    "viewer": ("p8_viewer", "TestViewer!Pass#8"),
                },
            }
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()


def _create_scored_scan(
    db,
    *,
    complaint_id_str: str = "NCRP-P8-001",
    raw_text: str = "Complaint citing https://fastprofit-india.example",
    url: str = "https://fastprofit-india.example",
    evidence_dir: Path | None = None,
) -> tuple[int, int, list[str]]:
    comp = Complaint(
        complaint_id=complaint_id_str,
        raw_text=raw_text,
        suspect_fields={"language": "ta" if "தமிழ்" in raw_text else "en", "category": "Fake Investment"},
        amount=45000.0,
    )
    db.add(comp)
    db.flush()

    dom_info = DomainInfo(
        domain_name="fastprofit-india.example",
        domain_age_days=11,
        registrar="Demo Privacy",
        registration_details={"privacy_protected": True},
        ip="198.51.100.42",
        hosting_org="Demo Hosting",
        asn="AS64500",
        ssl_issuer="Let's Encrypt R3",
        ssl_valid_now=True,
        is_demo_data=True,
        lookup_status="demo",
    )
    db.add(dom_info)

    scan = Scan(
        complaint_id=comp.id,
        url=url,
        final_url="http://127.0.0.1:8001/mock-sites/fake_investment/index.html",
        scheme="https",
        http_status=200,
        page_title="FastProfit India VIP Desk - Guaranteed 400% Monthly Returns",
        is_demo_mock=True,
        page_elements={"registration_form": True, "login_page": True, "payment_page": True, "contact_samples": ["@vip_fastprofit_demo"]},
    )
    db.add(scan)
    db.flush()

    vis_text = "FastProfit India VIP Institutional Trading Desk. Invest INR 10,000 for 400% monthly guaranteed returns. Pay via fastprofit.desk@ybl."
    html_text = "<html><body><h1>FastProfit India VIP</h1><p>Invest INR 10,000</p></body></html>"
    if evidence_dir is not None:
        save_scan_evidence(
            db,
            scan=scan,
            screenshot_bytes=b"\x89PNG\r\n\x1a\nPHASE8_DEMO_PNG",
            html_text=html_text,
            visible_text=vis_text,
            evidence_root=evidence_dir,
        )
    db.commit()

    res = score_scan_risk(
        db,
        scan=scan,
        domain="fastprofit-india.example",
        visible_text=vis_text,
        html_text=html_text,
        domain_info=dom_info,
        use_llm="never",
        tesseract_cmd="",
        persist=True,
    )
    rule_ids = [f["rule_id"] for f in res["triggered_flags"]]
    return comp.id, scan.id, rule_ids


def test_notice_blocked_unless_latest_valid_scan_has_confirmed_review(phase8_env) -> None:
    """Server must refuse notice generation for Pending, Needs Exam, Rejected, Benign, Scanner error, or superseded scans."""
    client: TestClient = phase8_env["client"]
    SessionLocal = phase8_env["session_factory"]
    officer_tok = _login_token(client, *phase8_env["credentials"]["officer"])

    with SessionLocal() as db:
        comp_pk, scan_old, _ = _create_scored_scan(db, evidence_dir=phase8_env["evidence_dir"])

    # Pending -> 409
    assert client.post(f"/api/scans/{scan_old}/notice", headers=_auth_headers(officer_tok)).status_code == 409

    # Needs examination -> 409
    assert client.post(
        f"/api/scans/{scan_old}/review",
        headers=_auth_headers(officer_tok),
        json={"action": "needs_examination"},
    ).status_code == 200
    assert client.post(f"/api/scans/{scan_old}/notice", headers=_auth_headers(officer_tok)).status_code == 409

    # Reject -> 409
    assert client.post(
        f"/api/scans/{scan_old}/review",
        headers=_auth_headers(officer_tok),
        json={"action": "reject", "remarks": "Not confirmed"},
    ).status_code == 200
    assert client.post(f"/api/scans/{scan_old}/notice", headers=_auth_headers(officer_tok)).status_code == 409

    # Benign -> 409
    assert client.post(
        f"/api/scans/{scan_old}/review",
        headers=_auth_headers(officer_tok),
        json={"action": "benign"},
    ).status_code == 200
    assert client.post(f"/api/scans/{scan_old}/notice", headers=_auth_headers(officer_tok)).status_code == 409

    # Confirm scan_old -> now 200
    assert client.post(
        f"/api/scans/{scan_old}/review",
        headers=_auth_headers(officer_tok),
        json={"action": "accept"},
    ).status_code == 200
    assert client.post(f"/api/scans/{scan_old}/notice", headers=_auth_headers(officer_tok)).status_code == 200

    # Add a newer valid Pending scan for same complaint+URL -> calling old Confirmed scan ID directly must now be REFUSED (409)!
    with SessionLocal() as db:
        scan_new = Scan(
            complaint_id=comp_pk,
            url="https://fastprofit-india.example",
            final_url="https://fastprofit-india.example",
            scheme="https",
            http_status=200,
        )
        db.add(scan_new)
        db.commit()
        scan_new_id = scan_new.id
        scan_err = Scan(
            complaint_id=comp_pk,
            url="https://fastprofit-india.example",
            final_url="https://fastprofit-india.example",
            scheme="https",
            failure_reason="Scanner error",
        )
        db.add(scan_err)
        db.commit()
        scan_err_id = scan_err.id

    assert client.post(f"/api/scans/{scan_old}/notice", headers=_auth_headers(officer_tok)).status_code == 409
    assert client.post(f"/api/scans/{scan_new_id}/notice", headers=_auth_headers(officer_tok)).status_code == 409
    assert client.post(f"/api/scans/{scan_err_id}/notice", headers=_auth_headers(officer_tok)).status_code == 409


def test_notice_template_confirmed_flags_only_draft_pages_and_tamil_support(phase8_env) -> None:
    """Verify category template selection, confirmed-only flags (excluding rejected), per-page DRAFT label, blanks, and Tamil rendering in DOCX & PDF."""
    client: TestClient = phase8_env["client"]
    SessionLocal = phase8_env["session_factory"]
    officer_tok = _login_token(client, *phase8_env["credentials"]["officer"])

    tamil_complaint = "தமிழ் புகார்: போலி முதலீட்டு தளம் https://fastprofit-india.example மூலம் ரூ.45,000 மோசடி."
    tamil_remarks = "தமிழ் குறிப்பு: அதிகாரி சரிபார்ப்பில் போலி முதலீடு உறுதி செய்யப்பட்டது."

    with SessionLocal() as db:
        _, scan_id, rule_ids = _create_scored_scan(
            db,
            raw_text=tamil_complaint,
            evidence_dir=phase8_env["evidence_dir"],
        )

    kept_flag = rule_ids[0]
    rejected_flag = rule_ids[1]
    assert kept_flag != rejected_flag

    # Confirm review with category modification + confirm kept_flag + reject rejected_flag
    r_rev = client.post(
        f"/api/scans/{scan_id}/review",
        headers=_auth_headers(officer_tok),
        json={
            "action": "modify",
            "final_category": "Fake loan website",
            "remarks": tamil_remarks,
            "flag_decisions": {
                kept_flag: "Confirmed",
                rejected_flag: "Rejected",
            },
        },
    )
    assert r_rev.status_code == 200

    # Generate notice via API
    r_notice = client.post(f"/api/scans/{scan_id}/notice", headers=_auth_headers(officer_tok))
    assert r_notice.status_code == 200, r_notice.text
    n_data = r_notice.json()
    assert n_data["template"] == "fake_loan_website.j2"
    assert n_data["draft_banner"] == DRAFT_BANNER
    assert n_data["confirmed_flags_count"] == 1
    assert kept_flag in n_data["rendered_preview"]
    assert rejected_flag not in n_data["rendered_preview"]
    assert "____________________" in n_data["rendered_preview"]

    # Download DOCX and check DRAFT banner on header/footer, blanks, confirmed-only flags, and Tamil Unicode preservation
    docx_bytes = client.get(f"/api/notices/{n_data['id']}/download?format=docx", headers=_auth_headers(officer_tok)).content
    doc = docx.Document(io.BytesIO(docx_bytes))
    header_txt = "\n".join(p.text for p in doc.sections[0].header.paragraphs)
    footer_txt = "\n".join(p.text for p in doc.sections[0].footer.paragraphs)
    body_txt = "\n".join(p.text for p in doc.paragraphs)
    assert DRAFT_BANNER in header_txt
    assert DRAFT_BANNER in footer_txt
    assert kept_flag in body_txt
    assert rejected_flag not in body_txt
    assert "போலி முதலீட்டு தளம்" in body_txt
    assert "அதிகாரி சரிபார்ப்பில்" in body_txt

    # Download PDF and check DRAFT banner on EVERY page, confirmed-only flags, and Tamil extraction when Tamil font exists
    pdf_bytes = client.get(f"/api/notices/{n_data['id']}/download?format=pdf", headers=_auth_headers(officer_tok)).content
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    assert len(reader.pages) >= 1
    full_pdf_text = ""
    for page in reader.pages:
        ptxt = page.extract_text() or ""
        assert DRAFT_BANNER in ptxt
        full_pdf_text += "\n" + ptxt
    assert kept_flag in full_pdf_text
    assert rejected_flag not in full_pdf_text
    if find_tamil_font_path() is not None:
        assert n_data["tamil_font_supported"] is True
        assert "தமிழ்" in full_pdf_text

    # Also check graceful fallback when Tamil font is missing
    with SessionLocal() as db:
        fallback_res = generate_draft_notice(
            db,
            scan_id=scan_id,
            actor_username="p8_officer",
            notices_root=phase8_env["notices_dir"],
            font_path=Path("nonexistent_tamil_font.ttf"),
        )
        assert fallback_res["tamil_font_supported"] is False
        assert fallback_res["font_warning"] is not None


def test_consolidated_24_field_export_csv_xlsx_and_formula_injection(phase8_env) -> None:
    """Verify all 24 Appendix E columns and CSV/XLSX formula-injection neutralization."""
    client: TestClient = phase8_env["client"]
    SessionLocal = phase8_env["session_factory"]
    officer_tok = _login_token(client, *phase8_env["credentials"]["officer"])

    assert sanitize_spreadsheet_cell("=CMD|' /C calc'!A0", for_csv=True).startswith("'")
    assert sanitize_spreadsheet_cell("+SUM(1,2)", for_csv=True) == "'+SUM(1,2)"
    assert sanitize_spreadsheet_cell("-1+1", for_csv=True) == "'-1+1"
    assert sanitize_spreadsheet_cell("@vip_fastprofit", for_csv=True) == "'@vip_fastprofit"

    with SessionLocal() as db:
        db.add(
            IntelEntry(
                indicator="fastprofit-india.example",
                indicator_type="domain",
                list_type="blacklisted",
                source="TN Cyber Feed",
            )
        )
        _, scan_id, _ = _create_scored_scan(
            db,
            complaint_id_str="=CMD|' /C calc'!A0",
            evidence_dir=phase8_env["evidence_dir"],
        )

    assert client.post(
        f"/api/scans/{scan_id}/review",
        headers=_auth_headers(officer_tok),
        json={"action": "accept", "remarks": "@malicious_formula_remark"},
    ).status_code == 200

    # CSV export
    r_csv = client.get("/api/exports/consolidated?format=csv", headers=_auth_headers(officer_tok))
    assert r_csv.status_code == 200
    csv_text = r_csv.content.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert tuple(rows[0]) == APPENDIX_E_COLUMNS
    assert len(rows) == 2
    assert rows[1][0] == "'=CMD|' /C calc'!A0"
    assert rows[1][21] == "'@malicious_formula_remark"
    assert rows[1][6].startswith("Yes (")

    # XLSX export
    r_xlsx = client.get("/api/exports/consolidated?format=xlsx", headers=_auth_headers(officer_tok))
    assert r_xlsx.status_code == 200
    wb = load_workbook(io.BytesIO(r_xlsx.content))
    ws = wb.active
    headers = tuple(ws.cell(1, i).value for i in range(1, 25))
    assert headers == APPENDIX_E_COLUMNS
    assert ws.cell(2, 1).value == "'=CMD|' /C calc'!A0"
    assert ws.cell(2, 22).value == "'@malicious_formula_remark"


def test_case_zip_verifies_hashes_preserves_originals_and_blocks_tamper(phase8_env) -> None:
    """Case ZIP verifies evidence hashes before packing, leaves originals unmodified, and blocks if tampered."""
    client: TestClient = phase8_env["client"]
    SessionLocal = phase8_env["session_factory"]
    officer_tok = _login_token(client, *phase8_env["credentials"]["officer"])

    with SessionLocal() as db:
        _, scan_id, _ = _create_scored_scan(db, evidence_dir=phase8_env["evidence_dir"])

    assert client.post(
        f"/api/scans/{scan_id}/review",
        headers=_auth_headers(officer_tok),
        json={"action": "accept", "remarks": "Confirmed"},
    ).status_code == 200

    screenshot_path = phase8_env["evidence_dir"] / str(scan_id) / "screenshot.png"
    orig_sha = compute_sha256_file(screenshot_path)
    orig_readonly = not (screenshot_path.stat().st_mode & stat.S_IWRITE)
    assert orig_readonly is True

    r_zip = client.get(f"/api/scans/{scan_id}/case-zip", headers=_auth_headers(officer_tok))
    assert r_zip.status_code == 200, r_zip.text
    with zipfile.ZipFile(io.BytesIO(r_zip.content), "r") as zf:
        names = set(zf.namelist())
    assert "evidence/screenshot.png" in names
    assert "evidence/page.html" in names
    assert "evidence/visible_text.txt" in names
    assert "evidence/manifest.json" in names
    assert any(n.startswith("notice/") and n.endswith(".docx") for n in names)
    assert any(n.startswith("notice/") and n.endswith(".pdf") for n in names)

    # Original files must remain untouched and read-only
    assert compute_sha256_file(screenshot_path) == orig_sha
    assert not (screenshot_path.stat().st_mode & stat.S_IWRITE)

    # Tamper with screenshot -> Case ZIP must refuse (409)
    os.chmod(screenshot_path, stat.S_IWRITE | stat.S_IREAD)
    screenshot_path.write_bytes(b"TAMPERED_DATA")
    r_zip_tampered = client.get(f"/api/scans/{scan_id}/case-zip", headers=_auth_headers(officer_tok))
    assert r_zip_tampered.status_code == 409


def test_phase8_rbac_viewer_403_audit_chain_and_gitignore(phase8_env) -> None:
    """Admin/Officer can generate and export; Viewer gets 403; audit log is valid; .gitignore excludes notices."""
    client: TestClient = phase8_env["client"]
    SessionLocal = phase8_env["session_factory"]
    admin_tok = _login_token(client, *phase8_env["credentials"]["admin"])
    officer_tok = _login_token(client, *phase8_env["credentials"]["officer"])
    viewer_tok = _login_token(client, *phase8_env["credentials"]["viewer"])

    with SessionLocal() as db:
        _, scan_id, _ = _create_scored_scan(db, evidence_dir=phase8_env["evidence_dir"])

    assert client.post(
        f"/api/scans/{scan_id}/review",
        headers=_auth_headers(officer_tok),
        json={"action": "accept"},
    ).status_code == 200

    n_resp = client.post(f"/api/scans/{scan_id}/notice", headers=_auth_headers(admin_tok))
    assert n_resp.status_code == 200
    notice_id = n_resp.json()["id"]

    # Viewer receives 403 across all Phase 8 endpoints
    assert client.post(f"/api/scans/{scan_id}/notice", headers=_auth_headers(viewer_tok)).status_code == 403
    assert client.get("/api/notices", headers=_auth_headers(viewer_tok)).status_code == 403
    assert client.get(f"/api/notices/{notice_id}/download?format=pdf", headers=_auth_headers(viewer_tok)).status_code == 403
    assert client.get("/api/exports/consolidated?format=csv", headers=_auth_headers(viewer_tok)).status_code == 403
    assert client.get(f"/api/scans/{scan_id}/case-zip", headers=_auth_headers(viewer_tok)).status_code == 403

    # Officer download & export audit check
    assert client.get(f"/api/notices/{notice_id}/download?format=pdf", headers=_auth_headers(officer_tok)).status_code == 200
    assert client.get("/api/exports/consolidated?format=csv", headers=_auth_headers(officer_tok)).status_code == 200

    with SessionLocal() as db:
        actions = [row.action for row in db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()]
        assert ACTION_NOTICE_GENERATE in actions
        assert ACTION_EXPORT in actions
        assert verify_chain(db)["valid"] is True

    gitignore_txt = (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "data/notices/*" in gitignore_txt


def test_demo_mock_scan_masks_localhost_url_in_notice_and_exports_while_real_scan_unchanged(phase8_env) -> None:
    """Demo mock scans show original URL + DEMO MOCK label instead of 127.0.0.1/mock-sites in notices and CSV/XLSX; real scans stay unchanged."""
    client: TestClient = phase8_env["client"]
    SessionLocal = phase8_env["session_factory"]
    officer_tok = _login_token(client, *phase8_env["credentials"]["officer"])

    with SessionLocal() as db:
        _, demo_scan_id, _ = _create_scored_scan(
            db,
            complaint_id_str="NCRP-DEMO-MASK-1",
            url="https://fastprofit-india.example",
            evidence_dir=phase8_env["evidence_dir"],
        )

        # Also add a real non-demo scan with a cross-URL redirect target
        comp_real = Complaint(complaint_id="NCRP-REAL-URL-1", raw_text="https://real-fraud.example")
        db.add(comp_real)
        db.flush()
        real_scan = Scan(
            complaint_id=comp_real.id,
            url="https://real-fraud.example",
            final_url="https://redirect-target.example/login",
            scheme="https",
            http_status=200,
            page_title="Real Redirect Target",
            is_demo_mock=False,
        )
        db.add(real_scan)
        db.commit()
        real_scan_id = real_scan.id
        score_scan_risk(
            db,
            scan=real_scan,
            domain="redirect-target.example",
            visible_text="Real phishing login",
            html_text="<html><body>Login</body></html>",
            use_llm="never",
            tesseract_cmd="",
            persist=True,
        )

    # Confirm both reviews
    assert client.post(f"/api/scans/{demo_scan_id}/review", headers=_auth_headers(officer_tok), json={"action": "accept"}).status_code == 200
    assert client.post(f"/api/scans/{real_scan_id}/review", headers=_auth_headers(officer_tok), json={"action": "accept"}).status_code == 200

    # 1. Notice for demo mock scan must NEVER contain 127.0.0.1 or /mock-sites/
    r_demo_notice = client.post(f"/api/scans/{demo_scan_id}/notice", headers=_auth_headers(officer_tok))
    assert r_demo_notice.status_code == 200, r_demo_notice.text
    demo_n = r_demo_notice.json()
    assert "127.0.0.1" not in demo_n["rendered_preview"]
    assert "/mock-sites/" not in demo_n["rendered_preview"]
    assert f"https://fastprofit-india.example ({DEMO_MOCK_FINAL_URL_LABEL})" in demo_n["rendered_preview"]

    docx_bytes = client.get(f"/api/notices/{demo_n['id']}/download?format=docx", headers=_auth_headers(officer_tok)).content
    docx_txt = "\n".join(p.text for p in docx.Document(io.BytesIO(docx_bytes)).paragraphs)
    assert "127.0.0.1" not in docx_txt
    assert DEMO_MOCK_FINAL_URL_LABEL in docx_txt

    pdf_bytes = client.get(f"/api/notices/{demo_n['id']}/download?format=pdf", headers=_auth_headers(officer_tok)).content
    pdf_txt = "\n".join(page.extract_text() or "" for page in pypdf.PdfReader(io.BytesIO(pdf_bytes)).pages)
    assert "127.0.0.1" not in pdf_txt
    assert DEMO_MOCK_FINAL_URL_LABEL in pdf_txt

    # 2. Notice for real scan keeps actual final_url unchanged
    r_real_notice = client.post(f"/api/scans/{real_scan_id}/notice", headers=_auth_headers(officer_tok))
    assert r_real_notice.status_code == 200
    real_preview = r_real_notice.json()["rendered_preview"]
    assert "https://redirect-target.example/login" in real_preview
    assert DEMO_MOCK_FINAL_URL_LABEL not in real_preview

    # 3. 24-field CSV & XLSX exports mask demo mock Final URL and preserve real scan Final URL
    csv_rows = list(csv.reader(io.StringIO(
        client.get("/api/exports/consolidated?format=csv", headers=_auth_headers(officer_tok)).content.decode("utf-8-sig")
    )))
    by_cid = {r[0]: r for r in csv_rows[1:]}
    assert by_cid["NCRP-DEMO-MASK-1"][2] == f"https://fastprofit-india.example ({DEMO_MOCK_FINAL_URL_LABEL})"
    assert "127.0.0.1" not in by_cid["NCRP-DEMO-MASK-1"][2]
    assert by_cid["NCRP-REAL-URL-1"][2] == "https://redirect-target.example/login"

    wb = load_workbook(io.BytesIO(
        client.get("/api/exports/consolidated?format=xlsx", headers=_auth_headers(officer_tok)).content
    ))
    ws = wb.active
    xlsx_by_cid = {ws.cell(r, 1).value: ws.cell(r, 3).value for r in range(2, ws.max_row + 1)}
    assert xlsx_by_cid["NCRP-DEMO-MASK-1"] == f"https://fastprofit-india.example ({DEMO_MOCK_FINAL_URL_LABEL})"
    assert xlsx_by_cid["NCRP-REAL-URL-1"] == "https://redirect-target.example/login"

    # 4. Stored scan row and manifest.json on disk must NOT be altered
    with SessionLocal() as db:
        stored_demo = db.get(Scan, demo_scan_id)
        assert stored_demo is not None and stored_demo.final_url.startswith("http://127.0.0.1:8001/mock-sites/")
        assert verify_scan_evidence(db, stored_demo, evidence_root=phase8_env["evidence_dir"])["valid"] is True


def test_zero_confirmed_flags_in_page_warning_ui_and_confirmed_gate_preserved(phase8_env) -> None:
    """Confirm ReviewPanel renders an in-page confirmation dialog (no window.confirm) when 0 red flags are confirmed, while Confirmed gate still holds."""
    client: TestClient = phase8_env["client"]
    SessionLocal = phase8_env["session_factory"]
    officer_tok = _login_token(client, *phase8_env["credentials"]["officer"])

    with SessionLocal() as db:
        _, scan_id, _ = _create_scored_scan(db, complaint_id_str="NCRP-ZERO-FLAG-1")

    # Confirmed review WITHOUT ticking any red flags -> 0 confirmed flags
    r_rev = client.post(
        f"/api/scans/{scan_id}/review",
        headers=_auth_headers(officer_tok),
        json={"action": "accept", "flag_decisions": {}},
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["notice_enabled"] is True
    assert all(f["officer_status"] == "Pending" for f in r_rev.json()["triggered_flags"])

    # Notice still generates cleanly after Confirmed review with confirmed_flags_count == 0
    r_notice = client.post(f"/api/scans/{scan_id}/notice", headers=_auth_headers(officer_tok))
    assert r_notice.status_code == 200
    assert r_notice.json()["confirmed_flags_count"] == 0

    # Frontend ReviewPanel must enforce in-page warning/confirmation without browser window.confirm
    rp_src = (PROJECT_ROOT / "frontend" / "src" / "components" / "ReviewPanel.jsx").read_text(encoding="utf-8")
    assert "window.confirm" not in rp_src
    assert "confirmZeroFlagsOpen" in rp_src
    assert "Warning: 0 red flags are confirmed for this scan." in rp_src
    assert "Confirm & generate with 0 flags" in rp_src


def test_export_confirmed_review_excludes_rejected_flags_and_marks_pending_unverified(phase8_env) -> None:
    """Confirmed rows export only officer-confirmed flags matching the draft notice; Pending rows mark all flags unverified."""
    client: TestClient = phase8_env["client"]
    SessionLocal = phase8_env["session_factory"]
    officer_tok = _login_token(client, *phase8_env["credentials"]["officer"])

    with SessionLocal() as db:
        comp_conf = Complaint(complaint_id="NCRP-2026-TN-0001", raw_text="https://fastprofit-india.example")
        db.add(comp_conf)
        db.flush()
        dom_info = DomainInfo(
            domain_name="fastprofit-india.example",
            domain_age_days=11,
            registration_details={"privacy_protected": True},
            ip="198.51.100.42",
            is_demo_data=True,
            lookup_status="demo",
        )
        scan_conf = Scan(
            complaint_id=comp_conf.id,
            url="https://fastprofit-india.example",
            final_url="http://127.0.0.1:8001/mock-sites/fake_investment/index.html",
            scheme="https",
            http_status=200,
            page_title="FastProfit India VIP Desk",
            is_demo_mock=True,
            page_elements={"registration_form": True, "payment_page": True},
        )
        db.add_all([dom_info, scan_conf])
        db.commit()
        score_scan_risk(
            db,
            scan=scan_conf,
            domain="fastprofit-india.example",
            visible_text="Guaranteed returns 400% monthly! Pay Now to personal UPI rahul.sharma@ybl via checkout.",
            html_text="<html><body>Pay Now rahul.sharma@ybl</body></html>",
            domain_info=dom_info,
            use_llm="never",
            tesseract_cmd="",
            persist=True,
        )
        scan_conf_id = scan_conf.id

        _, scan_pend_id, _ = _create_scored_scan(
            db,
            complaint_id_str="NCRP-2026-TN-0002",
            url="https://tn-wealthclub.example",
            evidence_dir=phase8_env["evidence_dir"],
        )
        conf_flags = db.execute(select(RedFlag).where(RedFlag.scan_id == scan_conf_id)).scalars().all()
        conf_risk_before = db.execute(select(Assessment.risk_percent).where(Assessment.scan_id == scan_conf_id)).scalar_one()
        web_rules = [f.rule_id for f in conf_flags if f.category != "payment"]
        pay_rules = [f.rule_id for f in conf_flags if f.category == "payment"]
        assert "DOM_NO_WHOIS" in web_rules
        assert len(web_rules) >= 2
        assert len(pay_rules) >= 2

    # Confirm 1 web flag + 1 payment flag; explicitly reject DOM_NO_WHOIS and a payment flag
    kept_web_rule = next(r for r in web_rules if r != "DOM_NO_WHOIS")
    kept_pay_rule = pay_rules[0]
    rejected_pay_rule = pay_rules[1]
    r_rev = client.post(
        f"/api/scans/{scan_conf_id}/review",
        headers=_auth_headers(officer_tok),
        json={
            "action": "accept",
            "flag_decisions": {
                "DOM_NO_WHOIS": "Rejected",
                rejected_pay_rule: "Rejected",
                kept_web_rule: "Confirmed",
                kept_pay_rule: "Confirmed",
            },
        },
    )
    assert r_rev.status_code == 200

    # Generate notice and confirm matching flag coverage
    r_notice = client.post(f"/api/scans/{scan_conf_id}/notice", headers=_auth_headers(officer_tok))
    assert r_notice.status_code == 200
    notice_data = r_notice.json()
    assert notice_data["confirmed_flags_count"] == 2
    assert "DOM_NO_WHOIS" not in notice_data["rendered_preview"]
    assert rejected_pay_rule not in notice_data["rendered_preview"]
    assert kept_web_rule in notice_data["rendered_preview"]
    assert kept_pay_rule in notice_data["rendered_preview"]

    # Check CSV export for both Confirmed and Pending rows
    csv_rows = list(
        csv.reader(
            io.StringIO(
                client.get("/api/exports/consolidated?format=csv", headers=_auth_headers(officer_tok)).content.decode("utf-8-sig")
            )
        )
    )
    csv_by_cid = {r[0]: r for r in csv_rows[1:]}
    conf_row = csv_by_cid["NCRP-2026-TN-0001"]
    pend_row = csv_by_cid["NCRP-2026-TN-0002"]

    # Column 14 = Payment Red Flags, Column 15 = Website Red Flags, Column 16 = Red-Flag Percentage
    assert conf_row[14] == f"1: {kept_pay_rule}"
    assert conf_row[15] == f"1: {kept_web_rule}"
    assert "DOM_NO_WHOIS" not in conf_row[15]
    assert float(conf_row[16]) == conf_risk_before

    assert "(unverified)" in pend_row[14]
    assert "(unverified):" in pend_row[15]
    assert "DOM_NO_WHOIS" in pend_row[15]

    # Check XLSX export matches CSV exactly
    wb = load_workbook(
        io.BytesIO(client.get("/api/exports/consolidated?format=xlsx", headers=_auth_headers(officer_tok)).content)
    )
    ws = wb.active
    xlsx_by_cid = {ws.cell(r, 1).value: (ws.cell(r, 15).value, ws.cell(r, 16).value, ws.cell(r, 17).value) for r in range(2, ws.max_row + 1)}
    assert xlsx_by_cid["NCRP-2026-TN-0001"] == (f"1: {kept_pay_rule}", f"1: {kept_web_rule}", conf_risk_before)
    assert "(unverified)" in xlsx_by_cid["NCRP-2026-TN-0002"][0]
    assert "(unverified):" in xlsx_by_cid["NCRP-2026-TN-0002"][1]
    assert "DOM_NO_WHOIS" in xlsx_by_cid["NCRP-2026-TN-0002"][1]
