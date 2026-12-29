"""Phase 8 Reporting agent: Jinja2 Section 79(3)(b) draft notices (DOCX/PDF), 24-field Appendix E exports, and verified Case ZIP."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
from pathlib import Path
import re
from typing import Any
import zipfile

import docx
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor
from fpdf import FPDF
from jinja2 import Environment, FileSystemLoader, select_autoescape
from openpyxl import Workbook
from openpyxl.styles import Font
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from agents.blacklist import (
    BL_CONFIRMED,
    BL_NOT_FOUND,
    BL_REPORTED,
    BL_SUSPECTED,
    check_domain_blacklist,
)
from agents.classification import load_categories
from agents.correlation import normalize_domain
from agents.web_inspect import SCANNER_ERROR_STATUS
from app.config import load_yaml_file, settings
from models.assessment import Assessment, Notice, RedFlag, Review
from models.inspection import DomainInfo, Evidence, PaymentFinding, Scan
from models.intake import Complaint
from services.evidence import get_scan_evidence_dir, verify_scan_evidence

DRAFT_BANNER = "DRAFT - for officer verification"
DEMO_MOCK_FINAL_URL_LABEL = "DEMO MOCK - simulated site, not a real capture target"

APPENDIX_E_COLUMNS: tuple[str, ...] = (
    "Complaint ID",
    "URL",
    "Final URL",
    "Domain",
    "Website Type",
    "Fraud Type",
    "Blacklist Status",
    "Blacklist Source",
    "Domain Age",
    "Hosting/IP",
    "Payment Mode",
    "Payment Gateway",
    "Anonymous Transfer",
    "Suspicious Payment Indicator",
    "Payment Red Flags",
    "Website Red Flags",
    "Red-Flag Percentage",
    "Risk Level",
    "AI Confidence",
    "Evidence Available",
    "Human Verification",
    "Reviewer Remarks",
    "Action Recommended",
    "Date/Time",
)

_FORMULA_PREFIX_CHARS = ("=", "+", "-", "@")

_TAMIL_FONT_CANDIDATES: tuple[Path, ...] = (
    Path(r"C:\Windows\Fonts\Nirmala.ttc"),
    Path(r"C:\Windows\Fonts\latha.ttf"),
    Path("/usr/share/fonts/truetype/noto/NotoSansTamil-Regular.ttf"),
    Path("/usr/share/fonts/truetype/nirmala/Nirmala.ttf"),
    Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
)


class NoticeNotAllowedError(ValueError):
    """Raised when notice or Case ZIP preconditions (Confirmed review / intact evidence) fail."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc_iso(dt: datetime | None) -> str:
    if dt is None:
        return ""
    utc_dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return utc_dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def sanitize_spreadsheet_cell(value: Any, *, for_csv: bool = True) -> Any:
    """Protect CSV/XLSX exports against spreadsheet formula injection by prefixing leading =,+,-,@ with `'`.

    Preserves pure numeric values in XLSX while neutralizing any formula-like string or CSV value.
    """
    if value is None:
        return ""
    if not for_csv and isinstance(value, (int, float)) and not isinstance(value, bool):
        return value
    text = str(value)
    if not text:
        return ""
    stripped = text.lstrip(" \t\r\n")
    if text[0] in _FORMULA_PREFIX_CHARS or text[0] in ("\t", "\r") or (stripped and stripped[0] in _FORMULA_PREFIX_CHARS):
        return f"'{text}"
    return text if for_csv else value


def _format_report_final_url(scan: Scan) -> str:
    """Never expose local mock-server addresses in notices or 24-field exports for demo mock scans."""
    if scan.is_demo_mock:
        return f"{scan.url} ({DEMO_MOCK_FINAL_URL_LABEL})"
    return scan.final_url or scan.url


def _is_confirmed_red_flag(rf: RedFlag) -> bool:
    return rf.officer_status == "Confirmed" or (
        bool(rf.confirmed_by_officer) and rf.officer_status != "Rejected"
    )


def _format_export_flag_list(
    category_flags: list[RedFlag],
    *,
    is_confirmed_review: bool,
) -> str:
    if is_confirmed_review:
        confirmed = [f for f in category_flags if _is_confirmed_red_flag(f)]
        if not confirmed:
            return "0"
        return f"{len(confirmed)}: {', '.join(f.rule_id for f in confirmed)}"

    if not category_flags:
        return "0 (unverified)"
    return f"{len(category_flags)} (unverified): {', '.join(f.rule_id for f in category_flags)}"


def find_tamil_font_path(explicit_font_path: Path | None = None) -> Path | None:
    """Locate a local Unicode font supporting Tamil script."""
    if explicit_font_path is not None:
        return explicit_font_path if explicit_font_path.is_file() else None
    for candidate in _TAMIL_FONT_CANDIDATES:
        if candidate.is_file():
            return candidate
    return None


def _select_template_and_justification(
    final_category: str,
    *,
    templates_dir: Path | None = None,
    config_dir: Path | None = None,
) -> tuple[str, str]:
    """Select Jinja2 template filename and placeholder justification based on the officer's final category."""
    tpl_dir = Path(templates_dir) if templates_dir is not None else settings.resolved_templates_dir
    cfg_dir = Path(config_dir) if config_dir is not None else settings.resolved_config_dir

    mapping_raw = load_yaml_file(tpl_dir / "notice_templates.yaml")
    default_tpl = str(mapping_raw.get("default_template") or "section_79_3_b_placeholder.j2")
    default_just = str(
        mapping_raw.get("default_justification")
        or "Placeholder justification: verified under officer review; insert approved legal text before issuance."
    )
    cat_entries = mapping_raw.get("categories") if isinstance(mapping_raw.get("categories"), dict) else {}

    categories = load_categories(cfg_dir)
    cat_id = ""
    norm_final = (final_category or "").strip().lower()
    for cat in categories:
        if cat["id"].lower() == norm_final or cat["name"].lower() == norm_final:
            cat_id = cat["id"]
            break

    if cat_id and isinstance(cat_entries.get(cat_id), dict):
        spec = cat_entries[cat_id]
        chosen_tpl = str(spec.get("template") or default_tpl)
        chosen_just = str(spec.get("justification") or default_just)
    else:
        chosen_tpl = default_tpl
        chosen_just = default_just

    if not (tpl_dir / chosen_tpl).is_file():
        chosen_tpl = default_tpl
    return chosen_tpl, chosen_just


def validate_scan_notice_eligibility(
    db: Session,
    scan_id: int,
) -> tuple[Scan, Assessment, Review]:
    """Enforce server-side verification gate: only the latest valid scan with a Confirmed review may generate notices."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise LookupError(f"Scan '{scan_id}' not found.")
    if scan.failure_reason == SCANNER_ERROR_STATUS:
        raise NoticeNotAllowedError("Scanner error scans cannot generate notices.")

    # Ensure no newer non-Scanner-error scan has superseded this scan for the same complaint + URL
    latest_stmt = select(Scan).where(
        Scan.url == scan.url,
        or_(Scan.failure_reason.is_(None), Scan.failure_reason != SCANNER_ERROR_STATUS),
    )
    if scan.complaint_id is not None:
        latest_stmt = latest_stmt.where(Scan.complaint_id == scan.complaint_id)
    else:
        latest_stmt = latest_stmt.where(Scan.complaint_id.is_(None))
    latest_valid = db.execute(latest_stmt.order_by(Scan.id.desc())).scalars().first()
    if latest_valid is not None and latest_valid.id != scan.id:
        raise NoticeNotAllowedError(
            f"Notice blocked: Scan #{scan.id} is superseded by newer Scan #{latest_valid.id}. "
            f"Notices can only be generated after the latest valid scan has a Confirmed review."
        )

    assess = db.execute(
        select(Assessment).where(Assessment.scan_id == scan.id).order_by(Assessment.id.desc())
    ).scalars().first()
    if assess is None:
        raise NoticeNotAllowedError("Notice blocked: scan has not been assessed or reviewed yet.")
    if assess.review_status != "Confirmed" or assess.human_verification != "Confirmed":
        raise NoticeNotAllowedError(
            f"Notice blocked: review status is '{assess.review_status}' (Human verification: '{assess.human_verification}'). "
            f"Officer confirmation ('Confirmed') is mandatory before generating a notice."
        )

    confirmed_review = db.execute(
        select(Review)
        .where(Review.assessment_id == assess.id, Review.decision == "Confirmed")
        .order_by(Review.reviewed_at.desc(), Review.id.desc())
    ).scalars().first()
    if confirmed_review is None:
        raise NoticeNotAllowedError("Notice blocked: no Confirmed officer review record found.")

    return scan, assess, confirmed_review


def _set_run_tamil_font(run, *, font_name: str = "Nirmala UI") -> None:
    """Attach complex-script font attributes in DOCX XML so Tamil Unicode displays properly."""
    run.font.name = font_name
    rpr = run._element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.insert(0, rfonts)
    rfonts.set(qn("w:ascii"), font_name)
    rfonts.set(qn("w:hAnsi"), font_name)
    rfonts.set(qn("w:cs"), font_name)


def _render_notice_docx(rendered_text: str, out_path: Path) -> None:
    """Render a draft notice as DOCX with 'DRAFT - for officer verification' repeated on every page."""
    document = docx.Document()
    normal_style = document.styles["Normal"]
    normal_style.font.name = "Nirmala UI"
    normal_style.font.size = Pt(10.5)

    for section in document.sections:
        header_para = section.header.paragraphs[0]
        header_para.alignment = 1  # centered
        h_run = header_para.add_run(DRAFT_BANNER)
        h_run.bold = True
        h_run.font.size = Pt(9.5)
        h_run.font.color.rgb = RGBColor(0x99, 0x1B, 0x1B)
        _set_run_tamil_font(h_run)

        footer_para = section.footer.paragraphs[0]
        footer_para.alignment = 1
        f_run = footer_para.add_run(f"{DRAFT_BANNER}  |  [PLACEHOLDER TEMPLATE]")
        f_run.bold = True
        f_run.font.size = Pt(9.0)
        f_run.font.color.rgb = RGBColor(0x99, 0x1B, 0x1B)
        _set_run_tamil_font(f_run)

    for raw_line in rendered_text.splitlines():
        line = raw_line.rstrip()
        if not line:
            p = document.add_paragraph("")
            p.paragraph_format.space_after = Pt(2)
            continue
        p = document.add_paragraph()
        p.paragraph_format.space_after = Pt(2.5)
        run = p.add_run(line)
        _set_run_tamil_font(run)
        if (
            line.startswith("DRAFT")
            or line.startswith("[PLACEHOLDER")
            or line.startswith("[CATEGORY PLACEHOLDER")
            or re.match(r"^\d+\.\s+[A-Z]", line)
        ):
            run.bold = True
        if DRAFT_BANNER in line:
            run.font.color.rgb = RGBColor(0x99, 0x1B, 0x1B)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    document.save(str(out_path))


class _DraftNoticePDF(FPDF):
    """FPDF document placing 'DRAFT - for officer verification' in header and footer of every page."""

    def __init__(self, font_family: str) -> None:
        super().__init__()
        self.draft_font_family = font_family

    def header(self) -> None:
        self.set_font(self.draft_font_family, size=9)
        self.set_text_color(153, 27, 27)
        self.cell(0, 7, DRAFT_BANNER, align="C", new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(15, 23, 42)
        self.ln(2)

    def footer(self) -> None:
        self.set_y(-14)
        self.set_font(self.draft_font_family, size=8.5)
        self.set_text_color(153, 27, 27)
        self.cell(0, 6, f"{DRAFT_BANNER}   |   Page {self.page_no()}/{{nb}}", align="C")
        self.set_text_color(15, 23, 42)


def _render_notice_pdf(
    rendered_text: str,
    out_path: Path,
    *,
    font_path: Path | None = None,
) -> tuple[bool, str | None]:
    """Render a draft notice as PDF with HarfBuzz Tamil shaping and per-page DRAFT headers/footers."""
    tamil_font = find_tamil_font_path(font_path)
    if tamil_font is not None:
        pdf = _DraftNoticePDF("ResilexUnicode")
        pdf.set_text_shaping(use_shaping_engine=True)
        pdf.add_font("ResilexUnicode", "", str(tamil_font))
        tamil_ok = True
        font_warning: str | None = None
    else:
        pdf = _DraftNoticePDF("Helvetica")
        tamil_ok = False
        font_warning = (
            "Tamil Unicode font was not found on this host; Tamil characters in PDF could not be rendered."
        )

    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.set_margins(15, 16, 15)
    pdf.add_page()
    pdf.set_font(pdf.draft_font_family, size=10)

    for raw_line in rendered_text.splitlines():
        line = raw_line.rstrip()
        if not line:
            pdf.ln(3.5)
            continue
        safe_line = line if tamil_ok else line.encode("latin-1", "replace").decode("latin-1")
        # Break long unbroken hex/URL tokens gracefully so multi_cell never overflows page width
        pdf.multi_cell(0, 5.2, safe_line, new_x="LMARGIN", new_y="NEXT", wrapmode="CHAR")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    pdf.output(str(out_path))
    return tamil_ok, font_warning


def generate_draft_notice(
    db: Session,
    *,
    scan_id: int,
    actor_username: str,
    templates_dir: Path | None = None,
    config_dir: Path | None = None,
    notices_root: Path | None = None,
    font_path: Path | None = None,
) -> dict[str, Any]:
    """Generate a Jinja2 Section 79(3)(b) placeholder draft notice in DOCX and PDF for a Confirmed scan."""
    scan, assess, confirmed_review = validate_scan_notice_eligibility(db, scan_id)

    final_category = (
        confirmed_review.final_category
        or assess.final_category
        or assess.website_type
        or "Other cyber-fraud website"
    )
    tpl_dir = Path(templates_dir) if templates_dir is not None else settings.resolved_templates_dir
    cfg_dir = Path(config_dir) if config_dir is not None else settings.resolved_config_dir
    out_root = Path(notices_root) if notices_root is not None else settings.resolved_notices_dir

    template_name, justification = _select_template_and_justification(
        final_category,
        templates_dir=tpl_dir,
        config_dir=cfg_dir,
    )

    # Strictly include ONLY officer-confirmed red flags; exclude rejected or unconfirmed ones.
    all_flags = (
        db.execute(select(RedFlag).where(RedFlag.scan_id == scan.id).order_by(RedFlag.id.asc()))
        .scalars()
        .all()
    )
    confirmed_flags = [
        {
            "rule_id": rf.rule_id,
            "category": rf.category,
            "weight": rf.weight,
            "reason": rf.reason,
        }
        for rf in all_flags
        if _is_confirmed_red_flag(rf)
    ]

    # Collect preserved evidence entries (respecting supporting_evidence_ids if officer selected specific ones)
    all_evidence = (
        db.execute(select(Evidence).where(Evidence.scan_id == scan.id).order_by(Evidence.id.asc()))
        .scalars()
        .all()
    )
    chosen_ev_ids = set(confirmed_review.supporting_evidence_ids or [])
    evidence_subset = [ev for ev in all_evidence if not chosen_ev_ids or ev.id in chosen_ev_ids]
    evidence_list = [
        f"{Path(ev.file_path).name} ({ev.type}, SHA-256: {ev.sha256})"
        for ev in evidence_subset
    ]

    complaint = db.get(Complaint, scan.complaint_id) if scan.complaint_id else None
    site_domain = normalize_domain(scan.url if scan.is_demo_mock else (scan.final_url or scan.url))

    # Do NOT invent legal text, reference numbers, or officer badge/designation details
    context: dict[str, Any] = {
        "reference_number": None,
        "date": _utc_now().strftime("%Y-%m-%d %H:%M UTC"),
        "issuing_authority": None,
        "officer_name": confirmed_review.officer or actor_username,
        "officer_designation": None,
        "intermediary_details": None,
        "url": scan.url,
        "final_url": _format_report_final_url(scan),
        "domain": site_domain,
        "complaint_id": complaint.complaint_id if complaint else None,
        "category": final_category,
        "ai_website_type": assess.website_type,
        "fraud_type": assess.fraud_type,
        "human_verification": assess.human_verification,
        "reviewed_at": _as_utc_iso(confirmed_review.reviewed_at),
        "justification": justification,
        "complaint_excerpt": (complaint.raw_text[:450].strip() if complaint and complaint.raw_text else None),
        "officer_remarks": confirmed_review.remarks,
        "confirmed_flags": confirmed_flags,
        "evidence_list": evidence_list,
    }

    env = Environment(
        loader=FileSystemLoader(str(tpl_dir)),
        autoescape=select_autoescape(enabled_extensions=()),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    rendered_text = env.get_template(template_name).render(**context)

    notice_row = Notice(
        review_id=confirmed_review.id,
        template=template_name,
        docx_path=None,
        pdf_path=None,
    )
    db.add(notice_row)
    db.flush()

    notice_dir = (out_root / str(notice_row.id)).resolve()
    notice_dir.mkdir(parents=True, exist_ok=True)
    docx_path = (notice_dir / f"draft_notice_scan_{scan.id}_v{notice_row.id}.docx").resolve()
    pdf_path = (notice_dir / f"draft_notice_scan_{scan.id}_v{notice_row.id}.pdf").resolve()

    _render_notice_docx(rendered_text, docx_path)
    tamil_ok, font_warning = _render_notice_pdf(rendered_text, pdf_path, font_path=font_path)

    notice_row.docx_path = str(docx_path)
    notice_row.pdf_path = str(pdf_path)
    db.commit()
    db.refresh(notice_row)

    return {
        "id": notice_row.id,
        "review_id": confirmed_review.id,
        "scan_id": scan.id,
        "domain": site_domain,
        "final_category": final_category,
        "template": template_name,
        "draft_banner": DRAFT_BANNER,
        "docx_path": str(docx_path),
        "pdf_path": str(pdf_path),
        "confirmed_flags_count": len(confirmed_flags),
        "rendered_preview": rendered_text,
        "tamil_font_supported": tamil_ok,
        "font_warning": font_warning,
        "created_at": notice_row.created_at,
    }


def _map_appendix_e_blacklist_status(bl_res: dict[str, Any]) -> str:
    detailed = str(bl_res.get("status") or "Unknown")
    if detailed in {BL_CONFIRMED, BL_REPORTED, BL_SUSPECTED}:
        return f"Yes ({detailed})"
    if detailed == BL_NOT_FOUND:
        return "No (Not Found)"
    return f"Unknown ({detailed})" if detailed != "Unknown" else "Unknown"


def build_consolidated_records(
    db: Session,
    *,
    scan_id: int | None = None,
    complaint_id: int | None = None,
    verified_only: bool = False,
) -> list[dict[str, Any]]:
    """Build consolidated records containing all 24 PLAN.md Appendix E fields."""
    stmt = select(Scan).where(
        or_(Scan.failure_reason.is_(None), Scan.failure_reason != SCANNER_ERROR_STATUS)
    )
    if scan_id is not None:
        stmt = stmt.where(Scan.id == scan_id)
    if complaint_id is not None:
        stmt = stmt.where(Scan.complaint_id == complaint_id)

    scans = db.execute(stmt.order_by(Scan.id.desc())).scalars().all()
    if not scans:
        return []

    selected_scans: list[Scan] = []
    seen_keys: set[tuple[int | None, str]] = set()
    for scan in scans:
        if scan_id is not None:
            selected_scans.append(scan)
        else:
            key = (scan.complaint_id, (scan.url or "").strip().lower())
            if key not in seen_keys:
                seen_keys.add(key)
                selected_scans.append(scan)

    records: list[dict[str, Any]] = []
    for scan in selected_scans:
        assess = db.execute(
            select(Assessment).where(Assessment.scan_id == scan.id).order_by(Assessment.id.desc())
        ).scalars().first()
        if verified_only and (assess is None or assess.review_status != "Confirmed"):
            continue

        complaint = db.get(Complaint, scan.complaint_id) if scan.complaint_id else None
        site_domain = normalize_domain(scan.url if scan.is_demo_mock else (scan.final_url or scan.url))
        dom_info = (
            db.execute(
                select(DomainInfo)
                .where(DomainInfo.domain_name == site_domain)
                .order_by(DomainInfo.checked_at.desc(), DomainInfo.id.desc())
            )
            .scalars()
            .first()
            if site_domain
            else None
        )
        pf = db.execute(
            select(PaymentFinding).where(PaymentFinding.scan_id == scan.id).order_by(PaymentFinding.id.desc())
        ).scalars().first()
        flags = db.execute(
            select(RedFlag).where(RedFlag.scan_id == scan.id).order_by(RedFlag.id.asc())
        ).scalars().all()
        ev_rows = db.execute(select(Evidence).where(Evidence.scan_id == scan.id)).scalars().all()
        latest_review = (
            db.execute(
                select(Review)
                .where(Review.assessment_id == assess.id)
                .order_by(Review.reviewed_at.desc(), Review.id.desc())
            )
            .scalars()
            .first()
            if assess
            else None
        )

        bl_res = (
            check_domain_blacklist(db, site_domain, current_complaint_id=scan.complaint_id)
            if site_domain
            else {"status": "Unknown", "source": ""}
        )

        all_pay_flags = [f for f in flags if f.category == "payment"]
        all_web_flags = [f for f in flags if f.category != "payment"]
        is_confirmed_review = bool(
            assess and assess.review_status == "Confirmed" and assess.human_verification == "Confirmed"
        )

        age_str = (
            f"{dom_info.domain_age_days} days"
            if dom_info and dom_info.domain_age_days is not None
            else "Unavailable"
        )
        host_parts = []
        if dom_info and dom_info.ip:
            host_parts.append(dom_info.ip)
        if dom_info and dom_info.hosting_org:
            host_parts.append(dom_info.hosting_org)
        if dom_info and dom_info.asn and dom_info.asn != "ASN unavailable":
            host_parts.append(dom_info.asn)
        hosting_str = " | ".join(host_parts) if host_parts else "Unavailable"

        pay_details = dict(pf.details or {}) if pf and isinstance(pf.details, dict) else {}
        susp_pay = bool(pay_details.get("suspicious_payment")) or len(all_pay_flags) > 0

        pay_flag_text = _format_export_flag_list(all_pay_flags, is_confirmed_review=is_confirmed_review)
        web_flag_text = _format_export_flag_list(all_web_flags, is_confirmed_review=is_confirmed_review)

        row: dict[str, Any] = {
            "Complaint ID": complaint.complaint_id if complaint else "",
            "URL": scan.url,
            "Final URL": _format_report_final_url(scan),
            "Domain": site_domain,
            "Website Type": (assess.final_category or assess.website_type) if assess else "",
            "Fraud Type": assess.fraud_type if assess and assess.fraud_type else "",
            "Blacklist Status": _map_appendix_e_blacklist_status(bl_res),
            "Blacklist Source": str(bl_res.get("source") or ""),
            "Domain Age": age_str,
            "Hosting/IP": hosting_str,
            "Payment Mode": pf.mode if pf else "Not Checked",
            "Payment Gateway": (
                f"{pf.gateway} ({pf.gateway_domain})"
                if pf and pf.gateway_domain
                else (pf.gateway if pf else "Not Identified")
            ),
            "Anonymous Transfer": "Yes" if (pf and pf.anonymous) else "No",
            "Suspicious Payment Indicator": "Yes" if susp_pay else "No",
            "Payment Red Flags": pay_flag_text,
            "Website Red Flags": web_flag_text,
            "Red-Flag Percentage": round(float(assess.risk_percent), 1) if assess else 0.0,
            "Risk Level": assess.level if assess else "Low",
            "AI Confidence": (assess.confidence if assess and assess.confidence else "Low"),
            "Evidence Available": "Yes" if len(ev_rows) > 0 else "No",
            "Human Verification": (assess.human_verification if assess else "Pending"),
            "Reviewer Remarks": (latest_review.remarks or "") if latest_review else "",
            "Action Recommended": (assess.action_recommended or "Monitor") if assess else "Monitor",
            "Date/Time": _as_utc_iso(scan.accessed_at),
        }
        records.append(row)

    return records


def export_consolidated_csv_bytes(records: list[dict[str, Any]]) -> bytes:
    """Export the 24-field consolidated records as UTF-8 BOM CSV with formula-injection protection."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(APPENDIX_E_COLUMNS)
    for rec in records:
        writer.writerow([sanitize_spreadsheet_cell(rec.get(col, ""), for_csv=True) for col in APPENDIX_E_COLUMNS])
    return buf.getvalue().encode("utf-8-sig")


def export_consolidated_xlsx_bytes(records: list[dict[str, Any]]) -> bytes:
    """Export the 24-field consolidated records as XLSX with formula-injection protection."""
    wb = Workbook()
    ws = wb.active
    ws.title = "Consolidated Records"

    ws.append(list(APPENDIX_E_COLUMNS))
    bold_font = Font(bold=True)
    for cell in ws[1]:
        cell.font = bold_font

    for row_idx, rec in enumerate(records, start=2):
        for col_idx, col_name in enumerate(APPENDIX_E_COLUMNS, start=1):
            safe_val = sanitize_spreadsheet_cell(rec.get(col_name, ""), for_csv=False)
            cell = ws.cell(row=row_idx, column=col_idx, value=safe_val)
            if isinstance(safe_val, str) and safe_val.startswith("'"):
                cell.data_type = "s"

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def build_case_zip_bytes(
    db: Session,
    *,
    scan_id: int,
    actor_username: str,
    evidence_root: Path | None = None,
    templates_dir: Path | None = None,
    config_dir: Path | None = None,
    notices_root: Path | None = None,
    font_path: Path | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Verify evidence hashes, ensure Confirmed notice exists, and pack evidence + manifest + notice into a ZIP without altering originals."""
    scan, assess, confirmed_review = validate_scan_notice_eligibility(db, scan_id)

    ev_dir_root = Path(evidence_root) if evidence_root is not None else settings.resolved_evidence_dir
    verify_res = verify_scan_evidence(db, scan, evidence_root=ev_dir_root)
    if not verify_res["manifest_present"] or not verify_res["valid"]:
        raise NoticeNotAllowedError(
            f"Case ZIP blocked: evidence integrity check failed for Scan #{scan.id} "
            f"(tampered={verify_res['tampered_files']}, missing={verify_res['missing_files']})."
        )

    existing_notice = (
        db.execute(
            select(Notice)
            .where(Notice.review_id == confirmed_review.id)
            .order_by(Notice.created_at.desc(), Notice.id.desc())
        )
        .scalars()
        .first()
    )
    if (
        existing_notice is not None
        and existing_notice.docx_path
        and existing_notice.pdf_path
        and Path(existing_notice.docx_path).is_file()
        and Path(existing_notice.pdf_path).is_file()
    ):
        notice_id = existing_notice.id
        docx_path = Path(existing_notice.docx_path)
        pdf_path = Path(existing_notice.pdf_path)
    else:
        gen = generate_draft_notice(
            db,
            scan_id=scan.id,
            actor_username=actor_username,
            templates_dir=templates_dir,
            config_dir=config_dir,
            notices_root=notices_root,
            font_path=font_path,
        )
        notice_id = int(gen["id"])
        docx_path = Path(gen["docx_path"])
        pdf_path = Path(gen["pdf_path"])

    ev_rows = (
        db.execute(select(Evidence).where(Evidence.scan_id == scan.id).order_by(Evidence.id.asc()))
        .scalars()
        .all()
    )
    manifest_path = (get_scan_evidence_dir(scan.id, evidence_root=ev_dir_root) / "manifest.json").resolve()

    zip_buf = io.BytesIO()
    packed_files: list[str] = []
    with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for ev in ev_rows:
            src = Path(ev.file_path)
            arcname = f"evidence/{src.name}"
            zf.writestr(arcname, src.read_bytes())
            packed_files.append(arcname)

        if manifest_path.is_file():
            zf.writestr("evidence/manifest.json", manifest_path.read_bytes())
            packed_files.append("evidence/manifest.json")

        docx_arc = f"notice/{docx_path.name}"
        pdf_arc = f"notice/{pdf_path.name}"
        zf.writestr(docx_arc, docx_path.read_bytes())
        zf.writestr(pdf_arc, pdf_path.read_bytes())
        packed_files.extend([docx_arc, pdf_arc])

    return zip_buf.getvalue(), {
        "scan_id": scan.id,
        "notice_id": notice_id,
        "packed_files": packed_files,
        "evidence_verified": True,
    }
