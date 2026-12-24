"""Generate synthetic, clearly fictional NCRP-style complaint data in data/sample/complaints.xlsx.

Produces 80 complaint rows across 5 cyber-fraud categories (16 each) and 3 languages
(English: 28, Tamil: 26, Tanglish: 26). All URLs (.example), UPI IDs, crypto wallets,
Telegram handles (*_demo), and phone numbers (+91-9000000101..+91-9000000180) are
100% fictional and safe for offline testing and demos.
"""

from __future__ import annotations

import argparse
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT_PATH = PROJECT_ROOT / "data" / "sample" / "complaints.xlsx"

COLUMNS = [
    "Complaint ID",
    "Reported Date",
    "State",
    "District",
    "Category",
    "Language",
    "Crime Additional Information",
    "Suspect Website/URL",
    "Suspect Payment ID",
    "Suspect Social/Handle",
    "Suspect Phone",
    "Amount Lost (INR)",
]

DISTRICTS = [
    "Chennai",
    "Coimbatore",
    "Madurai",
    "Tiruchirappalli",
    "Salem",
    "Tirunelveli",
    "Erode",
    "Vellore",
    "Thanjavur",
    "Thoothukudi",
    "Kanchipuram",
    "Chengalpattu",
    "Tiruppur",
    "Dindigul",
    "Krishnagiri",
    "Kanniyakumari",
]

# Language counts per category sum to:
# English = 6+6+6+5+5 = 28
# Tamil   = 5+5+5+6+5 = 26
# Tanglish= 5+5+5+5+6 = 26
# Each category has exactly 16 rows -> total 80 rows.
CATEGORY_LANGUAGE_PLAN: list[tuple[str, dict[str, int]]] = [
    ("fake investment", {"English": 6, "Tamil": 5, "Tanglish": 5}),
    ("loan app", {"English": 6, "Tamil": 5, "Tanglish": 5}),
    ("job scam", {"English": 6, "Tamil": 5, "Tanglish": 5}),
    ("fake bank login", {"English": 5, "Tamil": 6, "Tanglish": 5}),
    ("crypto-only", {"English": 5, "Tamil": 5, "Tanglish": 6}),
]

CATEGORY_FIXTURES: dict[str, dict[str, Any]] = {
    "fake investment": {
        "urls": [
            "https://fastprofit-india.example/vip-join",
            "https://tn-wealthclub.example/ipo-allotment",
            "https://nse-vip-desk.example/app-login",
            "https://bharat-alpha-trade.example/margin",
            "https://bullrun-pro.example/daily-returns",
        ],
        "payments": [
            "fastprofit.desk@ybl",
            "vip.wealth99@okicici",
            "alpha.trade.in@paytm",
            "bullrun.margin@oksbi",
            "profit.club07@axl",
        ],
        "handles": [
            "@vip_fastprofit_demo",
            "@tn_stock_tips_demo",
            "@alpha_mentor_demo",
            "@bullrun_desk_demo",
        ],
        "brands": [
            "FastProfit VIP Trading",
            "TN WealthClub Institutional IPO",
            "NSE VIP Desk Demo",
            "Bharat Alpha Trade",
            "BullRun Pro Equity",
        ],
        "amounts": [45000, 120000, 85000, 250000, 62000, 175000, 95000, 310000],
    },
    "loan app": {
        "urls": [
            "https://kuber-cash-loan.example/apply",
            "https://rupee-instant-help.example/kyc",
            "https://fastcredit-tn.example/disburse",
            "https://easy-emi-bazaar.example/noc-fee",
            "https://flash-loan-care.example/app",
        ],
        "payments": [
            "kuber.loan.fee@ybl",
            "rupee.care24@okicici",
            "fastcredit.emi@paytm",
            "loan.gst.clear@oksbi",
            "flash.disburse@axl",
        ],
        "handles": [
            "@kuber_loan_help_demo",
            "@instant_cash_tn_demo",
            "@emi_support_demo",
            "@flash_loan_desk_demo",
        ],
        "brands": [
            "Kuber Cash Instant Loan",
            "Rupee Instant Help App",
            "FastCredit TN",
            "Easy EMI Bazaar",
            "Flash Loan Care",
        ],
        "amounts": [4500, 12500, 8000, 18500, 6500, 24000, 15000, 9800],
    },
    "job scam": {
        "urls": [
            "https://chennai-wfh-jobs.example/tasks",
            "https://taskpay-india.example/recharge",
            "https://digital-earn-tn.example/register",
            "https://career-portal-hr.example/offer",
            "https://rating-bonus-hub.example/login",
        ],
        "payments": [
            "hr.taskfee@ybl",
            "wfh.recharge01@okicici",
            "taskpay.bonus@paytm",
            "career.regfee@oksbi",
            "earn.daily88@axl",
        ],
        "handles": [
            "@chennai_wfh_demo",
            "@task_hr_priya_demo",
            "@parttime_bonus_demo",
            "@earn_daily_tn_demo",
        ],
        "brands": [
            "Chennai WFH Media Tasks",
            "TaskPay Merchant Rating",
            "Digital Earn TN",
            "Career Portal HR Desk",
            "Rating Bonus Hub",
        ],
        "amounts": [7500, 22000, 38000, 14000, 54000, 19500, 31000, 46000],
    },
    "fake bank login": {
        "urls": [
            "https://sbi-kyc-helpdesk.example/pan-update",
            "https://yono-pan-update.example/verify",
            "https://hdfc-reward-claim.example/redeem",
            "https://icici-netsecure-login.example/unblock",
            "https://axis-kyc-verify.example/rekyc",
        ],
        "payments": [
            "kyc.verify.help@oksbi",
            "bank.rekyc.desk@ybl",
            "reward.claim.fee@okicici",
            "netsec.unblock@paytm",
            "card.limit.up@axl",
        ],
        "handles": [
            "@sbi_kyc_assist_demo",
            "@bank_helpdesk_demo",
            "@yono_alert_demo",
            "@card_support_tn_demo",
        ],
        "brands": [
            "SBI YONO KYC Desk",
            "YONO PAN Verification",
            "HDFC Reward Claim",
            "ICICI NetSecure Alert",
            "Axis Re-KYC Portal",
        ],
        "amounts": [28000, 49500, 72000, 19000, 115000, 36000, 64000, 88000],
    },
    "crypto-only": {
        "urls": [
            "https://bharat-usdt-desk.example/p2p",
            "https://trc20-yield-pool.example/stake",
            "https://crypto-arb-india.example/deposit",
            "https://web3-airdrop-claim.example/connect",
            "https://coinvault-pro-ex.example/wallet",
        ],
        "payments": [
            "T9xDemoUSDTWallet0000000000000001",
            "T7yDemoTRC20Pool00000000000000002",
            "0xDeMoEthWallet000000000000000000000003",
            "bc1qdemocryptowallet000000000000004",
            "T5zDemoArbitrage00000000000000005",
        ],
        "handles": [
            "@bharat_usdt_demo",
            "@trc20_arbitrage_demo",
            "@crypto_vip_signal_demo",
            "@web3_airdrop_tn_demo",
        ],
        "brands": [
            "Bharat USDT P2P Desk",
            "TRC20 High-Yield Pool",
            "Crypto Arb India",
            "Web3 Airdrop Claim",
            "CoinVault Pro Exchange",
        ],
        "amounts": [90000, 180000, 135000, 295000, 75000, 420000, 155000, 210000],
    },
}


def _build_narrative(
    category: str,
    language: str,
    idx_in_cat: int,
    url: str,
    payment_id: str,
    handle: str,
    phone: str,
    brand: str,
    amount: int,
    district: str,
) -> str:
    """Create a realistic NCRP-style complaint narrative in English, Tamil, or Tanglish."""
    variant = idx_in_cat % 2

    if category == "fake investment":
        if language == "English":
            if variant == 0:
                return (
                    f"Complainant from {district} was added to a stock tips group run by {handle} and "
                    f"convinced to register on {url} ({brand}) for guaranteed 3x IPO profits. "
                    f"Transferred INR {amount} via UPI to {payment_id}. Suspect contacted from {phone} "
                    f"and blocked withdrawal citing institutional tax."
                )
            return (
                f"Victim saw a high-return trading ad and messaged {handle} on Telegram. "
                f"Suspect shared {url} showing fake profit dashboard under {brand} and instructed "
                f"deposits of Rs.{amount} to UPI ID {payment_id}. Calls to {phone} went unanswered after payment."
            )
        if language == "Tamil":
            if variant == 0:
                return (
                    f"{district} பகுதியைச் சேர்ந்த புகார்தாரர் {handle} என்ற டெலிகிராம் கணக்கு மூலம் "
                    f"{brand} செயலியில் தினசரி 3 மடங்கு லாபம் என நம்பி {url} இணையதளத்தில் இணைந்தார். "
                    f"மொத்தம் ரூ.{amount} தொகையை {payment_id} என்ற UPI முகவரிக்கு அனுப்பிய பின் {phone} எண் அணைக்கப்பட்டது."
                )
            return (
                f"பங்குச் சந்தை VIP குழு எனக் கூறி {handle} மூலம் {url} இணைப்பு அனுப்பப்பட்டது. "
                f"உறுதியான IPO ஒதுக்கீடு கிடைக்கும் என நம்பி {payment_id} க்கு ரூ.{amount} செலுத்தினேன். "
                f"பணம் திரும்பக் கேட்டபோது {phone} எண்ணில் தொடர்பு கொள்ள முடியவில்லை."
            )
        # Tanglish
        if variant == 0:
            return (
                f"Enakku Telegram la {handle} kitta irundhu {brand} la daily double profit kidaikum nu message vandhuchu. "
                f"Avanga anuppuna {url} link la register panni Rs.{amount} ah {payment_id} UPI ku send panninen. "
                f"Withdraw panna mudiyala, {phone} number ippo switch off la irukku."
            )
        return (
            f"{district} la irukken. Stock market VIP tips nu solli {handle} enna {url} site la join panna sonnanga. "
            f"Fake profit balance kaatti {payment_id} ku INR {amount} transfer panna vachanga. "
            f"Tax kattanum nu thirumba {phone} la irundhu call panni miratturanga."
        )

    if category == "loan app":
        if language == "English":
            if variant == 0:
                return (
                    f"Applied for an instant personal loan through {url} ({brand}) promoted by {handle}. "
                    f"Caller on {phone} demanded processing, GST, and CIBIL clearance charges totaling INR {amount} "
                    f"to UPI {payment_id}, but no loan was disbursed."
                )
            return (
                f"Complainant from {district} downloaded an APK via {url} and paid Rs.{amount} to {payment_id} "
                f"as security deposit requested by {handle} and phone {phone}. Fraudsters later threatened to "
                f"send morphed photos to contacts."
            )
        if language == "Tamil":
            if variant == 0:
                return (
                    f"உடனடி கடன் தருவதாகக் கூறிய {brand} விளம்பரத்தை நம்பி {url} தளத்தில் விண்ணப்பித்தேன். "
                    f"{phone} எண்ணில் பேசிய நபரும் {handle} கணக்கும் செயலாக்கக் கட்டணமாக ரூ.{amount} ஐ "
                    f"{payment_id} UPI க்கு அனுப்பச் சொல்லி கடன் தராமல் ஏமாற்றினர்."
                )
            return (
                f"{district} புகார்தாரர் {url} வழியாக கடன் விண்ணப்பம் செய்தபோது {handle} மூலம் "
                f"GST மற்றும் CIBIL கட்டணம் என {payment_id} முகவரிக்கு ரூ.{amount} பெறப்பட்டது. "
                f"பின்னர் {phone} எண்ணிலிருந்து மிரட்டல் அழைப்புகள் வருகின்றன."
            )
        # Tanglish
        if variant == 0:
            return (
                f"5 minutes la instant loan kidaikum nu {url} ({brand}) site la apply panninen. "
                f"Telegram {handle} matrum {phone} la pesunavanga processing fee & GST nu solli "
                f"Rs.{amount} ah {payment_id} ku GPay panna sonnanga. Loan varala, contact list ah vachu miratturanga."
            )
        return (
            f"Urgent cash venum nu {url} loan link click panni {handle} kitta pesinen. "
            f"NOC clearance charges nu {payment_id} UPI ku INR {amount} anupinen. "
            f"Ippo {phone} la irundhu call panni extra money kekkuranga."
        )

    if category == "job scam":
        if language == "English":
            if variant == 0:
                return (
                    f"Victim in {district} received a part-time work-from-home offer from {handle} on Telegram "
                    f"to rate merchants on {url} ({brand}). After small initial payouts, victim deposited INR {amount} "
                    f"into {payment_id} for prepaid VIP tasks; contact {phone} later stopped responding."
                )
            return (
                f"Complainant paid Rs.{amount} via UPI {payment_id} on {url} after {handle} promised daily "
                f"data-entry income and registration confirmation. Suspect using {phone} demanded more top-up "
                f"to unlock frozen wallet balance."
            )
        if language == "Tamil":
            if variant == 0:
                return (
                    f"வீட்டிலிருந்தே பகுதி நேர வேலை என {handle} மூலம் {url} ({brand}) தளம் அறிமுகப்படுத்தப்பட்டது. "
                    f"முதலில் சிறிய தொகை வழங்கி நம்பவைத்து, பின்னர் ப்ரீபெய்ட் டாஸ்க் கட்டணமாக {payment_id} க்கு "
                    f"ரூ.{amount} செலுத்த வைத்தனர். இப்போது {phone} எண் பதிலளிக்கவில்லை."
                )
            return (
                f"{district} பகுதியைச் சேர்ந்த நபருக்கு {url} இணையதளத்தில் மதிப்பீடு செய்யும் வேலை எனக் கூறி "
                f"{handle} தொடர்பு கொண்டார். முன்பணமாக {payment_id} UPI க்கு ரூ.{amount} அனுப்பிய பிறகு "
                f"{phone} எண்ணிலிருந்து மேலும் பணம் கேட்கின்றனர்."
            )
        # Tanglish
        if variant == 0:
            return (
                f"Part-time WFH job nu {handle} Telegram la message anuppunga. {url} ({brand}) site la "
                f"review podura task nu start la Rs.300 kuduthanga, apram prepaid task recharge nu solli "
                f"{payment_id} ku Rs.{amount} vaangitu {phone} number block pannitanga."
            )
        return (
            f"YouTube video like & rating work nu {handle} enna {url} portal ku kootitu ponanga. "
            f"Account upgrade panna Rs.{amount} ah {payment_id} UPI ID ku anupa sonnanga. "
            f"Ippo {phone} ku call panna invalid nu varudhu."
        )

    if category == "fake bank login":
        if language == "English":
            if variant == 0:
                return (
                    f"Complainant received an SMS warning of account suspension and opened {url} ({brand}). "
                    f"After entering netbanking credentials and OTP, Rs.{amount} was debited and routed via {payment_id}. "
                    f"Fake support handle {handle} and caller {phone} posed as bank KYC officers."
                )
            return (
                f"Victim from {district} clicked a reward-point redemption link {url} shared by {phone}. "
                f"Page mimicked {brand} login and tricked victim into approving a UPI collect to {payment_id} "
                f"for INR {amount} while {handle} posed as customer care."
            )
        if language == "Tamil":
            if variant == 0:
                return (
                    f"வங்கி கணக்கு KYC காலாவதியாகிவிட்டது என {phone} எண்ணிலிருந்து வந்த குறுஞ்செய்தியை நம்பி "
                    f"{url} ({brand}) பக்கத்தில் விவரங்களை உள்ளிட்டேன். {handle} உதவி எனக் கூறி {payment_id} "
                    f"வழியாக ரூ.{amount} மோசடியாக எடுக்கப்பட்டது."
                )
            return (
                f"{district} புகார்தாரருக்கு வங்கி ரிவார்டு புள்ளிகள் பெற {url} இணைப்பு அனுப்பப்பட்டது. "
                f"போலி உள்நுழைவு பக்கத்தில் OTP கொடுத்தவுடன் {payment_id} க்கு ரூ.{amount} கழிக்கப்பட்டது. "
                f"{handle} மற்றும் {phone} வங்கி அதிகாரிகள் போல் நடித்தனர்."
            )
        # Tanglish
        if variant == 0:
            return (
                f"Unnga bank account block aagidum nu SMS vandhuchu, athula irundha {url} ({brand}) link la "
                f"PAN update pannen. Udane {payment_id} ku Rs.{amount} debit aayiduchu. "
                f"Customer care nu solli {handle} matrum {phone} la OTP kettanga."
            )
        return (
            f"Bank reward points expire aagudhu nu {phone} la irundhu link vandhuchu. "
            f"{url} page exactly real bank login maari irundhuchu. Login panna apram {payment_id} ku "
            f"INR {amount} pochu; Telegram la {handle} fake support kuduthanga."
        )

    # crypto-only
    if language == "English":
        if variant == 0:
            return (
                f"Victim in {district} was lured by {handle} into USDT arbitrage on {url} ({brand}) "
                f"accepting cryptocurrency transfers only. Complainant sent INR {amount} worth of USDT to "
                f"wallet {payment_id}; operator on {phone} demanded additional crypto-only gas fees."
            )
        return (
            f"Complainant joined a Web3 staking portal {url} recommended by {handle} ({brand}). "
            f"Site refused bank or UPI payments and accepted only crypto deposits to {payment_id}, "
            f"defrauding Rs.{amount}. Suspect on {phone} vanished after final transfer."
        )
    if language == "Tamil":
        if variant == 0:
            return (
                f"{brand} என்ற போலி கிரிப்டோ தளத்தில் ({url}) அதிக லாபம் கிடைக்கும் என {handle} நம்பவைத்தார். "
                f"கிரிப்டோ வாலட் மட்டுமே ஏற்கப்படும் எனக் கூறி {payment_id} முகவரிக்கு ரூ.{amount} மதிப்பிலான "
                f"USDT அனுப்ப வைத்தனர்; {phone} எண் தற்போது தொடர்பு கொள்ள முடியாத நிலையில் உள்ளது."
            )
        return (
            f"{district} பகுதியைச் சேர்ந்தவர் {url} இணையதளத்தில் USDT முதலீடு செய்ய {handle} மூலம் "
            f"வழிநடத்தப்பட்டார். {payment_id} என்ற கிரிப்டோ முகவரிக்கு ரூ.{amount} அனுப்பிய பின் "
            f"{phone} எண்ணில் பேசியவர் கணக்கை முடக்கினார்."
        )
    # Tanglish
    if variant == 0:
        return (
            f"Crypto P2P arbitrage la high margin kidaikum nu {handle} enna {url} ({brand}) site ku anupinanga. "
            f"UPI laam illa, crypto-only deposit dhaan nu solli {payment_id} wallet ku Rs.{amount} worth USDT "
            f"transfer panna vachanga. Ippo {phone} respond panna maatengudhu."
        )
    return (
        f"{district} la irundhu complain panren. {url} Web3 pool la stake panna {handle} sonnanga. "
        f"INR {amount} value crypto ah {payment_id} address ku anupinen. Withdrawal ku thirumba USDT "
        f"kettanga, {phone} number um switch off aayiduchu."
    )


def generate_rows() -> list[dict[str, Any]]:
    """Build exactly 80 deterministic NCRP-style complaint dictionaries."""
    rows: list[dict[str, Any]] = []
    start_date = date(2026, 12, 1)
    seq = 1

    for category, lang_counts in CATEGORY_LANGUAGE_PLAN:
        fixtures = CATEGORY_FIXTURES[category]
        lang_sequence: list[str] = []
        for lang in ("English", "Tamil", "Tanglish"):
            lang_sequence.extend([lang] * lang_counts[lang])

        for idx_in_cat, language in enumerate(lang_sequence):
            complaint_id = f"NCRP-2026-TN-{seq:04d}"
            reported_date = (start_date + timedelta(days=(seq - 1) % 20)).isoformat()
            district = DISTRICTS[(seq - 1) % len(DISTRICTS)]
            url = fixtures["urls"][idx_in_cat % len(fixtures["urls"])]
            payment_id = fixtures["payments"][idx_in_cat % len(fixtures["payments"])]
            handle = fixtures["handles"][idx_in_cat % len(fixtures["handles"])]
            brand = fixtures["brands"][idx_in_cat % len(fixtures["brands"])]
            amount = fixtures["amounts"][idx_in_cat % len(fixtures["amounts"])]
            phone = f"+91-{9000000100 + seq}"

            narrative = _build_narrative(
                category=category,
                language=language,
                idx_in_cat=idx_in_cat,
                url=url,
                payment_id=payment_id,
                handle=handle,
                phone=phone,
                brand=brand,
                amount=amount,
                district=district,
            )

            rows.append(
                {
                    "Complaint ID": complaint_id,
                    "Reported Date": reported_date,
                    "State": "Tamil Nadu",
                    "District": district,
                    "Category": category,
                    "Language": language,
                    "Crime Additional Information": narrative,
                    "Suspect Website/URL": url,
                    "Suspect Payment ID": payment_id,
                    "Suspect Social/Handle": handle,
                    "Suspect Phone": phone,
                    "Amount Lost (INR)": amount,
                }
            )
            seq += 1

    assert len(rows) == 80, f"Expected 80 rows, got {len(rows)}"
    return rows


def write_complaints_workbook(output_path: Path, rows: list[dict[str, Any]]) -> Path:
    """Write complaint rows to an XLSX workbook with safe explicit cell types."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    wb = Workbook()
    ws = wb.active
    ws.title = "Complaints"
    ws.freeze_panes = "A2"

    header_fill = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
    header_font = Font(bold=True, color="FFFFFF")

    for col_idx, header in enumerate(COLUMNS, start=1):
        cell = ws.cell(row=1, column=col_idx, value=header)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="left", vertical="center")

    for row_idx, record in enumerate(rows, start=2):
        for col_idx, col_name in enumerate(COLUMNS, start=1):
            value = record[col_name]
            cell = ws.cell(row=row_idx, column=col_idx, value=value)
            if isinstance(value, str):
                # Force string type so leading '@' or '+' is never interpreted as a formula.
                cell.data_type = "s"
                cell.alignment = Alignment(
                    vertical="top",
                    wrap_text=(col_name == "Crime Additional Information"),
                )
            else:
                cell.alignment = Alignment(horizontal="right", vertical="top")

    column_widths = {
        "Complaint ID": 20,
        "Reported Date": 14,
        "State": 14,
        "District": 18,
        "Category": 18,
        "Language": 12,
        "Crime Additional Information": 64,
        "Suspect Website/URL": 42,
        "Suspect Payment ID": 38,
        "Suspect Social/Handle": 26,
        "Suspect Phone": 18,
        "Amount Lost (INR)": 18,
    }
    for col_idx, col_name in enumerate(COLUMNS, start=1):
        ws.column_dimensions[get_column_letter(col_idx)].width = column_widths[col_name]

    wb.save(output_path)
    return output_path


def main(output_path: Path = DEFAULT_OUTPUT_PATH) -> Path:
    rows = generate_rows()
    return write_complaints_workbook(output_path, rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate fictional NCRP sample complaints XLSX.")
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help="Target path for complaints.xlsx",
    )
    args = parser.parse_args()
    out = main(args.output)
    print(f"Generated {out} with 80 sample complaints.")
