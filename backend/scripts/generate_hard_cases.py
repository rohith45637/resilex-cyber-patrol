"""Generate 40 hard, messy, real-world NCRP-style complaints and hand-authored ground-truth labels.

Outputs:
- data/sample/hard_cases.xlsx
- data/sample/hard_labels.json

CRITICAL: Ground-truth labels in hard_labels.json are written purely from hand-authored
dictionaries inside this script — NEVER by importing or running agents.extraction or any
regex/extractor code.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import date, timedelta
import json
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_XLSX_PATH = PROJECT_ROOT / "data" / "sample" / "hard_cases.xlsx"
DEFAULT_LABELS_PATH = PROJECT_ROOT / "data" / "sample" / "hard_labels.json"

COLUMNS = [
    "Complaint ID",
    "Reported Date",
    "Language",
    "Category",
    "Crime Additional Information",
    "Suspect Website/URL",
    "Suspect Payment ID",
    "Suspect Social/Handle",
    "Suspect Phone",
]


def _ind(ind_type: str, value: str) -> dict[str, str]:
    return {"type": ind_type, "value": value}


# 40 hand-authored, 100% fictional hard NCRP-style complaints:
# Split: 14 English, 13 Tamil, 13 Tanglish (8 per category across 5 categories).
# Suspect columns are kept empty for 35/40 rows so extraction must pull from messy narrative text.
HARD_COMPLAINTS: list[dict[str, Any]] = [
    # =========================================================================
    # ENGLISH (14 rows: 0001 - 0014)
    # =========================================================================
    {
        "complaint_id": "NCRP-2026-HARD-0001",
        "language": "English",
        "category": "fake bank login",
        "raw_text": (
            "plz hlp frod msg came saying acount suspendd today!! "
            "they told chek hxxps://sbi-kyc-check[.]example/login fast. "
            "first mail came from help.sbi@gmail.com then askd me pay Rs 4999 to upi help.sbi@ybl "
            "and scamer caled from +91 90000 00201 for otp."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("url", "https://sbi-kyc-check.example/login"),
            _ind("domain", "sbi-kyc-check.example"),
            _ind("email", "help.sbi@gmail.com"),
            _ind("upi_id", "help.sbi@ybl"),
            _ind("phone", "+919000000201"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0002",
        "language": "English",
        "category": "loan app",
        "raw_text": "Lost Rs 8000 on easy-loan-tn.example/apply plz hlp",
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("url", "https://easy-loan-tn.example/apply"),
            _ind("domain", "easy-loan-tn.example"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0003",
        "language": "English",
        "category": "fake investment",
        "raw_text": (
            "Sir on 14/12/2026 around 10:15 AM I visited the Adyar bank branch (PIN 600020) "
            "after my colleague Ramesh discussed stock options during lunch. Earlier I had kept "
            "my Aadhaar ending XXXX-XXXX-4821 and Order ID ORD-2026-519082 in my diary, and "
            "when the branch manager checked my statement for UTR 319482756104 dated 13/12/2026, "
            "we realized the whole IPO allotment scheme was bogus. The person using "
            "Telegram id: vip_trades_demo sent me www.tn-equity-vip.example/ipo and told me to "
            "deposit Rs 95000 citing branch IFSC SBIN0004812 for settlement. When I got worried "
            "at 4:40 PM he called from nine zero zero zero zero zero zero two zero two and "
            "threatened to freeze my folio unless I paid another Rs 30000 immediately."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("telegram", "@vip_trades_demo"),
            _ind("url", "https://www.tn-equity-vip.example/ipo"),
            _ind("domain", "tn-equity-vip.example"),
            _ind("other_id", "SBIN0004812"),
            _ind("phone", "+919000000202"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0004",
        "language": "English",
        "category": "job scam",
        "raw_text": (
            "Forwarded\n"
            "[19/12, 9:42 pm] HR Priya: sir ur hotel rating payout ready!! just clear security deposit\n"
            "[19/12, 9:43 pm] HR Priya: pay Rs 12000 to task.bonus22@okicici or link rzp.io/l/task_reg_demo\n"
            "[19/12, 9:45 pm] HR Priya: ping wa.me/919000000204 or call 090000-00203 after ss"
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("upi_id", "task.bonus22@okicici"),
            _ind("payment_link", "rzp.io/l/task_reg_demo"),
            _ind("whatsapp", "wa.me/919000000204"),
            _ind("phone", "+919000000203"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0005",
        "language": "English",
        "category": "crypto-only",
        "raw_text": (
            "Scammer on t.me/usdt_arb_demo made me register at https://arb-pool-tn.example/stake, "
            "emailed fake invoice from support@arb-pool-tn.example, and took 450 USDT into "
            "T9xHardDemoWallet000000000000001."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("telegram", "t.me/usdt_arb_demo"),
            _ind("url", "https://arb-pool-tn.example/stake"),
            _ind("domain", "arb-pool-tn.example"),
            _ind("email", "support@arb-pool-tn.example"),
            _ind("crypto_wallet", "T9xHardDemoWallet000000000000001"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0006",
        "language": "English",
        "category": "fake bank login",
        "raw_text": (
            "got sms to updte pan on hxxp : // axis - rekyc . example / pan . "
            "recieved mail care@bankverify.example asking Rs 2500 via gpay care@okicici "
            "and confirm on watsapp no +91 90000 00205."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("url", "http://axis-rekyc.example/pan"),
            _ind("domain", "axis-rekyc.example"),
            _ind("email", "care@bankverify.example"),
            _ind("upi_id", "care@okicici"),
            _ind("whatsapp", "+919000000205"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0007",
        "language": "English",
        "category": "loan app",
        "raw_text": (
            "Saw ad on Instagram page chennai_deals_demo and Facebook page fast_cash_tn_demo "
            "for zero-interest loan. Filled form at loan-clear-desk.example/noc and got "
            "harassment calls from 090000-00206 demanding Rs 18000."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("instagram", "@chennai_deals_demo"),
            _ind("facebook", "@fast_cash_tn_demo"),
            _ind("url", "https://loan-clear-desk.example/noc"),
            _ind("domain", "loan-clear-desk.example"),
            _ind("phone", "+919000000206"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0008",
        "language": "English",
        "category": "job scam",
        "raw_text": (
            "On 17/12/2026 I paid Rs. 24,500 from my HDFC Bank savings account towards a fake "
            "data entry registration under reference REF-401928371. After the interview call "
            "disconnected around 3:10 PM, nobody responded at the office desk and my money is gone."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0009",
        "language": "English",
        "category": "fake investment",
        "raw_text": (
            "I am a retired clerk near State Bank of India T Nagar branch (PIN 600017). "
            "Between 11:30 am and 2:00 pm on 16/12/2026 I transferred INR 1,50,000 in three "
            "instalments with bank txn ref 512908374615 hoping for quarterly bond returns. "
            "Now the agent stopped answering and my family is devastated."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0010",
        "language": "English",
        "category": "crypto-only",
        "raw_text": (
            "Clicked post on https://x.com/coin_airdrop_demo and scanned upi://pay?pa=crypto.desk9@paytm&pn=DemoEx "
            "before sending ETH to 0xabcdef1234567890abcdef1234567890abcdef01. "
            "Support person spoke from nine zero zero zero zero zero zero two zero seven."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("social_url", "https://x.com/coin_airdrop_demo"),
            _ind("payment_link", "upi://pay?pa=crypto.desk9@paytm&pn=DemoEx"),
            _ind("upi_id", "crypto.desk9@paytm"),
            _ind("crypto_wallet", "0xabcdef1234567890abcdef1234567890abcdef01"),
            _ind("phone", "+919000000207"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0011",
        "language": "English",
        "category": "fake bank login",
        "raw_text": "frod msg on +91 90000 00208 plz chek",
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("phone", "+919000000208"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0012",
        "language": "English",
        "category": "loan app",
        "raw_text": (
            "Watched https://youtube.com/watch?v=loan_demo_01, joined chat.whatsapp.com/DemoLoanGroup01, "
            "uploaded docs on https://kuber-fast-emi.example/fee and paid Rs 3500 to loan.fee@axl."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "+91-9000000209",
        },
        "indicators": [
            _ind("social_url", "https://youtube.com/watch?v=loan_demo_01"),
            _ind("whatsapp", "chat.whatsapp.com/DemoLoanGroup01"),
            _ind("url", "https://kuber-fast-emi.example/fee"),
            _ind("domain", "kuber-fast-emi.example"),
            _ind("upi_id", "loan.fee@axl"),
            _ind("phone", "+919000000209"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0013",
        "language": "English",
        "category": "job scam",
        "raw_text": (
            "Respected sir I am writing this detailed report from Coimbatore (PIN 641001) after "
            "going to the regional cyber cell counter at 09:40 AM on 20/12/2026 and speaking with "
            "the duty officer for nearly forty minutes. On 15/12/2026 around 7:15 PM while browsing "
            "at home after work, I saw a part-time work reel from instagram.com/work_from_home_demo "
            "promising daily payouts for hotel reviews. When I messaged them the next morning at "
            "10:05 AM, they asked for my Aadhaar ending XXXX-XXXX-9102 and PAN ABCDE1234F for "
            "supposed payroll onboarding and tax verification. At 2:18 PM I got an offer letter "
            "from hr.desk@gmail.com and transferred Rs 21500 under UTR 412093847561 to UPI ID "
            "hr.desk@paytm. Later when I asked for refund citing Order ID ORD-881203, they "
            "blocked my account completely and refused to return even a single rupee."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("instagram", "instagram.com/work_from_home_demo"),
            _ind("other_id", "ABCDE1234F"),
            _ind("email", "hr.desk@gmail.com"),
            _ind("upi_id", "hr.desk@paytm"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0014",
        "language": "English",
        "category": "crypto-only",
        "raw_text": (
            "Promoter on t.me/crypto_signals_tn_demo told me to trust fake-staking[.]example "
            "and move BTC worth Rs 90000 immediately."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "bc1qharddemowallet0000000000000000000001",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("telegram", "t.me/crypto_signals_tn_demo"),
            _ind("domain", "fake-staking.example"),
            _ind("crypto_wallet", "bc1qharddemowallet0000000000000000000001"),
        ],
    },
    # =========================================================================
    # TAMIL (13 rows: 0015 - 0027)
    # =========================================================================
    {
        "complaint_id": "NCRP-2026-HARD-0015",
        "language": "Tamil",
        "category": "fake investment",
        "raw_text": (
            "ஐயா பெரிய ஏமாற்று நடந்துவிட்டது!! hxxps://ipo-profit-tn[.]example/join என்ற லிங்கில் "
            "சேரச் சொல்லி +91 90000 00210 எண்ணில் இருந்து பேசியவர் ipo.vip11@oksbi என்ற "
            "யுபிஐக்கு ரூ.42000 அனுப்ப வைத்தார். தயவு செய்து பணத்தை மீட்டு தாருங்கள்."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("url", "https://ipo-profit-tn.example/join"),
            _ind("domain", "ipo-profit-tn.example"),
            _ind("phone", "+919000000210"),
            _ind("upi_id", "ipo.vip11@oksbi"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0016",
        "language": "Tamil",
        "category": "loan app",
        "raw_text": "பணம் போச்சு sbi-loan-help.example/pay உதவி செய்யுங்கள்",
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("url", "https://sbi-loan-help.example/pay"),
            _ind("domain", "sbi-loan-help.example"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0017",
        "language": "Tamil",
        "category": "fake bank login",
        "raw_text": (
            "அய்யா நான் 12/12/2026 காலை 10:30 மணிக்கு கிண்டி வங்கி கிளைக்கு (PIN 600032) நேரில் சென்றேன். "
            "அங்கு கிளை அதிகாரி என் பாஸ்புக்கை சுமார் அரை மணி நேரம் பரிசோதித்து பார்த்து, என் கணக்கில் இருந்து "
            "சென்ற UTR 219048571234 மற்றும் Order ID ORD-771204 பரிவர்த்தனைகள் அனைத்தும் முற்றிலும் போலியானவை "
            "என்று விளக்கினார். என் ஆதார் கடைசி எண்கள் XXXX-XXXX-3318 சரிபார்த்த பிறகே புகார் பதிவு செய்ய "
            "சொன்னார்கள். முதல் நாள் 11/12/2026 இரவு 8:20 மணிக்கு எனக்கு வந்த எஸ்எம்எஸ்ஸில் "
            "yono-alert-tn.example/verify பக்கத்தில் உடனடியாக உள்நுழையச் சொன்னார்கள். அதன் பிறகு இரவு "
            "9:05 மணிக்கு alert@yono-alert-tn.example மின்னஞ்சலில் இருந்து அவசர கடிதம் அனுப்பி, "
            "A/c No: 309812345678 கணக்கிற்கு பாதுகாப்பு வைப்புத் தொகை மாற்றச் சொல்லி 090000-00211 என்ற "
            "எண்ணில் தொடர்ந்து மிரட்டினார்கள். என் வாழ்நாள் ஓய்வூதியப் பணம் ரூ.84000 ஒரே நாளில் போய்விட்டது, "
            "குடும்பமே மிகவும் கலங்கி நிற்கிறது, தயவு செய்து உடனே உதவி செய்யுங்கள் அய்யா."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("url", "https://yono-alert-tn.example/verify"),
            _ind("domain", "yono-alert-tn.example"),
            _ind("email", "alert@yono-alert-tn.example"),
            _ind("other_id", "309812345678"),
            _ind("phone", "+919000000211"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0018",
        "language": "Tamil",
        "category": "job scam",
        "raw_text": (
            "Forwarded\n"
            "[18/12, 8:15 pm] வேலை முகவர்: வீட்டிலிருந்தே தினமும் ரூ.3000 சம்பளம்!\n"
            "[18/12, 8:17 pm] வேலை முகவர்: fb.com/madurai.jobs.demo பார்த்து wa.me/919000000212 க்கு மெசேஜ் பண்ணுங்க.\n"
            "[18/12, 8:20 pm] வேலை முகவர்: பதிவு கட்டணம் ரூ.1500 wfh.pay02@ybl க்கு அனுப்புங்க."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("facebook", "fb.com/madurai.jobs.demo"),
            _ind("whatsapp", "wa.me/919000000212"),
            _ind("upi_id", "wfh.pay02@ybl"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0019",
        "language": "Tamil",
        "category": "crypto-only",
        "raw_text": (
            "நேற்று Telegram id: crypto_guru_demo எனக்கு msg பண்ணி hxxp://coin-double[.]example/app "
            "la join panna sonnanga, Rs.55000 T9xHardDemoWallet000000000000002 ku anupinen bro."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("telegram", "@crypto_guru_demo"),
            _ind("url", "http://coin-double.example/app"),
            _ind("domain", "coin-double.example"),
            _ind("crypto_wallet", "T9xHardDemoWallet000000000000002"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0020",
        "language": "Tamil",
        "category": "fake bank login",
        "raw_text": (
            "15/12/2026 அன்று அண்ணா நகர் ICICI Bank கிளை வாடிக்கையாளர் சேவை என்ற பெயரில் பேசிய நபர் "
            "என் கணக்கில் இருந்து ரூ. 68,000 எடுத்துவிட்டார். வங்கி ரசீது எண் Ref No 309481726501. "
            "தயவுசெய்து உரிய நடவடிக்கை எடுத்து உதவுங்கள்."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0021",
        "language": "Tamil",
        "category": "loan app",
        "raw_text": (
            "16/12/2026 மதியம் Canara Bank கடன் தள்ளுபடி என்று கூறி ரூ. 15,000 கட்டணம் பெற்றனர். "
            "ஆர்டர் எண் Order 10293847 மட்டுமே என்னிடம் உள்ளது, வேறு விபரம் தெரியாது."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0022",
        "language": "Tamil",
        "category": "fake investment",
        "raw_text": (
            "டெலிகிராம் ஐடி stock_tips_tn_demo மூலம் பழக்கமான நபர் முதலில் trade.help@gmail.com இல் "
            "ரசீது அனுப்பி பின் trade.help@okicici க்கு ரூ.35000 கட்டச் சொன்னார்; +91 90000 00213 அழைப்பையும் எடுக்கவில்லை."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "@stock_tips_tn_demo",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("telegram", "@stock_tips_tn_demo"),
            _ind("email", "trade.help@gmail.com"),
            _ind("upi_id", "trade.help@okicici"),
            _ind("phone", "+919000000213"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0023",
        "language": "Tamil",
        "category": "job scam",
        "raw_text": (
            "instagram.com/job_alerts_tn_demo பக்கத்தில் https://task-earn-madurai.example/login லிங்க் "
            "கிடைத்து +91 90000 00214 எண்ணுடன் பேசிய பிறகு job.reg@axl யுபிஐக்கு ரூ.19000 அனுப்பினேன்."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("instagram", "instagram.com/job_alerts_tn_demo"),
            _ind("url", "https://task-earn-madurai.example/login"),
            _ind("domain", "task-earn-madurai.example"),
            _ind("phone", "+919000000214"),
            _ind("upi_id", "job.reg@axl"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0024",
        "language": "Tamil",
        "category": "crypto-only",
        "raw_text": (
            "www.usdt-swap-in.example/p2p இணையதளத்தில் டோக்கன் மாற்றச் சொல்லி "
            "0xabcdef1234567890abcdef1234567890abcdef02 வாலட்டிற்கு ரூ.70000 மதிப்புள்ள காயின் "
            "வாங்கினார்கள். சந்தேக நபர் எண் nine zero zero zero zero zero zero two one five."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("url", "https://www.usdt-swap-in.example/p2p"),
            _ind("domain", "usdt-swap-in.example"),
            _ind("crypto_wallet", "0xabcdef1234567890abcdef1234567890abcdef02"),
            _ind("phone", "+919000000215"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0025",
        "language": "Tamil",
        "category": "fake bank login",
        "raw_text": (
            "வாட்ஸ்அப் எண் +91 90000 00216 மூலம் https : // hdfc - kyc - portal . example / card "
            "திறக்கச் சொல்லி kyc.desk@sbi ஐடிக்கு ரூ.5000 அனுப்ப வைத்தார்கள்."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("whatsapp", "+919000000216"),
            _ind("url", "https://hdfc-kyc-portal.example/card"),
            _ind("domain", "hdfc-kyc-portal.example"),
            _ind("upi_id", "kyc.desk@sbi"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0026",
        "language": "Tamil",
        "category": "loan app",
        "raw_text": (
            "facebook page loan_offers_tn_demo பார்த்து கடன் கேட்டேன்; 090000-00217 என்ற எண்ணில் "
            "பேசி rzp.io/l/emi_noc_demo வழியாக ரூ.6500 கட்டச் சொன்னார்கள்."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("facebook", "@loan_offers_tn_demo"),
            _ind("phone", "+919000000217"),
            _ind("payment_link", "rzp.io/l/emi_noc_demo"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0027",
        "language": "Tamil",
        "category": "fake investment",
        "raw_text": (
            "@bull_tips_demoவை நம்பி https://wealth-grow-tn.example/vipஇல் சேர்ந்தேன்; "
            "wealth.vip@paytmக்கு ரூ.110000 அனுப்பினேன், +91-9000000218ல் பேசியவர் பிளாக் பண்ணிட்டார்."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("telegram", "@bull_tips_demo"),
            _ind("url", "https://wealth-grow-tn.example/vip"),
            _ind("domain", "wealth-grow-tn.example"),
            _ind("upi_id", "wealth.vip@paytm"),
            _ind("phone", "+919000000218"),
        ],
    },
    # =========================================================================
    # TANGLISH (13 rows: 0028 - 0040)
    # =========================================================================
    {
        "complaint_id": "NCRP-2026-HARD-0028",
        "language": "Tanglish",
        "category": "fake bank login",
        "raw_text": (
            "bro frod nadandhuruchu plz hlp mony poiduchu acount block aagum nu sonnanga. "
            "hxxps://icici-update[.]example/kyc open panni support@bankdesk.example mail ku "
            "reply pannen, apram support@okaxis ku Rs 14000 anupinen."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("url", "https://icici-update.example/kyc"),
            _ind("domain", "icici-update.example"),
            _ind("email", "support@bankdesk.example"),
            _ind("upi_id", "support@okaxis"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0029",
        "language": "Tanglish",
        "category": "job scam",
        "raw_text": "teligram @task_hr_demo mony frod +91 90000 00219",
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("telegram", "@task_hr_demo"),
            _ind("phone", "+919000000219"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0030",
        "language": "Tanglish",
        "category": "fake investment",
        "raw_text": (
            "[19/12, 11:05 am] Anna nagar SBI branch ku morning 10:00 AM ku poi manager kitta "
            "neradiya pesinen sir, en house PIN 641002 address la irundhu bus pidichu vandhen. "
            "Counter la irundha staff en Aadhaar last four XXXX-XXXX-7741 and Order ID ORD-2026-99123 "
            "ellam check panni statement print eduthu koduthanga. Adhula 17/12/2026 annaiku "
            "afternoon 1:42 PM ku UTR 510293847561 moolama Rs 82000 veliya poyiduchu nu "
            "therinjuchu. Indha scammer t.me/nifty_calls_demo group la daily profit screenshot "
            "pottu nifty.vip@ybl ku anupa sonnan, bank code IFSC HDFC0001234 nu fake receipt "
            "kaatinan. Apram evening 5:30 PM ku nine zero zero zero zero zero zero two two zero "
            "number la call panni withdrawal venumna innum 25k tax kattanum nu romba miratinan sir."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("telegram", "t.me/nifty_calls_demo"),
            _ind("upi_id", "nifty.vip@ybl"),
            _ind("other_id", "HDFC0001234"),
            _ind("phone", "+919000000220"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0031",
        "language": "Tanglish",
        "category": "loan app",
        "raw_text": (
            "Forwarded\n"
            "[17/12, 6:48 pm] Loan Desk: sir urgent ah cash-emi-app.example/fee open pannunga\n"
            "[17/12, 6:49 pm] Loan Desk: Rs 4200 emi.clear@ibl ku pay panni watsapp no 090000-00221 ku screenshot anupunga"
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("url", "https://cash-emi-app.example/fee"),
            _ind("domain", "cash-emi-app.example"),
            _ind("upi_id", "emi.clear@ibl"),
            _ind("whatsapp", "+919000000221"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0032",
        "language": "Tanglish",
        "category": "crypto-only",
        "raw_text": (
            "Machan அந்த web3-airdrop-tn[.]example/claim site la connect panna உடனே wallet empty aayiduchu, "
            "அவங்க email crypto.claim@gmail.com and UPI crypto.claim@paytm, TRC20 T9xHardDemoWallet000000000000003."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("url", "https://web3-airdrop-tn.example/claim"),
            _ind("domain", "web3-airdrop-tn.example"),
            _ind("email", "crypto.claim@gmail.com"),
            _ind("upi_id", "crypto.claim@paytm"),
            _ind("crypto_wallet", "T9xHardDemoWallet000000000000003"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0033",
        "language": "Tanglish",
        "category": "fake bank login",
        "raw_text": (
            "Sir 18/12/2026 annaiku Velachery SBI branch la irundhu pesuren nu solli Rs 32,000 "
            "eduthutanga. En statement la txn ref 491028374651 matum dhan iruku, romba kashtama iruku sir."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0034",
        "language": "Tanglish",
        "category": "job scam",
        "raw_text": (
            "Instagram id: parttime_chennai_demo la msg panni Teligram id: work_bonus_demo "
            "join panna sonnanga, apram +91 90000 00222 la call panni Rs 9500 vangitanga."
        ),
        "suspect_fields": {
            "suspect_url": "https://daily-rating-tn.example/tasks",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("instagram", "@parttime_chennai_demo"),
            _ind("telegram", "@work_bonus_demo"),
            _ind("phone", "+919000000222"),
            _ind("url", "https://daily-rating-tn.example/tasks"),
            _ind("domain", "daily-rating-tn.example"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0035",
        "language": "Tanglish",
        "category": "crypto-only",
        "raw_text": (
            "Bro https://p2p-coin-tn.example/sell la trade panni wa.me/919000000223 la chat pannom, "
            "p2p.desk@okicici ku Rs 20000 and bc1qharddemowallet0000000000000000000002 ku BTC "
            "anupiyum +91 90000 00224 call pick pannala."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("url", "https://p2p-coin-tn.example/sell"),
            _ind("domain", "p2p-coin-tn.example"),
            _ind("whatsapp", "wa.me/919000000223"),
            _ind("upi_id", "p2p.desk@okicici"),
            _ind("crypto_wallet", "bc1qharddemowallet0000000000000000000002"),
            _ind("phone", "+919000000224"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0036",
        "language": "Tanglish",
        "category": "loan app",
        "raw_text": (
            "Loan ku hxxp : // quick - rupee - tn . example / kyc fill pannen, "
            "090000-00225 la irundhu upi://pay?pa=quick.loan@oksbi&pn=Loan link anupi Rs 6000 pudichitanga."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("url", "http://quick-rupee-tn.example/kyc"),
            _ind("domain", "quick-rupee-tn.example"),
            _ind("phone", "+919000000225"),
            _ind("payment_link", "upi://pay?pa=quick.loan@oksbi&pn=Loan"),
            _ind("upi_id", "quick.loan@oksbi"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0037",
        "language": "Tanglish",
        "category": "fake investment",
        "raw_text": (
            "Video https://youtu.be/stock_scam_demo paathu t.me/equity_master_demo join pannen; "
            "invest.club@gmail.com mail anupi invest.club@axl ku Rs 40000 katta sonnanga."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("social_url", "https://youtu.be/stock_scam_demo"),
            _ind("telegram", "t.me/equity_master_demo"),
            _ind("email", "invest.club@gmail.com"),
            _ind("upi_id", "invest.club@axl"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0038",
        "language": "Tanglish",
        "category": "fake bank login",
        "raw_text": (
            "watsapp la wa.me/919000000226 msg anupinanga bank acount kyc expire aachu nu, "
            "www.yono-check-tn.example/login la details pottadhum Rs 33000 poiduchu."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "+91-9000000227",
        },
        "indicators": [
            _ind("whatsapp", "wa.me/919000000226"),
            _ind("url", "https://www.yono-check-tn.example/login"),
            _ind("domain", "yono-check-tn.example"),
            _ind("phone", "+919000000227"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0039",
        "language": "Tanglish",
        "category": "job scam",
        "raw_text": (
            "facebook.com/tn.wfh.jobs.demo page la job pathu rzp.io/l/wfh_kit_demo moolama "
            "Rs 5500 pay pannen; agent nine zero zero zero zero zero zero two two eight la pesinan."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("facebook", "facebook.com/tn.wfh.jobs.demo"),
            _ind("payment_link", "rzp.io/l/wfh_kit_demo"),
            _ind("phone", "+919000000228"),
        ],
    },
    {
        "complaint_id": "NCRP-2026-HARD-0040",
        "language": "Tanglish",
        "category": "crypto-only",
        "raw_text": (
            "coinvault-in[.]example app pathi @coinvault_support_demo sonnan, "
            "0xabcdef1234567890abcdef1234567890abcdef03 ku transfer pannitu "
            "+91 90000 00229 call panna switch off varudhu."
        ),
        "suspect_fields": {
            "suspect_url": "",
            "suspect_payment": "",
            "suspect_social": "",
            "suspect_phone": "",
        },
        "indicators": [
            _ind("domain", "coinvault-in.example"),
            _ind("telegram", "@coinvault_support_demo"),
            _ind("crypto_wallet", "0xabcdef1234567890abcdef1234567890abcdef03"),
            _ind("phone", "+919000000229"),
        ],
    },
]


def build_hard_dataset() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Build deterministic Excel row dicts and hand-authored labels JSON payload."""
    assert len(HARD_COMPLAINTS) == 40, f"Expected 40 rows, got {len(HARD_COMPLAINTS)}"

    start_date = date(2026, 12, 10)
    excel_rows: list[dict[str, Any]] = []
    json_items: list[dict[str, Any]] = []
    lang_counts: Counter[str] = Counter()
    cat_counts: Counter[str] = Counter()

    for idx, entry in enumerate(HARD_COMPLAINTS):
        reported_date = (start_date + timedelta(days=idx % 12)).isoformat()
        sf = entry["suspect_fields"]

        excel_rows.append(
            {
                "Complaint ID": entry["complaint_id"],
                "Reported Date": reported_date,
                "Language": entry["language"],
                "Category": entry["category"],
                "Crime Additional Information": entry["raw_text"],
                "Suspect Website/URL": sf["suspect_url"],
                "Suspect Payment ID": sf["suspect_payment"],
                "Suspect Social/Handle": sf["suspect_social"],
                "Suspect Phone": sf["suspect_phone"],
            }
        )

        lang_counts[entry["language"]] += 1
        cat_counts[entry["category"]] += 1

        json_items.append(
            {
                "complaint_id": entry["complaint_id"],
                "language": entry["language"],
                "category": entry["category"],
                "raw_text": entry["raw_text"],
                "suspect_fields": dict(sf),
                "indicators": list(entry["indicators"]),
            }
        )

    labels_payload = {
        "version": "1.0",
        "source": "data/sample/hard_cases.xlsx",
        "total_complaints": len(json_items),
        "language_counts": dict(sorted(lang_counts.items())),
        "category_counts": dict(sorted(cat_counts.items())),
        "complaints": json_items,
    }
    return excel_rows, labels_payload


def write_workbook(rows: list[dict[str, Any]], output_path: Path) -> None:
    """Write rows to an Excel workbook matching RESILEX's sample column conventions."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    wb = Workbook()
    ws = wb.active
    ws.title = "Hard_Cases"

    ws.append(COLUMNS)
    header_fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
    header_font = Font(color="F8FAFC", bold=True)
    for col_idx in range(1, len(COLUMNS) + 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center")

    for row in rows:
        ws.append([row[col] for col in COLUMNS])

    ws.freeze_panes = "A2"
    widths = {
        "Complaint ID": 22,
        "Reported Date": 14,
        "Language": 12,
        "Category": 18,
        "Crime Additional Information": 78,
        "Suspect Website/URL": 36,
        "Suspect Payment ID": 34,
        "Suspect Social/Handle": 24,
        "Suspect Phone": 18,
    }
    for idx, col in enumerate(COLUMNS, start=1):
        ws.column_dimensions[get_column_letter(idx)].width = widths.get(col, 20)

    wb.save(output_path)
    wb.close()


def main(
    xlsx_path: Path = DEFAULT_XLSX_PATH,
    labels_path: Path = DEFAULT_LABELS_PATH,
) -> tuple[Path, Path]:
    """Generate hard_cases.xlsx and hand-authored hard_labels.json."""
    excel_rows, labels_payload = build_hard_dataset()
    write_workbook(excel_rows, xlsx_path)
    labels_path.parent.mkdir(parents=True, exist_ok=True)
    labels_path.write_text(
        json.dumps(labels_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return xlsx_path, labels_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Generate 40 messy hard-case NCRP complaints and hand-authored ground-truth labels."
    )
    parser.add_argument("--xlsx", type=Path, default=DEFAULT_XLSX_PATH)
    parser.add_argument("--labels", type=Path, default=DEFAULT_LABELS_PATH)
    args = parser.parse_args()
    out_xlsx, out_labels = main(args.xlsx, args.labels)
    print(f"Generated {out_xlsx} and {out_labels}")
