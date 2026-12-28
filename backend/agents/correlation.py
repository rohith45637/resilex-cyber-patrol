"""Correlation agent: matches indicators against local intelligence, complaint history, and look-alikes."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from functools import lru_cache
import re
from typing import Any
from urllib.parse import urlparse

import dnstwist
from rapidfuzz import fuzz
from rapidfuzz.distance import Levenshtein
from sqlalchemy import func, select
from sqlalchemy.orm import Session
import tldextract

from app.config import load_yaml_file, settings
from models.intake import Complaint, Domain, Indicator, IntelEntry

STATUS_BLACKLISTED = "Blacklisted"
STATUS_PREVIOUSLY_ACTIONED = "Previously Actioned"
STATUS_UNDER_MONITORING = "Under Monitoring"
STATUS_PREVIOUSLY_REPORTED = "Previously Reported"
STATUS_WHITELISTED = "Whitelisted/Benign"
STATUS_NEW = "New"

ALLOWED_STATUSES: tuple[str, ...] = (
    STATUS_BLACKLISTED,
    STATUS_PREVIOUSLY_ACTIONED,
    STATUS_UNDER_MONITORING,
    STATUS_PREVIOUSLY_REPORTED,
    STATUS_WHITELISTED,
    STATUS_NEW,
)

STATUS_PRIORITY: dict[str, int] = {
    STATUS_BLACKLISTED: 1,
    STATUS_PREVIOUSLY_ACTIONED: 2,
    STATUS_UNDER_MONITORING: 3,
    STATUS_PREVIOUSLY_REPORTED: 4,
    STATUS_WHITELISTED: 5,
    STATUS_NEW: 6,
}

VALID_INTEL_LIST_TYPES: set[str] = {
    "reported",
    "blacklisted",
    "whitelisted",
    "monitored",
    "actioned",
}

LIST_TYPE_TO_STATUS: dict[str, str] = {
    "blacklisted": STATUS_BLACKLISTED,
    "actioned": STATUS_PREVIOUSLY_ACTIONED,
    "monitored": STATUS_UNDER_MONITORING,
    "reported": STATUS_PREVIOUSLY_REPORTED,
    "whitelisted": STATUS_WHITELISTED,
}

LIST_TYPE_TO_RULE: dict[str, str] = {
    "blacklisted": "DOM_BLACKLIST",
    "actioned": "INT_PREV_ACTION",
    "monitored": "INTEL_MONITORED",
    "reported": "INT_PREV_REPORT",
    "whitelisted": "INTEL_WHITELIST",
}

_TYPO_FUZZERS: set[str] = {
    "omission",
    "repetition",
    "transposition",
    "replacement",
    "insertion",
    "vowel-swap",
    "homoglyph",
    "bitsquatting",
}

_PAYMENT_INDICATOR_TYPES: set[str] = {
    "upi_id",
    "payment_link",
    "crypto_wallet",
    "bank_account",
}

_SOCIAL_PLATFORM_TYPES: tuple[str, ...] = (
    "telegram",
    "instagram",
    "facebook",
    "social_handle",
)

_SOCIAL_PLATFORM_LABELS: dict[str, str] = {
    "telegram": "Telegram",
    "instagram": "Instagram",
    "facebook": "Facebook",
    "social_handle": "Social Handle",
}

_TRAILING_PUNCT = ".,;:!?)]}\"'"
_LEET_TABLE = str.maketrans({"1": "i", "0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})
_GENERIC_SHORT_BRAND_KEYWORDS = {"pan", "itr", "dak", "epf", "uan", "upi", "ut"}

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_domain(raw_value: str | None) -> str:
    """Normalize a domain or URL string to a lowercase bare hostname without www."""
    if not raw_value:
        return ""
    text = str(raw_value).strip()
    while text and text[-1] in _TRAILING_PUNCT:
        text = text[:-1].strip()
    if not text:
        return ""
    if "://" in text or "/" in text:
        candidate = text if "://" in text else f"https://{text}"
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower().strip(".")
    else:
        host = text.lower().strip(".")
        if ":" in host and not host.startswith("["):
            host = host.split(":", 1)[0]
    if host.startswith("www.") and len(host) > 4:
        host = host[4:]
    return host


def normalize_indicator_value(indicator_type: str, raw_value: str | None) -> str:
    """Normalize an indicator value consistently by type."""
    if not raw_value:
        return ""
    cleaned = str(raw_value).strip()
    while cleaned and cleaned[-1] in _TRAILING_PUNCT:
        cleaned = cleaned[:-1].strip()
    if not cleaned:
        return ""

    kind = (indicator_type or "domain").strip().lower()
    if kind == "domain":
        return normalize_domain(cleaned)
    if kind == "url":
        parsed = urlparse(cleaned if "://" in cleaned else f"https://{cleaned}")
        scheme = (parsed.scheme or "https").lower()
        netloc = (parsed.netloc or "").lower()
        path = "" if parsed.path == "/" else (parsed.path or "")
        query = f"?{parsed.query}" if parsed.query else ""
        return f"{scheme}://{netloc}{path}{query}" if netloc else cleaned.lower()
    if kind in {"email", "upi_id", "telegram", "instagram", "facebook", "whatsapp", "social_handle"}:
        return cleaned.lower()
    if kind == "phone":
        digits = re.sub(r"\D", "", cleaned)
        if len(digits) == 10 and digits[0] in "6789":
            return f"+91{digits}"
        if len(digits) == 12 and digits.startswith("91"):
            return f"+{digits}"
        return cleaned
    return cleaned


def normalize_social_handle(raw_value: str | None) -> str:
    """Normalize a social handle for cross-platform matching (strip leading @, lowercase)."""
    if not raw_value:
        return ""
    cleaned = str(raw_value).strip()
    while cleaned and cleaned[-1] in _TRAILING_PUNCT:
        cleaned = cleaned[:-1].strip()
    return cleaned.lstrip("@").lower()


def format_complaint_history_note(earlier_count: int, later_count: int) -> str | None:
    """Format plain-language history text for earlier and later complaint occurrences."""
    if earlier_count > 0 and later_count > 0:
        e_plural = "s" if earlier_count != 1 else ""
        l_plural = "s" if later_count != 1 else ""
        return (
            f"Seen in {earlier_count} earlier complaint{e_plural}; "
            f"appears in {later_count} later complaint{l_plural}"
        )
    if earlier_count > 0:
        e_plural = "s" if earlier_count != 1 else ""
        return f"Seen in {earlier_count} earlier complaint{e_plural}"
    if later_count > 0:
        l_plural = "s" if later_count != 1 else ""
        return f"First seen in this complaint; appears in {later_count} later complaint{l_plural}"
    return None


def split_domain_parts(domain: str) -> tuple[str, str]:
    """Return (sld, tld) offline for a normalized domain, supporting .example."""
    host = normalize_domain(domain)
    if not host or "." not in host:
        return host, ""
    parts = host.split(".")
    if parts[-1] == "example" and len(parts) >= 2:
        return parts[-2], "example"
    ext = _TLD_EXTRACTOR(host)
    if ext.domain and ext.suffix:
        return ext.domain, ext.suffix
    return parts[-2], parts[-1]


def parse_related_domains(raw_value: Any) -> list[str]:
    """Split related_domains on comma/semicolon/pipe/whitespace into unique lowercase domains."""
    if not raw_value:
        return []
    if isinstance(raw_value, list):
        tokens = [str(item) for item in raw_value]
    else:
        tokens = re.split(r"[,;|\s]+", str(raw_value))
    seen: set[str] = set()
    result: list[str] = []
    for tok in tokens:
        dom = normalize_domain(tok)
        if dom and "." in dom and dom not in seen:
            seen.add(dom)
            result.append(dom)
    return result


@lru_cache(maxsize=256)
def _generate_dnstwist_map(target_domain: str) -> dict[str, str]:
    """Generate offline dnstwist permutations mapped as {permuted_domain: fuzzer_name}."""
    norm = normalize_domain(target_domain)
    if not norm or "." not in norm:
        return {}
    fuzzer = dnstwist.Fuzzer(norm)
    fuzzer.generate()
    variants: dict[str, str] = {}
    for item in fuzzer.domains:
        perm_domain = normalize_domain(item.get("domain"))
        fuzzer_name = str(item.get("fuzzer") or "lookalike")
        if perm_domain and perm_domain != norm and perm_domain not in variants:
            variants[perm_domain] = fuzzer_name
    return variants


@lru_cache(maxsize=256)
def _generate_dnstwist_sld_map(target_domain: str) -> dict[str, str]:
    """Map SLD of offline dnstwist permutations to fuzzer_name for cross-TLD typo matching."""
    target_sld, _ = split_domain_parts(target_domain)
    sld_map: dict[str, str] = {}
    for perm_domain, fuzzer_name in _generate_dnstwist_map(target_domain).items():
        perm_sld, _ = split_domain_parts(perm_domain)
        if perm_sld and perm_sld != target_sld and not perm_sld.startswith("xn--"):
            if perm_sld not in sld_map:
                sld_map[perm_sld] = fuzzer_name
    return sld_map


def _load_brands_catalog() -> dict[str, Any]:
    """Load official brand domains and brand keywords from config/brands.yaml."""
    raw = load_yaml_file(settings.resolved_config_dir / "brands.yaml")
    brands_raw = raw.get("brands") if isinstance(raw, dict) else []
    brands: list[dict[str, Any]] = []
    official_domains: set[str] = set()
    domain_to_brand_id: dict[str, str] = {}

    if isinstance(brands_raw, list):
        for entry in brands_raw:
            if not isinstance(entry, dict):
                continue
            brand_id = str(entry.get("id") or "").strip()
            brand_name = str(entry.get("name") or brand_id).strip()
            doms = [
                normalize_domain(d)
                for d in (entry.get("official_domains") or [])
                if normalize_domain(d)
            ]
            keywords = [
                str(kw).strip().lower()
                for kw in (entry.get("keywords") or [])
                if str(kw).strip()
            ]
            for d in doms:
                official_domains.add(d)
                domain_to_brand_id[d] = brand_id
            if doms:
                brands.append(
                    {
                        "id": brand_id,
                        "name": brand_name,
                        "official_domains": doms,
                        "keywords": keywords,
                    }
                )

    return {
        "brands": brands,
        "official_domains": official_domains,
        "domain_to_brand_id": domain_to_brand_id,
    }


def _find_similar_domains(
    candidate: str,
    *,
    brands_catalog: dict[str, Any],
    intel_domains: list[tuple[str, str]],
    whitelisted_domains: set[str],
) -> list[dict[str, Any]]:
    """Find look-alike, TLD variant, and typographical variant matches for a domain."""
    norm = normalize_domain(candidate)
    if not norm or "." not in norm:
        return []

    official_domains: set[str] = brands_catalog["official_domains"]
    domain_to_brand_id: dict[str, str] = brands_catalog["domain_to_brand_id"]

    # Never flag an exact whitelisted or official domain as a look-alike of itself/own brand.
    is_exact_whitelisted = norm in whitelisted_domains
    is_exact_official = norm in official_domains
    own_brand_id = domain_to_brand_id.get(norm)
    if is_exact_whitelisted or is_exact_official:
        return []

    cand_sld, cand_tld = split_domain_parts(norm)
    cand_tokens = [tok for tok in re.split(r"[-_.]+", cand_sld) if tok]
    matches: list[dict[str, Any]] = []
    seen_targets: set[tuple[str, str]] = set()

    def _add_match(
        *,
        target: str,
        match_type: str,
        source: str,
        similarity: float,
        fuzzer_name: str | None,
        reason: str,
    ) -> None:
        key = (target, match_type)
        if key in seen_targets:
            return
        seen_targets.add(key)
        matches.append(
            {
                "domain": target,
                "match_type": match_type,
                "target": target,
                "source": source,
                "similarity": round(float(similarity), 1),
                "fuzzer": fuzzer_name,
                "reason": reason,
            }
        )

    def _compare_against_target(target_dom: str, source_label: str, label_name: str | None = None) -> None:
        if not target_dom or target_dom == norm:
            return
        target_sld, target_tld = split_domain_parts(target_dom)
        if not target_sld:
            return
        display_target = f"{label_name} ({target_dom})" if label_name else target_dom

        # 1. Exact TLD variant (same SLD, different TLD)
        if cand_sld == target_sld and cand_tld != target_tld and len(cand_sld) >= 3:
            _add_match(
                target=target_dom,
                match_type="tld_variant",
                source=source_label,
                similarity=95.0,
                fuzzer_name="tld-swap",
                reason=f"TLD variant of {display_target} (.{cand_tld} vs .{target_tld})",
            )
            return

        # 2. Full-domain dnstwist match
        twist_map = _generate_dnstwist_map(target_dom)
        if norm in twist_map:
            fuzzer_name = twist_map[norm]
            mtype = "typo_variant" if fuzzer_name in _TYPO_FUZZERS else "lookalike"
            sim = fuzz.ratio(cand_sld, target_sld)
            _add_match(
                target=target_dom,
                match_type=mtype,
                source=source_label,
                similarity=max(sim, 85.0),
                fuzzer_name=fuzzer_name,
                reason=f"dnstwist {fuzzer_name} variant of {display_target}",
            )
            return

        # 3. Cross-TLD dnstwist SLD match (guarded for short SLDs)
        if len(target_sld) >= 5 and len(cand_sld) >= 4:
            sld_twist_map = _generate_dnstwist_sld_map(target_dom)
            if cand_sld in sld_twist_map:
                fuzzer_name = sld_twist_map[cand_sld]
                mtype = "typo_variant" if fuzzer_name in _TYPO_FUZZERS else "lookalike"
                sim = fuzz.ratio(cand_sld, target_sld)
                _add_match(
                    target=target_dom,
                    match_type=mtype,
                    source=source_label,
                    similarity=max(sim, 84.0),
                    fuzzer_name=fuzzer_name,
                    reason=f"Cross-TLD dnstwist {fuzzer_name} variant of {display_target}",
                )
                return

        # 4. Typographical distance / rapidfuzz similarity on SLD (min length 5 to avoid short-token noise)
        if len(target_sld) >= 5 and len(cand_sld) >= 5:
            dist = Levenshtein.distance(cand_sld, target_sld)
            sim = fuzz.ratio(cand_sld, target_sld)
            if dist <= 2 or sim >= 82.0:
                _add_match(
                    target=target_dom,
                    match_type="typo_variant",
                    source=source_label,
                    similarity=sim,
                    fuzzer_name="levenshtein",
                    reason=f"Typographical similarity to {display_target} (edit distance {dist}, {sim:.0f}% match)",
                )
                return

        # 5. Token-level typo / leet-homoglyph match (e.g., sb1-kyc-update.example, hdfcbnk-secure.example)
        for tok in cand_tokens:
            if tok == target_sld:
                continue
            if len(tok) >= 3 and tok.translate(_LEET_TABLE) == target_sld:
                sim = fuzz.ratio(tok, target_sld)
                _add_match(
                    target=target_dom,
                    match_type="typo_variant",
                    source=source_label,
                    similarity=max(sim, 85.0),
                    fuzzer_name="homoglyph",
                    reason=f"Homoglyph/leet token '{tok}' resembling {display_target}",
                )
                return
            if len(target_sld) >= 5 and len(tok) >= 5:
                tok_dist = Levenshtein.distance(tok, target_sld)
                tok_sim = fuzz.ratio(tok, target_sld)
                if tok_dist <= 2 or tok_sim >= 82.0:
                    _add_match(
                        target=target_dom,
                        match_type="typo_variant",
                        source=source_label,
                        similarity=tok_sim,
                        fuzzer_name="token-typo",
                        reason=f"Token '{tok}' closely resembles {display_target} ({tok_sim:.0f}% match)",
                    )
                    return

    # Compare against official brand domains and brand keywords
    for brand in brands_catalog["brands"]:
        if own_brand_id and brand["id"] == own_brand_id:
            continue
        primary_official = brand["official_domains"][0]
        for off_dom in brand["official_domains"]:
            _compare_against_target(off_dom, "brands.yaml", brand["name"])

        # Brand keyword impersonation (e.g., sbi-kyc-helpdesk.example, yono-pan-update.example)
        brand_tokens = {
            kw.replace(" ", "")
            for kw in brand["keywords"]
            if " " not in kw and kw not in _GENERIC_SHORT_BRAND_KEYWORDS
        }
        for kw in brand_tokens:
            if len(kw) < 3:
                continue
            if kw in cand_tokens or (len(kw) >= 4 and kw in cand_sld):
                _add_match(
                    target=primary_official,
                    match_type="lookalike",
                    source="brands.yaml",
                    similarity=88.0,
                    fuzzer_name="brand-keyword",
                    reason=f"Impersonates {brand['name']} keyword '{kw}' (official: {primary_official})",
                )
                break
            # Leet-speak keyword check on individual domain tokens (e.g., sb1 -> sbi, y0n0 -> yono)
            for tok in cand_tokens:
                if len(tok) >= 3 and tok != kw and tok.translate(_LEET_TABLE) == kw:
                    _add_match(
                        target=primary_official,
                        match_type="typo_variant",
                        source="brands.yaml",
                        similarity=85.0,
                        fuzzer_name="homoglyph",
                        reason=f"Look-alike token '{tok}' impersonating {brand['name']} '{kw}' (official: {primary_official})",
                    )
                    break

    # Compare against known non-whitelisted intel domains
    for intel_dom, list_type in intel_domains:
        if intel_dom == norm or list_type == "whitelisted":
            continue
        _compare_against_target(intel_dom, "intel_entries", f"{list_type} intel")

    matches.sort(key=lambda item: (-item["similarity"], item["match_type"], item["target"]))
    return matches[:10]


def _pick_higher_priority(
    candidates: list[tuple[str, str, str]],
) -> tuple[str, str, str]:
    """Select the highest-priority (status_label, rule_fired, status_reason) tuple."""
    if not candidates:
        return (
            STATUS_NEW,
            "DOM_NEW_SEEN",
            "No prior complaints or local intelligence matches found.",
        )
    ordered = sorted(candidates, key=lambda item: STATUS_PRIORITY.get(item[0], 99))
    return ordered[0]


def _collect_domain_complaint_ids(db: Session) -> dict[str, set[int]]:
    """Build a map of {normalized_domain: set[complaint_pk]} from persisted indicators."""
    rows = db.execute(
        select(Indicator.type, Indicator.value, Indicator.complaint_id).where(
            Indicator.type.in_(["domain", "url", "email"])
        )
    ).all()
    domain_to_complaints: dict[str, set[int]] = defaultdict(set)
    for ind_type, ind_val, comp_id in rows:
        if ind_type == "domain":
            dom = normalize_domain(ind_val)
        elif ind_type == "url":
            dom = normalize_domain(ind_val)
        elif ind_type == "email" and "@" in ind_val:
            dom = normalize_domain(ind_val.split("@", 1)[1])
        else:
            dom = ""
        if dom and "." in dom:
            domain_to_complaints[dom].add(int(comp_id))
    return domain_to_complaints


def _build_intel_context(db: Session) -> dict[str, Any]:
    """Load and index all IntelEntry records once for fast batch or single correlation."""
    entries = db.execute(select(IntelEntry).order_by(IntelEntry.id.asc())).scalars().all()
    domain_entries: dict[str, list[IntelEntry]] = defaultdict(list)
    indicator_entries: dict[tuple[str, str], list[IntelEntry]] = defaultdict(list)
    social_handle_entries: dict[str, list[IntelEntry]] = defaultdict(list)
    related_infra_links: dict[str, list[IntelEntry]] = defaultdict(list)
    whitelisted_domains: set[str] = set()
    intel_domains: list[tuple[str, str]] = []
    seen_intel_doms: set[tuple[str, str]] = set()

    for entry in entries:
        ind_type = (entry.indicator_type or "domain").strip().lower()
        norm_ind = normalize_indicator_value(ind_type, entry.indicator)
        if norm_ind:
            indicator_entries[(ind_type, norm_ind)].append(entry)
        if ind_type in _SOCIAL_PLATFORM_TYPES:
            handle_key = normalize_social_handle(entry.indicator)
            if handle_key:
                social_handle_entries[handle_key].append(entry)

        dom = ""
        if ind_type == "domain":
            dom = normalize_domain(entry.indicator)
        elif ind_type == "url":
            dom = normalize_domain(entry.indicator)
        elif ind_type == "email" and "@" in entry.indicator:
            dom = normalize_domain(entry.indicator.split("@", 1)[1])

        if dom and "." in dom:
            domain_entries[dom].append(entry)
            if entry.list_type == "whitelisted":
                whitelisted_domains.add(dom)
            pair = (dom, entry.list_type)
            if pair not in seen_intel_doms:
                seen_intel_doms.add(pair)
                intel_domains.append(pair)

        for rel_dom in parse_related_domains(entry.related_domains):
            if rel_dom != dom:
                related_infra_links[rel_dom].append(entry)

    return {
        "domain_entries": domain_entries,
        "indicator_entries": indicator_entries,
        "social_handle_entries": social_handle_entries,
        "related_infra_links": related_infra_links,
        "whitelisted_domains": whitelisted_domains,
        "intel_domains": intel_domains,
        "brands_catalog": _load_brands_catalog(),
    }


def _correlate_domain_with_context(
    domain: str,
    *,
    complaint_ids: set[int],
    intel_ctx: dict[str, Any],
    current_complaint_id: int | None = None,
) -> dict[str, Any]:
    """Evaluate correlation status, rule, reason, and similar_domains for a normalized domain."""
    norm = normalize_domain(domain)
    rule_candidates: list[tuple[str, str, str]] = []
    similar_domains: list[dict[str, Any]] = []

    # 1. Exact domain intel_entries matches
    for entry in intel_ctx["domain_entries"].get(norm, []):
        lt = entry.list_type
        status = LIST_TYPE_TO_STATUS.get(lt)
        rule = LIST_TYPE_TO_RULE.get(lt)
        if status and rule:
            reason_detail = f" — {entry.reason}" if entry.reason else ""
            rule_candidates.append(
                (status, rule, f"Matched {lt} intelligence ({entry.source}){reason_detail}")
            )

    # 2. Linked via related_domains in intel_entries
    for linked_entry in intel_ctx["related_infra_links"].get(norm, []):
        link_reason = (
            f"Linked via related_domains to {linked_entry.indicator} ({linked_entry.list_type})"
        )
        rule_candidates.append((STATUS_PREVIOUSLY_REPORTED, "INTEL_RELATED_INFRA", link_reason))
        similar_domains.append(
            {
                "domain": normalize_domain(linked_entry.indicator) or linked_entry.indicator,
                "match_type": "related_infra",
                "target": linked_entry.indicator,
                "source": "intel_entries",
                "similarity": 100.0,
                "fuzzer": None,
                "reason": link_reason,
            }
        )

    # 3. Cross-complaint history
    total_complaints = len(complaint_ids)
    if current_complaint_id is not None:
        earlier_count = sum(1 for cid in complaint_ids if cid < current_complaint_id)
        later_count = sum(1 for cid in complaint_ids if cid > current_complaint_id)
    else:
        earlier_count = max(total_complaints - 1, 0)
        later_count = 0

    history_note = format_complaint_history_note(earlier_count, later_count)
    if earlier_count > 0 and history_note:
        rule_candidates.append((STATUS_PREVIOUSLY_REPORTED, "INT_PREV_NCRP", history_note))

    # 4. Look-alike, TLD variant, and typo variant matches
    lookalikes = _find_similar_domains(
        norm,
        brands_catalog=intel_ctx["brands_catalog"],
        intel_domains=intel_ctx["intel_domains"],
        whitelisted_domains=intel_ctx["whitelisted_domains"],
    )
    similar_domains.extend(lookalikes)

    status_label, rule_fired, status_reason = _pick_higher_priority(rule_candidates)
    if status_label == STATUS_NEW:
        if lookalikes and later_count > 0 and history_note:
            rule_fired = "DOM_LOOKALIKE"
            status_reason = f"{history_note}. Look-alike match: {lookalikes[0]['reason']}"
        elif lookalikes:
            rule_fired = "DOM_LOOKALIKE"
            status_reason = f"New domain with look-alike/variant match: {lookalikes[0]['reason']}"
        elif later_count > 0 and history_note:
            status_reason = history_note

    return {
        "domain": norm,
        "status_label": status_label,
        "rule_fired": rule_fired,
        "status_reason": status_reason,
        "similar_domains": similar_domains,
        "complaint_count": total_complaints,
        "earlier_complaints_count": earlier_count,
        "later_complaints_count": later_count,
    }


def correlate_domain(
    db: Session,
    domain: str,
    *,
    current_complaint_id: int | None = None,
    persist: bool = False,
) -> dict[str, Any]:
    """Correlate a single domain against local intelligence, complaint history, and look-alikes."""
    norm = normalize_domain(domain)
    intel_ctx = _build_intel_context(db)
    domain_complaints = _collect_domain_complaint_ids(db)
    result = _correlate_domain_with_context(
        norm,
        complaint_ids=domain_complaints.get(norm, set()),
        intel_ctx=intel_ctx,
        current_complaint_id=current_complaint_id,
    )
    if persist and norm:
        _upsert_domain_record(db, result)
        db.commit()
    return result


def _upsert_domain_record(db: Session, corr: dict[str, Any]) -> Domain:
    """Insert or update a Domain row with correlation results."""
    dom_name = corr["domain"]
    _, tld = split_domain_parts(dom_name)
    now = _utc_now()
    existing = db.execute(select(Domain).where(Domain.domain == dom_name)).scalar_one_or_none()
    if existing is None:
        record = Domain(
            domain=dom_name,
            status_label=corr["status_label"],
            rule_fired=corr["rule_fired"],
            status_reason=corr["status_reason"],
            similar_domains=corr["similar_domains"],
            tld=tld or None,
            first_seen=now,
            last_seen=now,
        )
        db.add(record)
        return record

    existing.status_label = corr["status_label"]
    existing.rule_fired = corr["rule_fired"]
    existing.status_reason = corr["status_reason"]
    existing.similar_domains = corr["similar_domains"]
    existing.last_seen = now
    if tld and not existing.tld:
        existing.tld = tld
    return existing


def correlate_all_domains(db: Session, *, commit: bool = True) -> dict[str, Any]:
    """Re-correlate all domains extracted from complaints and already tracked in Domain."""
    intel_ctx = _build_intel_context(db)
    domain_complaints = _collect_domain_complaint_ids(db)
    existing_domains = db.execute(select(Domain)).scalars().all()

    all_domain_names = set(domain_complaints.keys()) | {
        normalize_domain(d.domain) for d in existing_domains if normalize_domain(d.domain)
    }

    status_counts: dict[str, int] = {status: 0 for status in ALLOWED_STATUSES}
    correlated_count = 0
    for dom_name in sorted(all_domain_names):
        if not dom_name or "." not in dom_name:
            continue
        corr = _correlate_domain_with_context(
            dom_name,
            complaint_ids=domain_complaints.get(dom_name, set()),
            intel_ctx=intel_ctx,
        )
        _upsert_domain_record(db, corr)
        status_counts[corr["status_label"]] = status_counts.get(corr["status_label"], 0) + 1
        correlated_count += 1

    if commit:
        db.commit()
    else:
        db.flush()

    return {
        "correlated_domains": correlated_count,
        "status_counts": status_counts,
    }


def get_indicator_repeat_counts(
    db: Session,
    complaint_id: int,
    indicators: list[Indicator],
) -> dict[tuple[str, str], dict[str, Any]]:
    """Compute distinct complaint repeat counts and plain-language notes per indicator."""
    if not indicators:
        return {}

    target_types = {ind.type for ind in indicators}
    rows = db.execute(
        select(Indicator.type, Indicator.value, Indicator.complaint_id).where(
            Indicator.type.in_(list(target_types))
        )
    ).all()

    by_key: dict[tuple[str, str], set[int]] = defaultdict(set)
    for row_type, row_val, row_cid in rows:
        norm_val = (
            normalize_social_handle(row_val)
            if (row_type or "").lower() == "social_handle"
            else normalize_indicator_value(row_type, row_val)
        )
        if norm_val:
            by_key[(row_type, norm_val)].add(int(row_cid))

    results: dict[tuple[str, str], dict[str, Any]] = {}
    for ind in indicators:
        norm_val = (
            normalize_social_handle(ind.value)
            if (ind.type or "").lower() == "social_handle"
            else normalize_indicator_value(ind.type, ind.value)
        )
        cids = by_key.get((ind.type, norm_val), {complaint_id})
        seen_total = max(len(cids), 1)
        earlier_count = sum(1 for cid in cids if cid < complaint_id)
        later_count = sum(1 for cid in cids if cid > complaint_id)
        repeat_note = format_complaint_history_note(earlier_count, later_count)

        results[(ind.type, ind.value)] = {
            "seen_in_complaints": seen_total,
            "earlier_complaints_count": earlier_count,
            "later_complaints_count": later_count,
            "repeat_note": repeat_note,
        }
    return results


def deduplicate_similar_domains(indicator_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """De-duplicate similar-domain matches where a URL and its domain share the same host."""
    ordered = sorted(
        indicator_items,
        key=lambda item: 0 if str(item.get("type") or "").lower() == "domain" else 1,
    )
    unique_matches: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str, str, str]] = set()
    for item in ordered:
        matches = item.get("similar_domains") or []
        if not matches:
            continue
        ind_type = str(item.get("type") or "").lower()
        raw_val = str(item.get("value") or "")
        if ind_type == "email" and "@" in raw_val:
            host_key = normalize_domain(raw_val.split("@", 1)[1])
        elif ind_type in {"domain", "url"} or "://" in raw_val or "/" in raw_val:
            host_key = normalize_domain(raw_val)
        else:
            host_key = raw_val.strip().lower()

        for match in matches:
            if not isinstance(match, dict) or not match.get("domain"):
                continue
            dedupe_key = (
                host_key,
                str(match.get("domain") or "").lower(),
                str(match.get("match_type") or "").lower(),
                str(match.get("target") or "").lower(),
                str(match.get("reason") or "").lower(),
            )
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)
            enriched_match = dict(match)
            enriched_match["indicator_value"] = raw_val
            enriched_match["indicator_type"] = ind_type
            unique_matches.append(enriched_match)
    return unique_matches


def correlate_complaint_indicators(
    db: Session,
    complaint: Complaint,
    indicators: list[Indicator],
) -> dict[int, dict[str, Any]]:
    """Return correlation status, rule, reason, similar_domains, and repeat counts per Indicator.id."""
    if not indicators:
        return {}

    intel_ctx = _build_intel_context(db)
    domain_complaints = _collect_domain_complaint_ids(db)
    repeat_map = get_indicator_repeat_counts(db, complaint.id, indicators)
    enriched: dict[int, dict[str, Any]] = {}

    for ind in indicators:
        repeat_info = repeat_map.get(
            (ind.type, ind.value),
            {
                "seen_in_complaints": 1,
                "earlier_complaints_count": 0,
                "later_complaints_count": 0,
                "repeat_note": None,
            },
        )
        if ind.type == "domain":
            norm_dom = normalize_domain(ind.value)
            corr = _correlate_domain_with_context(
                norm_dom,
                complaint_ids=domain_complaints.get(norm_dom, {complaint.id}),
                intel_ctx=intel_ctx,
                current_complaint_id=complaint.id,
            )
            history_note = format_complaint_history_note(
                corr["earlier_complaints_count"],
                corr["later_complaints_count"],
            )
            enriched[ind.id] = {
                "correlation_status": corr["status_label"],
                "correlation_rule": corr["rule_fired"],
                "correlation_reason": corr["status_reason"],
                "similar_domains": corr["similar_domains"],
                "seen_in_complaints": max(corr["complaint_count"], 1),
                "earlier_complaints_count": corr["earlier_complaints_count"],
                "later_complaints_count": corr["later_complaints_count"],
                "repeat_note": history_note or repeat_info["repeat_note"],
            }
            continue

        # Non-domain indicators (url, upi_id, telegram, social_handle, phone, email, crypto_wallet, etc.)
        norm_val = normalize_indicator_value(ind.type, ind.value)
        rule_candidates: list[tuple[str, str, str]] = []
        similar_domains: list[dict[str, Any]] = []

        # Exact indicator match in intel_entries; social_handle matches any social platform by handle value
        if ind.type == "social_handle":
            handle_key = normalize_social_handle(ind.value)
            for entry in intel_ctx["social_handle_entries"].get(handle_key, []):
                lt = entry.list_type
                status = LIST_TYPE_TO_STATUS.get(lt)
                rule = LIST_TYPE_TO_RULE.get(lt)
                if status and rule:
                    entry_type = (entry.indicator_type or "social_handle").strip().lower()
                    platform_label = _SOCIAL_PLATFORM_LABELS.get(entry_type, entry_type.title())
                    reason_detail = f" — {entry.reason}" if entry.reason else ""
                    platform_note = (
                        f"Platform not stated in the complaint; intel lists it as "
                        f"{platform_label}. Officer to confirm."
                    )
                    rule_candidates.append(
                        (
                            status,
                            rule,
                            f"Matched {lt} intelligence ({entry.source}){reason_detail}. {platform_note}",
                        )
                    )
        else:
            for entry in intel_ctx["indicator_entries"].get((ind.type, norm_val), []):
                lt = entry.list_type
                status = LIST_TYPE_TO_STATUS.get(lt)
                rule = LIST_TYPE_TO_RULE.get(lt)
                if status and rule:
                    reason_detail = f" — {entry.reason}" if entry.reason else ""
                    rule_candidates.append(
                        (status, rule, f"Matched {lt} intelligence ({entry.source}){reason_detail}")
                    )

        earlier_count = int(repeat_info["earlier_complaints_count"])
        later_count = int(repeat_info["later_complaints_count"])
        seen_total = int(repeat_info["seen_in_complaints"])

        # For URLs / emails, also check their host domain against intel_entries & look-alikes
        if ind.type in {"url", "email"}:
            host = (
                normalize_domain(ind.value)
                if ind.type == "url"
                else (normalize_domain(ind.value.split("@", 1)[1]) if "@" in ind.value else "")
            )
            if host:
                dom_corr = _correlate_domain_with_context(
                    host,
                    complaint_ids=domain_complaints.get(host, {complaint.id}),
                    intel_ctx=intel_ctx,
                    current_complaint_id=complaint.id,
                )
                similar_domains = dom_corr["similar_domains"]
                if dom_corr["status_label"] != STATUS_NEW:
                    rule_candidates.append(
                        (
                            dom_corr["status_label"],
                            dom_corr["rule_fired"] or "INT_PREV_NCRP",
                            dom_corr["status_reason"] or "",
                        )
                    )
                if ind.type == "url" and later_count == 0 and dom_corr["later_complaints_count"] > 0:
                    later_count = int(dom_corr["later_complaints_count"])
                    seen_total = max(seen_total, int(dom_corr["complaint_count"]))

        history_note = format_complaint_history_note(earlier_count, later_count)
        if earlier_count > 0 and history_note:
            rep_rule = "INT_REPEAT_PAYID" if ind.type in _PAYMENT_INDICATOR_TYPES else "INT_PREV_NCRP"
            rule_candidates.append((STATUS_PREVIOUSLY_REPORTED, rep_rule, history_note))

        status_label, rule_fired, status_reason = _pick_higher_priority(rule_candidates)
        if status_label == STATUS_NEW:
            if similar_domains and later_count > 0 and history_note:
                rule_fired = "DOM_LOOKALIKE"
                status_reason = f"{history_note}. Look-alike match: {similar_domains[0]['reason']}"
            elif similar_domains:
                rule_fired = "DOM_LOOKALIKE"
                status_reason = f"New domain with look-alike/variant match: {similar_domains[0]['reason']}"
            elif later_count > 0 and history_note:
                status_reason = history_note

        enriched[ind.id] = {
            "correlation_status": status_label,
            "correlation_rule": rule_fired,
            "correlation_reason": status_reason,
            "similar_domains": similar_domains,
            "seen_in_complaints": seen_total,
            "earlier_complaints_count": earlier_count,
            "later_complaints_count": later_count,
            "repeat_note": history_note,
        }

    return enriched
