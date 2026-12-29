"""Phase 9 Infrastructure Graph builder using NetworkX from stored SQLite records only."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

import networkx as nx
from sqlalchemy import select
from sqlalchemy.orm import Session

from agents.correlation import normalize_domain, normalize_indicator_value
from models.assessment import Assessment
from models.inspection import DomainInfo, PaymentFinding, Scan
from models.intake import Complaint, Domain, Indicator, IntelEntry

_PRIVACY_REGISTRAR_MARKERS = (
    "privacy",
    "redacted",
    "withheld",
    "whoisguard",
    "proxy",
    "unknown",
    "not disclosed",
    "none",
)

_LOCALHOST_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _is_demo_domain(domain: str) -> bool:
    low = (domain or "").strip().lower()
    return low.endswith((".example", ".test", ".invalid", ".local"))


def _is_meaningful_registrar(registrar: str | None) -> bool:
    if not registrar or not registrar.strip():
        return False
    low = registrar.strip().lower()
    return not any(marker in low for marker in _PRIVACY_REGISTRAR_MARKERS)


def build_infrastructure_graph(
    db: Session,
    *,
    domain_filter: str | None = None,
    node_type_filter: str | None = None,
    search: str | None = None,
    cluster_only: bool = False,
) -> dict[str, Any]:
    """Construct a NetworkX graph linking complaints, domains, IPs, nameservers, SSL, registrars, UPIs, phones, and handles strictly from stored DB data."""
    G = nx.Graph()

    def _add_node(
        node_id: str,
        node_type: str,
        label: str,
        *,
        is_demo: bool = False,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        if node_id in G:
            if is_demo:
                G.nodes[node_id]["is_demo"] = True
            if metadata:
                merged = dict(G.nodes[node_id].get("metadata") or {})
                merged.update({k: v for k, v in metadata.items() if v is not None})
                G.nodes[node_id]["metadata"] = merged
            return
        G.add_node(
            node_id,
            id=node_id,
            type=node_type,
            label=label,
            is_demo=bool(is_demo),
            metadata=dict(metadata or {}),
        )

    def _add_edge(src: str, dst: str, relation: str, label: str) -> None:
        if src == dst or src not in G or dst not in G:
            return
        if G.has_edge(src, dst):
            existing = G.edges[src, dst]
            rels = existing.setdefault("relations", set())
            rels.add(relation)
            return
        G.add_edge(src, dst, relation=relation, label=label, relations={relation})

    # Preload stored tables
    complaints = db.execute(select(Complaint)).scalars().all()
    comp_by_id = {c.id: c for c in complaints}

    domains = db.execute(select(Domain)).scalars().all()
    domain_by_name = {normalize_domain(d.domain): d for d in domains if normalize_domain(d.domain)}

    scans = db.execute(select(Scan).order_by(Scan.id.desc())).scalars().all()
    latest_scan_by_id = {s.id: s for s in scans}

    # Preload assessments by scan_id
    assess_by_scan: dict[int, Assessment] = {}
    for assess in db.execute(select(Assessment).order_by(Assessment.id.desc())).scalars().all():
        assess_by_scan.setdefault(assess.scan_id, assess)

    # 1. Domain nodes from tracked Domain rows
    for dom in domains:
        norm = normalize_domain(dom.domain)
        if not norm:
            continue
        _add_node(
            f"domain:{norm}",
            "domain",
            norm,
            is_demo=_is_demo_domain(norm),
            metadata={
                "status_label": dom.status_label,
                "rule_fired": dom.rule_fired,
                "status_reason": dom.status_reason,
                "tld": dom.tld,
            },
        )

    # 2. Complaint nodes + extracted Indicator links
    for comp in complaints:
        cid_label = comp.complaint_id
        c_node = f"complaint:{comp.id}"
        c_demo = False
        _add_node(
            c_node,
            "complaint",
            cid_label,
            metadata={
                "complaint_pk": comp.id,
                "complaint_id": cid_label,
                "amount": comp.amount,
                "category": (comp.suspect_fields or {}).get("category"),
                "language": (comp.suspect_fields or {}).get("language"),
            },
        )
        for ind in comp.indicators:
            itype = (ind.type or "").lower()
            raw_val = (ind.value or "").strip()
            if not raw_val:
                continue

            if itype in {"domain", "url"}:
                dom = normalize_domain(raw_val)
                if not dom:
                    continue
                is_demo = _is_demo_domain(dom)
                c_demo = c_demo or is_demo
                d_node = f"domain:{dom}"
                dom_obj = domain_by_name.get(dom)
                _add_node(
                    d_node,
                    "domain",
                    dom,
                    is_demo=is_demo,
                    metadata={"status_label": dom_obj.status_label if dom_obj else "New"},
                )
                _add_edge(c_node, d_node, "MENTIONS_DOMAIN", "mentions")
            elif itype == "upi_id":
                norm_upi = normalize_indicator_value("upi_id", raw_val)
                u_node = f"upi:{norm_upi}"
                _add_node(u_node, "upi", norm_upi, metadata={"indicator_type": "upi_id"})
                _add_edge(c_node, u_node, "MENTIONS_UPI", "uses UPI")
            elif itype in {"crypto_wallet", "payment_link"}:
                norm_pay = normalize_indicator_value(itype, raw_val)
                g_node = f"gateway:{norm_pay}"
                _add_node(g_node, "payment_gateway", norm_pay, metadata={"indicator_type": itype})
                _add_edge(c_node, g_node, "MENTIONS_PAYMENT", "payment link/wallet")
            elif itype in {"phone", "whatsapp"}:
                norm_ph = normalize_indicator_value(itype, raw_val)
                p_node = f"phone:{norm_ph}"
                _add_node(p_node, "phone", norm_ph, metadata={"indicator_type": itype})
                _add_edge(c_node, p_node, "MENTIONS_PHONE", "contact phone")
            elif itype in {"telegram", "instagram", "facebook", "social_handle"}:
                norm_h = normalize_indicator_value(itype, raw_val).lstrip("@")
                if not norm_h:
                    continue
                h_node = f"handle:{norm_h}"
                _add_node(h_node, "handle", f"@{norm_h}", metadata={"platform": itype})
                _add_edge(c_node, h_node, "MENTIONS_HANDLE", f"{itype} handle")

        if c_demo:
            G.nodes[c_node]["is_demo"] = True

    # 3. Domain Intelligence snapshots (IP, Nameservers, SSL Issuer, Registrar, historical IP links)
    for di in db.execute(select(DomainInfo).order_by(DomainInfo.checked_at.desc())).scalars().all():
        dom = normalize_domain(di.domain_name or "")
        if not dom:
            continue
        is_demo = bool(di.is_demo_data) or _is_demo_domain(dom)
        d_node = f"domain:{dom}"
        _add_node(
            d_node,
            "domain",
            dom,
            is_demo=is_demo,
            metadata={
                "registrar": di.registrar,
                "hosting_org": di.hosting_org,
                "asn": di.asn,
                "domain_age_days": di.domain_age_days,
                "ssl_issuer": di.ssl_issuer,
                "ssl_valid_now": di.ssl_valid_now,
                "is_demo_data": is_demo,
            },
        )
        if di.ip and di.ip.strip():
            ip_val = di.ip.strip()
            ip_node = f"ip:{ip_val}"
            _add_node(
                ip_node,
                "ip",
                ip_val,
                is_demo=is_demo,
                metadata={"hosting_org": di.hosting_org, "asn": di.asn},
            )
            _add_edge(d_node, ip_node, "HOSTED_ON_IP", "hosted on IP")

        for ns in di.nameservers or []:
            ns_clean = str(ns or "").strip().lower().rstrip(".")
            if ns_clean:
                ns_node = f"ns:{ns_clean}"
                _add_node(ns_node, "nameserver", ns_clean, is_demo=is_demo)
                _add_edge(d_node, ns_node, "USES_NAMESERVER", "nameserver")

        if _is_meaningful_registrar(di.registrar):
            reg = str(di.registrar).strip()
            reg_node = f"reg:{reg.lower()}"
            _add_node(reg_node, "registrar", reg, is_demo=is_demo)
            _add_edge(d_node, reg_node, "REGISTERED_WITH", "registrar")

    # 4. Scans & PaymentFindings (risk overlay, redirects, payment infra links)
    for scan in scans:
        dom = normalize_domain(scan.url)
        if not dom:
            continue
        is_demo = bool(scan.is_demo_mock) or _is_demo_domain(dom)
        d_node = f"domain:{dom}"
        assess = assess_by_scan.get(scan.id)
        _add_node(
            d_node,
            "domain",
            dom,
            is_demo=is_demo,
            metadata={
                "risk_level": assess.level if assess else None,
                "risk_percent": assess.risk_percent if assess else None,
                "website_type": (assess.final_category or assess.website_type) if assess else None,
                "review_status": assess.review_status if assess else None,
                "latest_scan_id": scan.id,
            },
        )
        if scan.complaint_id and scan.complaint_id in comp_by_id:
            _add_edge(f"complaint:{scan.complaint_id}", d_node, "SCANNED_FOR", "scanned URL")

        # Redirect / page-discovered related domains (excluding localhost mock host)
        for hop in list(scan.redirects or []) + ([scan.final_url] if scan.final_url else []):
            parsed_hop = urlparse(str(hop or ""))
            hop_host = (parsed_hop.hostname or "").lower()
            if hop_host in _LOCALHOST_HOSTS:
                continue
            hop_dom = normalize_domain(str(hop or ""))
            if hop_dom and hop_dom != dom:
                rd_node = f"domain:{hop_dom}"
                _add_node(rd_node, "domain", hop_dom, is_demo=_is_demo_domain(hop_dom))
                _add_edge(d_node, rd_node, "REDIRECTS_TO", "redirects to")

        # Payment mechanisms found on the scanned site
        for pf in scan.payment_findings:
            det = dict(pf.details or {})
            for upi in det.get("upi_ids") or []:
                norm_upi = normalize_indicator_value("upi_id", str(upi))
                if norm_upi:
                    u_node = f"upi:{norm_upi}"
                    _add_node(u_node, "upi", norm_upi, is_demo=is_demo)
                    _add_edge(d_node, u_node, "ACCEPTS_PAYMENT", "accepts UPI")
            if pf.identifier and "@" in pf.identifier:
                norm_upi = normalize_indicator_value("upi_id", pf.identifier)
                if norm_upi:
                    u_node = f"upi:{norm_upi}"
                    _add_node(u_node, "upi", norm_upi, is_demo=is_demo)
                    _add_edge(d_node, u_node, "ACCEPTS_PAYMENT", "accepts UPI")
            gw_val = (pf.gateway_domain or pf.gateway or "").strip().lower()
            if gw_val:
                gw_node = f"gateway:{gw_val}"
                _add_node(gw_node, "payment_gateway", gw_val, is_demo=is_demo, metadata={"mode": pf.mode})
                _add_edge(d_node, gw_node, "USES_GATEWAY", "payment gateway")

    # 5. Similar domain & related intel domain edges
    for dom in domains:
        src_dom = normalize_domain(dom.domain)
        if not src_dom:
            continue
        src_node = f"domain:{src_dom}"
        for sim in dom.similar_domains or []:
            if not isinstance(sim, dict):
                continue
            tgt_dom = normalize_domain(str(sim.get("indicator") or ""))
            if tgt_dom and tgt_dom != src_dom:
                tgt_node = f"domain:{tgt_dom}"
                _add_node(tgt_node, "domain", tgt_dom, is_demo=_is_demo_domain(tgt_dom))
                _add_edge(src_node, tgt_node, "SIMILAR_TO", str(sim.get("match_type") or "similar"))

    for entry in db.execute(select(IntelEntry)).scalars().all():
        ind_type = (entry.indicator_type or "domain").lower()
        if ind_type in {"domain", "url"}:
            base_dom = normalize_domain(entry.indicator)
            if not base_dom:
                continue
            base_node = f"domain:{base_dom}"
            _add_node(
                base_node,
                "domain",
                base_dom,
                is_demo=_is_demo_domain(base_dom),
                metadata={"intel_list": entry.list_type, "intel_source": entry.source},
            )
            for rel in entry.related_domains or []:
                rel_dom = normalize_domain(str(rel))
                if rel_dom and rel_dom != base_dom:
                    rel_node = f"domain:{rel_dom}"
                    _add_node(rel_node, "domain", rel_dom, is_demo=_is_demo_domain(rel_dom))
                    _add_edge(base_node, rel_node, "RELATED_DOMAIN", "related intel")

    # Compute connected components / infrastructure clusters via NetworkX
    components = sorted(nx.connected_components(G), key=lambda comp: (-len(comp), sorted(comp)[0]))
    node_cluster: dict[str, str] = {}
    cluster_summaries: list[dict[str, Any]] = []
    linked_domain_nodes: set[str] = set()

    for idx, comp_nodes in enumerate(components, start=1):
        cid = f"cluster-{idx}"
        for nid in comp_nodes:
            node_cluster[nid] = cid

        dom_labels = sorted(
            G.nodes[n]["label"] for n in comp_nodes if G.nodes[n]["type"] == "domain"
        )
        comp_count = sum(1 for n in comp_nodes if G.nodes[n]["type"] == "complaint")
        shared_infra = sorted(
            G.nodes[n]["label"]
            for n in comp_nodes
            if G.nodes[n]["type"] in {"ip", "upi", "nameserver", "phone", "handle", "payment_gateway"}
            and G.degree(n) >= 2
        )
        has_demo = any(G.nodes[n].get("is_demo") for n in comp_nodes)
        if len(dom_labels) >= 2 or shared_infra:
            linked_domain_nodes.update(n for n in comp_nodes if G.nodes[n]["type"] == "domain")
            cluster_summaries.append(
                {
                    "cluster_id": cid,
                    "node_count": len(comp_nodes),
                    "domain_count": len(dom_labels),
                    "complaint_count": comp_count,
                    "shared_indicators": shared_infra[:10],
                    "domains": dom_labels[:12],
                    "has_demo_data": has_demo,
                }
            )

    # Apply optional UI filters
    keep_nodes = set(G.nodes)
    if cluster_only:
        multi_clusters = {c["cluster_id"] for c in cluster_summaries}
        keep_nodes = {nid for nid in keep_nodes if node_cluster.get(nid) in multi_clusters}

    if domain_filter and domain_filter.strip():
        target_dom = normalize_domain(domain_filter)
        seed_id = f"domain:{target_dom}"
        if seed_id in G:
            target_cluster = node_cluster.get(seed_id)
            keep_nodes = {nid for nid in keep_nodes if node_cluster.get(nid) == target_cluster}
        else:
            keep_nodes = set()

    if search and search.strip():
        q = search.strip().lower()
        matched_ids = {
            nid
            for nid in keep_nodes
            if q in str(G.nodes[nid].get("label") or "").lower()
            or q in str(G.nodes[nid].get("metadata") or "").lower()
        }
        # Include 1-hop neighbors of matching nodes so context edges remain visible
        expanded = set(matched_ids)
        for nid in matched_ids:
            expanded.update(n for n in G.neighbors(nid) if n in keep_nodes)
        keep_nodes = expanded

    if node_type_filter and node_type_filter.strip():
        ntype = node_type_filter.strip().lower()
        matched_type = {nid for nid in keep_nodes if G.nodes[nid]["type"] == ntype}
        expanded = set(matched_type)
        for nid in matched_type:
            expanded.update(n for n in G.neighbors(nid) if n in keep_nodes)
        keep_nodes = expanded

    sub = G.subgraph(keep_nodes)

    out_nodes = [
        {
            "id": nid,
            "type": sub.nodes[nid]["type"],
            "label": sub.nodes[nid]["label"],
            "cluster_id": node_cluster.get(nid),
            "is_demo": bool(sub.nodes[nid].get("is_demo")),
            "degree": sub.degree(nid),
            "metadata": dict(sub.nodes[nid].get("metadata") or {}),
        }
        for nid in sorted(sub.nodes)
    ]

    out_edges = []
    for idx, (u, v, data) in enumerate(sorted(sub.edges(data=True), key=lambda e: (e[0], e[1])), start=1):
        out_edges.append(
            {
                "id": f"edge-{idx}",
                "source": u,
                "target": v,
                "relation": data.get("relation", "LINKED"),
                "label": data.get("label", "linked"),
            }
        )

    demo_nodes_count = sum(1 for n in out_nodes if n["is_demo"])

    return {
        "nodes": out_nodes,
        "edges": out_edges,
        "clusters": cluster_summaries,
        "stats": {
            "total_nodes": len(out_nodes),
            "total_edges": len(out_edges),
            "cluster_count": len(cluster_summaries),
            "linked_domains_count": len(linked_domain_nodes),
            "demo_nodes_count": demo_nodes_count,
        },
    }
