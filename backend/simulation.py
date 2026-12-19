"""
Chokepoint analysis & what-if remediation simulator
===================================================
Answers the question every defender actually has: "what should I fix first,
and what happens to my attack surface if I do?"

Nothing here touches a real directory. It works purely on the in-memory
permission graph captured at scan time:

  * chokepoints()  - rank fix items by how many attack paths they break, and
                     build a greedy "fix plan" that covers the most risk first.
  * simulate()     - apply selected fixes to a COPY of the graph/objects, run
                     attack-path discovery and misconfiguration detection
                     again, and report the before / after posture.
"""
import copy
import logging
from typing import Dict, List, Any, Callable, Optional

import networkx as nx

from attack_paths import run_full_discovery, SEVERITY_ORDER
from graph_builder import get_hvt_nodes, get_domain_controllers
from misconfig_detector import run_all_detections
from risk import calculate_risk_score
import fixitems as _fixitems
import hardening_fixes
from fixitems import fix_items_for_path, SEVERITY_WEIGHT, ADMIN_GRANTING_GROUPS

logger = logging.getLogger(__name__)

MAX_PLAN_STEPS = 10


# ── Chokepoints ──────────────────────────────────────────────────────────────

def collect_fix_items(attack_paths: List[Dict[str, Any]], G: Optional[nx.DiGraph] = None) -> Dict[str, Dict[str, Any]]:
    """Unique fix items across all paths, each annotated with the paths it breaks."""
    items: Dict[str, Dict[str, Any]] = {}
    for idx, path in enumerate(attack_paths):
        weight = SEVERITY_WEIGHT.get(path.get("severity", "Low"), 1)
        for it in fix_items_for_path(path, G):
            cur = items.setdefault(it["id"], {**it, "path_indexes": [], "weighted_score": 0, "critical_paths": 0})
            cur["path_indexes"].append(idx)
            cur["weighted_score"] += weight
            if path.get("severity") == "Critical":
                cur["critical_paths"] += 1
    for it in items.values():
        it["paths_broken"] = len(it["path_indexes"])
    return items


def chokepoints(attack_paths: List[Dict[str, Any]], top_n: int = 15,
                G: Optional[nx.DiGraph] = None,
                findings: Optional[List[Dict[str, Any]]] = None,
                users: Optional[List[Dict[str, Any]]] = None,
                groups: Optional[List[Dict[str, Any]]] = None,
                computers: Optional[List[Dict[str, Any]]] = None,
                domain_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    items = collect_fix_items(attack_paths, G)
    fixable = [it for it in items.values() if not it["by_design"]]
    ranked = sorted(fixable, key=lambda i: (-i["weighted_score"], -i["paths_broken"], i["label"]))

    # Greedy weighted set cover over paths.
    coverable = set()
    for it in fixable:
        coverable.update(it["path_indexes"])
    remaining = set(coverable)
    plan: List[Dict[str, Any]] = []
    total_cov = len(coverable) or 1
    covered_so_far = 0
    while remaining and len(plan) < MAX_PLAN_STEPS:
        best, best_key = None, None
        for it in fixable:
            new = remaining.intersection(it["path_indexes"])
            if not new:
                continue
            w = sum(SEVERITY_WEIGHT.get(attack_paths[i].get("severity", "Low"), 1) for i in new)
            key = (w, len(new))
            if best is None or key > best_key:
                best, best_key = it, key
        if best is None:
            break
        newly = remaining.intersection(best["path_indexes"])
        remaining -= newly
        covered_so_far += len(newly)
        plan.append({
            "rank": len(plan) + 1,
            "id": best["id"], "label": best["label"], "kind": best["kind"],
            "edge_type": best["edge_type"], "path_type": best["path_type"],
            "newly_broken": len(newly),
            "cumulative_broken": covered_so_far,
            "cumulative_pct": round(100 * covered_so_far / total_cov),
        })

    def slim(it: Dict[str, Any]) -> Dict[str, Any]:
        return {k: it[k] for k in ("id", "kind", "label", "from", "to", "edge_type", "path_type",
                                    "config_kind", "paths_broken", "critical_paths", "weighted_score")}

    hardening_items: List[Dict[str, Any]] = []
    if findings is not None:
        hardening_items = hardening_fixes.fix_items_for_findings(
            findings, users=users, groups=groups, computers=computers, domain_info=domain_info)

    return {
        "totals": {
            "paths": len(attack_paths),
            "coverable": len(coverable),
            "uncoverable": len(attack_paths) - len(coverable),
            "fix_items": len(fixable),
        },
        "items": [slim(i) for i in ranked[:top_n]],
        "plan": plan,
        "hardening_items": hardening_items,
    }


# ── Simulation ───────────────────────────────────────────────────────────────

def _dn_eq(a: str, b: str) -> bool:
    return str(a).upper() == str(b).upper()


def _apply_config(G: nx.DiGraph, users, computers, kind: str, dn: str) -> None:
    node = G.nodes.get(dn)
    if node is not None:
        if kind == "spn":
            node["has_spn"] = False
            node["spn_list"] = []
        elif kind == "unconstrained":
            node["is_trusted_for_delegation"] = False
            for holder in (node, node.get("attributes")):
                if isinstance(holder, dict) and "userAccountControl" in holder:
                    try:
                        holder["userAccountControl"] = int(holder["userAccountControl"]) & ~0x80000
                    except (TypeError, ValueError):
                        pass
        elif kind == "constrained":
            node["allowed_to_delegate_to"] = []
        elif kind == "rbcd":
            node["has_rbcd"] = False
        elif kind == "pwd_never_expires":
            node["is_password_never_expires"] = False

    for u in users:
        if _dn_eq(u.get("dn", ""), dn):
            a = u.setdefault("attributes", {})
            if kind == "spn":
                a["has_spn"] = False
                a["servicePrincipalName"] = []
            elif kind == "pwd_never_expires":
                a["is_password_never_expires"] = False
    for c in computers:
        if _dn_eq(c.get("dn", ""), dn):
            a = c.setdefault("attributes", {})
            if kind == "unconstrained":
                a["is_trusted_for_delegation"] = False
            elif kind == "constrained":
                a["allowed_to_delegate_to"] = []
            elif kind == "rbcd":
                a["has_rbcd"] = False


def _remove_membership(objs: List[List[Dict]], src_dn: str, tgt_dn: str) -> None:
    for group in objs:
        for o in group:
            if _dn_eq(o.get("dn", ""), src_dn):
                o["member_of"] = [m for m in o.get("member_of", []) if not _dn_eq(m, tgt_dn)]
            if _dn_eq(o.get("dn", ""), tgt_dn):
                o["members"] = [m for m in o.get("members", []) if not _dn_eq(m, src_dn)]


def _posture(findings, paths, users, domain_admins) -> Dict[str, Any]:
    score, level = calculate_risk_score(findings, paths, users, domain_admins)
    by_sev: Dict[str, int] = {}
    for p in paths:
        by_sev[p.get("severity", "Low")] = by_sev.get(p.get("severity", "Low"), 0) + 1
    return {"risk_score": score, "risk_level": level, "paths": len(paths),
            "findings": len(findings), "paths_by_severity": by_sev}


def simulate(session: Dict[str, Any], fix_ids: List[str],
             extract_domain_admins: Callable[[List[Dict], List[Dict]], List[str]]) -> Dict[str, Any]:
    """Apply `fix_ids` (path fixes and/or finding fixes) to a copy of the
    session's data and report the new posture."""
    G0: Optional[nx.DiGraph] = session.get("_graph_obj")
    if G0 is None:
        raise ValueError("Graph is not available for this session; run a fresh scan first.")

    path_fix_ids = [f for f in fix_ids if not str(f).startswith("finding|")]
    finding_fix_ids = [f for f in fix_ids if str(f).startswith("finding|")]

    all_items = collect_fix_items(session.get("attack_paths", []), G0)
    unknown = [f for f in path_fix_ids if f not in all_items]
    if unknown:
        raise KeyError(unknown[0])
    chosen = [all_items[f] for f in path_fix_ids]

    G = G0.copy()
    users = copy.deepcopy(session.get("users", []))
    groups = copy.deepcopy(session.get("groups", []))
    computers = copy.deepcopy(session.get("computers", []))
    ctx: Dict[str, Any] = {
        "users": users,
        "groups": groups,
        "computers": computers,
        "G": G,
        "domain_info": copy.deepcopy(session.get("domain_info", {}) or {}),
        "adcs": copy.deepcopy(session.get("adcs")),
    }

    for it in chosen:
        if it["kind"] == "edge":
            if G.has_edge(it["from_dn"], it["to_dn"]):
                G.remove_edge(it["from_dn"], it["to_dn"])
            if it["edge_type"] == "MemberOf":
                _remove_membership([users, groups, computers], it["from_dn"], it["to_dn"])
                # AdminTo edges are inferred from Domain Admins / Administrators membership.
                grp = str(G.nodes.get(it["to_dn"], {}).get("sam", "")).lower()
                if grp in ADMIN_GRANTING_GROUPS:
                    for succ in list(G.successors(it["from_dn"])):
                        if G.edges[it["from_dn"], succ].get("edge_type") == "AdminTo":
                            G.remove_edge(it["from_dn"], succ)
        else:
            kind = it["config_kind"]
            applier = _fixitems.CONFIG_APPLIERS.get(kind)
            if applier is not None:
                applier(ctx, it["from_dn"])
            else:
                _apply_config(G, users, computers, kind, it["from_dn"])

    applied_findings: List[Dict[str, Any]] = []
    if finding_fix_ids:
        applied_findings = hardening_fixes.apply_finding_fixes(
            finding_fix_ids, session.get("findings", []), ctx)

    hvts = get_hvt_nodes(G)
    dcs = get_domain_controllers(G)
    paths_after = run_full_discovery(G, hvts + dcs, gpos=session.get("gpos", []), ous=session.get("ous", []))

    # AD CS paths/findings are data-driven, not graph-driven, so recompute them
    # from the (possibly fixed) adcs state. Tolerate the pack being absent.
    try:
        from adcs import detect_adcs_paths as _adcs_paths, run_adcs_detections as _adcs_findings
    except ImportError:
        _adcs_paths = _adcs_findings = None
    if _adcs_paths is not None and ctx.get("adcs"):
        try:
            paths_after += _adcs_paths(ctx["adcs"], users, groups)
            paths_after.sort(key=lambda p: (SEVERITY_ORDER.get(p.get("severity"), 4),
                                            p.get("exploit_cost", 99), p.get("length", 0)))
        except Exception as exc:  # defensive: a bad adcs pack must not break the simulator
            logger.error(f"[simulate] AD CS path recompute failed: {exc}", exc_info=True)

    findings_after = run_all_detections(
        G, users, groups, computers,
        password_policies=session.get("password_policies", []),
        trusts=session.get("trusts", []),
        domain_info=ctx["domain_info"],
    )
    if _adcs_findings is not None and ctx.get("adcs"):
        try:
            findings_after += _adcs_findings(ctx["adcs"], users, groups)
        except Exception as exc:
            logger.error(f"[simulate] AD CS finding recompute failed: {exc}", exc_info=True)

    domain_admins_after = extract_domain_admins(users, groups)

    before_paths = session.get("attack_paths", [])
    before_findings = session.get("findings", [])
    summary = session.get("summary", {})
    before = _posture(before_findings, before_paths, session.get("users", []),
                      summary.get("domain_admins", []))
    after = _posture(findings_after, paths_after, users, domain_admins_after)

    b_chains = {p.get("chain"): p for p in before_paths}
    a_chains = {p.get("chain"): p for p in paths_after}
    eliminated = [b_chains[c] for c in b_chains if c not in a_chains]
    created = [a_chains[c] for c in a_chains if c not in b_chains]
    b_ids = {f["id"]: f for f in before_findings}
    a_ids = {f["id"] for f in findings_after}
    resolved = [b_ids[i] for i in b_ids if i not in a_ids]

    def slim_path(p):
        return {"chain": p.get("chain"), "severity": p.get("severity"), "path_type": p.get("path_type"),
                "source": p.get("source"), "target": p.get("target")}

    return {
        "applied": ([{"id": i["id"], "label": i["label"]} for i in chosen]
                    + [{"id": i["id"], "label": i["label"]} for i in applied_findings]),
        "before": before,
        "after": after,
        "delta": {
            "risk": after["risk_score"] - before["risk_score"],
            "paths": after["paths"] - before["paths"],
            "findings": after["findings"] - before["findings"],
        },
        "paths_eliminated": [slim_path(p) for p in eliminated[:100]],
        "paths_eliminated_total": len(eliminated),
        "paths_remaining": len(paths_after),
        "paths_new": [slim_path(p) for p in created[:50]],
        "findings_resolved": [{"id": f["id"], "title": f.get("title", ""), "severity": f.get("severity", "")}
                              for f in resolved],
    }
