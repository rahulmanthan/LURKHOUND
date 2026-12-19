"""
Privilege tiering
=================
Classifies every AD object into the Microsoft tiering model and flags attack
paths that cross from a lower tier into Tier 0.

  Tier 0 - control of identity: domain controllers, built-in privileged groups,
           their (transitive) members, krbtgt, and anyone holding a dangerous
           permission over a Tier 0 object (control of Tier 0 IS Tier 0 - the
           classification iterates to a fixed point).
  Tier 1 - servers and the accounts that administer them, plus privileged
           accounts/groups that did not reach Tier 0.
  Tier 2 - workstations and standard users/groups.

Pure functions, no I/O. The graph `G` is the permission graph built by
graph_builder.build_graph (nodes keyed by upper-cased DN).
"""
from typing import Any, Dict, List, Optional

TIER0_GROUPS = {
    "domain admins", "enterprise admins", "schema admins", "administrators",
    "domain controllers", "group policy creator owners", "account operators",
    "backup operators", "server operators", "print operators",
    "read-only domain controllers", "enterprise domain controllers",
    "key admins", "enterprise key admins",
}

# Permissions that amount to control of the target object.
DANGEROUS_EDGE_TYPES = {
    "GenericAll", "WriteDACL", "WriteOwner", "GenericWrite",
    "AdminTo", "ForceChangePassword",
    # rights that hand over control of the target (collected from security descriptors / SharpHound)
    "Owns", "AddMember", "AddSelf", "AllExtendedRights", "AddKeyCredentialLink", "DCSync",
    "ReadLAPSPassword", "ReadGMSAPassword", "AllowedToAct", "WriteAccountRestrictions",
}

MAX_FIXED_POINT_ITERATIONS = 10
TIER_LIST_CAP = 200  # tiers 1 and 2 are capped in API responses; counts stay true

_SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
_T2_REASON = {"User": "Standard user", "Computer": "Workstation", "Group": "Standard group"}


def _dn(obj: Dict) -> str:
    return str(obj.get("dn", "")).upper()


def _sam(obj: Dict) -> str:
    return str(obj.get("sam_account_name") or _dn(obj).split(",")[0]).upper()


def classify_tiers(users: List[Dict], groups: List[Dict], computers: List[Dict],
                   G=None, include_control: bool = True) -> Dict[str, Dict[str, Any]]:
    """Return {dn_upper: {"tier": 0|1|2, "reason": str}} for every object.

    With include_control=True (the default) anyone holding a dangerous
    permission over a Tier 0 object is classified Tier 0 as well ("shadow"
    Tier 0 - these accounts must be protected like Tier 0). With
    include_control=False only design-time membership counts, which is the
    *intended* tier used to judge tier-crossing attack paths.
    """
    tiers: Dict[str, Dict[str, Any]] = {}
    objects: Dict[str, Dict] = {}
    for obj in list(users) + list(groups) + list(computers):
        dn = _dn(obj)
        if dn:
            objects[dn] = obj

    def assign(dn: str, tier: int, reason: str) -> bool:
        dn = str(dn).upper()
        cur = tiers.get(dn)
        if cur is None or tier < cur["tier"]:
            tiers[dn] = {"tier": tier, "reason": reason}
            return True
        return False

    def is_t0(dn: str) -> bool:
        e = tiers.get(str(dn).upper())
        return e is not None and e["tier"] == 0

    # Display names for reasons.
    sam_lookup: Dict[str, str] = {}
    if G is not None:
        for n, d in G.nodes(data=True):
            sam_lookup[n] = d.get("sam") or n.split(",")[0]
    for dn, obj in objects.items():
        sam_lookup.setdefault(dn, obj.get("sam_account_name") or dn.split(",")[0])

    # ── Tier 0 seeds ─────────────────────────────────────────────────────────
    for c in computers:
        if c.get("attributes", {}).get("is_domain_controller"):
            assign(_dn(c), 0, "Domain Controller")
    if G is not None:
        for n, d in G.nodes(data=True):
            if d.get("is_domain_controller"):
                assign(n, 0, "Domain Controller")
    for g in groups:
        if _sam(g).lower() in TIER0_GROUPS:
            assign(_dn(g), 0, "Built-in Tier 0 group")
    for u in users:
        if _sam(u) == "KRBTGT":
            assign(_dn(u), 0, "Kerberos ticket-granting account (krbtgt)")

    # ── Fixed point: membership of Tier 0 groups + control over Tier 0 ──────
    group_by_dn = {_dn(g): g for g in groups}
    for _ in range(MAX_FIXED_POINT_ITERATIONS):
        changed = False

        # Transitive members of Tier 0 groups (via the groups' member lists).
        for gdn, g in group_by_dn.items():
            if not is_t0(gdn):
                continue
            gsam = sam_lookup.get(gdn, gdn)
            for mdn in g.get("members", []) or []:
                if not is_t0(mdn):
                    changed = assign(mdn, 0, f"Member of {gsam}") or changed

        # memberOf fallback, in case member lists are incomplete.
        for dn, obj in objects.items():
            if is_t0(dn):
                continue
            for pdn in obj.get("member_of", []) or []:
                pdn_u = str(pdn).upper()
                if is_t0(pdn_u):
                    changed = assign(dn, 0, f"Member of {sam_lookup.get(pdn_u, pdn_u)}") or changed
                    break

        # Control of a Tier 0 object is Tier 0.
        if include_control and G is not None:
            for src, tgt, data in G.edges(data=True):
                etype = data.get("edge_type", "")
                if etype in DANGEROUS_EDGE_TYPES and is_t0(tgt) and not is_t0(src):
                    changed = assign(src, 0, f"Has {etype} over {sam_lookup.get(tgt, tgt)}") or changed

        if not changed:
            break

    # ── Tier 1 ───────────────────────────────────────────────────────────────
    tier1_computers = set()
    for c in computers:
        dn = _dn(c)
        if dn in tiers:
            continue
        a = c.get("attributes", {})
        os_name = str(a.get("operatingSystem") or a.get("os") or "").lower()
        if "server" in os_name:
            assign(dn, 1, "Server operating system")
            tier1_computers.add(dn)

    if G is not None and tier1_computers:
        for src, tgt, data in G.edges(data=True):
            if data.get("edge_type") == "AdminTo" and str(tgt).upper() in tier1_computers:
                if str(src).upper() not in tiers:
                    assign(src, 1, f"Local admin on server {sam_lookup.get(tgt, tgt)}")

    for u in users:
        dn = _dn(u)
        if dn not in tiers and u.get("attributes", {}).get("is_admin"):
            assign(dn, 1, "Privileged account (adminCount)")
    for g in groups:
        dn = _dn(g)
        if dn not in tiers and g.get("attributes", {}).get("is_privileged"):
            assign(dn, 1, "Privileged group")

    # ── Tier 2: everything else ──────────────────────────────────────────────
    for dn, obj in objects.items():
        if dn not in tiers:
            assign(dn, 2, _T2_REASON.get(obj.get("object_type", ""), "Standard object"))

    return tiers


def tier_of(name_or_dn: Any, tiermap: Dict[str, Dict], G=None) -> Optional[int]:
    """Tier of an object by DN or SAM name (case-insensitive); None if unknown."""
    if not name_or_dn:
        return None
    key = str(name_or_dn).upper()
    entry = tiermap.get(key)
    if entry is not None:
        return entry["tier"]
    if G is not None:
        for n, d in G.nodes(data=True):
            if str(d.get("sam", "")).upper() == key:
                entry = tiermap.get(n)
                if entry is not None:
                    return entry["tier"]
    return None


def analyze_tiering(users: List[Dict], groups: List[Dict], computers: List[Dict],
                    G, attack_paths: List[Dict]) -> Dict[str, Any]:
    """Tier listing plus attack paths that cross from a lower tier into Tier 0.

    Listings use the *effective* tier (control of Tier 0 counts as Tier 0).
    Violations judge the path source by its *intended* tier (membership only),
    otherwise every attacker able to reach Tier 0 would be promoted into
    Tier 0 and no path could ever count as a violation.
    """
    tiermap = classify_tiers(users, groups, computers, G)
    base_map = classify_tiers(users, groups, computers, G, include_control=False)

    tier_objs: Dict[str, List[Dict]] = {"0": [], "1": [], "2": []}
    counts = {"0": 0, "1": 0, "2": 0}
    sam_index: Dict[str, str] = {}

    for obj in list(users) + list(groups) + list(computers):
        dn = _dn(obj)
        entry = tiermap.get(dn)
        if entry is None:
            continue
        t = str(entry["tier"])
        counts[t] += 1
        tier_objs[t].append({
            "name": obj.get("sam_account_name") or dn.split(",")[0],
            "dn": obj.get("dn", ""),
            "object_type": obj.get("object_type", "Unknown"),
            "tier": entry["tier"],
            "reason": entry["reason"],
        })
        sam_index.setdefault(_sam(obj), dn)

    if G is not None:
        for n, d in G.nodes(data=True):
            if d.get("sam"):
                sam_index.setdefault(str(d["sam"]).upper(), n)

    for t in tier_objs:
        tier_objs[t].sort(key=lambda o: (o["object_type"], o["name"]))
    tier_objs["1"] = tier_objs["1"][:TIER_LIST_CAP]
    tier_objs["2"] = tier_objs["2"][:TIER_LIST_CAP]

    def resolve_tier(mapping: Dict[str, Dict], *candidates: Any) -> Optional[int]:
        for cand in candidates:
            if not cand:
                continue
            key = str(cand).upper()
            if key in mapping:
                return mapping[key]["tier"]
            dn = sam_index.get(key)
            if dn and dn in mapping:
                return mapping[dn]["tier"]
        return None

    violations: List[Dict] = []
    for i, p in enumerate(attack_paths or []):
        dns = p.get("path_dns") or []
        src_tier = resolve_tier(base_map, p.get("source"), dns[0] if dns else None)
        if src_tier is None:
            src_tier = 2  # unknown attackers are assumed unprivileged
        tgt_tier = resolve_tier(tiermap, p.get("target"), dns[-1] if dns else None)
        if tgt_tier is None:
            # Unknown target only counts when its name is a well-known Tier 0 group.
            if str(p.get("target", "")).lower() in TIER0_GROUPS:
                tgt_tier = 0
            else:
                continue
        if tgt_tier == 0 and src_tier > tgt_tier:
            violations.append({
                "path_index": i,
                "source": p.get("source", ""),
                "source_tier": src_tier,
                "target": p.get("target", ""),
                "target_tier": tgt_tier,
                "severity": p.get("severity", "Low"),
                "chain": p.get("chain", ""),
                "path_type": p.get("path_type", ""),
            })

    violations.sort(key=lambda v: (_SEV_ORDER.get(v["severity"], 4), v["source"]))

    return {
        "tiers": tier_objs,
        "counts": counts,
        "violations": violations,
        "summary": {
            "total_violations": len(violations),
            "critical_violations": sum(1 for v in violations if v["severity"] == "Critical"),
        },
    }
