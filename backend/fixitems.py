"""
Fix items
=========
A *fix item* is one concrete remediation action that breaks part of an attack
path: either removing a graph edge (a permission / membership) or clearing a
risky configuration on a single object (SPN, delegation, never-expires flag).

Used by the walkthrough (to attach a "Fix this step" action to each step) and by
the simulator (to rank chokepoints and replay the graph without the fix).
Pure functions, no I/O.
"""
from typing import Callable, Dict, List, Any

SEVERITY_WEIGHT = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}

# Registry of config-fix appliers contributed by detector packs (e.g. AD CS).
# Key: config kind. Value: fn(ctx, dn) mutating the simulated state, where
# ctx = {"users","groups","computers","G","domain_info","adcs"}.
# The simulator consults this registry before its built-in config kinds.
CONFIG_APPLIERS: Dict[str, Callable[[Dict[str, Any], str], None]] = {}

# Edges that originate from these built-in groups are "by design" - removing
# them would break Active Directory itself, so they are never suggested as fixes.
BUILTIN_SOURCES = {
    "domain admins", "enterprise admins", "schema admins", "administrators",
    "domain controllers", "enterprise domain controllers",
    "read-only domain controllers", "system", "local system",
}

# path_type -> kind of configuration fix applied to dns[0]
CONFIG_KIND_BY_PATH_TYPE = {
    "kerberoast_escalation": "spn",
    "unconstrained_delegation": "unconstrained",
    "constrained_delegation": "constrained",
    "rbcd_abuse": "rbcd",
    "stale_privileged_credential": "pwd_never_expires",
}

CONFIG_LABELS = {
    "spn": "Remove the SPN from {name}",
    "unconstrained": "Disable unconstrained delegation on {name}",
    "constrained": "Clear constrained-delegation targets on {name}",
    "rbcd": "Clear resource-based delegation on {name}",
    "pwd_never_expires": "Enforce password expiry on {name}",
}


def edge_fix_id(src_dn: str, tgt_dn: str, edge_type: str) -> str:
    return f"edge|{src_dn}|{tgt_dn}|{edge_type}"


def config_fix_id(kind: str, dn: str) -> str:
    return f"config|{kind}|{dn}"


def _edge_label(edge_type: str, src: str, tgt: str, tgt_type: str) -> str:
    if edge_type == "MemberOf":
        return f"Remove {src} from group {tgt}"
    if tgt_type == "GPO":
        return f"Remove {edge_type} for {src} on GPO {tgt}"
    if edge_type == "AdminTo":
        return f"Remove local admin rights of {src} on {tgt}"
    if edge_type == "ForceChangePassword":
        return f"Remove reset-password right of {src} over {tgt}"
    if edge_type == "HasSession":   # the edge runs computer → signed-in user
        return f"Keep {tgt} from signing in to {src} (tiering / logon restrictions)"
    if edge_type == "DCSync":
        return f"Remove replication (DCSync) rights of {src} on {tgt}"
    if edge_type in ("CanRDP", "CanPSRemote", "ExecuteDCOM"):
        how = {"CanRDP": "Remote Desktop", "CanPSRemote": "PowerShell remoting", "ExecuteDCOM": "DCOM"}[edge_type]
        return f"Remove {how} access of {src} to {tgt}"
    if edge_type in ("AddMember", "AddSelf"):
        return f"Remove {src}'s right to add members to {tgt}"
    if edge_type == "Owns":
        return f"Make an admin group the owner of {tgt} instead of {src}"
    if edge_type == "ReadLAPSPassword":
        return f"Remove {src}'s right to read the LAPS password of {tgt}"
    if edge_type == "ReadGMSAPassword":
        return f"Remove {src} from the password readers of {tgt}"
    if edge_type == "AllowedToAct":
        return f"Clear resource-based delegation from {src} to {tgt}"
    if edge_type == "AllowedToDelegate":
        return f"Remove {tgt} from {src}'s constrained delegation"
    return f"Remove {edge_type} for {src} on {tgt}"


ADMIN_GRANTING_GROUPS = {"domain admins", "administrators"}


def _is_builtin_principal(G, dn: str, sam: str) -> bool:
    """Well-known accounts/groups whose privileges are intentional (e.g. built-in Administrator, RID 500)."""
    if str(sam).lower() in BUILTIN_SOURCES or str(sam).lower() == "administrator":
        return True
    sid = str(G.nodes.get(dn, {}).get("sid", "")) if G is not None else ""
    return sid.endswith("-500")


def _admin_membership_items(G, src_dn: str, src: str, ptype: str, edge_index: int) -> List[Dict[str, Any]]:
    """AdminTo edges are inferred from membership of Domain Admins / Administrators.
    The realistic fix is therefore to remove that membership, not the derived edge."""
    out = []
    for succ in G.successors(src_dn):
        d = G.edges[src_dn, succ]
        grp = G.nodes.get(succ, {}).get("sam", "")
        if d.get("edge_type") == "MemberOf" and grp.lower() in ADMIN_GRANTING_GROUPS:
            out.append({
                "id": edge_fix_id(src_dn, succ, "MemberOf"),
                "kind": "edge",
                "label": f"Remove {src} from {grp} (grants admin on every host)",
                "from": src, "to": grp,
                "from_dn": src_dn, "to_dn": succ,
                "edge_type": "MemberOf",
                "path_type": ptype,
                "config_kind": None,
                "by_design": _is_builtin_principal(G, src_dn, src),
                "edge_index": edge_index,
                "derived": True,
            })
    return out


def fix_items_for_path(path: Dict[str, Any], G=None) -> List[Dict[str, Any]]:
    """Return every fix item that would break `path`. Pass the graph `G` for realistic
    handling of inferred admin rights and built-in accounts."""
    # Paths from newer detector packs carry their own fully-formed fix items.
    custom = path.get("custom_fix_items")
    if isinstance(custom, list) and custom:
        return [dict(it) for it in custom]

    items: List[Dict[str, Any]] = []
    dns = path.get("path_dns") or []
    edges = path.get("edges") or []
    ptype = path.get("path_type", "")

    for i, e in enumerate(edges):
        if i + 1 >= len(dns):
            break
        src_dn, tgt_dn = dns[i], dns[i + 1]
        etype = e.get("type", "Unknown")
        if etype == "StaleCredential":
            continue
        src, tgt = e.get("from", src_dn), e.get("to", tgt_dn)
        if G is not None and etype == "AdminTo" and str(src).lower() not in BUILTIN_SOURCES:
            derived = _admin_membership_items(G, src_dn, src, ptype, i)
            if derived:
                items.extend(derived)
                continue
        items.append({
            "id": edge_fix_id(src_dn, tgt_dn, etype),
            "kind": "edge",
            "label": _edge_label(etype, src, tgt, e.get("to_type", "")),
            "from": src, "to": tgt,
            "from_dn": src_dn, "to_dn": tgt_dn,
            "edge_type": etype,
            "path_type": ptype,
            "config_kind": None,
            "by_design": _is_builtin_principal(G, src_dn, src) if G is not None
                         else str(src).lower() in BUILTIN_SOURCES,
            "edge_index": i,
        })

    kind = CONFIG_KIND_BY_PATH_TYPE.get(ptype)
    if kind and dns:
        name = (path.get("source") or dns[0])
        items.append({
            "id": config_fix_id(kind, dns[0]),
            "kind": "config",
            "label": CONFIG_LABELS[kind].format(name=name),
            "from": name, "to": name,
            "from_dn": dns[0], "to_dn": dns[0],
            "edge_type": None,
            "path_type": ptype,
            "config_kind": kind,
            # Domain controllers are trusted for delegation by design.
            "by_design": bool(G is not None and kind == "unconstrained"
                              and G.nodes.get(dns[0], {}).get("is_domain_controller")),
            "edge_index": None,
        })
    return items
