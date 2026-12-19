"""
Permission Graph Construction Module
Builds a NetworkX directed graph from normalized AD data.
Nodes: User, Group, Computer
Edges: MemberOf, AdminTo, HasPermission (GenericAll, WriteDACL, WriteOwner, etc.)
"""
import logging
import networkx as nx
from typing import List, Dict, Optional

logger = logging.getLogger(__name__)

# Privilege escalation edge weights (lower = more dangerous)
EDGE_WEIGHTS = {
    "GenericAll": 1,
    "GenericWrite": 2,
    "WriteDACL": 2,
    "WriteOwner": 2,
    "AdminTo": 2,
    "ForceChangePassword": 3,
    "MemberOf": 5,
    "HasPermission": 3,
}

# Well-known groups every account belongs to implicitly (pseudo node ids from acl_collect / SharpHound import)
BROAD_PSEUDO_NODES = {"WELLKNOWN:S-1-1-0", "WELLKNOWN:S-1-5-11", "WELLKNOWN:S-1-5-32-545"}

# High-value target name patterns
HVT_PATTERNS = [
    "domain admins",
    "enterprise admins",
    "schema admins",
    "administrators",
    "domain controllers",
    "group policy creator owners",
]


def _get_node_id(obj: Dict) -> str:
    """Get a stable node ID from an AD object."""
    return obj.get('dn', obj.get('sam_account_name', '')).upper()


def _get_node_label(obj: Dict) -> str:
    """Get a human-readable label for a node."""
    return (obj.get('sam_account_name', '') or
            obj.get('display_name', '') or
            obj.get('dn', '').split(',')[0].replace('CN=', ''))


def _is_hvt(name: str) -> bool:
    """Check if a node is a High-Value Target."""
    name_lower = name.lower()
    for pattern in HVT_PATTERNS:
        if pattern in name_lower:
            return True
    return False


def _add_gpo_control_edges(G: nx.DiGraph, ous: List[Dict], objects: List[Dict]) -> None:
    """GPO -GPOControls-> every user/computer in an OU the GPO is linked to (sub-OUs included).

    Only GPOs somebody holds rights over are in the graph, so this adds routes, not noise.
    Block-inheritance on child OUs is not collected, so the reach can be overstated."""
    gpo_nodes = {n for n, d in G.nodes(data=True) if d.get('object_type') == 'GPO'}
    if not gpo_nodes:
        return
    for ou in ous:
        ou_dn = str(ou.get('dn', '')).upper()
        links = [str(l.get('dn', '')).upper() for l in ou.get('linked_gpos', []) or []]
        links = [g for g in links if g in gpo_nodes]
        if not ou_dn or not links:
            continue
        inside = [_get_node_id(o) for o in objects
                  if str(o.get('dn', '')).upper().endswith(',' + ou_dn)]
        for gpo in links:
            for obj in inside:
                if obj and obj in G and not G.has_edge(gpo, obj):
                    G.add_edge(gpo, obj, edge_type="GPOControls", weight=3, label="GPOControls",
                               evidence={"kind": "gplink", "object": ou.get('dn', ''), "attribute": "gPLink",
                                         "value": gpo})


def _add_trust_edges(G: nx.DiGraph, trusts: List[Dict]) -> None:
    """Trusted domain -SIDHistoryTrust-> this domain, for trusts whose accounts can sign in here and
    whose SID history is not filtered. A compromised trusted domain can then forge membership of
    this domain's privileged groups."""
    from trust_rules import lets_them_in
    domains = [n for n, d in G.nodes(data=True) if d.get('object_type') == 'Domain']
    if not domains:
        return
    for t in trusts:
        if not (t.get('sid_history_allowed') and lets_them_in(t.get('trust_direction', ''))):
            continue
        partner = str(t.get('trust_partner') or t.get('name') or '').upper()
        if not partner:
            continue
        node = f"TRUST:{partner}"
        G.add_node(node, label=partner, sam=partner, object_type="ForeignDomain", dn=node, is_hvt=False)
        for d in domains:
            G.add_edge(node, d, edge_type="SIDHistoryTrust", weight=2, label="SIDHistoryTrust",
                       trust_scope=t.get('trust_scope', ''),
                       evidence={"kind": "attribute", "object": t.get('name', partner), "attribute": "trustAttributes",
                                 "value": f"{t.get('trust_scope', '?')} trust, {t.get('trust_direction', '?')}, SID history not filtered"})


def build_graph(normalized_data: Dict) -> nx.DiGraph:
    """
    Build the full permission graph from normalized AD data.
    
    Returns a directed graph where:
    - Nodes represent AD objects (User, Group, Computer)
    - Edges represent relationships and permissions
    """
    G = nx.DiGraph()

    users = normalized_data.get('users', [])
    groups = normalized_data.get('groups', [])
    computers = normalized_data.get('computers', [])
    acls = normalized_data.get('acls', [])

    # Add user nodes
    for user in users:
        node_id = _get_node_id(user)
        if not node_id:
            continue
        G.add_node(node_id,
            label=_get_node_label(user),
            object_type="User",
            sam=user.get('sam_account_name', ''),
            dn=user.get('dn', ''),
            sid=user.get('sid', ''),
            is_admin=user.get('attributes', {}).get('is_admin', False),
            is_disabled=user.get('attributes', {}).get('is_disabled', False),
            is_hvt=_is_hvt(user.get('sam_account_name', '')),
            has_spn=user.get('attributes', {}).get('has_spn', False),
            spn_list=list(user.get('attributes', {}).get('servicePrincipalName', []) or []),
            is_password_never_expires=user.get('attributes', {}).get('is_password_never_expires', False),
        )

    # Add group nodes
    for group in groups:
        node_id = _get_node_id(group)
        if not node_id:
            continue
        sam_lower = group.get('sam_account_name', '').lower()
        is_hvt = _is_hvt(sam_lower)
        G.add_node(node_id,
            label=_get_node_label(group),
            object_type="Group",
            sam=group.get('sam_account_name', ''),
            dn=group.get('dn', ''),
            sid=group.get('sid', ''),
            is_privileged=group.get('attributes', {}).get('is_privileged', False),
            is_admin=group.get('attributes', {}).get('is_admin', False),
            is_hvt=is_hvt,
        )

    # Add computer nodes
    for comp in computers:
        node_id = _get_node_id(comp)
        if not node_id:
            continue
        is_dc = comp.get('attributes', {}).get('is_domain_controller', False)
        G.add_node(node_id,
            label=_get_node_label(comp),
            object_type="Computer",
            sam=comp.get('sam_account_name', ''),
            dn=comp.get('dn', ''),
            sid=comp.get('sid', ''),
            is_domain_controller=is_dc,
            is_hvt=is_dc,
            os=comp.get('attributes', {}).get('os', ''),
            hostname=comp.get('attributes', {}).get('hostname', ''),
            is_trusted_for_delegation=comp.get('attributes', {}).get('is_trusted_for_delegation', False),
            allowed_to_delegate_to=comp.get('attributes', {}).get('allowed_to_delegate_to', []),
            has_rbcd=comp.get('attributes', {}).get('has_rbcd', False),
        )

    # The domain itself: rights over it (DCSync, GenericAll) mean full compromise
    for d in normalized_data.get('domains', []) or []:
        node_id = str(d.get('dn', '')).upper()
        if node_id and node_id not in G:
            G.add_node(node_id, label=d.get('name', node_id), object_type="Domain", sam=d.get('name', node_id),
                       dn=node_id, sid=d.get('sid', ''), is_hvt=True)

    # Add MemberOf edges from user/computer memberOf lists
    for obj in users + computers:
        src_id = _get_node_id(obj)
        if not src_id or src_id not in G:
            continue
        for group_dn in obj.get('member_of', []):
            group_dn_upper = group_dn.upper()
            if group_dn_upper in G:
                G.add_edge(src_id, group_dn_upper,
                    edge_type="MemberOf",
                    weight=EDGE_WEIGHTS["MemberOf"],
                    label="MemberOf"
                )

    # Add MemberOf edges from group->group (nested groups) and group members
    dn_map = normalized_data.get('dn_map', {})
    for group in groups:
        src_id = _get_node_id(group)
        if not src_id or src_id not in G:
            continue

        # Group nested in another group
        for parent_dn in group.get('member_of', []):
            parent_upper = parent_dn.upper()
            if parent_upper in G:
                G.add_edge(src_id, parent_upper,
                    edge_type="MemberOf",
                    weight=EDGE_WEIGHTS["MemberOf"],
                    label="MemberOf"
                )

        # Members of this group
        for member_dn in group.get('members', []):
            member_upper = member_dn.upper()
            if member_upper in G:
                G.add_edge(member_upper, src_id,
                    edge_type="MemberOf",
                    weight=EDGE_WEIGHTS["MemberOf"],
                    label="MemberOf"
                )

    # Add AdminTo edges (inferred, used only when SharpHound did not collect real local administrators).
    # Windows' defaults: Domain Admins are local administrators of every domain-joined computer; the
    # built-in Administrators group administers the domain controllers. The edge starts at the GROUP, so
    # an attack path keeps the step that matters: user -MemberOf-> Domain Admins -AdminTo-> host.
    domain_admins, builtin_admins = [], []
    for group in groups:
        sam_lower = group.get('sam_account_name', '').lower()
        gid = _get_node_id(group)
        if gid not in G:
            continue
        if sam_lower == 'domain admins':
            domain_admins.append(gid)
        elif sam_lower == 'administrators':
            builtin_admins.append(gid)

    for comp in computers:
        comp_id = _get_node_id(comp)
        if not comp_id or comp_id not in G:
            continue
        if comp.get('attributes', {}).get('local_admins_collected'):
            continue   # real local administrators were collected (SharpHound); don't guess
        admins = domain_admins + (builtin_admins if G.nodes[comp_id].get('is_domain_controller') else [])
        for admin_id in admins:
            G.add_edge(admin_id, comp_id,
                edge_type="AdminTo",
                weight=EDGE_WEIGHTS["AdminTo"],
                label="AdminTo",
                inferred=True,   # Windows default for this group, not collected
            )

    # Add ACL permission edges
    for acl in acls:
        src = acl.get('source', '').upper()
        tgt = acl.get('target', '').upper()
        perm = acl.get('permission', '')

        if not src or not tgt or perm == "MemberOf":
            continue

        if src not in G:
            # Add unknown source as a node
            src_name = acl.get('source_name', src.split(',')[0].replace('CN=', ''))
            G.add_node(src, label=src_name, object_type=acl.get('source_type', 'Unknown'),
                       sam=src_name, dn=src, is_hvt=False)

        if tgt not in G:
            tgt_name = acl.get('target_name', tgt.split(',')[0].replace('CN=', ''))
            ttype = acl.get('target_type', 'Unknown')
            G.add_node(tgt, label=tgt_name, object_type=ttype,
                       sam=tgt_name, dn=tgt, is_hvt=ttype == 'Domain')

        weight = EDGE_WEIGHTS.get(perm, 3)
        G.add_edge(src, tgt,
            edge_type=perm,
            weight=weight,
            label=perm,
            permission=perm,
            **({"evidence": acl["evidence"]} if acl.get("evidence") else {}),
        )

    _add_gpo_control_edges(G, normalized_data.get('ous', []) or [], users + computers)
    _add_trust_edges(G, normalized_data.get('trusts', []) or [])

    # Everyone / Authenticated Users / Users are implicit: every account is in them. Link accounts to them
    # only when the scan found a permission granted to one, so rights given to "everyone" reach everyone.
    broad = [n for n in G.nodes if str(n).upper() in BROAD_PSEUDO_NODES]
    if broad:
        accounts = [n for n, d in G.nodes(data=True)
                    if d.get('object_type') in ('User', 'Computer') and not d.get('is_disabled')]
        for b in broad:
            for a in accounts:
                if not G.has_edge(a, b):
                    G.add_edge(a, b, edge_type="MemberOf", weight=EDGE_WEIGHTS["MemberOf"], label="MemberOf", inferred=True)

    logger.info(f"Graph built: {G.number_of_nodes()} nodes, {G.number_of_edges()} edges")
    return G


def get_hvt_nodes(G: nx.DiGraph) -> List[str]:
    """Return a list of High-Value Target node IDs."""
    return [n for n, data in G.nodes(data=True) if data.get('is_hvt', False)]


def get_domain_admin_group(G: nx.DiGraph) -> Optional[str]:
    """Find the Domain Admins group node."""
    for n, data in G.nodes(data=True):
        sam = data.get('sam', '').lower()
        if 'domain admins' in sam:
            return n
    return None


def get_domain_controllers(G: nx.DiGraph) -> List[str]:
    """Return node IDs for all Domain Controllers."""
    return [n for n, data in G.nodes(data=True)
            if data.get('is_domain_controller', False) or 'domain controllers' in data.get('sam', '').lower()]


def graph_to_dict(G: nx.DiGraph) -> Dict:
    """Export graph to a serializable dictionary for API responses."""
    nodes = []
    for node_id, data in G.nodes(data=True):
        nodes.append({
            "id": node_id,
            "label": data.get('label', node_id.split(',')[0]),
            "object_type": data.get('object_type', 'Unknown'),
            "sam": data.get('sam', ''),
            "is_hvt": data.get('is_hvt', False),
            "is_admin": data.get('is_admin', False),
            "is_domain_controller": data.get('is_domain_controller', False),
            "is_privileged": data.get('is_privileged', False),
        })

    edges = []
    for src, tgt, data in G.edges(data=True):
        edges.append({
            "source": src,
            "target": tgt,
            "type": data.get('edge_type', ''),
            "label": data.get('label', ''),
            "weight": data.get('weight', 5),
            "inferred": bool(data.get('inferred', False)),
        })

    return {"nodes": nodes, "edges": edges}
