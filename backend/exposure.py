"""
Exposure findings from collected permissions and sessions
=========================================================
Findings that only make sense once real permissions (security descriptors) or
host data (SharpHound sessions) were collected:

* dcsync_rights               – non-default principals that can replicate secrets (DCSync)
* broad_group_rights          – Everyone / Authenticated Users / Domain Users holding control over objects
* privileged_session_exposure – privileged accounts signed in on workstations / member servers
* laps_password_readers       – who can read local administrator passwords
* operator_group_members      – anyone in Account / Server / Print / Backup Operators (Tier 0 by design)

Like the other checks: no data collected means no finding.
"""
from typing import Dict, List

import networkx as nx

from acl_rights import normalize_sid
from misconfig_detector import _finding, SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM
from fixitems import BUILTIN_SOURCES

MAX_AFFECTED = 25
BROAD_IDS = {"WELLKNOWN:S-1-1-0", "WELLKNOWN:S-1-5-11", "WELLKNOWN:S-1-5-7", "WELLKNOWN:S-1-5-32-545"}
BROAD_RIDS = {"513", "515"}
# rights that hand over control or credentials (structure like MemberOf, and HasSession, are handled elsewhere)
CONTROL_EDGES = {
    "GenericAll", "GenericWrite", "WriteDACL", "WriteOwner", "Owns", "ForceChangePassword", "AddMember", "AddSelf",
    "AllExtendedRights", "AddKeyCredentialLink", "WriteSPN", "ReadLAPSPassword", "ReadGMSAPassword", "DCSync",
    "WriteAccountRestrictions", "AllowedToAct", "AdminTo", "CanRDP", "CanPSRemote", "ExecuteDCOM",
}


def _name(G: nx.DiGraph, n: str) -> str:
    return str(G.nodes.get(n, {}).get("sam") or G.nodes.get(n, {}).get("label") or n)


def _is_broad(G: nx.DiGraph, n: str) -> bool:
    if str(n).upper() in BROAD_IDS:
        return True
    sid = normalize_sid(str(G.nodes.get(n, {}).get("sid", "")))
    return sid.startswith("S-1-5-21-") and sid.rsplit("-", 1)[-1] in BROAD_RIDS


def _is_privileged(G: nx.DiGraph, n: str) -> bool:
    d = G.nodes.get(n, {})
    return bool(d.get("is_hvt") or d.get("is_admin") or d.get("is_privileged") or d.get("is_domain_controller")
                or d.get("object_type") == "Domain")


def _builtin(G: nx.DiGraph, n: str) -> bool:
    return _name(G, n).lower() in BUILTIN_SOURCES or str(G.nodes.get(n, {}).get("sid", "")).endswith("-500")


def detect_dcsync_rights(G: nx.DiGraph) -> List[Dict]:
    holders = sorted({_name(G, s) for s, _t, d in G.edges(data=True)
                      if d.get("edge_type") == "DCSync" and not _builtin(G, s)})
    if not holders:
        return []
    return [_finding(
        finding_id="EXPOSURE_DCSYNC_RIGHTS",
        title=f"{len(holders)} non-default principal{'s' if len(holders) != 1 else ''} can DCSync the domain",
        description=(f"These principals hold Replicating Directory Changes and Replicating Directory Changes All on the "
                     f"domain: {', '.join(holders[:8])}. Only domain controllers need these rights."),
        impact="Any of them can download every password hash in the domain, including krbtgt, and forge tickets for anyone.",
        severity=SEVERITY_CRITICAL, affected=holders[:MAX_AFFECTED], finding_type="dcsync_rights",
    )]


def detect_broad_group_rights(G: nx.DiGraph) -> List[Dict]:
    grants: Dict[str, List[str]] = {}
    privileged_target = False
    for s, t, d in G.edges(data=True):
        et = d.get("edge_type")
        if et not in CONTROL_EDGES or not _is_broad(G, s):
            continue
        grants.setdefault(_name(G, s), []).append(f"{et} on {_name(G, t)}")
        privileged_target = privileged_target or _is_privileged(G, t)
    if not grants:
        return []
    lines = [f"{g}: {', '.join(v[:4])}{'…' if len(v) > 4 else ''}" for g, v in sorted(grants.items())]
    total = sum(len(v) for v in grants.values())
    return [_finding(
        finding_id="EXPOSURE_BROAD_GROUP_RIGHTS",
        title=f"Groups that include every user hold {total} dangerous permission{'s' if total != 1 else ''}",
        description=("Rights granted to groups such as Everyone, Authenticated Users or Domain Users apply to every "
                     "account in the domain. " + "; ".join(lines[:4]) + "."),
        impact=("Any user, including a freshly phished one, can use these rights immediately. "
                + ("At least one target is privileged, so this is a direct route to domain compromise." if privileged_target else "")),
        severity=SEVERITY_CRITICAL if privileged_target else SEVERITY_HIGH,
        affected=sorted(grants)[:MAX_AFFECTED], finding_type="broad_group_rights",
    )]


def detect_privileged_sessions(G: nx.DiGraph) -> List[Dict]:
    exposed: List[str] = []
    for comp, user, d in G.edges(data=True):
        if d.get("edge_type") != "HasSession":
            continue
        if G.nodes.get(comp, {}).get("is_domain_controller") or not _is_privileged(G, user):
            continue
        exposed.append(f"{_name(G, user)} on {_name(G, comp)}")
    if not exposed:
        return []
    exposed = sorted(set(exposed))
    return [_finding(
        finding_id="EXPOSURE_PRIVILEGED_SESSIONS",
        title=f"Privileged accounts signed in on {len(exposed)} lower-tier machine session{'s' if len(exposed) != 1 else ''}",
        description=("Privileged accounts have active sessions on computers that are not domain controllers: "
                     f"{', '.join(exposed[:8])}."),
        impact=("Anyone with local admin rights on those computers can steal the privileged credentials from memory. "
                "This is the most common real-world route from a workstation to Domain Admin."),
        severity=SEVERITY_HIGH, affected=[e.split(" on ")[0] for e in exposed][:MAX_AFFECTED],
        finding_type="privileged_session_exposure",
    )]


def detect_laps_readers(G: nx.DiGraph) -> List[Dict]:
    readers: Dict[str, int] = {}
    for s, _t, d in G.edges(data=True):
        if d.get("edge_type") == "ReadLAPSPassword" and not _builtin(G, s):
            readers[_name(G, s)] = readers.get(_name(G, s), 0) + 1
    if not readers:
        return []
    desc = ", ".join(f"{r} ({n} computer{'s' if n != 1 else ''})" for r, n in sorted(readers.items(), key=lambda x: -x[1])[:8])
    return [_finding(
        finding_id="EXPOSURE_LAPS_READERS",
        title=f"{len(readers)} principal{'s' if len(readers) != 1 else ''} can read LAPS passwords",
        description=f"These principals can read managed local administrator passwords: {desc}.",
        impact="Reading a LAPS password gives local administrator access to that computer.",
        severity=SEVERITY_MEDIUM, affected=sorted(readers)[:MAX_AFFECTED], finding_type="laps_password_readers",
    )]


OPERATOR_GROUPS = {
    "account operators": "create and change most users and groups, and sign in to domain controllers",
    "server operators": "sign in to domain controllers, manage their services and back up or restore their files",
    "backup operators": "read every file on a domain controller (including the AD database) through backup rights",
    "print operators": "sign in to domain controllers and load printer drivers there",
}


def detect_operator_group_members(G: nx.DiGraph) -> List[Dict]:
    """The operator groups control much of the domain by Windows' design; that control is only a
    risk when someone is in them, so report their members once instead of every default permission."""
    found: Dict[str, List[str]] = {}
    for n, d in G.nodes(data=True):
        name = str(d.get("sam", "")).lower()
        if d.get("object_type") != "Group" or name not in OPERATOR_GROUPS:
            continue
        members = sorted(_name(G, m) for m, _t, e in G.in_edges(n, data=True) if e.get("edge_type") == "MemberOf")
        if members:
            found[_name(G, n)] = members
    if not found:
        return []
    lines = [f"{g} ({', '.join(m[:5])}{'…' if len(m) > 5 else ''}) can {OPERATOR_GROUPS[g.lower()]}"
             for g, m in sorted(found.items())]
    return [_finding(
        finding_id="EXPOSURE_OPERATOR_GROUP_MEMBERS",
        title=f"{len(found)} built-in operator group{'s have' if len(found) != 1 else ' has'} members",
        description="; ".join(lines) + ". Microsoft recommends leaving these groups empty.",
        impact="Members of these groups can take over the domain without being Domain Admins, and are rarely monitored as closely.",
        severity=SEVERITY_HIGH,
        affected=sorted({m for ms in found.values() for m in ms} | set(found))[:MAX_AFFECTED],
        finding_type="operator_group_members",
    )]


def run_exposure_checks(G: nx.DiGraph) -> List[Dict]:
    out: List[Dict] = []
    for check in (detect_dcsync_rights, detect_broad_group_rights, detect_privileged_sessions, detect_laps_readers,
                  detect_operator_group_members):
        out.extend(check(G))
    return out


# ── Remediation, ATT&CK and registration ─────────────────────────────────────

EXPOSURE_REMEDIATION = {
    "dcsync_rights": {
        "explanation": "Directory replication rights let an account request every password hash, exactly like a domain controller.",
        "fix_guidance": ("1. Remove Replicating Directory Changes / Changes All from every principal that is not a domain controller.\n"
                         "2. Check how the rights were granted (often an old sync tool or a one-off migration).\n"
                         "3. If the rights may have been used, rotate the krbtgt password twice."),
        "powershell": ("# List who holds replication rights on the domain root\n"
                       "(Get-Acl \"AD:$((Get-ADDomain).DistinguishedName)\").Access |\n"
                       "  Where-Object { $_.ObjectType -in '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' } |\n"
                       "  Select-Object IdentityReference, ActiveDirectoryRights, ObjectType\n"
                       "# Remove an unexpected holder (replace the account)\n"
                       "dsacls \"$((Get-ADDomain).DistinguishedName)\" /R \"DOMAIN\\{source}\""),
        "risk_reduction": "Stops non-DC accounts from dumping every credential in the domain.",
    },
    "broad_group_rights": {
        "explanation": "Rights granted to Everyone, Authenticated Users or Domain Users are held by every account in the domain.",
        "fix_guidance": ("1. For each permission listed, decide whether anyone needs it at all.\n"
                         "2. Replace the broad group with a small, named group of the people who do.\n"
                         "3. Fix inherited entries at the parent OU so the right does not come back."),
        "powershell": ("# Show ACEs for a broad group on an object\n"
                       "(Get-Acl 'AD:CN=TARGET,DC=yourdomain,DC=local').Access | Where-Object IdentityReference -match '{source}'"),
        "risk_reduction": "Removes routes that any user, including a phished one, could use immediately.",
    },
    "privileged_session_exposure": {
        "explanation": "Credentials of signed-in users stay in memory; local admins on that host can steal them.",
        "fix_guidance": ("1. Enforce admin tiering: deny Tier 0 accounts the right to log on to workstations and member servers.\n"
                         "2. Use privileged access workstations for administration.\n"
                         "3. Add privileged accounts to Protected Users and enable Credential Guard."),
        "powershell": ("# Example: deny interactive and RDP logon for Domain Admins via GPO on workstation OUs\n"
                       "# Computer Configuration > Windows Settings > Security Settings > User Rights Assignment >\n"
                       "#   'Deny log on locally' and 'Deny log on through Remote Desktop Services' = Domain Admins\n"
                       "Add-ADGroupMember -Identity 'Protected Users' -Members '{source}'"),
        "risk_reduction": "Breaks the classic workstation-to-Domain-Admin credential theft path.",
    },
    "operator_group_members": {
        "explanation": "Account, Server, Print and Backup Operators hold Tier 0 powers by design, so every member is effectively a domain administrator.",
        "fix_guidance": ("1. Remove every member; delegate the specific tasks they needed to a dedicated group on the relevant OU instead.\n"
                         "2. If a member must stay, treat that account as Tier 0 (Protected Users, privileged access workstation).\n"
                         "3. Alert on any change to these groups (event 4728/4732/4756)."),
        "powershell": ("# List and remove members of an operator group\n"
                       "Get-ADGroupMember 'Account Operators'\n"
                       "Remove-ADGroupMember -Identity 'Account Operators' -Members '{source}' -Confirm:$false"),
        "risk_reduction": "Removes accounts that can take over the domain without appearing in Domain Admins.",
    },
    "laps_password_readers": {
        "explanation": "Anyone who can read a LAPS password is a local administrator of that computer.",
        "fix_guidance": ("1. Review who can read LAPS passwords on each OU.\n"
                         "2. Limit readers to a dedicated, named group per tier.\n"
                         "3. Enable auditing of LAPS password reads."),
        "powershell": ("# Windows LAPS: who can read passwords in an OU\n"
                       "Find-LapsADExtendedRights -Identity 'OU=Workstations,DC=yourdomain,DC=local'"),
        "risk_reduction": "Shrinks the set of accounts that can become local admin anywhere.",
    },
}

EXPOSURE_TECHNIQUES = {
    "T1003.001": {"id": "T1003.001", "name": "OS Credential Dumping: LSASS Memory", "tactic": "Credential Access",
                  "url": "https://attack.mitre.org/techniques/T1003/001/",
                  "description": "Adversaries may access credential material stored in the memory of the LSASS process."},
    "T1552": {"id": "T1552", "name": "Unsecured Credentials", "tactic": "Credential Access",
              "url": "https://attack.mitre.org/techniques/T1552/",
              "description": "Adversaries may search compromised systems or directories for insecurely stored credentials."},
    "T1222.001": {"id": "T1222.001", "name": "File and Directory Permissions Modification: Windows", "tactic": "Defense Evasion",
                  "url": "https://attack.mitre.org/techniques/T1222/001/",
                  "description": "Adversaries may modify Windows access control lists to gain access to objects."},
}

EXPOSURE_FINDING_TECHNIQUES = {
    "dcsync_rights": ["T1003.006", "T1003"],
    "broad_group_rights": ["T1222.001", "T1098"],
    "privileged_session_exposure": ["T1003.001", "T1550.002"],
    "laps_password_readers": ["T1552", "T1078.003"],
    "operator_group_members": ["T1078.002", "T1098"],
}


def _register() -> None:
    import mitre_mapping
    import remediation
    for tid, tech in EXPOSURE_TECHNIQUES.items():
        mitre_mapping.MITRE_TECHNIQUES.setdefault(tid, tech)
    mitre_mapping.FINDING_TO_TECHNIQUES.update(EXPOSURE_FINDING_TECHNIQUES)
    remediation.REMEDIATION_TEMPLATES.update(EXPOSURE_REMEDIATION)


_register()
