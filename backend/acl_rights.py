"""
Directory permissions → attack-graph edges
==========================================
Turns parsed Windows security descriptors into the abusable relationships an
attacker cares about, using the same edge names as BloodHound so live LDAP scans
and imported SharpHound data mean the same thing.

Rules follow how Active Directory evaluates ACEs:
* deny ACEs are ignored (they rarely block the rights below in practice; BloodHound does the same);
* INHERIT_ONLY ACEs apply to child objects, not to the object they sit on;
* an ACE scoped to an object class (inherited object type) only applies to that class;
* rights held by built-in Tier 0 principals (SYSTEM, Domain Admins, …) exist by design and are skipped.
"""
from typing import Dict, Iterable, List, Optional, Set, Tuple

# access-mask bits
GENERIC_ALL = 0x10000000
GENERIC_WRITE = 0x40000000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
DS_SELF = 0x00000008
DS_READ_PROP = 0x00000010
DS_WRITE_PROP = 0x00000020
DS_CONTROL_ACCESS = 0x00000100
FULL_AD_RIGHTS = 0x000F01FF

INHERIT_ONLY_ACE = 0x08

# schema / extended-right GUIDs (lower-case)
FORCE_CHANGE_PASSWORD = "00299570-246d-11d0-a768-00aa006e0529"
GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
MEMBER = "bf9679c0-0de6-11d0-a285-00aa003049e2"
SERVICE_PRINCIPAL_NAME = "f3a64788-5306-11d1-a9c5-0000f80367c1"
KEY_CREDENTIAL_LINK = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
ALLOWED_TO_ACT = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"
USER_ACCOUNT_RESTRICTIONS = "4c164200-20c0-11d0-a768-00aa006e0529"

CLASS_GUIDS = {
    "user": "bf967aba-0de6-11d0-a285-00aa003049e2",
    "group": "bf967a9c-0de6-11d0-a285-00aa003049e2",
    "computer": "bf967a86-0de6-11d0-a285-00aa003049e2",
    "domain": "19195a5b-6da0-11d0-afd3-00c04fd930c9",
    "gpo": "f30e3bc2-9ff0-11d1-b603-0000f80367c1",
    "gmsa": "7b8b558a-93a5-4af7-adca-c017e67f1057",
}

# Principals whose control is by design (Tier 0 / system). Domain-relative ones are matched on the RID.
BUILTIN_SIDS = {
    "S-1-5-18",        # SYSTEM
    "S-1-3-0",         # CREATOR OWNER
    "S-1-5-10",        # SELF (PRINCIPAL SELF)
    "S-1-5-9",         # Enterprise Domain Controllers
    "S-1-5-32-544",    # Administrators
    "S-1-5-32-548",    # Account Operators  (default full control over most users and groups)
    "S-1-5-32-549",    # Server Operators
    "S-1-5-32-550",    # Print Operators
    "S-1-5-32-551",    # Backup Operators
    "S-1-5-32-560",    # Windows Authorization Access Group
    "S-1-5-32-561",    # Terminal Server License Servers
}
BUILTIN_RIDS = {"500", "512", "516", "518", "519", "498", "521", "526", "527"}  # Administrator, DA, DCs, SA, EA, RODCs, Key Admins

# Broad groups: any right they hold is held by (almost) everyone.
BROAD_SIDS = {"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-7": "Anonymous Logon",
              "S-1-5-32-545": "Users"}
BROAD_RIDS = {"513": "Domain Users", "515": "Domain Computers"}


def normalize_sid(sid: str) -> str:
    """SharpHound prefixes well-known SIDs with the domain ('CORP.LOCAL-S-1-5-11'); strip that."""
    s = (sid or "").strip()
    i = s.find("S-1-")
    return s[i:] if i > 0 else s


def is_builtin_principal(sid: str) -> bool:
    s = normalize_sid(sid)
    return s in BUILTIN_SIDS or (s.startswith("S-1-5-21-") and s.rsplit("-", 1)[-1] in BUILTIN_RIDS)


def broad_group_name(sid: str) -> Optional[str]:
    s = normalize_sid(sid)
    if s in BROAD_SIDS:
        return BROAD_SIDS[s]
    if s.startswith("S-1-5-21-"):
        return BROAD_RIDS.get(s.rsplit("-", 1)[-1])
    return None


INHERITED_ACE = 0x10
CONTROL_RIGHTS = {"GenericAll", "GenericWrite", "WriteDACL", "WriteOwner", "Owns", "ForceChangePassword",
                  "AddMember", "AddSelf", "AllExtendedRights", "AddKeyCredentialLink", "WriteSPN"}
EVERYONE_SIDS = {"S-1-1-0", "S-1-5-11"}     # a Deny for these blocks every account


def ace_applies(ace: Dict, target_class: str) -> bool:
    """False for inherit-only ACEs and for ACEs scoped to a different object class."""
    if int(ace.get("flags") or 0) & INHERIT_ONLY_ACE:
        return False
    inh = (ace.get("inherited_object_type_guid") or "").lower()
    return not (inh and CLASS_GUIDS.get(target_class) and inh != CLASS_GUIDS[target_class])


def ace_evidence(ace: Dict, mask: Optional[int] = None) -> Dict[str, object]:
    """What an edge was derived from, in the terms Get-Acl / dsacls show."""
    return {
        "kind": "ace",
        "ace": "Allow" if ace.get("ace_type") == "allow" else "Deny",
        "sid": normalize_sid(ace.get("sid", "")),
        "mask": "0x%08x" % int(ace.get("mask") if mask is None else mask),
        "object_type": ace.get("object_type_guid") or None,
        "inherited": bool(int(ace.get("flags") or 0) & INHERITED_ACE),
    }


def ace_rights(ace: Dict, target_class: str, laps_guids: Iterable[str] = ()) -> List[str]:
    """Edge names granted by one parsed ACE on an object of `target_class`
    ('user', 'group', 'computer', 'gmsa', 'domain', 'gpo')."""
    if ace.get("ace_type") != "allow" or not ace_applies(ace, target_class):
        return []
    mask = int(ace.get("mask") or 0)
    obj = (ace.get("object_type_guid") or "").lower() or None
    laps = {g.lower() for g in laps_guids}
    out: List[str] = []

    if not obj and (mask & GENERIC_ALL or (mask & FULL_AD_RIGHTS) == FULL_AD_RIGHTS):
        return ["GenericAll"]
    if mask & WRITE_DAC:
        out.append("WriteDACL")
    if mask & WRITE_OWNER:
        out.append("WriteOwner")
    if mask & GENERIC_WRITE or (mask & DS_WRITE_PROP and not obj):
        out.append("GenericWrite")
    elif mask & DS_WRITE_PROP and obj:
        if obj == MEMBER and target_class == "group":
            out.append("AddMember")
        elif obj == SERVICE_PRINCIPAL_NAME and target_class == "user":
            out.append("WriteSPN")
        elif obj == KEY_CREDENTIAL_LINK and target_class in ("user", "computer", "gmsa"):
            out.append("AddKeyCredentialLink")
        elif obj in (ALLOWED_TO_ACT, USER_ACCOUNT_RESTRICTIONS) and target_class in ("computer", "gmsa"):
            out.append("WriteAccountRestrictions")
    if mask & DS_SELF and obj == MEMBER and target_class == "group":
        out.append("AddSelf")
    if mask & DS_CONTROL_ACCESS:
        if not obj:
            out.append("AllExtendedRights")
        elif obj == FORCE_CHANGE_PASSWORD and target_class in ("user", "computer", "gmsa"):
            out.append("ForceChangePassword")
        elif obj == GET_CHANGES and target_class == "domain":
            out.append("GetChanges")
        elif obj == GET_CHANGES_ALL and target_class == "domain":
            out.append("GetChangesAll")
        elif obj in laps and target_class == "computer":
            out.append("ReadLAPSPassword")
    return out


def rights_with_evidence(parsed: Dict, target_class: str,
                         laps_guids: Iterable[str] = ()) -> List[Tuple[str, str, Dict[str, object]]]:
    """(principal SID, edge name, evidence) for a parsed security descriptor, built-in principals removed.

    ACEs are evaluated in DACL order the way Windows does: for each access bit the first matching ACE
    wins, so a Deny placed before an Allow (canonical order: explicit Deny, explicit Allow, inherited
    Deny, inherited Allow) removes those bits from the Allow. A Deny for Everyone / Authenticated Users
    applies to every principal. Deny ACEs on groups a principal belongs to are not expanded here.
    Replication rights on a domain are combined into a single DCSync edge."""
    denied: Dict[str, List[Tuple[int, Optional[str]]]] = {}
    per: Dict[str, Dict[str, Dict[str, object]]] = {}

    def blocked_bits(sid: str, guid: Optional[str]) -> int:
        bits = 0
        for who in (sid, *EVERYONE_SIDS):
            for m, g in denied.get(who, ()):
                if g is None or g == guid:
                    bits |= m
        return bits

    for ace in parsed.get("dacl", []):
        sid = normalize_sid(ace.get("sid", ""))
        if not sid or not ace_applies(ace, target_class):
            continue
        guid = (ace.get("object_type_guid") or "").lower() or None
        mask = int(ace.get("mask") or 0)
        if ace.get("ace_type") == "deny":
            denied.setdefault(sid, []).append((mask, guid))
            continue
        if is_builtin_principal(sid):
            continue
        effective = mask & ~blocked_bits(sid, guid)
        if not effective:
            continue
        for r in ace_rights({**ace, "mask": effective}, target_class, laps_guids):
            per.setdefault(sid, {}).setdefault(r, ace_evidence(ace, effective))

    owner = normalize_sid(parsed.get("owner_sid") or "")
    if owner and not is_builtin_principal(owner):
        per.setdefault(owner, {}).setdefault("Owns", {"kind": "owner", "sid": owner})

    out: List[Tuple[str, str, Dict[str, object]]] = []
    for sid, rights in per.items():
        if target_class == "domain":
            if ("GetChanges" in rights and "GetChangesAll" in rights) or rights.keys() & {"GenericAll", "AllExtendedRights"}:
                ev = rights.get("GetChangesAll") or rights.get("GenericAll") or rights.get("AllExtendedRights")
                rights["DCSync"] = dict(ev or {}, note="Replicating Directory Changes + Changes All")
            rights.pop("GetChanges", None); rights.pop("GetChangesAll", None)
        if "GenericAll" in rights:      # full control already implies the narrower rights
            for r in ("GenericWrite", "AllExtendedRights", "AddMember", "AddSelf", "WriteSPN",
                      "AddKeyCredentialLink", "ForceChangePassword", "WriteAccountRestrictions"):
                rights.pop(r, None)
        out.extend((sid, r, rights[r]) for r in sorted(rights))
    return out


def rights_from_descriptor(parsed: Dict, target_class: str, laps_guids: Iterable[str] = ()) -> List[Tuple[str, str]]:
    """(principal SID, edge name) pairs; see rights_with_evidence."""
    return [(sid, r) for sid, r, _ev in rights_with_evidence(parsed, target_class, laps_guids)]


def readers_from_descriptor(parsed: Dict) -> List[str]:
    """Principals granted any access in a descriptor stored as data (gMSA password readers, RBCD)."""
    sids = []
    for ace in parsed.get("dacl", []):
        if ace.get("ace_type") == "allow" and ace.get("sid"):
            sids.append(normalize_sid(ace["sid"]))
    return sorted(set(sids))
