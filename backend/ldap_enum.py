"""
LDAP Enumeration Module — MARVEL.local
Enumerates Users, Groups, Computers, Group Memberships, and ACL permissions
using the authenticated LDAP connection.
"""
import logging
from typing import Any, Callable, Dict, List, Optional
from datetime import datetime, timezone, timedelta
from ldap3 import Connection, SUBTREE, BASE
from ldap3.core.exceptions import LDAPException

import acl_collect
from acl_collect import search_entries, raw_value
from acl_rights import readers_from_descriptor
from sd_parser import parse_security_descriptor

from trust_rules import classify_attributes
logger = logging.getLogger(__name__)

# LDAP filters
# AD computer accounts are also objectClass=user — must explicitly exclude them from user queries
FILTER_USERS = "(&(objectClass=user)(!(objectClass=computer)))"
FILTER_ALL_USERS = "(&(objectClass=user)(!(objectClass=computer)))"
FILTER_GROUPS = "(objectClass=group)"
# Computer objects: use both filters for maximum compatibility
FILTER_COMPUTERS = "(objectClass=computer)"

# Attributes to fetch
USER_ATTRIBUTES = [
    "sAMAccountName", "displayName", "distinguishedName", "objectSid",
    "memberOf", "description", "userAccountControl", "mail",
    "pwdLastSet", "lastLogon", "adminCount", "objectClass",
    "servicePrincipalName", "userPrincipalName", "objectGUID",
    "primaryGroupID", "msDS-AllowedToDelegateTo",
    # account hygiene / AD CS mapping
    "lastLogonTimestamp", "whenCreated", "msDS-SupportedEncryptionTypes", "sIDHistory", "altSecurityIdentities",
]

GROUP_ATTRIBUTES = [
    "sAMAccountName", "displayName", "distinguishedName", "objectSid",
    "member", "memberOf", "description", "adminCount",
    "groupType", "objectClass", "objectGUID", "managedBy"
]

COMPUTER_ATTRIBUTES = [
    "sAMAccountName", "displayName", "distinguishedName", "objectSid",
    "memberOf", "description", "operatingSystem", "operatingSystemVersion",
    "operatingSystemServicePack", "dNSHostName", "userAccountControl",
    "objectClass", "objectGUID", "lastLogon", "lastLogonTimestamp",
    "servicePrincipalName", "objectCategory",
    "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity", "primaryGroupID",
    "msDS-SupportedEncryptionTypes",
]

def _safe_str(val) -> str:
    """Safely convert LDAP value to string."""
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def _sid_to_str(sid_bytes) -> str:
    """Convert binary SID to string representation."""
    if not sid_bytes:
        return ""
    try:
        if isinstance(sid_bytes, str):
            return sid_bytes
        # Parse binary SID
        revision = sid_bytes[0]
        sub_auth_count = sid_bytes[1]
        authority = int.from_bytes(sid_bytes[2:8], "big")
        sub_auths = []
        for i in range(sub_auth_count):
            offset = 8 + i * 4
            sub_auth = int.from_bytes(sid_bytes[offset:offset + 4], "little")
            sub_auths.append(str(sub_auth))
        return f"S-{revision}-{authority}-{'-'.join(sub_auths)}"
    except Exception:
        return ""


def _time_to_iso(value) -> str:
    """Convert an LDAP time value (datetime or FILETIME integer) to ISO-8601; '' if unset."""
    try:
        if value is None or value == "":
            return ""
        if hasattr(value, "isoformat"):
            return "" if getattr(value, "year", 9999) < 1700 else value.isoformat()
        n = int(value)
        if n <= 0:
            return ""
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=n // 10)).isoformat()
    except Exception:
        return ""


def _attr_str(entry, attr: str) -> str:
    try:
        v = entry[attr].value
        return "" if v is None else str(v)
    except Exception:
        return ""


def _attr_list(entry, attr: str) -> List[str]:
    try:
        return [_safe_str(v) for v in (entry[attr].values or [])]
    except Exception:
        return []


def _rbcd(entry) -> Dict[str, Any]:
    """Resource-based delegation: who may act on behalf of other users to this computer."""
    raw = raw_value(entry, "msDS-AllowedToActOnBehalfOfOtherIdentity")
    if not raw:
        return {}
    principals = readers_from_descriptor(parse_security_descriptor(raw))
    return {"msDS-AllowedToActOnBehalfOfOtherIdentity": True, "rbcd_principals": principals}



def enumerate_users(conn: Connection, base_dn: str) -> List[Dict[str, Any]]:
    """Enumerate all user objects from AD."""
    users = []
    try:
        _entries = search_entries(
                conn,
            search_base=base_dn,
            search_filter=FILTER_USERS,
            search_scope=SUBTREE,
            attributes=USER_ATTRIBUTES
        )
        for entry in _entries:
            user = {
                "dn": _safe_str(entry.distinguishedName.value),
                "sam_account_name": _safe_str(entry.sAMAccountName.value) if hasattr(entry, 'sAMAccountName') else "",
                "display_name": _safe_str(entry.displayName.value) if hasattr(entry, 'displayName') else "",
                "description": _safe_str(entry.description.value) if hasattr(entry, 'description') else "",
                "object_type": "User",
                "sid": _sid_to_str(entry.objectSid.value) if hasattr(entry, 'objectSid') and entry.objectSid.value else "",
                "member_of": [_safe_str(m) for m in (entry.memberOf.values if hasattr(entry, 'memberOf') and entry.memberOf.values else [])],
                "attributes": {
                    "userAccountControl": str(entry.userAccountControl.value) if hasattr(entry, 'userAccountControl') else "",
                    "adminCount": str(entry.adminCount.value) if hasattr(entry, 'adminCount') else "0",
                    "pwd_last_set": _time_to_iso(entry.pwdLastSet.value) if hasattr(entry, 'pwdLastSet') else "",
                    "mail": _safe_str(entry.mail.value) if hasattr(entry, 'mail') else "",
                    "userPrincipalName": _safe_str(entry.userPrincipalName.value) if hasattr(entry, 'userPrincipalName') else "",
                    "servicePrincipalName": [_safe_str(s) for s in (entry.servicePrincipalName.values if hasattr(entry, 'servicePrincipalName') and entry.servicePrincipalName.values else [])],
                    "primaryGroupID": _attr_str(entry, "primaryGroupID"),
                    "msDS-AllowedToDelegateTo": _attr_list(entry, "msDS-AllowedToDelegateTo"),
                    "last_logon": _time_to_iso(entry.lastLogonTimestamp.value) if hasattr(entry, 'lastLogonTimestamp') else "",
                    "when_created": _time_to_iso(entry.whenCreated.value) if hasattr(entry, 'whenCreated') else "",
                    "msDS-SupportedEncryptionTypes": _attr_str(entry, "msDS-SupportedEncryptionTypes"),
                    "sid_history": [_sid_to_str(v) for v in (entry.sIDHistory.raw_values if hasattr(entry, 'sIDHistory') and entry.sIDHistory.raw_values else [])],
                    "altSecurityIdentities": _attr_list(entry, "altSecurityIdentities"),
                }
            }
            users.append(user)
        logger.info(f"Enumerated {len(users)} users")
    except LDAPException as e:
        logger.error(f"Error enumerating users: {e}")
    return users


def enumerate_groups(conn: Connection, base_dn: str) -> List[Dict[str, Any]]:
    """Enumerate all group objects from AD."""
    groups = []
    try:
        _entries = search_entries(
                conn,
            search_base=base_dn,
            search_filter=FILTER_GROUPS,
            search_scope=SUBTREE,
            attributes=GROUP_ATTRIBUTES
        )
        for entry in _entries:
            group = {
                "dn": _safe_str(entry.distinguishedName.value),
                "sam_account_name": _safe_str(entry.sAMAccountName.value) if hasattr(entry, 'sAMAccountName') else "",
                "display_name": _safe_str(entry.displayName.value) if hasattr(entry, 'displayName') else "",
                "description": _safe_str(entry.description.value) if hasattr(entry, 'description') else "",
                "object_type": "Group",
                "sid": _sid_to_str(entry.objectSid.value) if hasattr(entry, 'objectSid') and entry.objectSid.value else "",
                "members": [_safe_str(m) for m in (entry.member.values if hasattr(entry, 'member') and entry.member.values else [])],
                "member_of": [_safe_str(m) for m in (entry.memberOf.values if hasattr(entry, 'memberOf') and entry.memberOf.values else [])],
                "attributes": {
                    "adminCount": str(entry.adminCount.value) if hasattr(entry, 'adminCount') else "0",
                    "groupType": str(entry.groupType.value) if hasattr(entry, 'groupType') else "",
                }
            }
            groups.append(group)
        logger.info(f"Enumerated {len(groups)} groups")
    except LDAPException as e:
        logger.error(f"Error enumerating groups: {e}")
    return groups


def enumerate_computers(conn: Connection, base_dn: str) -> List[Dict[str, Any]]:
    """Enumerate all computer objects from AD."""
    computers = []
    try:
        _entries = search_entries(
                conn,
            search_base=base_dn,
            search_filter=FILTER_COMPUTERS,
            search_scope=SUBTREE,
            attributes=COMPUTER_ATTRIBUTES
        )
        raw_count = len(_entries)
        logger.info(f"Computer LDAP query returned {raw_count} raw entries")

        for entry in _entries:
            sam = _safe_str(entry.sAMAccountName.value) if hasattr(entry, 'sAMAccountName') else ""
            # Computer accounts end in $ — keep the $ in raw but normalizer strips it
            uac = 0
            try:
                uac = int(entry.userAccountControl.value) if hasattr(entry, 'userAccountControl') and entry.userAccountControl.value else 0
            except Exception:
                pass
            is_dc = bool(uac & 0x2000)   # SERVER_TRUST_ACCOUNT

            computer = {
                "dn": _safe_str(entry.distinguishedName.value),
                "sam_account_name": sam,
                "display_name": _safe_str(entry.displayName.value) if hasattr(entry, 'displayName') else sam.rstrip('$'),
                "description": _safe_str(entry.description.value) if hasattr(entry, 'description') else "",
                "object_type": "Computer",
                "sid": _sid_to_str(entry.objectSid.value) if hasattr(entry, 'objectSid') and entry.objectSid.value else "",
                "member_of": [_safe_str(m) for m in (entry.memberOf.values if hasattr(entry, 'memberOf') and entry.memberOf.values else [])],
                "attributes": {
                    "operatingSystem":        _safe_str(entry.operatingSystem.value) if hasattr(entry, 'operatingSystem') else "",
                    "operatingSystemVersion": _safe_str(entry.operatingSystemVersion.value) if hasattr(entry, 'operatingSystemVersion') else "",
                    "dNSHostName":            _safe_str(entry.dNSHostName.value) if hasattr(entry, 'dNSHostName') else "",
                    "userAccountControl":     str(uac),
                    "is_domain_controller":   is_dc,
                    "is_trusted_for_delegation": bool(uac & 0x80000),
                    "primaryGroupID": _attr_str(entry, "primaryGroupID"),
                    "msDS-AllowedToDelegateTo": _attr_list(entry, "msDS-AllowedToDelegateTo"),
                    **_rbcd(entry),
                    "msDS-SupportedEncryptionTypes": _attr_str(entry, "msDS-SupportedEncryptionTypes"),
                }
            }
            computers.append(computer)

        logger.info(f"Enumerated {len(computers)} computers")
    except LDAPException as e:
        logger.error(f"Error enumerating computers: {e}")
    return computers


def enumerate_gpos(conn: Connection, base_dn: str) -> List[Dict[str, Any]]:
    """Enumerate Group Policy Objects."""
    gpos = []
    try:
        _entries = search_entries(
                conn,
            search_base=base_dn,
            search_filter="(objectClass=groupPolicyContainer)",
            search_scope=SUBTREE,
            attributes=["displayName", "distinguishedName", "gPCFileSysPath", "flags", "versionNumber", "whenCreated", "whenChanged"]
        )
        for entry in _entries:
            gpos.append({
                "dn": _safe_str(entry.distinguishedName.value),
                "display_name": _safe_str(entry.displayName.value) if hasattr(entry, 'displayName') else "",
                "object_type": "GPO",
                "gpc_path": _safe_str(entry.gPCFileSysPath.value) if hasattr(entry, 'gPCFileSysPath') else "",
                "flags": str(entry.flags.value) if hasattr(entry, 'flags') and entry.flags.value else "0",
            })
        logger.info(f"Enumerated {len(gpos)} GPOs")
    except LDAPException as e:
        logger.warning(f"GPO enumeration error: {e}")
    return gpos


def _gplinks(value: str) -> List[Dict[str, Any]]:
    """[LDAP://cn={GUID},cn=policies,...;flags]... -> links; flags 1 = link disabled, 2 = enforced."""
    import re
    out = []
    for m in re.finditer(r'\[LDAP://([^;\]]+);(\d+)\]', value or "", re.IGNORECASE):
        if int(m.group(2)) & 1:
            continue   # disabled link
        out.append({"dn": m.group(1), "enforced": bool(int(m.group(2)) & 2)})
    return out


def enumerate_ous(conn: Connection, base_dn: str) -> List[Dict[str, Any]]:
    """Enumerate Organizational Units and their linked GPOs (plus GPOs linked at the domain root)."""
    ous = []
    try:
        conn.search(search_base=base_dn, search_filter="(objectClass=*)", search_scope=BASE, attributes=["gPLink"])
        if conn.entries and hasattr(conn.entries[0], 'gPLink') and conn.entries[0].gPLink.value:
            ous.append({"dn": base_dn, "name": "(domain root)", "description": "", "object_type": "OU",
                        "is_domain_root": True, "linked_gpos": _gplinks(_safe_str(conn.entries[0].gPLink.value))})
    except LDAPException as e:
        logger.info(f"Domain root gPLink not readable: {e}")
    try:
        _entries = search_entries(
                conn,
            search_base=base_dn,
            search_filter="(objectClass=organizationalUnit)",
            search_scope=SUBTREE,
            attributes=["name", "distinguishedName", "gPLink", "description"]
        )
        for entry in _entries:
            gp_link = _safe_str(entry.gPLink.value) if hasattr(entry, 'gPLink') and entry.gPLink.value else ""
            # Parse gPLink format: [LDAP://cn={GUID},cn=policies,...;0][...]
            linked_gpos = _gplinks(gp_link)
            ous.append({
                "dn": _safe_str(entry.distinguishedName.value),
                "name": _safe_str(entry.name.value) if hasattr(entry, 'name') else "",
                "description": _safe_str(entry.description.value) if hasattr(entry, 'description') else "",
                "object_type": "OU",
                "linked_gpos": linked_gpos,
            })
        logger.info(f"Enumerated {len(ous)} OUs")
    except LDAPException as e:
        logger.warning(f"OU enumeration error: {e}")
    return ous


def enumerate_trusts(conn: Connection, base_dn: str) -> List[Dict[str, Any]]:
    """Enumerate domain trust relationships."""
    trusts = []
    TRUST_DIR = {0: "Disabled", 1: "Inbound", 2: "Outbound", 3: "Bidirectional"}
    TRUST_TYPE = {1: "Downlevel", 2: "Uplevel", 3: "MIT", 4: "DCE"}
    try:
        _entries = search_entries(
                conn,
            search_base=base_dn,
            search_filter="(objectClass=trustedDomain)",
            search_scope=SUBTREE,
            attributes=["name", "distinguishedName", "trustDirection", "trustType", "trustAttributes", "securityIdentifier", "flatName", "trustPartner"]
        )
        for entry in _entries:
            td = int(entry.trustDirection.value) if hasattr(entry, 'trustDirection') and entry.trustDirection.value else 0
            tt = int(entry.trustType.value) if hasattr(entry, 'trustType') and entry.trustType.value else 0
            ta = int(entry.trustAttributes.value) if hasattr(entry, 'trustAttributes') and entry.trustAttributes.value else 0
            trusts.append({
                "dn": _safe_str(entry.distinguishedName.value),
                "name": _safe_str(entry.name.value) if hasattr(entry, 'name') else "",
                "object_type": "Trust",
                "trust_direction": TRUST_DIR.get(td, f"Unknown({td})"),
                "trust_direction_raw": td,
                "trust_type": TRUST_TYPE.get(tt, f"Unknown({tt})"),
                "trust_attributes": ta,
                **classify_attributes(ta),
                # a misconfiguration only outside the forest; inside it there is no filtering by design
                "sid_filtering_disabled": classify_attributes(ta)["trust_scope"] != "within_forest"
                                          and classify_attributes(ta)["sid_history_allowed"],
                "trust_partner": _safe_str(entry.trustPartner.value) if hasattr(entry, 'trustPartner') else "",
                "flat_name": _safe_str(entry.flatName.value) if hasattr(entry, 'flatName') else "",
            })
        logger.info(f"Enumerated {len(trusts)} trust relationships")
    except LDAPException as e:
        logger.warning(f"Trust enumeration error: {e}")
    return trusts


def enumerate_password_policies(conn: Connection, base_dn: str) -> List[Dict[str, Any]]:
    """Enumerate default domain password policy and Fine-Grained Password Policies."""
    policies = []
    # Default domain policy
    try:
        conn.search(
            search_base=base_dn,
            search_filter="(objectClass=domain)",
            search_scope=SUBTREE,
            attributes=["minPwdLength", "pwdHistoryLength", "maxPwdAge", "minPwdAge", "lockoutThreshold", "lockoutDuration", "lockoutObservationWindow", "pwdProperties"], paged_size=1000
        )
        if conn.entries:
            e = conn.entries[0]
            def _int(attr): return int(attr.value) if hasattr(e, attr.key if hasattr(attr, 'key') else '') and attr.value else 0
            policies.append({
                "name": "Default Domain Policy",
                "object_type": "PasswordPolicy",
                "is_default": True,
                "min_length": int(e.minPwdLength.value) if hasattr(e, 'minPwdLength') and e.minPwdLength.value else 0,
                "history_length": int(e.pwdHistoryLength.value) if hasattr(e, 'pwdHistoryLength') and e.pwdHistoryLength.value else 0,
                "lockout_threshold": int(e.lockoutThreshold.value) if hasattr(e, 'lockoutThreshold') and e.lockoutThreshold.value else 0,
                "complexity_enabled": bool(int(e.pwdProperties.value or 0) & 1) if hasattr(e, 'pwdProperties') and e.pwdProperties.value else False,
            })
    except LDAPException as e:
        logger.warning(f"Default password policy enumeration error: {e}")
    # Fine-Grained Password Policies (FGPPs)
    try:
        conn.search(
            search_base=base_dn,
            search_filter="(objectClass=msDS-PasswordSettings)",
            search_scope=SUBTREE,
            attributes=["name", "msDS-PasswordSettingsPrecedence", "msDS-MinimumPasswordLength", "msDS-PasswordHistoryLength", "msDS-LockoutThreshold", "msDS-PasswordComplexityEnabled", "msDS-PSOAppliesTo", "distinguishedName"], paged_size=1000
        )
        for entry in conn.entries:
            applies_to = []
            if hasattr(entry, 'msDS-PSOAppliesTo') and entry['msDS-PSOAppliesTo'].values:
                applies_to = [_safe_str(v) for v in entry['msDS-PSOAppliesTo'].values]
            policies.append({
                "name": _safe_str(entry.name.value) if hasattr(entry, 'name') else "FGPP",
                "dn": _safe_str(entry.distinguishedName.value),
                "object_type": "PasswordPolicy",
                "is_default": False,
                "min_length": int(entry['msDS-MinimumPasswordLength'].value) if hasattr(entry, 'msDS-MinimumPasswordLength') and entry['msDS-MinimumPasswordLength'].value else 0,
                "history_length": int(entry['msDS-PasswordHistoryLength'].value) if hasattr(entry, 'msDS-PasswordHistoryLength') and entry['msDS-PasswordHistoryLength'].value else 0,
                "lockout_threshold": int(entry['msDS-LockoutThreshold'].value) if hasattr(entry, 'msDS-LockoutThreshold') and entry['msDS-LockoutThreshold'].value else 0,
                "complexity_enabled": bool(entry['msDS-PasswordComplexityEnabled'].value) if hasattr(entry, 'msDS-PasswordComplexityEnabled') and entry['msDS-PasswordComplexityEnabled'].value else False,
                "applies_to": applies_to,
                "precedence": int(entry['msDS-PasswordSettingsPrecedence'].value) if hasattr(entry, 'msDS-PasswordSettingsPrecedence') and entry['msDS-PasswordSettingsPrecedence'].value else 0,
            })
        logger.info(f"Enumerated {len(policies)} password policies")
    except LDAPException as e:
        logger.warning(f"FGPP enumeration error: {e}")
    return policies


def enumerate_acls(conn: Connection, base_dn: str, objects: List[Dict], gpos: List[Dict] = None) -> List[Dict[str, Any]]:
    """Permission edges from security descriptors (see acl_collect). Kept for callers that only need the edges."""
    users = [o for o in objects if o.get("object_type") == "User"]
    groups = [o for o in objects if o.get("object_type") == "Group"]
    computers = [o for o in objects if o.get("object_type") == "Computer"]
    edges, _domain = acl_collect.collect(conn, base_dn, users, groups, computers, gpos or [])
    return edges


LAPS_ATTRIBUTES = ["ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime"]


def enumerate_laps(conn: Connection, base_dn: str) -> Dict[str, Any]:
    """Find computers that have LAPS (legacy or Windows LAPS) managing their local admin password.

    Done as separate filter queries - and never as requested attributes - so a schema that does not
    define a LAPS attribute cannot break computer enumeration. `checked` is False when no query
    completed successfully, in which case LAPS coverage is treated as unknown.
    """
    with_laps = set()
    checked = False
    for attr in LAPS_ATTRIBUTES:
        try:
            _entries = search_entries(
                conn,
                search_base=base_dn,
                search_filter=f"(&(objectClass=computer)({attr}=*))",
                search_scope=SUBTREE,
                attributes=["distinguishedName"],
            )
            if conn.result and conn.result.get("result") == 0:
                checked = True
                for entry in _entries:
                    with_laps.add(_safe_str(entry.distinguishedName.value).lower())
        except Exception as e:
            logger.info(f"LAPS probe for {attr} not available: {e}")
    return {"checked": checked, "with_laps": with_laps}


def enumerate_domain_info(conn: Connection, base_dn: str) -> Dict[str, Any]:
    """Domain-root settings used by baseline hardening checks."""
    info: Dict[str, Any] = {"machine_account_quota": None, "functional_level": None}
    try:
        conn.search(
            search_base=base_dn, search_filter="(objectClass=domain)", search_scope=BASE,
            attributes=["ms-DS-MachineAccountQuota", "msDS-Behavior-Version"],
        )
        if conn.entries:
            e = conn.entries[0]
            for key, attr in (("machine_account_quota", "ms-DS-MachineAccountQuota"),
                              ("functional_level", "msDS-Behavior-Version")):
                try:
                    val = e[attr].value
                    info[key] = int(val) if val not in (None, "") else None
                except Exception:
                    pass
    except Exception as e:
        logger.warning(f"Domain info enumeration error: {e}")
    return info


def run_full_enumeration(conn: Connection, base_dn: str,
                         progress: Optional[Callable[[str, int, str], None]] = None) -> Dict[str, Any]:
    """Run the complete AD enumeration. `progress(stage, percent, message)` is called between stages."""
    logger.info(f"Starting full enumeration of {base_dn}")

    def report(stage: str, pct: int, msg: str) -> None:
        if progress:
            try:
                progress(stage, pct, msg)
            except Exception:
                pass

    report("users", 15, "Enumerating users...")
    users = enumerate_users(conn, base_dn)
    report("groups", 28, f"Found {len(users)} users. Enumerating groups...")
    groups = enumerate_groups(conn, base_dn)
    report("computers", 40, f"Found {len(groups)} groups. Enumerating computers...")
    computers = enumerate_computers(conn, base_dn)
    report("gpos", 48, f"Found {len(computers)} computers. Enumerating Group Policy...")

    # Phase 1: additional enumerations (GPOs first: their permissions are collected below)
    gpos = enumerate_gpos(conn, base_dn)
    report("acls", 52, "Reading permissions (security descriptors)...")
    acls, domain = acl_collect.collect(conn, base_dn, users, groups, computers, gpos)
    report("acls", 60, f"Found {len(acls)} permission edges")
    report("extra", 62, "Enumerating OUs, trusts, policies, AD CS...")
    ous = enumerate_ous(conn, base_dn)
    trusts = enumerate_trusts(conn, base_dn)
    password_policies = enumerate_password_policies(conn, base_dn)

    # AD CS (certificate services) — failure-safe: missing AD CS means unknown, not vulnerable
    try:
        from adcs_ldap import enumerate_adcs
        adcs = enumerate_adcs(conn, base_dn)
    except Exception as exc:
        logger.info(f"AD CS enumeration unavailable: {exc}")
        adcs = {"checked": False, "cas": [], "templates": []}

    # Baseline hardening inputs
    report("hardening", 66, "Checking domain settings and LAPS...")
    domain_info = enumerate_domain_info(conn, base_dn)
    laps = enumerate_laps(conn, base_dn)
    for c in computers:
        c.setdefault("attributes", {})["laps_checked"] = laps["checked"]
        c["attributes"]["laps_enabled"] = c.get("dn", "").lower() in laps["with_laps"]

    return {
        "users": users,
        "groups": groups,
        "computers": computers,
        "acls": acls,
        "adcs": adcs,
        "gpos": gpos,
        "ous": ous,
        "trusts": trusts,
        "password_policies": password_policies,
        "domain_info": domain_info,
        "domains": [domain] if domain else [],
        "base_dn": base_dn,
    }

