"""
Live permission collection over LDAP
====================================
Reads security descriptors (binary nTSecurityDescriptor) for users, groups,
computers, Group Policy objects and the domain object, and turns them into
attack-graph edges with :mod:`acl_rights`. Also collects relationships stored as
data rather than ACLs:

* gMSA password readers (msDS-GroupMSAMembership)       → ReadGMSAPassword
* resource-based delegation (msDS-AllowedToActOnBehalf…) → AllowedToAct
* constrained delegation (msDS-AllowedToDelegateTo)      → AllowedToDelegate

Everything here is failure-safe: a query the account may not run is logged and
skipped, never fatal, and never turned into a finding.

Not visible over LDAP (needs host-level collection such as SharpHound):
local administrators, logged-on sessions, RDP / PowerShell remoting / DCOM rights.
"""
import logging
import uuid
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ldap3 import BASE, SUBTREE, Connection
from ldap3.core.exceptions import LDAPException

from acl_rights import CONTROL_RIGHTS, normalize_sid, readers_from_descriptor, rights_from_descriptor, rights_with_evidence
from sd_parser import _parse_sid, parse_security_descriptor

logger = logging.getLogger(__name__)

PAGED_OID = "1.2.840.113556.1.4.319"
# SD_FLAGS control: return OWNER (0x1) + DACL (0x4) only, readable by ordinary users
SD_FLAGS_OWNER_DACL = ("1.2.840.113556.1.4.801", True, b"\x30\x03\x02\x01\x05")

WELL_KNOWN_NAMES = {
    "S-1-1-0": "EVERYONE", "S-1-5-11": "AUTHENTICATED USERS", "S-1-5-7": "ANONYMOUS LOGON",
    "S-1-5-32-545": "USERS", "S-1-5-32-548": "ACCOUNT OPERATORS", "S-1-5-32-549": "SERVER OPERATORS",
    "S-1-5-32-550": "PRINT OPERATORS", "S-1-5-32-551": "BACKUP OPERATORS", "S-1-5-32-554": "PRE-WINDOWS 2000 COMPATIBLE ACCESS",
    "S-1-5-32-555": "REMOTE DESKTOP USERS", "S-1-5-32-580": "REMOTE MANAGEMENT USERS", "S-1-5-4": "INTERACTIVE",
    "S-1-5-2": "NETWORK",
}


def search_entries(conn: Connection, **kwargs) -> list:
    """conn.search with every page fetched (ldap3 returns only the first page on its own)."""
    entries: list = []
    cookie = None
    for _ in range(100000):
        conn.search(paged_size=1000, paged_cookie=cookie, **kwargs)
        entries.extend(conn.entries)
        cookie = (conn.result or {}).get("controls", {}).get(PAGED_OID, {}).get("value", {}).get("cookie")
        if not cookie:
            break
    return entries


def raw_value(entry: Any, attr: str) -> Optional[bytes]:
    """First raw (bytes) value of an attribute, or None."""
    try:
        vals = entry[attr].raw_values
        if vals:
            return vals[0]
    except Exception:
        pass
    try:
        v = entry[attr].value
        return v if isinstance(v, (bytes, bytearray)) else None
    except Exception:
        return None


def object_class(classes: Iterable[str]) -> Optional[str]:
    cls = {str(c).lower() for c in classes}
    if "msds-groupmanagedserviceaccount" in cls:
        return "gmsa"
    if "computer" in cls:
        return "computer"
    if "group" in cls:
        return "group"
    if "grouppolicycontainer" in cls:
        return "gpo"
    if "domain" in cls or "domaindns" in cls:
        return "domain"
    if "user" in cls:
        return "user"
    return None


class PrincipalResolver:
    """Maps SIDs to graph node ids (DNs). Well-known and unknown SIDs get stable pseudo ids."""

    def __init__(self, objects: Iterable[Dict[str, Any]]):
        self.by_sid: Dict[str, Tuple[str, str]] = {}
        for o in objects:
            sid = normalize_sid(o.get("sid") or "")
            if sid:
                self.by_sid[sid] = (str(o.get("dn", "")), o.get("object_type", "Unknown"))

    def resolve(self, sid: str) -> Tuple[str, str, str]:
        """(node id, object type, display name)"""
        s = normalize_sid(sid)
        if s in self.by_sid:
            dn, typ = self.by_sid[s]
            return dn, typ, dn.split(",")[0].split("=", 1)[-1]
        if s in WELL_KNOWN_NAMES:
            return f"WELLKNOWN:{s}", "Group", WELL_KNOWN_NAMES[s]
        return f"SID:{s}", "Unknown", s


def _edge(src: Tuple[str, str, str], tgt_dn: str, tgt_type: str, tgt_name: str, perm: str,
          evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    e = {"source": src[0], "source_type": src[1], "source_name": src[2],
         "target": tgt_dn, "target_type": tgt_type, "target_name": tgt_name, "permission": perm}
    if evidence:
        e["evidence"] = evidence
    return e


def laps_attribute_guids(conn: Connection, base_dn: str) -> List[str]:
    """schemaIDGUIDs of the LAPS password attributes (they differ per forest)."""
    guids: List[str] = []
    try:
        conn.search(search_base=f"CN=Schema,CN=Configuration,{base_dn}", search_scope=SUBTREE,
                    search_filter="(|(lDAPDisplayName=ms-Mcs-AdmPwd)(lDAPDisplayName=msLAPS-Password)"
                                  "(lDAPDisplayName=msLAPS-EncryptedPassword))",
                    attributes=["schemaIDGUID"])
        for e in conn.entries:
            raw = raw_value(e, "schemaIDGUID")
            if raw and len(raw) == 16:
                guids.append(str(uuid.UUID(bytes_le=bytes(raw))))
    except Exception as exc:
        logger.info(f"LAPS schema lookup unavailable: {exc}")
    return guids


def collect(conn: Connection, base_dn: str, users: List[Dict], groups: List[Dict],
            computers: List[Dict], gpos: List[Dict]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Returns (edges, domain) where edges use the raw-ACL shape the normalizer expects."""
    resolver = PrincipalResolver(users + groups + computers)
    names = {str(o.get("dn", "")).upper(): (o.get("object_type", "Unknown"), o.get("sam_account_name") or o.get("display_name") or "")
             for o in users + groups + computers}
    for g in gpos:
        names[str(g.get("dn", "")).upper()] = ("GPO", g.get("display_name", ""))
    laps = laps_attribute_guids(conn, base_dn)
    edges: List[Dict[str, Any]] = []

    # 1. ACLs on users, groups, computers (incl. gMSA) and GPOs
    try:
        for e in search_entries(conn, search_base=base_dn, search_scope=SUBTREE,
                                search_filter="(|(objectClass=user)(objectClass=group)(objectClass=computer)(objectClass=groupPolicyContainer))",
                                attributes=["distinguishedName", "objectClass", "nTSecurityDescriptor"],
                                controls=[SD_FLAGS_OWNER_DACL]):
            dn = str(e.entry_dn)
            try:
                cls = object_class(e["objectClass"].values)
            except Exception:
                cls = None
            sd = raw_value(e, "nTSecurityDescriptor")
            if not cls or not sd:
                continue
            ttype, tname = names.get(dn.upper(), ("Unknown", dn.split(",")[0].split("=", 1)[-1]))
            for sid, right, ev in rights_with_evidence(parse_security_descriptor(sd), cls, laps):
                src = resolver.resolve(sid)
                if src[0].upper() != dn.upper():
                    edges.append(_edge(src, dn, ttype, tname, right, dict(ev, attribute="nTSecurityDescriptor", object=dn)))
    except LDAPException as exc:
        logger.warning(f"ACL collection error (the account may not read security descriptors): {exc}")

    # 2. The domain object (DCSync rights) — also gives the graph a node for the domain itself
    domain: Dict[str, Any] = {}
    try:
        conn.search(search_base=base_dn, search_scope=BASE, search_filter="(objectClass=*)",
                    attributes=["distinguishedName", "objectSid", "nTSecurityDescriptor"], controls=[SD_FLAGS_OWNER_DACL])
        if conn.entries:
            e = conn.entries[0]
            dns_name = ".".join(p.split("=", 1)[1] for p in base_dn.split(",") if p.upper().startswith("DC="))
            sid_raw = raw_value(e, "objectSid")
            domain = {"dn": base_dn.upper(), "name": dns_name.upper(),
                      "sid": (_parse_sid(bytes(sid_raw), 0) or "") if sid_raw else ""}
            sd = raw_value(e, "nTSecurityDescriptor")
            if sd:
                for sid, right, ev in rights_with_evidence(parse_security_descriptor(sd), "domain"):
                    edges.append(_edge(resolver.resolve(sid), domain["dn"], "Domain", domain["name"], right,
                                       dict(ev, attribute="nTSecurityDescriptor", object=domain["dn"])))
    except LDAPException as exc:
        logger.warning(f"Domain ACL collection error: {exc}")

    # 2b. AdminSDHolder: its DACL is copied onto every protected account and group (adminCount=1)
    #     about once an hour, so a right granted here is a right over all of them - and comes back if removed.
    try:
        holder = f"CN=AdminSDHolder,CN=System,{base_dn}"
        conn.search(search_base=holder, search_scope=BASE, search_filter="(objectClass=*)",
                    attributes=["nTSecurityDescriptor"], controls=[SD_FLAGS_OWNER_DACL])
        sd = raw_value(conn.entries[0], "nTSecurityDescriptor") if conn.entries else None
        if sd:
            protected = [o for o in users + groups
                         if str((o.get("attributes") or {}).get("adminCount", "0")) == "1"]
            for sid, right, ev in rights_with_evidence(parse_security_descriptor(sd), "user"):
                if right not in CONTROL_RIGHTS:
                    continue
                src = resolver.resolve(sid)
                for o in protected:
                    if src[0].upper() != str(o["dn"]).upper():
                        edges.append(_edge(src, str(o["dn"]), o.get("object_type", "Unknown"),
                                           o.get("sam_account_name", ""), right,
                                           dict(ev, attribute="nTSecurityDescriptor", object=holder, via="AdminSDHolder")))
    except (LDAPException, IndexError) as exc:
        logger.info(f"AdminSDHolder not readable: {exc}")

    # 3. gMSA password readers
    try:
        for e in search_entries(conn, search_base=base_dn, search_scope=SUBTREE,
                                search_filter="(objectClass=msDS-GroupManagedServiceAccount)",
                                attributes=["distinguishedName", "msDS-GroupMSAMembership"]):
            raw = raw_value(e, "msDS-GroupMSAMembership")
            if not raw:
                continue
            dn = str(e.entry_dn)
            ttype, tname = names.get(dn.upper(), ("Computer", dn))
            for sid in readers_from_descriptor(parse_security_descriptor(raw)):
                edges.append(_edge(resolver.resolve(sid), dn, ttype, tname, "ReadGMSAPassword"))
    except LDAPException as exc:
        logger.info(f"gMSA collection unavailable: {exc}")

    # 4. Delegation stored as data on the objects (collected by enumerate_users / enumerate_computers)
    by_host: Dict[str, Dict] = {}
    for c in computers:
        a = c.get("attributes", {})
        for key in (a.get("dNSHostName"), c.get("sam_account_name", "").rstrip("$")):
            if key:
                by_host[str(key).lower()] = c
                by_host[str(key).split(".")[0].lower()] = c
    for o in users + computers:
        a = o.get("attributes", {})
        src = (str(o.get("dn", "")), o.get("object_type", "Unknown"), o.get("sam_account_name", ""))
        for sid in a.get("rbcd_principals", []) or []:
            edges.append(_edge(resolver.resolve(sid), src[0], src[1], src[2], "AllowedToAct"))
        for spn in a.get("msDS-AllowedToDelegateTo", []) or []:
            host = str(spn).split("/", 1)[-1].split(":")[0].split("/")[0].lower()
            tgt = by_host.get(host) or by_host.get(host.split(".")[0])
            if tgt and tgt is not o:
                edges.append(_edge(src, str(tgt["dn"]), "Computer", tgt.get("sam_account_name", ""), "AllowedToDelegate"))

    # one edge per (source, target, right)
    seen, unique = set(), []
    for ed in edges:
        k = (ed["source"].upper(), ed["target"].upper(), ed["permission"])
        if k not in seen:
            seen.add(k)
            unique.append(ed)
    logger.info(f"Collected {len(unique)} permission edges from security descriptors")
    return unique, domain
