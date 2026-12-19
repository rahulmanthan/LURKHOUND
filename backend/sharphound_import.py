"""
SharpHound / BloodHound CE import
=================================
Converts SharpHound collections (a .zip of JSON files, single JSON files, or the
older combined format) into LurkHound's raw scan format, so the same pipeline
(graph, attack paths, findings, simulator) runs on it.

SharpHound sees what LDAP cannot, and this importer keeps all of it:

* LocalAdmins                                  → AdminTo     (principal → computer)
* Sessions / PrivilegedSessions / RegistrySessions → HasSession (computer → user)
* RemoteDesktopUsers / PSRemoteUsers / DcomUsers → CanRDP / CanPSRemote / ExecuteDCOM
* Aces on every object (GetChanges + GetChangesAll on the domain → DCSync)
* AllowedToDelegate / AllowedToAct             → AllowedToDelegate / AllowedToAct
* group membership incl. primary groups, account flags, GPO links, trusts, AD CS

Archives are read in memory with size limits; nothing is extracted to disk.
"""
import io
import json
import logging
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from acl_rights import is_builtin_principal, normalize_sid
from trust_rules import classify_sharphound

logger = logging.getLogger(__name__)

MAX_FILES = 200
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BYTES = 1536 * 1024 * 1024

WELL_KNOWN = {
    "S-1-1-0": "EVERYONE", "S-1-5-11": "AUTHENTICATED USERS", "S-1-5-7": "ANONYMOUS LOGON", "S-1-5-32-545": "USERS",
    "S-1-5-32-544": "ADMINISTRATORS", "S-1-5-32-548": "ACCOUNT OPERATORS", "S-1-5-32-549": "SERVER OPERATORS",
    "S-1-5-32-550": "PRINT OPERATORS", "S-1-5-32-551": "BACKUP OPERATORS", "S-1-5-32-555": "REMOTE DESKTOP USERS",
    "S-1-5-32-580": "REMOTE MANAGEMENT USERS", "S-1-5-32-562": "DISTRIBUTED COM USERS",
    "S-1-5-32-554": "PRE-WINDOWS 2000 COMPATIBLE ACCESS", "S-1-5-9": "ENTERPRISE DOMAIN CONTROLLERS",
}

# SharpHound right names → LurkHound edge names (others are not attack-relevant here)
RIGHTS = {
    "GenericAll": "GenericAll", "GenericWrite": "GenericWrite", "WriteDacl": "WriteDACL", "WriteDACL": "WriteDACL",
    "WriteOwner": "WriteOwner", "Owns": "Owns", "ForceChangePassword": "ForceChangePassword",
    "AddMember": "AddMember", "AddSelf": "AddSelf", "AllExtendedRights": "AllExtendedRights",
    "AddKeyCredentialLink": "AddKeyCredentialLink", "WriteSPN": "WriteSPN", "ReadLAPSPassword": "ReadLAPSPassword",
    "ReadGMSAPassword": "ReadGMSAPassword", "WriteAccountRestrictions": "WriteAccountRestrictions",
    "AddAllowedToAct": "WriteAccountRestrictions", "GetChanges": "GetChanges", "GetChangesAll": "GetChangesAll",
    "DCSync": "DCSync",
}

FUNCTIONAL_LEVELS = {"2000": 0, "2003 interim": 1, "2003": 2, "2008": 3, "2008 r2": 4, "2012": 5, "2012 r2": 6,
                     "2016": 7, "2019": 7, "2022": 7, "2025": 7}

UF = {"ACCOUNTDISABLE": 0x2, "PASSWD_NOTREQD": 0x20, "NORMAL": 0x200, "WORKSTATION": 0x1000, "SERVER_TRUST": 0x2000,
      "DONT_EXPIRE": 0x10000, "TRUSTED_FOR_DELEGATION": 0x80000, "NOT_DELEGATED": 0x100000,
      "DONT_REQ_PREAUTH": 0x400000, "TRUSTED_TO_AUTH": 0x1000000}


class SharpHoundImportError(ValueError):
    """The upload is not a usable SharpHound collection (message is safe to show the user)."""


# ── Reading archives / files ─────────────────────────────────────────────────

def load_archive(data: bytes) -> List[Dict[str, Any]]:
    """JSON documents from a SharpHound zip, with limits against oversized or hostile archives."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise SharpHoundImportError("The file is not a valid zip archive.")
    docs: List[Dict[str, Any]] = []
    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir() and i.filename.lower().endswith(".json")]
        if not infos:
            raise SharpHoundImportError("The archive contains no SharpHound JSON files.")
        if len(infos) > MAX_FILES:
            raise SharpHoundImportError(f"The archive has more than {MAX_FILES} JSON files.")
        total = 0
        for info in infos:
            if info.flag_bits & 0x1:
                raise SharpHoundImportError("Password-protected archives are not supported. "
                                            "Re-run SharpHound without --zippassword, or unzip it first.")
            if info.file_size > MAX_FILE_BYTES:
                raise SharpHoundImportError(f"{info.filename} is larger than the import limit.")
            total += info.file_size
            if total > MAX_TOTAL_BYTES:
                raise SharpHoundImportError("The archive is larger than the import limit.")
            with zf.open(info) as fh:
                raw = fh.read(MAX_FILE_BYTES + 1)   # actual bytes, in case the header lies
            if len(raw) > MAX_FILE_BYTES:
                raise SharpHoundImportError(f"{info.filename} is larger than the import limit.")
            docs.append(parse_json(raw, info.filename))
    return docs


def parse_json(raw: bytes, name: str = "file") -> Dict[str, Any]:
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise SharpHoundImportError(f"{name} is not valid JSON.")
    if not isinstance(doc, dict):
        raise SharpHoundImportError(f"{name} does not look like SharpHound output.")
    return doc


def split_documents(docs: Iterable[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """Group objects by SharpHound type. Accepts per-type files ({data, meta}) and the old combined shape."""
    buckets: Dict[str, List[Dict[str, Any]]] = {}
    for doc in docs:
        meta = doc.get("meta") if isinstance(doc.get("meta"), dict) else None
        data = doc.get("data")
        if meta and isinstance(data, list):
            buckets.setdefault(str(meta.get("type", "")).lower(), []).extend(x for x in data if isinstance(x, dict))
            continue
        combined = data if isinstance(data, dict) else doc
        for key, val in combined.items():
            if isinstance(val, list):
                buckets.setdefault(str(key).lower(), []).extend(x for x in val if isinstance(x, dict))
    return buckets


# ── Conversion ───────────────────────────────────────────────────────────────

def _props(o: Dict[str, Any]) -> Dict[str, Any]:
    p = o.get("Properties") or o.get("properties") or {}
    return p if isinstance(p, dict) else {}


def _sid(o: Dict[str, Any]) -> str:
    return normalize_sid(str(o.get("ObjectIdentifier") or _props(o).get("objectid") or "")).upper()


def _results(v: Any) -> List[Dict[str, Any]]:
    """SharpHound v5+ wraps host data as {Collected, Results}; v4 used plain lists."""
    if isinstance(v, dict):
        v = v.get("Results") or []
    return [x for x in (v or []) if isinstance(x, dict)]


def _collected(v: Any) -> bool:
    return bool(v.get("Collected")) if isinstance(v, dict) else bool(v)


def _iso_from_epoch(v: Any) -> str:
    try:
        n = int(v)
        return datetime.fromtimestamp(n, tz=timezone.utc).isoformat() if n > 0 else ""
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def _short(name: str, sep: str) -> str:
    return (name or "").split(sep)[0].upper()


class _Index:
    def __init__(self):
        self.by_sid: Dict[str, Tuple[str, str, str]] = {}   # sid → (dn, type, name)

    def add(self, sid: str, dn: str, typ: str, name: str):
        if sid:
            self.by_sid[sid] = (dn, typ, name)

    def resolve(self, sid: str) -> Tuple[str, str, str]:
        s = normalize_sid(sid).upper()
        if s in self.by_sid:
            return self.by_sid[s]
        if s in WELL_KNOWN:
            return f"WELLKNOWN:{s}", "Group", WELL_KNOWN[s]
        return f"SID:{s}", "Unknown", s


def _dn(o: Dict[str, Any], sid: str) -> str:
    dn = str(_props(o).get("distinguishedname") or "").strip()
    return dn.upper() if dn else f"OBJECTID={sid}"


def convert(buckets: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Any]:
    idx = _Index()
    users_in, groups_in, comps_in = buckets.get("users", []), buckets.get("groups", []), buckets.get("computers", [])
    domains_in, gpos_in, ous_in = buckets.get("domains", []), buckets.get("gpos", []), buckets.get("ous", [])

    # 1. index every principal so SIDs in ACEs / sessions resolve to graph nodes
    for o in users_in:
        p = _props(o); sid = _sid(o)
        idx.add(sid, _dn(o, sid), "User", str(p.get("samaccountname") or _short(p.get("name", ""), "@")).upper())
    for o in groups_in:
        p = _props(o); sid = _sid(o)
        idx.add(sid, _dn(o, sid), "Group", str(p.get("samaccountname") or _short(p.get("name", ""), "@")).upper())
    for o in comps_in:
        p = _props(o); sid = _sid(o)
        idx.add(sid, _dn(o, sid), "Computer", _short(p.get("name", "") or p.get("samaccountname", ""), ".").rstrip("$"))
    for o in domains_in:
        p = _props(o); sid = _sid(o)
        idx.add(sid, _dn(o, sid), "Domain", str(p.get("name", "")).upper())
    gpo_by_guid: Dict[str, str] = {}
    for o in gpos_in:
        p = _props(o); oid = str(o.get("ObjectIdentifier", "")).upper().strip("{}")
        dn = _dn(o, oid)
        idx.add(oid, dn, "GPO", _short(p.get("name", ""), "@"))
        gpo_by_guid[oid] = dn

    edges: List[Dict[str, Any]] = []

    def edge(src: Tuple[str, str, str], tgt: Tuple[str, str, str], perm: str, evidence: Optional[Dict[str, Any]] = None):
        if src[0].upper() != tgt[0].upper():
            e = {"source": src[0], "source_type": src[1], "source_name": src[2],
                 "target": tgt[0], "target_type": tgt[1], "target_name": tgt[2], "permission": perm}
            if evidence:
                e["evidence"] = evidence
            edges.append(e)

    def aces(o: Dict[str, Any], target: Tuple[str, str, str], is_domain: bool = False):
        per: Dict[str, set] = {}
        ev: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for a in o.get("Aces") or []:
            if not isinstance(a, dict):
                continue
            right = RIGHTS.get(str(a.get("RightName", "")))
            psid = normalize_sid(str(a.get("PrincipalSID", ""))).upper()
            if not right or not psid or is_builtin_principal(psid):
                continue
            per.setdefault(psid, set()).add(right)
            ev.setdefault((psid, right), {"kind": "sharphound", "ace": "Allow", "sid": psid,
                                          "right": str(a.get("RightName", "")), "inherited": bool(a.get("IsInherited"))})
        for psid, rights in per.items():
            if is_domain and (({"GetChanges", "GetChangesAll"} <= rights) or rights & {"GenericAll", "AllExtendedRights"}):
                rights.add("DCSync")
                ev[(psid, "DCSync")] = {"kind": "sharphound", "ace": "Allow", "sid": psid,
                                        "right": "GetChanges + GetChangesAll", "inherited": False}
            for r in sorted(rights - {"GetChanges", "GetChangesAll"}):
                edge(idx.resolve(psid), target, r, dict(ev.get((psid, r), {}), object=target[0]) if ev.get((psid, r)) else None)

    # 2. users
    users = []
    for o in users_in:
        p = _props(o); sid = _sid(o)
        if sid not in idx.by_sid:
            continue   # object without an identifier
        dn, _, sam = idx.by_sid[sid]
        uac = UF["NORMAL"]
        for prop, flag in (("pwdneverexpires", "DONT_EXPIRE"), ("dontreqpreauth", "DONT_REQ_PREAUTH"),
                           ("passwordnotreqd", "PASSWD_NOTREQD"), ("sensitive", "NOT_DELEGATED"),
                           ("unconstraineddelegation", "TRUSTED_FOR_DELEGATION"), ("trustedtoauth", "TRUSTED_TO_AUTH")):
            if p.get(prop):
                uac |= UF[flag]
        if p.get("enabled") is False:
            uac |= UF["ACCOUNTDISABLE"]
        pg = normalize_sid(str(o.get("PrimaryGroupSID") or ""))
        users.append({
            "dn": dn, "sam_account_name": sam, "display_name": p.get("displayname") or sam,
            "description": p.get("description") or "", "object_type": "User", "sid": sid, "member_of": [], "members": [],
            "attributes": {
                "userAccountControl": str(uac), "adminCount": "1" if p.get("admincount") else "0",
                "servicePrincipalName": list(p.get("serviceprincipalnames") or []),
                "pwd_last_set": _iso_from_epoch(p.get("pwdlastset")),
                "primaryGroupID": pg.rsplit("-", 1)[-1] if pg.startswith("S-1-5-21-") else "",
            },
        })
        me = idx.resolve(sid)
        aces(o, me)
        for t in o.get("AllowedToDelegate") or []:
            if isinstance(t, dict):
                edge(me, idx.resolve(str(t.get("ObjectIdentifier", ""))), "AllowedToDelegate")

    # 3. groups (membership comes from the group side)
    member_of: Dict[str, List[str]] = {}
    groups = []
    for o in groups_in:
        p = _props(o); sid = _sid(o)
        if sid not in idx.by_sid:
            continue   # object without an identifier
        dn, _, sam = idx.by_sid[sid]
        members = []
        for m in o.get("Members") or []:
            if isinstance(m, dict):
                mdn = idx.resolve(str(m.get("ObjectIdentifier", "")))[0]
                members.append(mdn)
                member_of.setdefault(mdn.upper(), []).append(dn)
        groups.append({"dn": dn, "sam_account_name": sam, "display_name": sam, "description": p.get("description") or "",
                       "object_type": "Group", "sid": sid, "members": members, "member_of": [],
                       "attributes": {"adminCount": "1" if p.get("admincount") else "0"}})
        aces(o, idx.resolve(sid))

    # 4. computers: host data SharpHound collected locally
    computers = []
    for o in comps_in:
        p = _props(o); sid = _sid(o)
        if sid not in idx.by_sid:
            continue   # object without an identifier
        dn, _, name = idx.by_sid[sid]
        pg = normalize_sid(str(o.get("PrimaryGroupSID") or ""))
        is_dc = bool(p.get("isdc")) or pg.endswith("-516")
        uac = UF["SERVER_TRUST"] if is_dc else UF["WORKSTATION"]
        if p.get("enabled") is False:
            uac |= UF["ACCOUNTDISABLE"]
        if p.get("unconstraineddelegation"):
            uac |= UF["TRUSTED_FOR_DELEGATION"]
        if p.get("trustedtoauth"):
            uac |= UF["TRUSTED_TO_AUTH"]
        me = idx.resolve(sid)
        local_admins = o.get("LocalAdmins")
        attrs: Dict[str, Any] = {
            "userAccountControl": str(uac), "operatingSystem": p.get("operatingsystem") or "",
            "dNSHostName": str(p.get("name") or "").lower(),
            "primaryGroupID": pg.rsplit("-", 1)[-1] if pg.startswith("S-1-5-21-") else "",
            "local_admins_collected": _collected(local_admins),
            "msDS-AllowedToDelegateTo": [idx.resolve(str(t.get("ObjectIdentifier", "")))[2]
                                         for t in o.get("AllowedToDelegate") or [] if isinstance(t, dict)],
        }
        if "haslaps" in p:
            attrs["laps_checked"], attrs["laps_enabled"] = True, bool(p.get("haslaps"))
        if o.get("AllowedToAct"):
            attrs["msDS-AllowedToActOnBehalfOfOtherIdentity"] = True
        computers.append({"dn": dn, "sam_account_name": f"{name}$", "display_name": name,
                          "description": p.get("description") or "", "object_type": "Computer", "sid": sid,
                          "member_of": [], "members": [], "attributes": attrs})

        for a in _results(local_admins):
            edge(idx.resolve(str(a.get("ObjectIdentifier", ""))), me, "AdminTo")
        for key, perm in (("RemoteDesktopUsers", "CanRDP"), ("PSRemoteUsers", "CanPSRemote"), ("DcomUsers", "ExecuteDCOM")):
            for a in _results(o.get(key)):
                edge(idx.resolve(str(a.get("ObjectIdentifier", ""))), me, perm)
        for key in ("Sessions", "PrivilegedSessions", "RegistrySessions"):
            for sess in _results(o.get(key)):
                user = sess.get("UserSID") or sess.get("UserSid")
                if user:
                    edge(me, idx.resolve(str(user)), "HasSession")
        for a in o.get("AllowedToAct") or []:
            if isinstance(a, dict):
                edge(idx.resolve(str(a.get("ObjectIdentifier", ""))), me, "AllowedToAct")
        for t in o.get("AllowedToDelegate") or []:
            if isinstance(t, dict):
                edge(me, idx.resolve(str(t.get("ObjectIdentifier", ""))), "AllowedToDelegate")
        aces(o, me)

    for obj in users + computers:
        obj["member_of"] = list(dict.fromkeys(member_of.get(obj["dn"].upper(), [])))

    # 5. domains: DCSync rights, functional level, trusts, password policy
    domains, trusts, policies, domain_info = [], [], [], {}
    for o in domains_in:
        p = _props(o); sid = _sid(o)
        if sid not in idx.by_sid:
            continue   # object without an identifier
        dn, _, name = idx.by_sid[sid]
        domains.append({"dn": dn, "name": name, "sid": sid})
        aces(o, idx.resolve(sid), is_domain=True)
        fl = str(p.get("functionallevel") or "").lower().replace("windows server", "").strip()
        if fl in FUNCTIONAL_LEVELS:
            domain_info["functional_level"] = FUNCTIONAL_LEVELS[fl]
        if p.get("machineaccountquota") is not None:
            try:
                domain_info["machine_account_quota"] = int(p.get("machineaccountquota"))
            except (TypeError, ValueError):
                pass
        if p.get("minpwdlength") is not None:
            policies.append({"name": "Default Domain Policy", "object_type": "PasswordPolicy", "is_default": True,
                             "min_length": int(p.get("minpwdlength") or 0),
                             "history_length": int(p.get("pwdhistorylength") or 0),
                             "lockout_threshold": int(p.get("lockoutthreshold") or 0),
                             "complexity_enabled": bool(int(p.get("pwdproperties") or 0) & 1), "applies_to": []})
        for t in o.get("Trusts") or []:
            if not isinstance(t, dict):
                continue
            direction = t.get("TrustDirection")
            direction = {0: "Disabled", 1: "Inbound", 2: "Outbound", 3: "Bidirectional"}.get(direction, str(direction or ""))
            cls = classify_sharphound(t.get("TrustType", ""), t.get("SidFilteringEnabled"))
            trusts.append({"name": t.get("TargetDomainName", ""), "trust_partner": t.get("TargetDomainName", ""),
                           "object_type": "Trust", "trust_direction": direction,
                           "trust_type": str(t.get("TrustType", "")), **cls,
                           "sid_filtering_disabled": t.get("SidFilteringEnabled") is False
                                                     and cls["trust_scope"] != "within_forest"})

    # 6. GPOs and OU links
    gpos = [{"dn": idx.by_sid[k][0], "display_name": idx.by_sid[k][2], "object_type": "GPO"} for k in gpo_by_guid]
    for o in gpos_in:
        oid = str(o.get("ObjectIdentifier", "")).upper().strip("{}")
        aces(o, idx.resolve(oid))
    ous = []
    for o in ous_in:
        p = _props(o)
        links = [{"dn": gpo_by_guid[str(l.get("GUID", "")).upper().strip("{}")], "enforced": bool(l.get("IsEnforced"))}
                 for l in o.get("Links") or [] if isinstance(l, dict) and str(l.get("GUID", "")).upper().strip("{}") in gpo_by_guid]
        ous.append({"dn": _dn(o, str(o.get("ObjectIdentifier", ""))), "name": _short(p.get("name", ""), "@"),
                    "description": p.get("description") or "", "object_type": "OU", "linked_gpos": links})

    result = {
        "users": users, "groups": groups, "computers": computers, "acls": edges,
        "gpos": gpos, "ous": ous, "trusts": trusts, "password_policies": policies,
        "domain_info": domain_info, "domains": domains,
        "adcs": _convert_adcs(buckets, idx),
        "source": "sharphound",
    }
    logger.info(f"SharpHound import: {len(users)} users, {len(groups)} groups, {len(computers)} computers, "
                f"{len(edges)} relationships, {sum(1 for e in edges if e['permission'] == 'HasSession')} sessions")
    return result


def _convert_adcs(buckets: Dict[str, List[Dict[str, Any]]], idx: _Index) -> Optional[Dict[str, Any]]:
    """Certificate templates and enterprise CAs (SharpHound CE 2.x+) in the shape adcs.py expects."""
    tpls, cas = buckets.get("certtemplates", []), buckets.get("enterprisecas", [])
    if not tpls and not cas:
        return None
    rights_map = {"Enroll": "Enroll", "AutoEnroll": "AutoEnroll", "GenericAll": "GenericAll", "WriteDacl": "WriteDacl",
                  "WriteOwner": "WriteOwner", "Owns": "WriteOwner", "AllExtendedRights": "ControlAccess",
                  "GenericWrite": "WriteProperty", "WritePKINameFlag": "WriteProperty",
                  "WritePKIEnrollmentFlag": "WriteProperty", "ManageCA": "ManageCA", "ManageCertificates": "ManageCertificates"}

    def security(o):
        per: Dict[str, set] = {}
        for a in o.get("Aces") or []:
            r = rights_map.get(str(a.get("RightName", "")))
            if r:
                per.setdefault(normalize_sid(str(a.get("PrincipalSID", ""))).upper(), set()).add(r)
        return {"owner": None, "aces": [{"sid": s, "principal": idx.resolve(s)[2], "rights": sorted(r), "type": "allow"}
                                        for s, r in per.items()]}

    enabled = set()
    out_cas = []
    for o in cas:
        p = _props(o)
        for t in o.get("EnabledCertTemplates") or []:
            if isinstance(t, dict):
                enabled.add(str(t.get("ObjectIdentifier", "")).upper())
        san = p.get("isuserspecifiessanenabled")
        out_cas.append({"name": _short(p.get("caname") or p.get("name", ""), "@"), "dn": _dn(o, _sid(o)),
                        "dns_hostname": p.get("dnshostname") or "", "flags": 0,
                        "user_specified_san_enabled": san if isinstance(san, bool) else None,
                        "web_enrollment": p.get("webenrollment") if isinstance(p.get("webenrollment"), bool) else None,
                        "security": security(o)})
    out_tpls = []
    for o in tpls:
        p = _props(o)
        ekus = list(p.get("effectiveekus") or p.get("ekus") or [])
        out_tpls.append({
            "name": _short(p.get("name", ""), "@"), "display_name": p.get("displayname") or "",
            "dn": _dn(o, str(o.get("ObjectIdentifier", ""))),
            "enabled": str(o.get("ObjectIdentifier", "")).upper() in enabled,
            "schema_version": p.get("schemaversion"), "ekus": ekus,
            "enrollee_supplies_subject": bool(p.get("enrolleesuppliessubject")),
            "requires_manager_approval": bool(p.get("requiresmanagerapproval")),
            "authorized_signatures_required": int(p.get("authorizedsignatures") or 0),
            "enrollment_agent_eku": "1.3.6.1.4.1.311.20.2.1" in ekus,
            "authentication_eku": bool(p.get("authenticationenabled")),
            "security": security(o),
        })
    return {"checked": True, "cas": out_cas, "templates": out_tpls}


def import_documents(docs: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    buckets = split_documents(docs)
    if not any(buckets.get(k) for k in ("users", "groups", "computers")):
        raise SharpHoundImportError("No users, groups or computers were found. Is this SharpHound output?")
    return convert(buckets)


def import_upload(filename: str, data: bytes) -> Dict[str, Any]:
    """One uploaded file: a SharpHound zip or a single JSON document."""
    if data[:2] == b"PK" or filename.lower().endswith(".zip"):
        return import_documents(load_archive(data))
    return import_documents([parse_json(data, filename)])
