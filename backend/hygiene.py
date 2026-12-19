"""
Account hygiene and dangerous built-in groups
=============================================
Checks that read only what an LDAP scan already collects:

Account hygiene
* password_in_description   - passwords left in description fields (value redacted in the finding)
* kerberos_rc4_service      - Kerberoastable accounts that still get RC4 tickets (fast to crack)
* kerberos_des_enabled      - accounts that allow DES Kerberos keys
* stale_enabled_users       - enabled accounts unused for 180 days, or never used
* admincount_orphans        - adminCount=1 left on accounts that are no longer privileged
* guest_enabled             - the built-in Guest account is enabled
* privileged_old_password   - admin passwords not changed for over a year
* sid_history               - accounts carrying SID history (privileged SIDs are critical)

Dangerous built-in groups
* dnsadmins_members         - DnsAdmins can make a DC load a DLL as SYSTEM
* tier0_groups_not_empty    - Schema Admins / Enterprise Admins used day to day
* pre2000_compatible_access - Pre-Windows 2000 Compatible Access includes everyone / anonymous
* entra_connect_accounts    - Entra (Azure AD) Connect sync accounts, which hold DCSync rights

Attributes added to the scan in this release (lastLogonTimestamp, msDS-SupportedEncryptionTypes,
sIDHistory...) are missing from older scans: a check whose data is absent reports nothing.
Every finding carries `evidence` (what was read) and `verify` (a read-only command to confirm it).
"""
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set

from misconfig_detector import _finding, SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW

MAX_AFFECTED = 25
STALE_DAYS = 180
NEW_ACCOUNT_GRACE_DAYS = 90
OLD_ADMIN_PASSWORD_DAYS = 365

ENC_DES = 0x1 | 0x2
ENC_RC4 = 0x4
ENC_AES = 0x8 | 0x10
UF_ACCOUNTDISABLE = 0x2

PROTECTED_GROUPS = {"domain admins", "enterprise admins", "schema admins", "administrators", "account operators",
                    "server operators", "print operators", "backup operators", "domain controllers",
                    "read-only domain controllers", "replicator", "key admins", "enterprise key admins"}
PRIVILEGED_RIDS = ("-512", "-516", "-518", "-519", "-520", "-526", "-527", "-544", "-548", "-549", "-550", "-551")

# "password: x", "pwd=x", "password is x", "password id x" (typo), "pass - x" … in several languages.
# With an explicit separator anything counts; otherwise the value must look like a secret
# (letters and digits/symbols, 6+ characters) so "Password never expires" is not a hit.
_PW_RE = re.compile(r"(?i)\b(pass(?:word|wd|wort)?|pwd|pw|kennwort|mot de passe|contrase(?:ñ|n)a|senha)\b"
                    r"\s*([:=]|-\s|\b(?:is|id|was|for\s+\S+\s+is)\b)?\s*(\S+)")


def _password_match(text: str):
    for m in _PW_RE.finditer(text or ""):
        value = m.group(3)
        secretish = (len(value) >= 6 and re.search(r"[A-Za-z]", value)
                     and re.search(r"[\d\W_]", value))
        if (m.group(2) and m.group(2).strip()[:1] in (":", "=", "-")) or secretish:
            return m
    return None


# ── helpers ──────────────────────────────────────────────────────────────────

def _sam(o: Dict) -> str:
    return o.get("sam_account_name") or o.get("dn", "")


def _attrs(o: Dict) -> Dict[str, Any]:
    return o.get("attributes") or {}


def _enabled(o: Dict) -> bool:
    a = _attrs(o)
    if a.get("is_disabled"):
        return False
    try:
        return not (int(a.get("userAccountControl") or 0) & UF_ACCOUNTDISABLE)
    except (TypeError, ValueError):
        return True


def _time(v: Any) -> Optional[datetime]:
    if not v:
        return None
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _int(v: Any) -> Optional[int]:
    try:
        return int(v) if v not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _redact(secret: str) -> str:
    return (secret[:2] + "•" * max(3, len(secret) - 2)) if len(secret) > 2 else "•••"


def _f(fid, title, description, impact, severity, affected, ftype, evidence=None, verify=None) -> Dict:
    f = _finding(finding_id=fid, title=title, description=description, impact=impact, severity=severity,
                 affected=sorted(affected)[:MAX_AFFECTED], finding_type=ftype)
    if evidence:
        f["evidence"] = evidence[:MAX_AFFECTED]
    if verify:
        f["verify"] = verify
    return f


def _protected_members(groups: List[Dict]) -> Set[str]:
    """DNs (upper case) of everything that is directly or transitively in a protected group."""
    by_dn = {str(g.get("dn", "")).upper(): g for g in groups}
    out: Set[str] = set()
    frontier = [str(g["dn"]).upper() for g in groups if _sam(g).lower() in PROTECTED_GROUPS and g.get("dn")]
    out.update(frontier)
    while frontier:
        g = by_dn.get(frontier.pop())
        for m in (g or {}).get("members", []) or []:
            m = str(m).upper()
            if m not in out:
                out.add(m)
                if m in by_dn:
                    frontier.append(m)
    return out


# ── account hygiene ─────────────────────────────────────────────────────────

def detect_password_in_description(users: List[Dict], computers: List[Dict]) -> List[Dict]:
    hits, ev = [], []
    for o in users + computers:
        if not _enabled(o):
            continue
        for field in ("description", "info"):
            text = str(o.get(field) or _attrs(o).get(field) or "")
            m = _password_match(text)
            if m:
                hits.append(_sam(o))
                ev.append({"kind": "attribute", "object": _sam(o), "attribute": field,
                           "value": text[:m.start(3)] + _redact(m.group(3))})
                break
    if not hits:
        return []
    return [_f("HYGIENE_PASSWORD_IN_DESCRIPTION", f"Passwords stored in account descriptions ({len(hits)})",
               f"{len(hits)} enabled account(s) appear to have a password in a field every domain user can read: "
               f"{', '.join(sorted(hits)[:8])}. (Values are masked in this report.)",
               "Any authenticated user can read these fields over LDAP and sign in as the account.",
               SEVERITY_HIGH, hits, "password_in_description", ev,
               "Get-ADUser -Filter * -Properties Description | Where-Object Description -match 'pass|pwd' | "
               "Select-Object SamAccountName, Description")]


def detect_weak_kerberos_encryption(users: List[Dict], computers: List[Dict]) -> List[Dict]:
    out = []
    rc4, rc4_ev, rc4_priv = [], [], False
    des, des_ev = [], []
    for o in users + computers:
        a = _attrs(o)
        if "msDS-SupportedEncryptionTypes" not in a or not _enabled(o):
            continue          # attribute not collected (older scan): no finding
        enc = _int(a.get("msDS-SupportedEncryptionTypes"))
        if o.get("object_type") == "User" and (a.get("servicePrincipalName") or a.get("has_spn")) \
                and _sam(o).upper() != "KRBTGT" and (enc is None or not enc & ENC_AES or enc & ENC_RC4):
            rc4.append(_sam(o)); rc4_priv = rc4_priv or bool(a.get("is_admin"))
            rc4_ev.append({"kind": "attribute", "object": _sam(o), "attribute": "msDS-SupportedEncryptionTypes",
                           "value": "not set (defaults to RC4)" if enc is None else f"{enc} (0x{enc:x})"})
        if enc is not None and enc & ENC_DES:
            des.append(_sam(o))
            des_ev.append({"kind": "attribute", "object": _sam(o), "attribute": "msDS-SupportedEncryptionTypes",
                           "value": f"{enc} (0x{enc:x})"})
    if rc4:
        out.append(_f("HYGIENE_KERBEROS_RC4_SERVICE", f"Service accounts that still issue RC4 tickets ({len(rc4)})",
                      f"{len(rc4)} account(s) with a service principal name accept RC4-encrypted service tickets: "
                      f"{', '.join(sorted(rc4)[:8])}. RC4 tickets requested by Kerberoasting crack far faster than AES ones.",
                      "Any domain user can request these tickets and crack the account password offline.",
                      SEVERITY_HIGH if rc4_priv else SEVERITY_MEDIUM, rc4, "kerberos_rc4_service", rc4_ev,
                      "Get-ADUser -Filter 'ServicePrincipalName -like \"*\"' -Properties msDS-SupportedEncryptionTypes | "
                      "Select-Object SamAccountName, msDS-SupportedEncryptionTypes"))
    if des:
        out.append(_f("HYGIENE_KERBEROS_DES", f"Accounts that allow DES Kerberos keys ({len(des)})",
                      f"{len(des)} account(s) list DES in msDS-SupportedEncryptionTypes: {', '.join(sorted(des)[:8])}.",
                      "DES keys can be brute-forced in hours.", SEVERITY_MEDIUM, des, "kerberos_des_enabled", des_ev,
                      "Get-ADObject -LDAPFilter '(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.804:=3)' "
                      "-Properties msDS-SupportedEncryptionTypes"))
    return out


def detect_stale_enabled_users(users: List[Dict], now: Optional[datetime] = None) -> List[Dict]:
    now = now or datetime.now(timezone.utc)
    stale, ev, priv = [], [], False
    for u in users:
        a = _attrs(u)
        if "last_logon" not in a or not _enabled(u) or _sam(u).upper() in ("KRBTGT", "GUEST"):
            continue
        last, created = _time(a.get("last_logon")), _time(a.get("when_created"))
        if last and now - last > timedelta(days=STALE_DAYS):
            why = f"last sign-in {last.date().isoformat()}"
        elif not last and created and now - created > timedelta(days=NEW_ACCOUNT_GRACE_DAYS):
            why = f"never signed in (created {created.date().isoformat()})"
        else:
            continue
        stale.append(_sam(u)); priv = priv or bool(a.get("is_admin"))
        ev.append({"kind": "attribute", "object": _sam(u), "attribute": "lastLogonTimestamp", "value": why})
    if not stale:
        return []
    return [_f("HYGIENE_STALE_USERS", f"Enabled accounts nobody uses ({len(stale)})",
               f"{len(stale)} enabled account(s) have not signed in for {STALE_DAYS} days or never have: "
               f"{', '.join(sorted(stale)[:8])}.",
               "Unused accounts keep working credentials that nobody would notice being used.",
               SEVERITY_MEDIUM if priv else SEVERITY_LOW, stale, "stale_enabled_users", ev,
               f"Search-ADAccount -AccountInactive -TimeSpan {STALE_DAYS}.00:00:00 -UsersOnly | Where-Object Enabled"
               " | Select-Object SamAccountName, LastLogonDate")]


def detect_admincount_orphans(users: List[Dict], groups: List[Dict]) -> List[Dict]:
    protected = _protected_members(groups)
    orphans = [_sam(o) for o in users + groups
               if str(_attrs(o).get("adminCount", "0")) == "1" and _enabled(o)
               and str(o.get("dn", "")).upper() not in protected and _sam(o).upper() != "KRBTGT"]
    if not orphans:
        return []
    return [_f("HYGIENE_ADMINCOUNT_ORPHANS", f"Former admin accounts still marked protected ({len(orphans)})",
               f"{len(orphans)} object(s) have adminCount=1 but are no longer in any protected group: "
               f"{', '.join(sorted(orphans)[:8])}. Permission inheritance stays switched off on them.",
               "Their permissions are frozen at an old state and do not follow your OU delegation, which hides "
               "unexpected access and often marks accounts that used to be admins.",
               SEVERITY_LOW, orphans, "admincount_orphans",
               [{"kind": "attribute", "object": n, "attribute": "adminCount", "value": "1"} for n in sorted(orphans)],
               "Get-ADObject -LDAPFilter '(adminCount=1)' -Properties memberOf | Select-Object Name, memberOf")]


def detect_guest_enabled(users: List[Dict]) -> List[Dict]:
    guests = [u for u in users if str(u.get("sid", "")).endswith("-501") and _enabled(u)]
    if not guests:
        return []
    return [_f("HYGIENE_GUEST_ENABLED", "The built-in Guest account is enabled",
               "The domain's Guest account (RID 501) is enabled.",
               "Guest can often sign in without a password and gives anonymous-like access to shares and services.",
               SEVERITY_MEDIUM, [_sam(g) for g in guests], "guest_enabled",
               [{"kind": "attribute", "object": _sam(g), "attribute": "userAccountControl",
                 "value": str(_attrs(g).get("userAccountControl", ""))} for g in guests],
               "Get-ADUser Guest | Select-Object Enabled")]


def detect_privileged_old_passwords(users: List[Dict], groups: List[Dict], now: Optional[datetime] = None) -> List[Dict]:
    now = now or datetime.now(timezone.utc)
    protected = _protected_members(groups)
    old, ev = [], []
    for u in users:
        if str(u.get("dn", "")).upper() not in protected or not _enabled(u) or _sam(u).upper() == "KRBTGT":
            continue
        set_at = _time(_attrs(u).get("pwd_last_set"))
        if set_at and now - set_at > timedelta(days=OLD_ADMIN_PASSWORD_DAYS):
            old.append(_sam(u))
            ev.append({"kind": "attribute", "object": _sam(u), "attribute": "pwdLastSet",
                       "value": f"{set_at.date().isoformat()} ({(now - set_at).days} days ago)"})
    if not old:
        return []
    return [_f("HYGIENE_PRIVILEGED_OLD_PASSWORDS", f"Admin passwords older than a year ({len(old)})",
               f"{len(old)} privileged account(s) have not changed their password for over {OLD_ADMIN_PASSWORD_DAYS} days: "
               f"{', '.join(sorted(old)[:8])}.",
               "Old admin passwords have had years to leak, be reused or be cracked from earlier captures.",
               SEVERITY_MEDIUM, old, "privileged_old_password", ev,
               "Get-ADGroupMember 'Domain Admins' -Recursive | Get-ADUser -Properties PasswordLastSet | "
               "Select-Object SamAccountName, PasswordLastSet")]


def detect_sid_history(users: List[Dict], domain_sid: str = "") -> List[Dict]:
    carriers, ev, critical = [], [], False
    for u in users:
        hist = [str(s) for s in (_attrs(u).get("sid_history") or []) if s]
        if not hist:
            continue
        carriers.append(_sam(u))
        bad = [s for s in hist if s.endswith(PRIVILEGED_RIDS) or (domain_sid and s.startswith(domain_sid + "-"))]
        critical = critical or bool(bad)
        ev.append({"kind": "attribute", "object": _sam(u), "attribute": "sIDHistory", "value": ", ".join(hist)})
    if not carriers:
        return []
    return [_f("HYGIENE_SID_HISTORY", f"Accounts with SID history ({len(carriers)})",
               f"{len(carriers)} account(s) carry extra SIDs in sIDHistory: {', '.join(sorted(carriers)[:8])}. "
               + ("At least one is a privileged or same-domain SID, a classic persistence backdoor." if critical
                  else "Usually a leftover from a domain migration."),
               "Every SID in sIDHistory is added to the account's sign-in token, granting that SID's rights.",
               SEVERITY_CRITICAL if critical else SEVERITY_HIGH, carriers, "sid_history", ev,
               "Get-ADUser -LDAPFilter '(sIDHistory=*)' -Properties sIDHistory | Select-Object SamAccountName, sIDHistory")]


def detect_weak_certificate_mapping(users: List[Dict]) -> List[Dict]:
    """ESC14: explicit certificate mappings (altSecurityIdentities) that match on names, not on the certificate."""
    weak, ev, priv = [], [], False
    for u in users:
        if not _enabled(u):
            continue
        for m in _attrs(u).get("altSecurityIdentities") or []:
            v = str(m)
            up = v.upper()
            if not up.startswith("X509:"):
                continue
            strong = "<SR>" in up or "<SKI>" in up or "<SHA1-PUKEY>" in up
            if not strong and ("<S>" in up or "<RFC822>" in up):
                weak.append(_sam(u)); priv = priv or bool(_attrs(u).get("is_admin"))
                ev.append({"kind": "attribute", "object": _sam(u), "attribute": "altSecurityIdentities", "value": v[:160]})
                break
    if not weak:
        return []
    return [_f("ADCS_ESC14_WEAK_MAPPING", f"AD CS ESC14: weak explicit certificate mappings ({len(weak)})",
               f"{len(weak)} account(s) map certificates by subject or e-mail instead of issuer + serial number or key: "
               f"{', '.join(sorted(weak)[:8])}.",
               "Anyone who can get a certificate with a matching subject or e-mail address - from any trusted CA template - "
               "can log on as these accounts.",
               SEVERITY_HIGH if priv else SEVERITY_MEDIUM, weak, "adcs_esc14", ev,
               "Get-ADUser -LDAPFilter '(altSecurityIdentities=*)' -Properties altSecurityIdentities | "
               "Select-Object SamAccountName, altSecurityIdentities")]


# ── dangerous built-in groups ────────────────────────────────────────────────

def _group(groups: List[Dict], name: str) -> Optional[Dict]:
    return next((g for g in groups if _sam(g).lower() == name), None)


def _member_names(g: Dict) -> List[str]:
    return [str(m).split(",")[0].split("=", 1)[-1] for m in (g.get("members") or [])]


def detect_dnsadmins(groups: List[Dict]) -> List[Dict]:
    g = _group(groups, "dnsadmins")
    if not g or not g.get("members"):
        return []
    names = _member_names(g)
    return [_f("BUILTIN_DNSADMINS_MEMBERS", f"DnsAdmins has members ({len(names)})",
               f"DnsAdmins contains {', '.join(names[:8])}. Members can configure the DNS service on domain controllers "
               "to load a DLL of their choice, which runs as SYSTEM.",
               "Every DnsAdmins member is one service restart away from controlling a domain controller.",
               SEVERITY_HIGH, names, "dnsadmins_members",
               [{"kind": "attribute", "object": "DnsAdmins", "attribute": "member", "value": m} for m in g["members"]],
               "Get-ADGroupMember DnsAdmins")]


def detect_tier0_groups_not_empty(groups: List[Dict]) -> List[Dict]:
    lines, affected, ev = [], [], []
    for name in ("schema admins", "enterprise admins"):
        g = _group(groups, name)
        if not g:
            continue
        # the built-in Administrator (RID 500) is a member by default
        others = [m for m in (g.get("members") or []) if not str(m).upper().startswith("CN=ADMINISTRATOR,")]
        if others:
            lines.append(f"{_sam(g)}: {', '.join(n.split(',')[0].split('=', 1)[-1] for n in others[:6])}")
            affected += [str(m).split(",")[0].split("=", 1)[-1] for m in others]
            ev += [{"kind": "attribute", "object": _sam(g), "attribute": "member", "value": m} for m in others]
    if not lines:
        return []
    return [_f("BUILTIN_TIER0_GROUPS_NOT_EMPTY", "Schema Admins / Enterprise Admins are in everyday use",
               "These forest-wide groups should be empty except while a change needs them. " + "; ".join(lines) + ".",
               "Members can change the schema or administer every domain in the forest; standing membership "
               "multiplies the accounts an attacker can aim for.",
               SEVERITY_MEDIUM, affected, "tier0_groups_not_empty", ev,
               "Get-ADGroupMember 'Schema Admins'; Get-ADGroupMember 'Enterprise Admins'")]


def detect_pre2000_compatible_access(groups: List[Dict]) -> List[Dict]:
    g = _group(groups, "pre-windows 2000 compatible access")
    if not g:
        return []
    broad = {"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-7": "Anonymous Logon"}
    found = [label for sid, label in broad.items()
             if any(f"CN={sid}," in str(m).upper() for m in (g.get("members") or []))]
    if not found:
        return []
    anon = any(x in found for x in ("Everyone", "Anonymous Logon"))
    return [_f("BUILTIN_PRE2000_BROAD", "Pre-Windows 2000 Compatible Access includes " + " and ".join(found),
               f"The group contains {', '.join(found)}, which lets "
               + ("unauthenticated sessions" if anon else "every account") + " read user and group details across the domain.",
               "Gives attackers a full directory listing" + (" without any credentials." if anon else "."),
               SEVERITY_HIGH if anon else SEVERITY_LOW, found, "pre2000_compatible_access",
               [{"kind": "attribute", "object": _sam(g), "attribute": "member", "value": f} for f in found],
               "Get-ADGroupMember 'Pre-Windows 2000 Compatible Access'")]


def detect_entra_connect_accounts(users: List[Dict]) -> List[Dict]:
    hits = [u for u in users if _enabled(u) and (
        _sam(u).upper().startswith(("MSOL_", "AAD_"))
        or re.search(r"(?i)(azure ad connect|entra connect|azure ad sync|aad connect)", str(u.get("description") or "")))]
    if not hits:
        return []
    names = [_sam(u) for u in hits]
    return [_f("BUILTIN_ENTRA_CONNECT", f"Entra (Azure AD) Connect sync accounts ({len(names)})",
               f"{', '.join(names)} look like Entra Connect synchronisation accounts. They normally hold directory "
               "replication (DCSync) rights, and their passwords are stored on the Entra Connect server.",
               "Whoever controls the Entra Connect server can read every password hash in the domain.",
               SEVERITY_HIGH, names, "entra_connect_accounts",
               [{"kind": "attribute", "object": _sam(u), "attribute": "description", "value": str(u.get("description") or "")[:120]}
                for u in hits],
               "Get-ADUser -LDAPFilter '(|(sAMAccountName=MSOL_*)(sAMAccountName=AAD_*))' -Properties Description")]


def run_hygiene_checks(users: List[Dict], groups: List[Dict], computers: List[Dict],
                       domain_sid: str = "") -> List[Dict]:
    if not domain_sid:   # S-1-5-21-a-b-c-RID -> S-1-5-21-a-b-c
        sid = next((str(u.get("sid")) for u in users if str(u.get("sid", "")).startswith("S-1-5-21-")), "")
        domain_sid = sid.rsplit("-", 1)[0] if sid else ""
    out: List[Dict] = []
    for check in (
        lambda: detect_password_in_description(users, computers),
        lambda: detect_weak_kerberos_encryption(users, computers),
        lambda: detect_stale_enabled_users(users),
        lambda: detect_admincount_orphans(users, groups),
        lambda: detect_guest_enabled(users),
        lambda: detect_privileged_old_passwords(users, groups),
        lambda: detect_sid_history(users, domain_sid),
        lambda: detect_weak_certificate_mapping(users),
        lambda: detect_dnsadmins(groups),
        lambda: detect_tier0_groups_not_empty(groups),
        lambda: detect_pre2000_compatible_access(groups),
        lambda: detect_entra_connect_accounts(users),
    ):
        out.extend(check())
    return out


# ── Remediation, ATT&CK and registration ─────────────────────────────────────

def _r(explanation: str, fix: str, ps: str, reduction: str) -> Dict[str, str]:
    return {"explanation": explanation, "fix_guidance": fix, "powershell": ps, "risk_reduction": reduction}


HYGIENE_REMEDIATION = {
    "password_in_description": _r(
        "Description fields are readable by every authenticated user.",
        "1. Change the password of every listed account now.\n2. Clear the description.\n3. Store service passwords in a vault, or use a gMSA.",
        "Set-ADUser '{source}' -Clear Description\nSet-ADAccountPassword '{source}' -Reset",
        "Removes credentials that any domain user could read."),
    "kerberos_rc4_service": _r(
        "Without AES configured, service tickets for user accounts are encrypted with RC4 and crack quickly.",
        "1. Enable AES for each service account (msDS-SupportedEncryptionTypes = 24).\n2. Reset the password so AES keys exist.\n3. Prefer gMSAs with long random passwords.",
        "Set-ADUser '{source}' -KerberosEncryptionType AES128,AES256\nSet-ADAccountPassword '{source}' -Reset",
        "Makes Kerberoasted tickets far slower to crack."),
    "kerberos_des_enabled": _r(
        "DES Kerberos keys are obsolete and weak.",
        "1. Remove DES from msDS-SupportedEncryptionTypes.\n2. Reset the password.",
        "Set-ADAccountControl '{source}' -UseDESKeyOnly $false\nSet-ADUser '{source}' -KerberosEncryptionType AES128,AES256",
        "Removes keys that can be brute-forced."),
    "stale_enabled_users": _r(
        "Accounts nobody uses still have valid credentials.",
        "1. Confirm with the owner.\n2. Disable, then delete after a retention period.",
        "Disable-ADAccount '{source}'", "Shrinks the set of credentials an attacker can quietly use."),
    "admincount_orphans": _r(
        "adminCount=1 stays after an account leaves a protected group and inheritance stays off.",
        "1. Set adminCount to 0.\n2. Re-enable permission inheritance on the object.",
        "Set-ADUser '{source}' -Clear adminCount\n# then enable inheritance on the object's Security > Advanced page",
        "Restores normal delegated permissions."),
    "guest_enabled": _r("Guest provides near-anonymous access.", "Disable the Guest account.",
                        "Disable-ADAccount Guest", "Removes passwordless access."),
    "privileged_old_password": _r(
        "Long-lived admin passwords are more likely to have leaked or been cracked.",
        "1. Rotate the passwords.\n2. Use separate admin accounts with long random passwords and a rotation policy.",
        "Set-ADAccountPassword '{source}' -Reset", "Invalidates old copies of admin credentials."),
    "sid_history": _r(
        "sIDHistory adds extra SIDs, and their rights, to the account's token.",
        "1. Confirm whether a migration is still in progress.\n2. Remove sIDHistory values that are no longer needed.\n3. Treat privileged or same-domain SIDs as a compromise.",
        "Set-ADUser '{source}' -Remove @{sIDHistory='S-1-5-21-…'}", "Closes a common hidden-privilege backdoor."),
    "dnsadmins_members": _r(
        "DnsAdmins can make the DNS service on a DC load an arbitrary DLL as SYSTEM.",
        "1. Remove all members; manage DNS through Domain Admins or a delegated DNS zone right.\n2. Treat remaining members as Tier 0.",
        "Remove-ADGroupMember DnsAdmins -Members '{source}' -Confirm:$false", "Removes an indirect route to DC control."),
    "tier0_groups_not_empty": _r(
        "Schema Admins and Enterprise Admins should only be filled while a change needs them.",
        "1. Remove standing members.\n2. Add members temporarily (time-bound membership) when a change is planned.",
        "Remove-ADGroupMember 'Enterprise Admins' -Members '{source}' -Confirm:$false",
        "Fewer accounts with forest-wide power."),
    "pre2000_compatible_access": _r(
        "This legacy group grants broad read access to the directory.",
        "1. Remove Everyone / Anonymous Logon / Authenticated Users from the group.\n2. Test legacy applications first.",
        "Remove-ADGroupMember 'Pre-Windows 2000 Compatible Access' -Members 'S-1-5-7' -Confirm:$false",
        "Stops anonymous or blanket directory enumeration."),
    "adcs_esc14": _r(
        "altSecurityIdentities maps certificates to the account; subject- or e-mail-based mappings can be satisfied by other certificates.",
        "1. Replace weak mappings with X509:<I>issuer<SR>serial or X509:<SKI>/<SHA1-PUKEY> mappings.\n2. Remove mappings that are no longer needed.\n3. Enforce strong certificate binding on all DCs.",
        "Set-ADUser '{source}' -Clear altSecurityIdentities",
        "Only the specific certificate can log on as the account."),
    "entra_connect_accounts": _r(
        "Entra Connect sync accounts can replicate password hashes.",
        "1. Treat the Entra Connect server as Tier 0 (same protection as a DC).\n2. Restrict who can sign in to it.\n3. Monitor the sync account for use outside that server.",
        "Get-ADUser -LDAPFilter '(sAMAccountName=MSOL_*)' -Properties LastLogonDate",
        "Protects a server that is effectively a domain controller."),
}

HYGIENE_FINDING_TECHNIQUES = {
    "password_in_description": ["T1552", "T1078.002"],
    "kerberos_rc4_service": ["T1558.003"],
    "kerberos_des_enabled": ["T1558"],
    "stale_enabled_users": ["T1078.002"],
    "admincount_orphans": ["T1078.002"],
    "guest_enabled": ["T1078"],
    "privileged_old_password": ["T1110", "T1078.002"],
    "sid_history": ["T1134.005"],
    "dnsadmins_members": ["T1574", "T1078.002"],
    "tier0_groups_not_empty": ["T1078.002"],
    "pre2000_compatible_access": ["T1087.002"],
    "entra_connect_accounts": ["T1003.006"],
    "adcs_esc14": ["T1649"],
}


def _register() -> None:
    import mitre_mapping
    import remediation
    mitre_mapping.FINDING_TO_TECHNIQUES.update(HYGIENE_FINDING_TECHNIQUES)
    remediation.REMEDIATION_TEMPLATES.update(HYGIENE_REMEDIATION)


_register()
