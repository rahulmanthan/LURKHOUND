"""
Baseline Hardening Checks
=========================
Configuration-hygiene checks that make attack paths easier or harder, answerable
from data LURKHOUND already collects over LDAP.

Principles
----------
* A check only runs when the data it needs was actually collected. Missing data
  means "unknown", never "vulnerable" - so older scans, imported BloodHound
  data and restricted service accounts do not produce false findings.
* Settings that are NOT visible over LDAP (LDAP signing, channel binding, SMB
  signing, NTLM restrictions) are deliberately not guessed at here; they live
  in GPO / registry state and need a host- or GPO-level check.
"""
import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional, Any

from misconfig_detector import _finding, SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW

logger = logging.getLogger(__name__)

# userAccountControl flags
UF_ACCOUNTDISABLE = 0x2
UF_PASSWD_NOTREQD = 0x20
UF_ENCRYPTED_TEXT_PWD_ALLOWED = 0x80
UF_SERVER_TRUST_ACCOUNT = 0x2000
UF_NOT_DELEGATED = 0x100000
UF_USE_DES_KEY_ONLY = 0x200000

KRBTGT_WARN_DAYS = 180
KRBTGT_CRITICAL_DAYS = 730
MAX_AFFECTED = 25

FUNCTIONAL_LEVELS = {
    0: "Windows 2000", 1: "Windows Server 2003 interim", 2: "Windows Server 2003",
    3: "Windows Server 2008", 4: "Windows Server 2008 R2", 5: "Windows Server 2012",
    6: "Windows Server 2012 R2", 7: "Windows Server 2016 or later",
}
MIN_FUNCTIONAL_LEVEL = 6  # Protected Users / authentication policy silos need 2012 R2

# Operating systems that no longer receive security updates (matched on lower-cased name).
EOL_OS_MARKERS = (
    "windows 2000", "windows xp", "windows vista", "windows 7", "windows 8",
    "server 2003", "server 2008", "server 2012",
)


def _uac(obj: Dict) -> Optional[int]:
    try:
        raw = obj.get("attributes", {}).get("userAccountControl")
        return int(raw) if raw not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _sam(obj: Dict) -> str:
    return obj.get("sam_account_name") or obj.get("dn", "")


def _enabled_privileged_users(users: List[Dict]) -> List[Dict]:
    out = []
    for u in users:
        a = u.get("attributes", {})
        if a.get("is_admin") and not a.get("is_disabled") and _sam(u).upper() != "KRBTGT":
            out.append(u)
    return out


def _parse_time(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _cap(names: List[str]) -> List[str]:
    return names[:MAX_AFFECTED]


# ── Individual checks ────────────────────────────────────────────────────────

def detect_laps_coverage(computers: List[Dict]) -> List[Dict]:
    """Computers without LAPS share (or can reuse) a local administrator password."""
    scope = [c for c in computers
             if not c.get("attributes", {}).get("is_domain_controller")
             and not ((_uac(c) or 0) & UF_ACCOUNTDISABLE)]
    if not scope or not any(c.get("attributes", {}).get("laps_checked") for c in scope):
        return []  # LAPS state was not collected - unknown, not vulnerable
    missing = [c for c in scope if not c.get("attributes", {}).get("laps_enabled")]
    if not missing:
        return []
    pct = round(100 * (len(scope) - len(missing)) / len(scope))
    names = sorted(_sam(c).rstrip("$") for c in missing)
    return [_finding(
        finding_id="HARD_LAPS_COVERAGE",
        title=f"LAPS not managing {len(missing)} of {len(scope)} computers",
        description=(f"Only {pct}% of non-DC computers have a managed local administrator password "
                     f"(Windows LAPS or legacy LAPS). Computers without it commonly share one local admin "
                     f"password. Examples: {', '.join(names[:8])}."),
        impact=("One compromised host exposes a password that works on many others, turning a single "
                "foothold into widespread lateral movement (pass-the-hash)."),
        severity=SEVERITY_HIGH if pct < 50 else SEVERITY_MEDIUM,
        affected=_cap(names),
        finding_type="laps_missing",
    )]


def detect_machine_account_quota(domain_info: Dict) -> List[Dict]:
    maq = (domain_info or {}).get("machine_account_quota")
    if maq is None or maq <= 0:
        return []
    return [_finding(
        finding_id="HARD_MACHINE_ACCOUNT_QUOTA",
        title=f"Any domain user can join {maq} computers (MachineAccountQuota = {maq})",
        description=(f"The domain allows every authenticated user to create up to {maq} computer accounts. "
                     "The Windows default is 10."),
        impact=("Self-created computer accounts are a building block for resource-based delegation abuse and "
                "relay attacks, and give an attacker a controlled principal with a service identity."),
        severity=SEVERITY_MEDIUM,
        affected=["Domain root: ms-DS-MachineAccountQuota"],
        finding_type="machine_account_quota",
    )]


def detect_krbtgt_password_age(users: List[Dict], now: Optional[datetime] = None) -> List[Dict]:
    now = now or datetime.now(timezone.utc)
    for u in users:
        if _sam(u).upper() != "KRBTGT":
            continue
        changed = _parse_time(u.get("attributes", {}).get("pwd_last_set"))
        if not changed:
            return []
        age = (now - changed).days
        if age <= KRBTGT_WARN_DAYS:
            return []
        return [_finding(
            finding_id="HARD_KRBTGT_PASSWORD_AGE",
            title=f"krbtgt password is {age} days old",
            description=(f"The krbtgt account secret signs every Kerberos ticket in the domain and was last "
                         f"changed {age} days ago (recommended: at least every {KRBTGT_WARN_DAYS} days)."),
            impact=("Anyone who ever obtained the krbtgt secret (for example through an old DCSync) can keep "
                    "forging tickets until it is rotated twice."),
            severity=SEVERITY_CRITICAL if age > KRBTGT_CRITICAL_DAYS else SEVERITY_HIGH,
            affected=["krbtgt"],
            finding_type="krbtgt_password_age",
        )]
    return []


def detect_privileged_not_protected(users: List[Dict], groups: List[Dict]) -> List[Dict]:
    privileged = _enabled_privileged_users(users)
    if not privileged:
        return []
    pu = next((g for g in groups if _sam(g).upper() == "PROTECTED USERS"), None)
    protected = {m.upper() for m in pu.get("members", [])} if pu else set()
    exposed = [u for u in privileged
               if u["dn"].upper() not in protected
               and not any(m.upper() == (pu or {}).get("dn", "").upper() for m in u.get("member_of", []))]
    if not exposed:
        return []
    names = sorted(_sam(u) for u in exposed)
    note = "" if pu else " The Protected Users group was not found (domain may predate Windows Server 2012 R2)."
    return [_finding(
        finding_id="HARD_PRIVILEGED_NOT_PROTECTED",
        title=f"{len(exposed)} privileged accounts are not in Protected Users",
        description=(f"{len(exposed)} of {len(privileged)} enabled privileged accounts are not members of "
                     f"Protected Users: {', '.join(names[:8])}.{note} Test break-glass and service accounts "
                     "before adding them."),
        impact=("Protected Users blocks NTLM, weak Kerberos ciphers, delegation and long-lived tickets for "
                "its members, closing several credential-theft routes for the most valuable accounts."),
        severity=SEVERITY_MEDIUM,
        affected=_cap(names),
        finding_type="privileged_not_protected",
    )]


def detect_privileged_delegable(users: List[Dict]) -> List[Dict]:
    exposed = []
    for u in _enabled_privileged_users(users):
        uac = _uac(u)
        if uac is not None and not (uac & UF_NOT_DELEGATED):
            exposed.append(_sam(u))
    if not exposed:
        return []
    exposed.sort()
    return [_finding(
        finding_id="HARD_PRIVILEGED_DELEGABLE",
        title=f"{len(exposed)} privileged accounts can be impersonated through delegation",
        description=("These privileged accounts are not marked 'Account is sensitive and cannot be delegated': "
                     f"{', '.join(exposed[:8])}."),
        impact=("Any unconstrained, constrained or resource-based delegation path can act as these accounts, "
                "so a compromised delegation host becomes a route to administrator access."),
        severity=SEVERITY_MEDIUM,
        affected=_cap(exposed),
        finding_type="privileged_delegable",
    )]


def detect_dangerous_uac_flags(users: List[Dict]) -> List[Dict]:
    """Legacy account flags that weaken authentication."""
    checks = [
        (UF_PASSWD_NOTREQD, "HARD_PASSWD_NOTREQD", "passwd_notreqd", SEVERITY_HIGH,
         "Accounts that do not require a password",
         "has the 'password not required' flag, so it may have an empty password",
         "An account with an empty or trivially guessable password can be used by anyone who can reach the domain."),
        (UF_ENCRYPTED_TEXT_PWD_ALLOWED, "HARD_REVERSIBLE_ENCRYPTION", "reversible_encryption", SEVERITY_HIGH,
         "Accounts storing passwords with reversible encryption",
         "stores its password with reversible encryption",
         "Reversible encryption is effectively plaintext storage: anyone able to read the directory database can recover the password."),
        (UF_USE_DES_KEY_ONLY, "HARD_DES_ONLY", "des_only_kerberos", SEVERITY_MEDIUM,
         "Accounts restricted to DES Kerberos keys",
         "is restricted to DES Kerberos keys",
         "DES is trivially breakable, so tickets and keys for these accounts can be cracked quickly."),
    ]
    findings = []
    for flag, fid, ftype, sev, title, phrase, impact in checks:
        hits = sorted(_sam(u) for u in users
                      if not u.get("attributes", {}).get("is_disabled")
                      and ((_uac(u) or 0) & flag))
        if hits:
            findings.append(_finding(
                finding_id=fid,
                title=f"{title} ({len(hits)})",
                description=f"{len(hits)} enabled account(s) each {phrase}: {', '.join(hits[:8])}.",
                impact=impact, severity=sev, affected=_cap(hits), finding_type=ftype,
            ))
    return findings


def detect_eol_operating_systems(computers: List[Dict]) -> List[Dict]:
    eol, dc_eol = [], False
    for c in computers:
        a = c.get("attributes", {})
        os_name = str(a.get("operatingSystem") or a.get("os") or "").lower()
        if os_name and any(m in os_name for m in EOL_OS_MARKERS):
            eol.append(f"{_sam(c).rstrip('$')} ({a.get('operatingSystem') or a.get('os')})")
            dc_eol = dc_eol or bool(a.get("is_domain_controller"))
    if not eol:
        return []
    eol.sort()
    return [_finding(
        finding_id="HARD_EOL_OPERATING_SYSTEMS",
        title=f"{len(eol)} computers run an operating system that no longer gets security updates",
        description=f"End-of-life systems: {', '.join(eol[:8])}.",
        impact=("Unpatched remote-code-execution flaws on these hosts give attackers an easy first foothold "
                "or a pivot point inside the network."),
        severity=SEVERITY_CRITICAL if dc_eol else SEVERITY_HIGH,
        affected=_cap(eol),
        finding_type="eol_operating_system",
    )]


def detect_functional_level(domain_info: Dict) -> List[Dict]:
    level = (domain_info or {}).get("functional_level")
    if level is None or level >= MIN_FUNCTIONAL_LEVEL:
        return []
    name = FUNCTIONAL_LEVELS.get(level, f"level {level}")
    return [_finding(
        finding_id="HARD_LOW_FUNCTIONAL_LEVEL",
        title=f"Domain functional level is {name}",
        description=(f"The domain runs at {name}. Windows Server 2012 R2 or later is needed for Protected "
                     "Users and authentication policy silos."),
        impact="Modern credential-theft mitigations cannot be enabled until the functional level is raised.",
        severity=SEVERITY_LOW,
        affected=["Domain functional level"],
        finding_type="low_functional_level",
    )]


def run_hardening_checks(users: List[Dict], groups: List[Dict], computers: List[Dict],
                         domain_info: Optional[Dict] = None) -> List[Dict]:
    findings: List[Dict] = []
    findings.extend(detect_laps_coverage(computers))
    findings.extend(detect_machine_account_quota(domain_info or {}))
    findings.extend(detect_krbtgt_password_age(users))
    findings.extend(detect_privileged_not_protected(users, groups))
    findings.extend(detect_privileged_delegable(users))
    findings.extend(detect_dangerous_uac_flags(users))
    findings.extend(detect_eol_operating_systems(computers))
    findings.extend(detect_functional_level(domain_info or {}))
    return findings
