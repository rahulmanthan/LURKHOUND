"""
Finding-based hardening fixes for the what-if simulator
=======================================================
The simulator originally only knew *path* fixes (remove an edge, clear a risky
configuration flag on one object). This module adds *finding* fixes: one
selectable action per baseline-hardening finding ("add the privileged accounts
to Protected Users", "rotate krbtgt", ...). Applying one mutates the simulated
COPY of the directory state so that re-running detection no longer produces the
finding - which is exactly what the risk model sees.

Design notes
------------
* `FINDING_FIXERS` is a public registry so other detector packs (for example
  AD CS) can register their own fixers with
  ``hardening_fixes.FINDING_FIXERS.update({...})``. Lookup is by finding_type
  first, then by fix kind.
* Everything here is pure state manipulation on the ctx dict built by
  ``simulation.simulate`` - no I/O, no graph rebuilds.
* Some hardening findings are deliberately NOT simulatable and get no fix item:
  - eol_operating_system / stale_computer: the fix is patching or
    decommissioning hosts, which changes nothing in the LDAP state we model.
  - laps_missing: deploying LAPS adds attributes we never collected, so a
    simulated toggle would be invented data.
  - weak_password_policy: policy objects are read-only snapshots here and do
    not feed the attack-path graph.
"""
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

# userAccountControl flags (mirrors hardening.py)
UF_PASSWD_NOTREQD = 0x20
UF_ENCRYPTED_TEXT_PWD_ALLOWED = 0x80
UF_DONT_EXPIRE_PASSWD = 0x10000
UF_NOT_DELEGATED = 0x100000
UF_USE_DES_KEY_ONLY = 0x200000


def _sam(obj: Dict) -> str:
    return str(obj.get("sam_account_name") or obj.get("dn", ""))


def _attrs(obj: Dict) -> Dict:
    return obj.setdefault("attributes", {})


def _uac(obj: Dict) -> Optional[int]:
    try:
        raw = obj.get("attributes", {}).get("userAccountControl")
        return int(raw) if raw not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _set_uac(obj: Dict, value: int) -> None:
    _attrs(obj)["userAccountControl"] = int(value)


def _enabled_privileged(users: List[Dict]) -> List[Dict]:
    out = []
    for u in users:
        a = u.get("attributes", {})
        if a.get("is_admin") and not a.get("is_disabled") and _sam(u).upper() != "KRBTGT":
            out.append(u)
    return out


def _domain_suffix(objs: List[Dict]) -> str:
    for o in objs:
        dn = str(o.get("dn", ""))
        i = dn.upper().find("DC=")
        if i >= 0:
            return dn[i:]
    return "DC=DOMAIN,DC=LOCAL"


# ── Fixers (mutate ctx in place) ─────────────────────────────────────────────

def _fix_protected_users(finding: Dict, ctx: Dict) -> None:
    """Add every enabled privileged account to the Protected Users group."""
    users, groups = ctx["users"], ctx["groups"]
    pu = next((g for g in groups if _sam(g).upper() == "PROTECTED USERS"), None)
    if pu is None:
        pu = {
            "dn": f"CN=PROTECTED USERS,CN=USERS,{_domain_suffix(users or groups)}",
            "sam_account_name": "PROTECTED USERS",
            "display_name": "Protected Users",
            "object_type": "Group",
            "members": [],
            "member_of": [],
            "attributes": {"is_privileged": True},
        }
        groups.append(pu)
    members = pu.setdefault("members", [])
    for u in _enabled_privileged(users):
        if u["dn"] not in members:
            members.append(u["dn"])
        mo = u.setdefault("member_of", [])
        if pu["dn"] not in mo:
            mo.append(pu["dn"])


def _fix_krbtgt_rotate(finding: Dict, ctx: Dict) -> None:
    """Model a double krbtgt reset: the secret is now fresh."""
    for u in ctx["users"]:
        if _sam(u).upper() == "KRBTGT":
            _attrs(u)["pwd_last_set"] = datetime.now(timezone.utc).isoformat()


def _fix_maq_zero(finding: Dict, ctx: Dict) -> None:
    ctx.setdefault("domain_info", {})["machine_account_quota"] = 0


def _fix_raise_functional_level(finding: Dict, ctx: Dict) -> None:
    ctx.setdefault("domain_info", {})["functional_level"] = 7


def _clear_flag_fixer(flag: int) -> Callable[[Dict, Dict], None]:
    def fix(finding: Dict, ctx: Dict) -> None:
        for u in ctx["users"]:
            if u.get("attributes", {}).get("is_disabled"):
                continue
            uac = _uac(u)
            if uac is not None and uac & flag:
                _set_uac(u, uac & ~flag)
    return fix


def _fix_mark_not_delegated(finding: Dict, ctx: Dict) -> None:
    for u in _enabled_privileged(ctx["users"]):
        uac = _uac(u)
        if uac is not None and not (uac & UF_NOT_DELEGATED):
            _set_uac(u, uac | UF_NOT_DELEGATED)


def _fix_enforce_pwd_expiry(finding: Dict, ctx: Dict) -> None:
    G = ctx.get("G")
    for u in ctx["users"]:
        a = _attrs(u)
        is_admin = a.get("is_admin") or str(a.get("adminCount", "0")) == "1"
        if not is_admin or not a.get("is_password_never_expires"):
            continue
        uac = _uac(u)
        if uac is not None:
            _set_uac(u, uac & ~UF_DONT_EXPIRE_PASSWD)
        a["is_password_never_expires"] = False
        dn = u.get("dn")
        if G is not None and dn in G:
            G.nodes[dn]["is_password_never_expires"] = False


# Public registry. Keyed by fix kind; external packs (e.g. AD CS) register
# their own entries keyed by finding_type.
FINDING_FIXERS: Dict[str, Callable[[Dict, Dict], None]] = {
    "protected_users": _fix_protected_users,
    "krbtgt_rotate": _fix_krbtgt_rotate,
    "maq_zero": _fix_maq_zero,
    "clear_passwd_notreqd": _clear_flag_fixer(UF_PASSWD_NOTREQD),
    "clear_reversible": _clear_flag_fixer(UF_ENCRYPTED_TEXT_PWD_ALLOWED),
    "clear_des_only": _clear_flag_fixer(UF_USE_DES_KEY_ONLY),
    "mark_not_delegated": _fix_mark_not_delegated,
    "enforce_pwd_expiry": _fix_enforce_pwd_expiry,
    "raise_functional_level": _fix_raise_functional_level,
}

# finding_type → (fix kind, label builder)
_BUILDERS: Dict[str, Any] = {
    "privileged_not_protected": ("protected_users",
        lambda f, n: f"Add {n} privileged account(s) to Protected Users"),
    "krbtgt_password_age": ("krbtgt_rotate",
        lambda f, n: "Rotate the krbtgt password (twice)"),
    "machine_account_quota": ("maq_zero",
        lambda f, n: "Set MachineAccountQuota to 0"),
    "passwd_notreqd": ("clear_passwd_notreqd",
        lambda f, n: f"Clear the 'password not required' flag on {n} account(s)"),
    "reversible_encryption": ("clear_reversible",
        lambda f, n: f"Clear the reversible-encryption flag on {n} account(s)"),
    "des_only_kerberos": ("clear_des_only",
        lambda f, n: f"Clear the DES-only Kerberos flag on {n} account(s)"),
    "privileged_delegable": ("mark_not_delegated",
        lambda f, n: f"Mark {n} privileged account(s) as sensitive (cannot be delegated)"),
    "domain_admin_member": ("enforce_pwd_expiry",
        lambda f, n: f"Enforce password expiry on {n} privileged account(s)"),
    "low_functional_level": ("raise_functional_level",
        lambda f, n: "Raise the domain functional level"),
}

# Hardening findings with no meaningful in-model simulation (see module docstring).
NOT_SIMULATABLE = {"eol_operating_system", "laps_missing", "weak_password_policy", "stale_computer"}


def fix_items_for_findings(findings: List[Dict], users: Optional[List[Dict]] = None,
                           groups: Optional[List[Dict]] = None,
                           computers: Optional[List[Dict]] = None,
                           domain_info: Optional[Dict] = None) -> List[Dict[str, Any]]:
    """One selectable simulator fix item per fixable finding."""
    items: List[Dict[str, Any]] = []
    for f in findings or []:
        ftype = f.get("finding_type", "")
        if ftype in _BUILDERS:
            kind, label_fn = _BUILDERS[ftype]
        elif ftype in NOT_SIMULATABLE:
            continue
        elif ftype in FINDING_FIXERS:
            # Externally registered pack (e.g. AD CS) keyed by finding_type.
            kind = ftype
            title = f.get("title", ftype)
            label_fn = (lambda _t: (lambda f, n: f"Fix: {_t}"[:120]))(title)
        else:
            continue
        n = len(f.get("affected_objects") or [])
        items.append({
            "id": f"finding|{kind}|{f.get('id', '')}",
            "kind": "finding",
            "label": label_fn(f, n),
            "finding_id": f.get("id", ""),
            "finding_type": ftype,
            "severity": f.get("severity", ""),
            "affected": (f.get("affected_objects") or [])[:25],
            "fix_kind": kind,
        })
    return items


def apply_finding_fixes(fix_ids: List[str], findings: List[Dict], ctx: Dict) -> List[Dict[str, Any]]:
    """Apply the selected finding fixes to ctx. Raises KeyError on an unknown id."""
    items = fix_items_for_findings(findings)
    by_id = {it["id"]: it for it in items}
    findings_by_id = {f.get("id"): f for f in findings or []}
    applied: List[Dict[str, Any]] = []
    for fid in fix_ids:
        it = by_id.get(fid)
        if it is None:
            raise KeyError(fid)
        fixer = FINDING_FIXERS.get(it["finding_type"]) or FINDING_FIXERS.get(it["fix_kind"])
        if fixer is None:
            raise KeyError(fid)
        fixer(findings_by_id.get(it["finding_id"], {}), ctx)
        applied.append(it)
    return applied
