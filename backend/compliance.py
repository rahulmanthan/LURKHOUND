"""
Compliance mapping
==================
Maps every LURKHOUND finding type onto controls from three frameworks:

  * ISO/IEC 27001:2022 (Annex A controls)
  * NIST SP 800-53 Rev. 5
  * CIS Controls v8

so a scan can be read as "which controls does this domain currently fail".
Pure functions, no I/O. A control is reported as "fail" when at least one
finding maps to it, "pass" otherwise. Controls outside the scope of what
LURKHOUND can observe over LDAP are simply not listed.
"""
from typing import Dict, List, Any

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

FRAMEWORKS: Dict[str, Dict[str, str]] = {
    "iso27001":    {"id": "iso27001",    "label": "ISO/IEC 27001", "version": "2022"},
    "nist_800_53": {"id": "nist_800_53", "label": "NIST SP 800-53", "version": "Rev. 5"},
    "cis_v8":      {"id": "cis_v8",      "label": "CIS Controls",  "version": "v8"},
}

CONTROL_NAMES: Dict[str, Dict[str, str]] = {
    "iso27001": {
        "A.5.9":  "Inventory of information and other associated assets",
        "A.5.15": "Access control",
        "A.5.16": "Identity management",
        "A.5.17": "Authentication information",
        "A.5.18": "Access rights",
        "A.8.2":  "Privileged access rights",
        "A.8.3":  "Information access restriction",
        "A.8.5":  "Secure authentication",
        "A.8.8":  "Management of technical vulnerabilities",
        "A.8.9":  "Configuration management",
        "A.8.20": "Networks security",
        "A.8.24": "Use of cryptography",
    },
    "nist_800_53": {
        "AC-2":    "Account Management",
        "AC-3":    "Access Enforcement",
        "AC-6":    "Least Privilege",
        "AC-6(1)": "Least Privilege | Authorize Access to Security Functions",
        "AC-6(5)": "Least Privilege | Privileged Accounts",
        "AC-6(7)": "Least Privilege | Review of User Privileges",
        "IA-2":    "Identification and Authentication (Organizational Users)",
        "IA-4":    "Identifier Management",
        "IA-5":    "Authenticator Management",
        "IA-5(1)": "Authenticator Management | Password-based Authentication",
        "CM-6":    "Configuration Settings",
        "CM-8":    "System Component Inventory",
        "SI-2":    "Flaw Remediation",
        "SC-8":    "Transmission Confidentiality and Integrity",
        "SC-13":   "Cryptographic Protection",
        "SC-23":   "Session Authenticity",
        "CA-3":    "Information Exchange",
        "CA-9":    "Internal System Connections",
    },
    "cis_v8": {
        "1.1":  "Establish and Maintain Detailed Enterprise Asset Inventory",
        "2.2":  "Ensure Authorized Software is Currently Supported",
        "3.10": "Encrypt Sensitive Data in Transit",
        "3.11": "Encrypt Sensitive Data at Rest",
        "4.1":  "Establish and Maintain a Secure Configuration Process",
        "4.8":  "Uninstall or Disable Unnecessary Services on Enterprise Assets and Software",
        "5.1":  "Establish and Maintain an Inventory of Accounts",
        "5.2":  "Use Unique Passwords",
        "5.3":  "Disable Dormant Accounts",
        "5.4":  "Restrict Administrator Privileges to Dedicated Administrator Accounts",
        "6.1":  "Establish an Access Granting Process",
        "6.2":  "Establish an Access Revoking Process",
        "6.8":  "Define and Maintain Role-Based Access Control",
        "7.1":  "Establish and Maintain a Vulnerability Management Process",
    },
}


def _m(iso: List[str], nist: List[str], cis: List[str]) -> Dict[str, List[str]]:
    return {"iso27001": iso, "nist_800_53": nist, "cis_v8": cis}


FINDING_CONTROL_MAP: Dict[str, Dict[str, List[str]]] = {
    # ── ACL / permission abuse ────────────────────────────────────────────────
    "generic_all_on_user":   _m(["A.5.15", "A.5.18", "A.8.3"], ["AC-3", "AC-6"],           ["6.1", "6.8"]),
    "generic_all_on_group":  _m(["A.5.15", "A.5.18", "A.8.2"], ["AC-3", "AC-6", "AC-6(1)"], ["6.1", "6.8", "5.4"]),
    "write_dacl":            _m(["A.5.15", "A.5.18"],          ["AC-3", "AC-6(1)"],         ["6.1", "6.8"]),
    "write_owner":           _m(["A.5.15", "A.5.18"],          ["AC-3", "AC-6(1)"],         ["6.1", "6.8"]),
    "generic_write":         _m(["A.5.15", "A.5.18"],          ["AC-3", "AC-6"],            ["6.1", "6.8"]),
    "acl_permission_abuse":  _m(["A.8.2", "A.5.17"],           ["AC-6(5)", "IA-5"],         ["5.4", "5.2"]),
    "shadow_admin":          _m(["A.8.2", "A.5.18", "A.5.16"], ["AC-6", "AC-6(7)", "AC-2"], ["5.4", "6.8", "5.1"]),

    # ── Privileged membership ────────────────────────────────────────────────
    "excessive_admin_members":  _m(["A.8.2", "A.5.18"], ["AC-6(5)", "AC-6(7)", "AC-2"], ["5.4", "6.8"]),
    "nested_group_escalation":  _m(["A.8.2", "A.5.18"], ["AC-6", "AC-2"],               ["6.8", "5.4"]),
    "domain_admin_member":      _m(["A.8.2", "A.5.17"], ["IA-5", "IA-5(1)", "AC-6(5)"], ["5.2", "5.4"]),
    "lateral_movement_risk":    _m(["A.8.2", "A.5.15", "A.8.20"], ["AC-6", "AC-3", "CA-9"], ["5.4", "4.8"]),

    # ── Authentication / credentials ─────────────────────────────────────────
    "asrep_roastable":       _m(["A.8.5", "A.5.17"],  ["IA-2", "IA-5"],            ["5.2", "4.1"]),
    "weak_password_policy":  _m(["A.5.17", "A.8.5"],  ["IA-5", "IA-5(1)"],         ["5.2", "4.1"]),
    "passwd_notreqd":        _m(["A.5.17", "A.8.5"],  ["IA-5", "IA-5(1)"],         ["5.2", "4.1"]),
    "reversible_encryption": _m(["A.5.17", "A.8.24"], ["IA-5(1)", "SC-13"],        ["3.11", "5.2"]),
    "des_only_kerberos":     _m(["A.8.24", "A.8.5"],  ["SC-13", "IA-5"],           ["3.10", "4.1"]),
    "krbtgt_password_age":   _m(["A.5.17", "A.8.9"],  ["IA-5", "CM-6"],            ["4.1", "5.2"]),

    # ── Stale objects / inventory ────────────────────────────────────────────
    "stale_computer":         _m(["A.5.9", "A.5.16"],  ["CM-8", "AC-2"],     ["1.1", "5.3"]),
    "stale_disabled_member":  _m(["A.5.16", "A.5.18"], ["AC-2", "AC-6(7)"],  ["5.3", "6.2"]),
    "empty_security_group":   _m(["A.5.18", "A.8.9"],  ["AC-2", "CM-6"],     ["5.1", "6.8"]),

    # ── Trusts ───────────────────────────────────────────────────────────────
    "trust_bidirectional":     _m(["A.5.15", "A.8.20"],  ["CA-3", "AC-3"],          ["4.1", "6.8"]),
    "trust_no_sid_filtering":  _m(["A.8.20", "A.8.9"],   ["CA-3", "CM-6", "AC-3"],  ["4.1", "6.8"]),

    # ── Baseline hardening ───────────────────────────────────────────────────
    "laps_missing":             _m(["A.5.17", "A.8.9"], ["IA-5", "IA-5(1)", "CM-6"], ["4.1", "5.2", "5.4"]),
    "machine_account_quota":    _m(["A.8.9", "A.5.16"], ["CM-6", "AC-2", "IA-4"],    ["4.1", "5.1"]),
    "privileged_not_protected": _m(["A.8.2", "A.8.5"],  ["AC-6(5)", "IA-2", "CM-6"], ["5.4", "4.1"]),
    "privileged_delegable":     _m(["A.8.2", "A.8.9"],  ["AC-6(5)", "CM-6"],         ["5.4", "4.1"]),
    "eol_operating_system":     _m(["A.8.8", "A.5.9"],  ["SI-2", "CM-8"],            ["2.2", "7.1"]),
    "low_functional_level":     _m(["A.8.9", "A.8.8"],  ["CM-6", "SI-2"],            ["4.1", "2.2"]),

    # ── Collected permissions / sessions (exposure.py) ─────────────────────────
    "dcsync_rights":               _m(["A.8.2", "A.5.15", "A.5.18"], ["AC-6", "AC-6(5)", "AC-3"], ["5.4", "6.8"]),
    "broad_group_rights":          _m(["A.5.15", "A.5.18", "A.8.2"], ["AC-3", "AC-6", "CM-6"],    ["6.1", "6.8", "4.1"]),
    "privileged_session_exposure": _m(["A.8.2", "A.8.5"],            ["AC-6(5)", "IA-2", "CM-6"], ["5.4", "6.8"]),
    "laps_password_readers":       _m(["A.5.15", "A.8.2"],           ["AC-6", "IA-5"],             ["5.4", "6.8"]),
    "operator_group_members":      _m(["A.8.2", "A.5.15"],           ["AC-2", "AC-6(5)"],          ["5.4", "6.8"]),
    "password_in_description":     _m(["A.5.17", "A.8.24"],          ["IA-5", "IA-5(1)"],          ["5.2", "3.11"]),
    "kerberos_rc4_service":        _m(["A.8.24", "A.5.17"],          ["SC-13", "IA-5(1)"],         ["3.10", "5.2"]),
    "kerberos_des_enabled":        _m(["A.8.24"],                    ["SC-13"],                    ["3.10"]),
    "stale_enabled_users":         _m(["A.5.18", "A.5.16"],          ["AC-2", "IA-4"],             ["5.1", "5.3"]),
    "admincount_orphans":          _m(["A.5.18", "A.8.2"],           ["AC-2", "AC-6"],             ["5.4", "6.2"]),
    "guest_enabled":               _m(["A.5.16", "A.8.5"],           ["AC-2", "IA-2"],             ["5.3", "4.8"]),
    "privileged_old_password":     _m(["A.5.17", "A.8.2"],           ["IA-5", "AC-6(5)"],          ["5.2", "5.4"]),
    "sid_history":                 _m(["A.8.2", "A.5.15"],           ["AC-6", "AC-3"],             ["5.4", "6.8"]),
    "dnsadmins_members":           _m(["A.8.2", "A.5.15"],           ["AC-6(5)", "AC-2"],          ["5.4", "6.8"]),
    "tier0_groups_not_empty":      _m(["A.8.2"],                     ["AC-6(5)", "AC-2"],          ["5.4"]),
    "pre2000_compatible_access":   _m(["A.5.15", "A.8.3"],           ["AC-3", "AC-6"],             ["6.8", "4.8"]),
    "entra_connect_accounts":      _m(["A.8.2", "A.5.15"],           ["AC-6(5)", "CA-3"],          ["5.4", "6.8"]),

    # ── AD CS (ESC1–ESC8) ────────────────────────────────────────────────────
    "adcs_esc1": _m(["A.8.9", "A.8.24", "A.5.15"], ["CM-6", "IA-5", "AC-6"],        ["4.1", "6.8"]),
    "adcs_esc2": _m(["A.8.9", "A.8.24", "A.5.15"], ["CM-6", "IA-5", "AC-6"],        ["4.1", "6.8"]),
    "adcs_esc3": _m(["A.8.9", "A.8.2"],            ["CM-6", "AC-6"],                ["4.1", "5.4"]),
    "adcs_esc4": _m(["A.5.15", "A.5.18", "A.8.9"], ["AC-3", "AC-6", "CM-6"],        ["6.1", "6.8", "4.1"]),
    "adcs_esc5": _m(["A.5.15", "A.5.18", "A.8.9"], ["AC-3", "AC-6", "CM-6"],        ["6.1", "6.8", "4.1"]),
    "adcs_esc6": _m(["A.8.9", "A.8.24"],           ["CM-6", "IA-5"],                ["4.1", "6.8"]),
    "adcs_esc7": _m(["A.8.2", "A.5.18"],           ["AC-6(1)", "AC-6(5)", "CM-6"],  ["5.4", "6.8"]),
    "adcs_esc8": _m(["A.8.9", "A.8.20", "A.8.5"],  ["CM-6", "SC-8", "SC-23"],       ["4.1", "3.10"]),
    "adcs_esc9": _m(["A.8.9", "A.8.5"],           ["CM-6", "IA-5"],              ["4.1", "5.2"]),
    "adcs_esc13": _m(["A.5.15", "A.8.2"],         ["AC-6(5)", "AC-3"],           ["6.8", "5.4"]),
    "adcs_esc15": _m(["A.8.8", "A.8.9"],          ["SI-2", "CM-6"],              ["7.1", "4.1"]),
    "adcs_esc14": _m(["A.8.5", "A.5.17"],         ["IA-5", "IA-2"],              ["5.2", "6.8"]),
}


def control_reference(framework_id: str, control_id: str) -> Dict[str, str]:
    """Return {"id", "name"} for a control; name falls back to the id."""
    return {"id": control_id,
            "name": CONTROL_NAMES.get(framework_id, {}).get(control_id, control_id)}


def _max_severity(a: Any, b: Any) -> Any:
    if a is None:
        return b
    if b is None:
        return a
    return a if SEVERITY_ORDER.get(a, 9) <= SEVERITY_ORDER.get(b, 9) else b


def build_compliance(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Map a scan's findings onto the three frameworks.

    Returns:
      {"frameworks": {fw_id: {"id","label","version","controls":[...],
                              "failed","passed","total"}},
       "finding_controls": {finding_id: {fw_id: [control_ids]}},
       "unmapped_finding_types": [...]}
    """
    findings = findings or []

    # Which controls each framework can ever report on (anything referenced by a mapping).
    scoped: Dict[str, Dict[str, Dict[str, Any]]] = {fw: {} for fw in FRAMEWORKS}
    for fmap in FINDING_CONTROL_MAP.values():
        for fw, ids in fmap.items():
            for cid in ids:
                scoped[fw].setdefault(cid, {
                    "id": cid,
                    "name": CONTROL_NAMES.get(fw, {}).get(cid, cid),
                    "status": "pass",
                    "max_severity": None,
                    "finding_ids": [],
                    "finding_count": 0,
                })

    finding_controls: Dict[str, Dict[str, List[str]]] = {}
    unmapped: List[str] = []

    for f in findings:
        ftype = f.get("finding_type", "") or ""
        fid = f.get("id") or f.get("title") or ftype
        sev = f.get("severity")
        fmap = FINDING_CONTROL_MAP.get(ftype)
        if fmap is None:
            if ftype and ftype not in unmapped:
                unmapped.append(ftype)
            continue
        finding_controls[fid] = {fw: list(ids) for fw, ids in fmap.items()}
        for fw, ids in fmap.items():
            for cid in ids:
                ctl = scoped[fw][cid]
                ctl["status"] = "fail"
                if fid not in ctl["finding_ids"]:
                    ctl["finding_ids"].append(fid)
                    ctl["finding_count"] += 1
                ctl["max_severity"] = _max_severity(ctl["max_severity"], sev)

    frameworks: Dict[str, Any] = {}
    for fw, meta in FRAMEWORKS.items():
        controls = sorted(
            scoped[fw].values(),
            key=lambda c: (0 if c["status"] == "fail" else 1,
                           SEVERITY_ORDER.get(c["max_severity"], 9),
                           c["id"]),
        )
        failed = sum(1 for c in controls if c["status"] == "fail")
        frameworks[fw] = {
            **meta,
            "controls": controls,
            "failed": failed,
            "passed": len(controls) - failed,
            "total": len(controls),
        }

    return {
        "frameworks": frameworks,
        "finding_controls": finding_controls,
        "unmapped_finding_types": sorted(unmapped),
    }
