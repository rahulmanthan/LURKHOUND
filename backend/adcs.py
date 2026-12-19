"""
AD CS misconfiguration detection (ESC1-ESC8)
============================================
Detects the classic Active Directory Certificate Services escalation
misconfigurations from collected template / CA data and turns them into
findings and configuration-style attack paths.

Data philosophy (same as hardening.py): a check only runs when its data was
actually collected. `checked: False`, missing keys or a `None` value for a
setting that LDAP cannot see all mean *unknown*, never *vulnerable*.
"""
import logging
from typing import Any, Callable, Dict, List, Optional, Tuple

import adcs_kb  # noqa: F401  (import registers walkthrough/MITRE/remediation entries)
from adcs_kb import ADCS_CONFIG_APPLIERS, CONFIG_LABELS, _ace_is_privileged
from misconfig_detector import _finding, SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM
from mitre_mapping import get_techniques_for_path
from walkthrough import path_rank_metrics

logger = logging.getLogger(__name__)

# EKU OIDs
EKU_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
EKU_PKINIT = "1.3.6.1.5.2.3.4"
EKU_SMARTCARD_LOGON = "1.3.6.1.4.1.311.20.2.2"
EKU_ANY_PURPOSE = "2.5.29.37.0"
EKU_ENROLLMENT_AGENT = "1.3.6.1.4.1.311.20.2.1"

AUTH_EKUS = {EKU_CLIENT_AUTH, EKU_PKINIT, EKU_SMARTCARD_LOGON, EKU_ANY_PURPOSE}

ENROLL_RIGHTS = {"Enroll", "AutoEnroll", "ControlAccess", "GenericAll"}
WRITE_RIGHTS = {"GenericAll", "WriteDacl", "WriteOwner", "WriteProperty", "GenericWrite"}
CA_WRITE_RIGHTS = {"GenericAll", "WriteDacl", "WriteOwner"}

# Well-known low-privilege principals by SID / SID suffix / name
_LOW_PRIV_SIDS = {"S-1-5-11", "S-1-1-0"}
_LOW_PRIV_SID_SUFFIXES = ("-513", "-515")
_LOW_PRIV_NAMES = {"authenticated users", "everyone", "domain users", "domain computers", "users"}


# ── Normalization ────────────────────────────────────────────────────────────

def _norm_security(sec: Any) -> Dict[str, Any]:
    sec = sec if isinstance(sec, dict) else {}
    aces = []
    for a in sec.get("aces", []) or []:
        if not isinstance(a, dict):
            continue
        aces.append({
            "sid": str(a.get("sid", "") or "").upper(),
            "principal": str(a.get("principal", a.get("sid", "")) or "").upper(),
            "rights": [str(r) for r in (a.get("rights") or [])],
            "type": str(a.get("type", "allow") or "allow").lower(),
        })
    return {"owner": str(sec.get("owner", "") or "").upper() or None, "aces": aces}


def normalize_adcs(raw: Any) -> Dict[str, Any]:
    """Light cleanup of raw AD CS data into the canonical shape."""
    raw = raw if isinstance(raw, dict) else {}
    out: Dict[str, Any] = {"checked": bool(raw.get("checked", False)), "cas": [], "templates": [],
                           "oid_group_links": {str(k): dict(v) for k, v in (raw.get("oid_group_links") or {}).items()
                                               if isinstance(v, dict)}}
    for t in raw.get("templates", []) or []:
        if not isinstance(t, dict):
            continue
        name = str(t.get("name", "") or "").upper()
        out["templates"].append({
            "name": name,
            "display_name": t.get("display_name") or name,
            "dn": str(t.get("dn", "") or "").upper(),
            "enabled": bool(t.get("enabled", False)),
            "schema_version": t.get("schema_version"),
            "ekus": [str(e) for e in (t.get("ekus") or [])],
            "enrollee_supplies_subject": bool(t.get("enrollee_supplies_subject", False)),
            "requires_manager_approval": bool(t.get("requires_manager_approval", False)),
            "authorized_signatures_required": int(t.get("authorized_signatures_required") or 0),
            "enrollment_agent_eku": bool(t.get("enrollment_agent_eku", False)),
            "authentication_eku": bool(t.get("authentication_eku", False)),
            "enrollment_flag": int(t.get("enrollment_flag") or 0),
            "issuance_policies": [str(p) for p in (t.get("issuance_policies") or [])],
            "security": _norm_security(t.get("security")),
        })
    for ca in raw.get("cas", []) or []:
        if not isinstance(ca, dict):
            continue
        name = str(ca.get("name", "") or "").upper()
        out["cas"].append({
            "name": name,
            "dn": str(ca.get("dn", "") or "").upper(),
            "dns_hostname": ca.get("dns_hostname") or "",
            "flags": ca.get("flags") or 0,
            "user_specified_san_enabled": ca.get("user_specified_san_enabled", None),
            "web_enrollment": ca.get("web_enrollment", None),
            "security": _norm_security(ca.get("security")),
        })
    return out


# ── Principal resolution ─────────────────────────────────────────────────────

def _principal_maps(users: List[Dict], groups: List[Dict]) -> Tuple[Dict[str, Dict], Dict[str, Dict]]:
    by_sid: Dict[str, Dict] = {}
    by_name: Dict[str, Dict] = {}
    for obj in (users or []) + (groups or []):
        sid = str(obj.get("sid", "") or "").upper()
        sam = str(obj.get("sam_account_name", "") or "").upper()
        if sid:
            by_sid[sid] = obj
        if sam:
            by_name[sam] = obj
    return by_sid, by_name


def _resolve(ace: Dict, by_sid: Dict, by_name: Dict) -> Optional[Dict]:
    return by_sid.get(ace.get("sid", "")) or by_name.get(ace.get("principal", ""))


def _ace_label(ace: Dict, obj: Optional[Dict]) -> str:
    if obj is not None:
        return obj.get("sam_account_name") or ace.get("principal") or ace.get("sid") or "?"
    return ace.get("principal") or ace.get("sid") or "?"


def _is_low_priv_ace(ace: Dict, by_sid: Dict, by_name: Dict) -> bool:
    """True when the ACE principal is an attacker-usable, low-privileged principal."""
    if ace.get("type") != "allow":
        return False
    if _ace_is_privileged(ace):
        return False
    sid = ace.get("sid", "")
    name = ace.get("principal", "").lower()
    if sid in _LOW_PRIV_SIDS or any(sid.endswith(s) for s in _LOW_PRIV_SID_SUFFIXES):
        return True
    if name in _LOW_PRIV_NAMES:
        return True
    obj = _resolve(ace, by_sid, by_name)
    if obj is None:
        return False  # unknown principal → unknown, not a finding
    attrs = obj.get("attributes", {}) or {}
    if attrs.get("is_admin") or attrs.get("is_privileged"):
        return False
    return True


def _low_priv_with_rights(security: Dict, rights: set, by_sid: Dict, by_name: Dict) -> List[Tuple[str, List[str]]]:
    """[(principal_label, matched_rights)] for low-priv allow ACEs holding any of `rights`."""
    out = []
    for ace in (security or {}).get("aces", []):
        matched = sorted(set(ace.get("rights", [])) & rights)
        if not matched:
            continue
        if _is_low_priv_ace(ace, by_sid, by_name):
            out.append((_ace_label(ace, _resolve(ace, by_sid, by_name)), matched))
    return out


# ── Template predicates ──────────────────────────────────────────────────────

def _rights_desc(pairs):
    return "; ".join(p + ": " + ", ".join(r) for p, r in pairs)


def _auth_capable(t: Dict) -> bool:
    if t.get("authentication_eku"):
        return True
    ekus = t.get("ekus") or []
    return not ekus or bool(set(ekus) & AUTH_EKUS)


def _any_purpose(t: Dict) -> bool:
    ekus = t.get("ekus") or []
    return not ekus or EKU_ANY_PURPOSE in ekus


def _agent_capable(t: Dict) -> bool:
    return bool(t.get("enrollment_agent_eku")) or EKU_ENROLLMENT_AGENT in (t.get("ekus") or [])


def _no_approval(t: Dict) -> bool:
    return not t.get("requires_manager_approval") and int(t.get("authorized_signatures_required") or 0) == 0


CT_FLAG_NO_SECURITY_EXTENSION = 0x00080000   # msPKI-Enrollment-Flag
_TIER0_GROUP_NAMES = {"domain admins", "enterprise admins", "schema admins", "administrators", "account operators",
                      "server operators", "backup operators", "key admins", "enterprise key admins"}


def _linked_groups(adcs: Dict, t: Dict) -> List[Dict[str, str]]:
    """Groups an issued certificate puts in the holder's token (msDS-OIDToGroupLink, ESC13)."""
    links = adcs.get("oid_group_links") or {}
    return [dict(links[p], oid=p) for p in t.get("issuance_policies") or [] if p in links]


def _group_label(dn: str) -> str:
    return str(dn).split(",")[0].split("=", 1)[-1].upper()


# ── Findings ─────────────────────────────────────────────────────────────────

def _f(fid: str, title: str, description: str, impact: str, severity: str,
       affected: List[str], ftype: str, adcs_dn: str) -> Dict:
    finding = _finding(fid, title, description, impact, severity, affected, ftype)
    finding["adcs_dn"] = adcs_dn  # lets the simulator resolve the fix target
    return finding


def run_adcs_detections(adcs: Dict, users: List[Dict], groups: List[Dict]) -> List[Dict]:
    """All ESC1-ESC8 checks. Returns [] when AD CS data was not collected."""
    if not adcs or not adcs.get("checked"):
        return []
    by_sid, by_name = _principal_maps(users, groups)
    findings: List[Dict] = []

    for t in adcs.get("templates", []):
        name = t.get("name", "?")
        enrollers = _low_priv_with_rights(t.get("security"), ENROLL_RIGHTS, by_sid, by_name)
        enroller_names = sorted({p for p, _ in enrollers})

        # ESC1
        if (t.get("enabled") and _auth_capable(t) and t.get("enrollee_supplies_subject")
                and _no_approval(t) and enrollers):
            findings.append(_f(
                f"ADCS_ESC1_{name}",
                f"AD CS ESC1: template {name} lets enrollees impersonate any account",
                (f"Certificate template '{name}' is published, issues authentication-capable certificates, "
                 f"lets the requester supply the subject (ENROLLEE_SUPPLIES_SUBJECT) and needs no approval. "
                 f"Low-privileged principals that can enroll: {', '.join(enroller_names)}."),
                ("Anyone covered by these principals can request a certificate for any account - including "
                 "domain admins - and log on with it via PKINIT. One step to domain compromise."),
                SEVERITY_CRITICAL, enroller_names + [name], "adcs_esc1", t.get("dn", "")))

        # ESC2
        if t.get("enabled") and _any_purpose(t) and _no_approval(t) and enrollers:
            sev = SEVERITY_CRITICAL if t.get("enrollee_supplies_subject") else SEVERITY_HIGH
            findings.append(_f(
                f"ADCS_ESC2_{name}",
                f"AD CS ESC2: template {name} issues Any Purpose certificates",
                (f"Certificate template '{name}' issues certificates with the Any Purpose EKU (or no EKU) "
                 f"without approval. Low-privileged principals that can enroll: {', '.join(enroller_names)}."),
                ("Any Purpose / EKU-less certificates are accepted for client authentication and code "
                 "signing, far beyond the template's intended use."),
                sev, enroller_names + [name], "adcs_esc2", t.get("dn", "")))

        # ESC3
        if t.get("enabled") and _agent_capable(t) and _no_approval(t) and enrollers:
            findings.append(_f(
                f"ADCS_ESC3_{name}",
                f"AD CS ESC3: enrollment-agent template {name} is open to low-privileged users",
                (f"Certificate template '{name}' issues Certificate Request Agent certificates without "
                 f"approval. Low-privileged principals that can enroll: {', '.join(enroller_names)}."),
                ("An enrollment agent can request logon certificates on behalf of other users, including "
                 "privileged accounts."),
                SEVERITY_HIGH, enroller_names + [name], "adcs_esc3", t.get("dn", "")))

        # ESC4
        writers = _low_priv_with_rights(t.get("security"), WRITE_RIGHTS, by_sid, by_name)
        if writers:
            writer_names = sorted({p for p, _ in writers})
            rights_desc = _rights_desc(writers[:5])
            findings.append(_f(
                f"ADCS_ESC4_{name}",
                f"AD CS ESC4: low-privileged write access to template {name}",
                (f"Low-privileged principals hold write control over certificate template '{name}' "
                 f"({rights_desc}). They can reconfigure it into an ESC1-style template at will."
                 + (" The template is currently published." if t.get("enabled") else
                    " The template is not currently published, but write control still allows re-enabling abuse once published.")),
                "Write control over a template is equivalent to the ability to mint certificates for any account.",
                SEVERITY_CRITICAL if t.get("enabled") else SEVERITY_HIGH,
                writer_names + [name], "adcs_esc4", t.get("dn", "")))

        # ESC9: no security extension -> certificate mapping falls back to UPN / DNS name
        if (t.get("enabled") and _auth_capable(t) and _no_approval(t) and enrollers
                and int(t.get("enrollment_flag") or 0) & CT_FLAG_NO_SECURITY_EXTENSION):
            findings.append(_f(
                f"ADCS_ESC9_{name}",
                f"AD CS ESC9: template {name} issues certificates without the security extension",
                (f"Template '{name}' sets CT_FLAG_NO_SECURITY_EXTENSION, so its certificates carry no SID and "
                 f"domain controllers map them by UPN or DNS name. Low-privileged principals that can enroll: "
                 f"{', '.join(enroller_names)}."),
                ("Someone who can change another account's UPN can enroll as that identity and authenticate as a "
                 "privileged account - unless every DC enforces strong certificate mapping "
                 "(StrongCertificateBindingEnforcement = 2, the default since Microsoft's 2025 enforcement update). "
                 "That registry setting is not visible over LDAP."),
                SEVERITY_MEDIUM, enroller_names + [name], "adcs_esc9", t.get("dn", "")))

        # ESC13: an issuance policy linked to a group
        for link in _linked_groups(adcs, t):
            if not (t.get("enabled") and _auth_capable(t) and _no_approval(t) and enrollers):
                continue
            gname = _group_label(link["group_dn"])
            findings.append(_f(
                f"ADCS_ESC13_{name}_{gname}",
                f"AD CS ESC13: enrolling in {name} grants the rights of {gname}",
                (f"Template '{name}' carries issuance policy '{link['policy']}', which is linked to group {gname} "
                 f"(msDS-OIDToGroupLink). Low-privileged principals that can enroll: {', '.join(enroller_names)}."),
                f"Logging on with a certificate from this template adds {gname} to the user's token without any membership change.",
                SEVERITY_CRITICAL if gname.lower() in _TIER0_GROUP_NAMES else SEVERITY_HIGH,
                enroller_names + [name, gname], "adcs_esc13", t.get("dn", "")))

        # ESC15 (CVE-2024-49019): schema v1 + requester-supplied subject -> client-auth policy injection
        if (t.get("enabled") and int(t.get("schema_version") or 1) == 1 and t.get("enrollee_supplies_subject")
                and not _auth_capable(t) and _no_approval(t) and enrollers):
            findings.append(_f(
                f"ADCS_ESC15_{name}",
                f"AD CS ESC15: version 1 template {name} accepts injected application policies",
                (f"Template '{name}' is a schema version 1 template that lets the requester supply the subject. "
                 f"On a CA without the November 2024 security update, a requester can add the Client Authentication "
                 f"policy and get a logon certificate for any account. Low-privileged principals that can enroll: "
                 f"{', '.join(enroller_names)}."),
                "On unpatched CAs this is the same as ESC1: a certificate for any account, including domain admins.",
                SEVERITY_HIGH, enroller_names + [name], "adcs_esc15", t.get("dn", "")))

    for ca in adcs.get("cas", []):
        ca_name = ca.get("name", "?")

        # ESC5
        ca_writers = _low_priv_with_rights(ca.get("security"), CA_WRITE_RIGHTS, by_sid, by_name)
        if ca_writers:
            names = sorted({p for p, _ in ca_writers})
            findings.append(_f(
                f"ADCS_ESC5_{ca_name}",
                f"AD CS ESC5: low-privileged write access to PKI object {ca_name}",
                (f"Low-privileged principals hold write control over the CA object '{ca_name}': "
                 + _rights_desc(ca_writers[:5]) + "."),
                "Control over PKI objects subverts certificate trust for the whole forest.",
                SEVERITY_CRITICAL, names + [ca_name], "adcs_esc5", ca.get("dn", "")))

        # ESC6 (None = unknown, skip)
        if ca.get("user_specified_san_enabled") is True:
            findings.append(_f(
                f"ADCS_ESC6_{ca_name}",
                f"AD CS ESC6: CA {ca_name} accepts requester-supplied SANs",
                (f"The CA '{ca_name}' has EDITF_ATTRIBUTESUBJECTALTNAME2 enabled, so any certificate request "
                 "can carry an arbitrary subject alternative name regardless of template settings."),
                "Every enrollable template on this CA becomes an impersonation vector for any account.",
                SEVERITY_CRITICAL, [ca_name], "adcs_esc6", ca.get("dn", "")))

        # ESC7
        mgrs = _low_priv_with_rights(ca.get("security"), {"ManageCA", "ManageCertificates"}, by_sid, by_name)
        if mgrs:
            has_manage_ca = any("ManageCA" in r for _, r in mgrs)
            names = sorted({p for p, _ in mgrs})
            findings.append(_f(
                f"ADCS_ESC7_{ca_name}",
                f"AD CS ESC7: low-privileged CA management rights on {ca_name}",
                (f"Low-privileged principals hold CA roles on '{ca_name}': "
                 + _rights_desc(mgrs[:5]) + ". "
                 "ManageCA can enable requester-supplied SANs; ManageCertificates can approve pending requests."),
                "CA officer/administrator roles hand over the PKI's issuance policy.",
                SEVERITY_CRITICAL if has_manage_ca else SEVERITY_HIGH,
                names + [ca_name], "adcs_esc7", ca.get("dn", "")))

        # ESC8 (None = unknown, skip)
        if ca.get("web_enrollment") is True:
            findings.append(_f(
                f"ADCS_ESC8_{ca_name}",
                f"AD CS ESC8: web enrollment enabled on CA {ca_name}",
                (f"The CA '{ca_name}' exposes HTTP web enrollment, which accepts NTLM authentication and is "
                 "a standard NTLM-relay target (PetitPotam-style coercion → certificate for the relayed account)."),
                "Coerced machine-account authentication can be relayed into real certificates, including for DCs.",
                SEVERITY_HIGH, [ca_name], "adcs_esc8", ca.get("dn", "")))

    return findings


# ── Attack paths ─────────────────────────────────────────────────────────────

_PATH_FIX_KIND = {
    "adcs_esc1": "adcs_supply_subject",
    "adcs_esc2": "adcs_any_purpose",
    "adcs_esc3": "adcs_agent_template",
    "adcs_esc4": "adcs_template_acl",
    "adcs_esc5": "adcs_ca_acl",
    "adcs_esc6": "adcs_san_flag",
    "adcs_esc7": "adcs_ca_acl",
    "adcs_esc8": "adcs_web_enrollment",
    "adcs_esc9": "adcs_security_extension",
    "adcs_esc13": "adcs_oid_link",
    "adcs_esc15": "adcs_supply_subject",
}


def _fix_item(ptype: str, principal: str, obj_name: str, obj_dn: str) -> Dict[str, Any]:
    kind = _PATH_FIX_KIND[ptype]
    return {
        "id": f"config|{kind}|{obj_dn}",
        "kind": "config",
        "label": CONFIG_LABELS[kind].format(name=obj_name),
        "from": principal, "to": obj_name,
        "from_dn": obj_dn, "to_dn": obj_dn,
        "edge_type": None,
        "path_type": ptype,
        "config_kind": kind,
        "by_design": False,
        "edge_index": None,
    }


def _path(ptype: str, principal: str, obj_name: str, obj_dn: str, target_type: str,
          severity: str, chain: str, description: str) -> Dict[str, Any]:
    p = {
        "path": [principal, obj_name],
        "path_dns": [obj_dn],
        "edges": [],
        "chain": chain,
        "severity": severity,
        "description": description,
        "mitre_techniques": get_techniques_for_path([], path_type=ptype),
        "length": 0,
        "source": principal,
        "target": obj_name,
        "target_type": target_type,
        "path_type": ptype,
        "custom_fix_items": [_fix_item(ptype, principal, obj_name, obj_dn)],
    }
    p.update(path_rank_metrics(p))
    return p


def detect_adcs_paths(adcs: Dict, users: List[Dict], groups: List[Dict]) -> List[Dict]:
    """Configuration-style attack paths for the exploitable ESC conditions."""
    if not adcs or not adcs.get("checked"):
        return []
    by_sid, by_name = _principal_maps(users, groups)
    paths: List[Dict] = []

    for t in adcs.get("templates", []):
        name, dn = t.get("name", "?"), t.get("dn", "")
        enrollers = _low_priv_with_rights(t.get("security"), ENROLL_RIGHTS, by_sid, by_name)
        principal = sorted({p for p, _ in enrollers})[0] if enrollers else None

        if (t.get("enabled") and _auth_capable(t) and t.get("enrollee_supplies_subject")
                and _no_approval(t) and principal):
            paths.append(_path(
                "adcs_esc1", principal, name, dn, "CertTemplate", "Critical",
                f"[AD CS ESC1] {principal} →[Enroll+SAN]→ template {name} → any account",
                (f"{principal} can enroll in template {name}, which issues authentication certificates with "
                 f"a requester-chosen subject and no approval. A certificate can be requested for any "
                 f"account - including Domain Admins - and used to log on via PKINIT.")))

        if (t.get("enabled") and _any_purpose(t) and _no_approval(t) and principal
                and t.get("enrollee_supplies_subject")):
            paths.append(_path(
                "adcs_esc2", principal, name, dn, "CertTemplate", "Critical",
                f"[AD CS ESC2] {principal} →[Enroll]→ any-purpose template {name}",
                (f"{principal} can enroll in template {name}, which issues Any Purpose / EKU-less "
                 f"certificates without approval and accepts a requester-supplied subject.")))

        if t.get("enabled") and _agent_capable(t) and _no_approval(t) and principal:
            paths.append(_path(
                "adcs_esc3", principal, name, dn, "CertTemplate", "High",
                f"[AD CS ESC3] {principal} →[Enroll]→ agent template {name} → on-behalf-of certificates",
                (f"{principal} can obtain a Certificate Request Agent certificate from template {name} and "
                 f"request logon certificates on behalf of other users.")))

        for link in _linked_groups(adcs, t):
            if t.get("enabled") and _auth_capable(t) and _no_approval(t) and principal:
                gname = _group_label(link["group_dn"])
                paths.append(_path(
                    "adcs_esc13", principal, gname, dn, "Group",
                    "Critical" if gname.lower() in _TIER0_GROUP_NAMES else "High",
                    f"[AD CS ESC13] {principal} →[Enroll]→ template {name} →[OIDToGroupLink]→ {gname}",
                    (f"{principal} can enroll in template {name}; its issuance policy '{link['policy']}' is linked to "
                     f"{gname}, so authenticating with the certificate grants {gname}'s rights.")))

        if (t.get("enabled") and int(t.get("schema_version") or 1) == 1 and t.get("enrollee_supplies_subject")
                and not _auth_capable(t) and _no_approval(t) and principal):
            paths.append(_path(
                "adcs_esc15", principal, name, dn, "CertTemplate", "High",
                f"[AD CS ESC15] {principal} →[Enroll+policy injection]→ v1 template {name} → any account",
                (f"{principal} can enroll in schema v1 template {name}, supply any subject and, on CAs without the "
                 f"November 2024 update, inject the Client Authentication policy to log on as any account.")))

        writers = _low_priv_with_rights(t.get("security"), WRITE_RIGHTS, by_sid, by_name)
        if writers and t.get("enabled"):
            wp = sorted({p for p, _ in writers})[0]
            paths.append(_path(
                "adcs_esc4", wp, name, dn, "CertTemplate", "Critical",
                f"[AD CS ESC4] {wp} →[WriteTemplate]→ {name} → ESC1 on demand",
                (f"{wp} holds write control over published template {name} and can reconfigure it to issue "
                 f"certificates for any account.")))

    for ca in adcs.get("cas", []):
        ca_name, dn = ca.get("name", "?"), ca.get("dn", "")

        if ca.get("user_specified_san_enabled") is True:
            paths.append(_path(
                "adcs_esc6", "AUTHENTICATED USERS", ca_name, dn, "CertAuthority", "Critical",
                f"[AD CS ESC6] any enrollee →[SAN attribute]→ CA {ca_name} → any account",
                (f"CA {ca_name} accepts requester-supplied SANs on every request "
                 f"(EDITF_ATTRIBUTESUBJECTALTNAME2), so any enrollable template issues certificates "
                 f"for arbitrary accounts.")))

        mgrs = _low_priv_with_rights(ca.get("security"), {"ManageCA"}, by_sid, by_name)
        if mgrs:
            mp = sorted({p for p, _ in mgrs})[0]
            paths.append(_path(
                "adcs_esc7", mp, ca_name, dn, "CertAuthority", "Critical",
                f"[AD CS ESC7] {mp} →[ManageCA]→ {ca_name} → reconfigure issuance policy",
                (f"{mp} holds the ManageCA role on {ca_name} and can enable requester-supplied SANs or "
                 f"publish new templates, turning the CA into an impersonation service.")))

        if ca.get("web_enrollment") is True:
            paths.append(_path(
                "adcs_esc8", "NETWORK ATTACKER", ca_name, dn, "CertAuthority", "High",
                f"[AD CS ESC8] coerced NTLM →[RelayTo]→ web enrollment on {ca_name}",
                (f"The HTTP web enrollment endpoint on {ca_name} accepts relayed NTLM authentication; "
                 f"coerced machine accounts (including DCs) can be relayed into real certificates.")))

    return paths


# ── Simulator finding-fixers ─────────────────────────────────────────────────

def _make_fixer(kind: str) -> Callable[[Dict, Dict], None]:
    def _fixer(finding: Dict, ctx: Dict) -> None:
        dn = finding.get("adcs_dn") or ""
        if not dn:
            # fall back: last affected object is the template/CA name
            affected = finding.get("affected_objects") or []
            dn = affected[-1] if affected else ""
        if dn:
            ADCS_CONFIG_APPLIERS[kind](ctx, dn)
    return _fixer


ADCS_FINDING_FIXERS: Dict[str, Callable[[Dict, Dict], None]] = {
    ftype: _make_fixer(kind) for ftype, kind in {
        "adcs_esc1": "adcs_supply_subject",
        "adcs_esc2": "adcs_any_purpose",
        "adcs_esc3": "adcs_agent_template",
        "adcs_esc4": "adcs_template_acl",
        "adcs_esc5": "adcs_ca_acl",
        "adcs_esc6": "adcs_san_flag",
        "adcs_esc7": "adcs_ca_acl",
        "adcs_esc8": "adcs_web_enrollment",
        "adcs_esc9": "adcs_security_extension",
        "adcs_esc13": "adcs_oid_link",
        "adcs_esc15": "adcs_supply_subject",
    }.items()
}


# ── Registry wiring (safe to run on every import) ─────────────────────────────
# fixitems.CONFIG_APPLIERS and hardening_fixes.FINDING_FIXERS are created by
# other modules; register the AD CS entries here so simulator fixes work no
# matter the import order.
try:
    import fixitems as _fixitems
    if hasattr(_fixitems, "CONFIG_APPLIERS"):
        import adcs_kb as _adcs_kb
        _fixitems.CONFIG_APPLIERS.update(_adcs_kb.ADCS_CONFIG_APPLIERS)
except ImportError:  # pragma: no cover
    pass
try:
    import hardening_fixes as _hardening_fixes
    _hardening_fixes.FINDING_FIXERS.update(ADCS_FINDING_FIXERS)
except ImportError:  # pragma: no cover
    pass
