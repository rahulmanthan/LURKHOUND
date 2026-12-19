"""
AD CS LDAP collection
=====================
Enumerates certificate templates and enrollment services (CAs) from the
Configuration naming context. Written in the same defensive style as
enumerate_laps in ldap_enum.py:

* Every query is wrapped so a domain WITHOUT AD CS (or a bind account that
  cannot read the Configuration partition) returns {"checked": False, ...},
  which downstream code treats as *unknown* - never as a finding.
* `checked` is True only when the template container query succeeded.
* Settings that plain LDAP cannot see (EDITF_ATTRIBUTESUBJECTALTNAME2, web
  enrollment) are reported as None (unknown), mirroring the README's stance
  on GPO/registry state.
"""
import logging
from typing import Any, Dict, List, Optional

from ldap3 import Connection, SUBTREE

from sd_parser import security_from_sd

logger = logging.getLogger(__name__)

# msPKI-Certificate-Name-Flag
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x00000001
# msPKI-Enrollment-Flag
CT_FLAG_PEND_ALL_REQUESTS = 0x00000002

EKU_ENROLLMENT_AGENT = "1.3.6.1.4.1.311.20.2.1"
AUTH_EKUS = {"1.3.6.1.5.5.7.3.2", "1.3.6.1.5.2.3.4", "1.3.6.1.4.1.311.20.2.2", "2.5.29.37.0"}

# LDAP_SERVER_SD_FLAGS_OID asking for OWNER + DACL only (avoids needing SACL rights)
_SD_FLAGS_CONTROL = ('1.2.840.113556.1.4.801', True, b'\x30\x03\x02\x01\x07')

TEMPLATE_ATTRIBUTES = [
    "cn", "displayName", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag",
    "msPKI-RA-Signature", "pKIExtendedKeyUsage", "msPKI-Template-Schema-Version",
    "msPKI-Certificate-Policy", "nTSecurityDescriptor",
]
OID_ATTRIBUTES = ["displayName", "msPKI-Cert-Template-OID", "msDS-OIDToGroupLink"]
CA_ATTRIBUTES = ["cn", "dNSHostName", "certificateTemplates", "nTSecurityDescriptor"]


def _int_of(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _list_of(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [str(value)]


def _attr(entry: Any, name: str) -> Any:
    try:
        return entry[name].value
    except Exception:
        return None


def _raw_sd(entry: Any) -> Optional[bytes]:
    try:
        raw = entry["nTSecurityDescriptor"].raw_values
        return raw[0] if raw else None
    except Exception:
        return None


def _search(conn: Connection, base: str, flt: str, attrs: List[str]) -> Optional[list]:
    """Paged search that tries the SD-flags control first, then without. None on failure."""
    for controls in ([_SD_FLAGS_CONTROL], None):
        try:
            conn.search(search_base=base, search_filter=flt, search_scope=SUBTREE,
                        attributes=attrs, paged_size=500, controls=controls)
            if conn.result and conn.result.get("result") == 0:
                return list(conn.entries)
        except Exception as e:
            logger.info(f"AD CS search under {base} failed ({'with' if controls else 'without'} SD control): {e}")
    return None


def enumerate_adcs(conn: Connection, base_dn: str) -> Dict[str, Any]:
    """Collect certificate templates and enrollment services. Never raises."""
    out: Dict[str, Any] = {"checked": False, "cas": [], "templates": []}
    try:
        config_base = "CN=Configuration," + base_dn
        pks_base = "CN=Public Key Services,CN=Services," + config_base

        # ── Templates ────────────────────────────────────────────────────────
        tmpl_entries = _search(
            conn, "CN=Certificate Templates," + pks_base,
            "(objectClass=pKICertificateTemplate)", TEMPLATE_ATTRIBUTES)
        if tmpl_entries is None:
            logger.info("AD CS template container not readable - AD CS state is unknown")
            return out
        out["checked"] = True

        for e in tmpl_entries:
            try:
                name = str(_attr(e, "cn") or "")
                name_flag = _int_of(_attr(e, "msPKI-Certificate-Name-Flag"))
                enroll_flag = _int_of(_attr(e, "msPKI-Enrollment-Flag"))
                ekus = _list_of(_attr(e, "pKIExtendedKeyUsage"))
                out["templates"].append({
                    "name": name,
                    "display_name": str(_attr(e, "displayName") or name),
                    "dn": str(e.entry_dn),
                    "enabled": False,  # set below from CA certificateTemplates
                    "schema_version": _int_of(_attr(e, "msPKI-Template-Schema-Version"), 1),
                    "ekus": ekus,
                    "enrollee_supplies_subject": bool(name_flag & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT),
                    "requires_manager_approval": bool(enroll_flag & CT_FLAG_PEND_ALL_REQUESTS),
                    "authorized_signatures_required": _int_of(_attr(e, "msPKI-RA-Signature")),
                    "enrollment_agent_eku": EKU_ENROLLMENT_AGENT in ekus,
                    "authentication_eku": not ekus or bool(set(ekus) & AUTH_EKUS),
                    "enrollment_flag": enroll_flag,
                    "issuance_policies": _list_of(_attr(e, "msPKI-Certificate-Policy")),
                    "security": security_from_sd(_raw_sd(e)),
                })
            except Exception as ex:
                logger.info(f"Skipping unparsable certificate template: {ex}")

        # ── Enrollment services (CAs) ────────────────────────────────────────
        published: set = set()
        ca_entries = _search(
            conn, "CN=Enrollment Services," + pks_base,
            "(objectClass=pKIEnrollmentService)", CA_ATTRIBUTES)
        for e in (ca_entries or []):
            try:
                templates = [t.upper() for t in _list_of(_attr(e, "certificateTemplates"))]
                published.update(templates)
                out["cas"].append({
                    "name": str(_attr(e, "cn") or ""),
                    "dn": str(e.entry_dn),
                    "dns_hostname": str(_attr(e, "dNSHostName") or ""),
                    "flags": 0,
                    # Registry/IIS state is not visible over LDAP → unknown, never assumed.
                    "user_specified_san_enabled": None,
                    "web_enrollment": None,
                    "security": security_from_sd(_raw_sd(e)),
                })
            except Exception as ex:
                logger.info(f"Skipping unparsable enrollment service: {ex}")

        for t in out["templates"]:
            t["enabled"] = t["name"].upper() in published

        # ── Issuance policies linked to groups (ESC13) ───────────────────────
        out["oid_group_links"] = {}
        for e in (_search(conn, "CN=OID," + pks_base, "(msDS-OIDToGroupLink=*)", OID_ATTRIBUTES) or []):
            oid, group = str(_attr(e, "msPKI-Cert-Template-OID") or ""), str(_attr(e, "msDS-OIDToGroupLink") or "")
            if oid and group:
                out["oid_group_links"][oid] = {"group_dn": group, "policy": str(_attr(e, "displayName") or oid)}

        logger.info(f"AD CS enumeration: {len(out['templates'])} templates "
                    f"({sum(1 for t in out['templates'] if t['enabled'])} published), "
                    f"{len(out['cas'])} enrollment services")
    except Exception as e:
        logger.warning(f"AD CS enumeration error: {e}")
    return out
