"""
BloodHound Data Import/Export — Feature 4.
Export session data to BloodHound-compatible JSON format.
Import SharpHound JSON collection data.
"""
import logging
from typing import Any, Dict

logger = logging.getLogger(__name__)

# BloodHound JSON format version
BH_VERSION = 5


def export_bloodhound(session_data: Dict[str, Any]) -> Dict:
    """Export session data to BloodHound-compatible JSON format."""
    users = session_data.get("users", [])
    groups = session_data.get("groups", [])
    computers = session_data.get("computers", [])
    domain = session_data.get("summary", {}).get("domain", "UNKNOWN")

    bh_users = []
    for u in users:
        sam = u.get("sam_account_name", "")
        attrs = u.get("attributes", {})
        bh_users.append({
            "ObjectIdentifier": u.get("sid", ""),
            "Properties": {
                "name": f"{sam}@{domain}".upper(),
                "domain": domain.upper(),
                "samaccountname": sam,
                "displayname": u.get("display_name", sam),
                "description": u.get("description", ""),
                "enabled": not attrs.get("is_disabled", False),
                "admincount": attrs.get("is_admin", False),
                "hasspn": attrs.get("has_spn", False),
                "dontreqpreauth": attrs.get("is_asrep_roastable", False),
                "pwdneverexpires": attrs.get("is_password_never_expires", False),
            },
            "MemberOf": [{"ObjectIdentifier": dn} for dn in u.get("member_of", [])],
            "Aces": [],
        })

    bh_groups = []
    for g in groups:
        sam = g.get("sam_account_name", "")
        bh_groups.append({
            "ObjectIdentifier": g.get("sid", ""),
            "Properties": {
                "name": f"{sam}@{domain}".upper(),
                "domain": domain.upper(),
                "samaccountname": sam,
                "description": g.get("description", ""),
                "admincount": g.get("attributes", {}).get("is_admin", False),
            },
            "Members": [{"ObjectIdentifier": dn, "ObjectType": "User"} for dn in g.get("members", [])],
            "Aces": [],
        })

    bh_computers = []
    for c in computers:
        sam = c.get("sam_account_name", "")
        attrs = c.get("attributes", {})
        bh_computers.append({
            "ObjectIdentifier": c.get("sid", ""),
            "Properties": {
                "name": f"{sam}.{domain}".upper(),
                "domain": domain.upper(),
                "samaccountname": sam,
                "operatingsystem": attrs.get("os", ""),
                "enabled": True,
                "haslaps": False,
                "unconstraineddelegation": attrs.get("is_trusted_for_delegation", False),
                "allowedtodelegate": attrs.get("allowed_to_delegate_to", []),
            },
            "MemberOf": [{"ObjectIdentifier": dn} for dn in c.get("member_of", [])],
            "Aces": [],
        })

    # Map ACLs to Aces arrays
    dn_to_sid = {u.get("dn", "").upper(): u.get("sid", "") for u in users}
    dn_to_sid.update({g.get("dn", "").upper(): g.get("sid", "") for g in groups})
    dn_to_sid.update({c.get("dn", "").upper(): c.get("sid", "") for c in computers})

    acls = session_data.get("acls", [])
    for acl in acls:
        target_dn = acl.get("target", "").upper()
        source_dn = acl.get("source", "").upper()
        source_sid = dn_to_sid.get(source_dn)

        if not source_sid:
            continue

        ace_entry = {
            "PrincipalSID": source_sid,
            "PrincipalType": acl.get("source_type", "User"),
            "RightName": acl.get("permission", "GenericAll"),
            "IsInherited": False
        }

        # Find the target object and append to its Aces
        for bh_u in bh_users:
            if dn_to_sid.get(target_dn) == bh_u["ObjectIdentifier"]:
                bh_u["Aces"].append(ace_entry)
        for bh_g in bh_groups:
            if dn_to_sid.get(target_dn) == bh_g["ObjectIdentifier"]:
                bh_g["Aces"].append(ace_entry)
        for bh_c in bh_computers:
            if dn_to_sid.get(target_dn) == bh_c["ObjectIdentifier"]:
                bh_c["Aces"].append(ace_entry)

    return {
        "meta": {
            "methods": 0,
            "type": "sessions",
            "count": len(bh_users) + len(bh_groups) + len(bh_computers),
            "version": BH_VERSION,
        },
        "data": {
            "users": bh_users,
            "groups": bh_groups,
            "computers": bh_computers,
        }
    }


def import_bloodhound(bh_data: Any) -> Dict[str, Any]:
    """Import BloodHound / SharpHound JSON (one document, a list of documents, or the old combined shape)."""
    from sharphound_import import import_documents
    docs = bh_data if isinstance(bh_data, list) else [bh_data]
    return import_documents([d for d in docs if isinstance(d, dict)])
