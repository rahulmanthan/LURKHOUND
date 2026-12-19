"""Attack chains and default-install noise.

Covers the problems seen on a fresh lab domain (MARVEL.local):
* certificate templates flagged ESC4 because Windows' default "Enroll" ACE also carries a write bit
* Account Operators' default full control reported as dozens of findings and paths, although the group was empty
* attack paths reported one hop at a time instead of as complete chains
"""
import os
import sys

import networkx as nx

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

from sd_parser import mask_to_rights, GUID_ENROLL, GUID_AUTOENROLL  # noqa: E402
from acl_rights import rights_from_descriptor  # noqa: E402
from attack_paths import detect_domain_admin_paths, detect_lateral_movement, run_full_discovery  # noqa: E402
from exposure import detect_operator_group_members  # noqa: E402
import adcs  # noqa: E402

DOM = "S-1-5-21-1111-2222-3333"


# ── certificate templates ───────────────────────────────────────────────────

def test_default_enroll_ace_is_not_write_access():
    # Default User / Machine / EFS templates: Domain Users / Domain Computers get mask 0x130
    # (ReadProperty | WriteProperty | ControlAccess) scoped to the Enroll extended right.
    assert mask_to_rights(0x130, GUID_ENROLL) == ["Enroll"]
    assert mask_to_rights(0x130, GUID_AUTOENROLL) == ["AutoEnroll"]


def test_real_template_writes_are_still_seen():
    assert "WriteProperty" in mask_to_rights(0x20)                                             # every attribute
    assert "WriteProperty" in mask_to_rights(0x20, "ea1dddc4-60ff-416e-8cc0-17cee534bce7")      # one attribute
    assert "WriteProperty" in mask_to_rights(0x40000000)                                        # GENERIC_WRITE


def _template(name, aces):
    return {"name": name, "display_name": name, "dn": f"CN={name},CN=Certificate Templates", "enabled": True,
            "schema_version": 1, "ekus": ["1.3.6.1.5.5.7.3.2"], "enrollee_supplies_subject": False,
            "requires_manager_approval": False, "authorized_signatures_required": 0,
            "security": {"owner": f"{DOM}-519", "aces": aces}}


def test_default_templates_raise_no_esc4():
    du = {"sid": f"{DOM}-513", "principal": "DOMAIN USERS", "type": "allow", "rights": mask_to_rights(0x130, GUID_ENROLL)}
    data = adcs.normalize_adcs({"checked": True, "cas": [], "templates": [_template("USER", [du])]})
    found = adcs.run_adcs_detections(data, [], [])
    assert not [f for f in found if f["finding_type"] == "adcs_esc4"]


def test_writable_template_still_raises_esc4():
    du = {"sid": f"{DOM}-513", "principal": "DOMAIN USERS", "type": "allow", "rights": mask_to_rights(0x20)}
    data = adcs.normalize_adcs({"checked": True, "cas": [], "templates": [_template("VULN", [du])]})
    found = adcs.run_adcs_detections(data, [], [])
    assert [f for f in found if f["finding_type"] == "adcs_esc4"]


# ── operator groups ─────────────────────────────────────────────────────────

def _ace(sid, mask=0xF01FF):
    return {"sid": sid, "ace_type": "allow", "mask": mask, "flags": 0,
            "object_type_guid": None, "inherited_object_type_guid": None}


def test_operator_groups_default_control_is_by_design():
    for sid in ("S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551"):
        assert rights_from_descriptor({"dacl": [_ace(sid)]}, "group") == []
    # an ordinary group with the same ACE is still reported
    assert rights_from_descriptor({"dacl": [_ace(f"{DOM}-1105")]}, "group") == [(f"{DOM}-1105", "GenericAll")]


def test_operator_group_members_reported_once_and_only_when_populated():
    G = nx.DiGraph()
    G.add_node("AO", sam="ACCOUNT OPERATORS", object_type="Group")
    G.add_node("BO", sam="BACKUP OPERATORS", object_type="Group")
    assert detect_operator_group_members(G) == []
    G.add_node("U", sam="HELPDESK1", object_type="User")
    G.add_edge("U", "AO", edge_type="MemberOf")
    found = detect_operator_group_members(G)
    assert len(found) == 1 and found[0]["finding_type"] == "operator_group_members"
    assert "HELPDESK1" in found[0]["affected_objects"]


# ── attack chains ───────────────────────────────────────────────────────────

def _lab():
    """FCASTLE is local admin on THEPUNISHER, where ADMINISTRATOR is signed in (SharpHound data)."""
    G = nx.DiGraph()
    G.add_node("FC", sam="FCASTLE", object_type="User")
    G.add_node("PP", sam="PPARKER", object_type="User")
    G.add_node("ADM", sam="ADMINISTRATOR", object_type="User", is_admin=True)
    G.add_node("PUN", sam="THEPUNISHER", object_type="Computer")
    G.add_node("DC", sam="HYDRA-DC", object_type="Computer", is_domain_controller=True, is_hvt=True)
    G.add_node("DA", sam="DOMAIN ADMINS", object_type="Group", is_hvt=True)
    G.add_edge("FC", "PUN", edge_type="AdminTo")
    G.add_edge("PUN", "ADM", edge_type="HasSession")
    G.add_edge("ADM", "DA", edge_type="MemberOf")
    G.add_edge("DA", "DC", edge_type="AdminTo")
    return G


def test_full_chain_through_a_session():
    paths = detect_domain_admin_paths(_lab())
    fc = [p for p in paths if p["source"] == "FCASTLE"]
    assert len(fc) == 1
    assert fc[0]["path"] == ["FCASTLE", "THEPUNISHER", "ADMINISTRATOR", "DOMAIN ADMINS"] and fc[0]["length"] == 3
    assert [e["type"] for e in fc[0]["edges"]] == ["AdminTo", "HasSession", "MemberOf"]


def test_admins_and_dead_ends_are_not_attack_sources():
    sources = {p["source"] for p in detect_domain_admin_paths(_lab())}
    assert "ADMINISTRATOR" not in sources        # already Tier 0 by membership: a finding, not an attack
    assert "PPARKER" not in sources              # no route
    assert "THEPUNISHER" in sources              # compromising the host is enough (session -> admin)


def test_everyone_groups_are_sources():
    G = _lab()
    G.add_node("DU", sam="DOMAIN USERS", object_type="Group", sid=f"{DOM}-513")
    G.add_node("IT", sam="IT-SUPPORT", object_type="Group")
    G.add_edge("DU", "IT", edge_type="GenericAll")
    G.add_edge("IT", "DA", edge_type="MemberOf")
    du = [p for p in detect_domain_admin_paths(G) if p["source"] == "DOMAIN USERS"]
    assert du and du[0]["path"] == ["DOMAIN USERS", "IT-SUPPORT", "DOMAIN ADMINS"]


def test_admin_rights_on_a_dc_are_reported_once():
    paths = run_full_discovery(_lab(), [])
    to_dc = [p for p in paths if p["target"] == "HYDRA-DC" and p["source"] == "DOMAIN ADMINS"]
    assert len(to_dc) == 1 and to_dc[0]["path_type"] == "dcsync_risk"
    assert not [p for p in detect_lateral_movement(_lab()) if p["target"] == "HYDRA-DC"]
