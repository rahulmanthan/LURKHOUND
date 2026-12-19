"""Deny permissions, account hygiene, built-in groups, AD CS ESC9/13/14/15, trusts, GPO chains, evidence."""
import os
import sys
from datetime import datetime, timedelta, timezone

import networkx as nx

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

from acl_rights import rights_from_descriptor, rights_with_evidence  # noqa: E402
import hygiene  # noqa: E402
import adcs  # noqa: E402
from sd_parser import mask_to_rights, GUID_ENROLL  # noqa: E402
from trust_rules import classify_attributes, classify_sharphound  # noqa: E402
from graph_builder import _add_gpo_control_edges, _add_trust_edges  # noqa: E402
from attack_paths import detect_domain_admin_paths, detect_trust_paths, _path_to_edges  # noqa: E402
from evidence import add_finding_verification, verify_command  # noqa: E402

DOM = "S-1-5-21-1111-2222-3333"
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def _ace(sid, mask=0xF01FF, kind="allow", guid=None, flags=0):
    return {"sid": sid, "ace_type": kind, "mask": mask, "flags": flags,
            "object_type_guid": guid, "inherited_object_type_guid": None}


# ── Deny permissions ─────────────────────────────────────────────────────────

def test_explicit_deny_blocks_the_allow_that_follows():
    sid = f"{DOM}-1105"
    dacl = [_ace(sid, 0x00040000 | 0x00080000, "deny"),      # deny WriteDACL + WriteOwner
            _ace(sid, 0x00040000 | 0x00080000 | 0x20)]        # allow WriteDACL + WriteOwner + WriteProperty
    assert rights_from_descriptor({"dacl": dacl}, "user") == [(sid, "GenericWrite")]


def test_deny_after_allow_does_not_block():
    sid = f"{DOM}-1105"
    dacl = [_ace(sid, 0x00040000), _ace(sid, 0x00040000, "deny", flags=0x10)]   # inherited deny comes later
    assert rights_from_descriptor({"dacl": dacl}, "user") == [(sid, "WriteDACL")]


def test_deny_for_everyone_applies_to_every_principal():
    sid = f"{DOM}-1105"
    dacl = [_ace("S-1-1-0", 0x00040000, "deny"), _ace(sid, 0x00040000)]
    assert rights_from_descriptor({"dacl": dacl}, "user") == []


def test_scoped_deny_only_blocks_its_property():
    sid, member = f"{DOM}-1105", "bf9679c0-0de6-11d0-a285-00aa003049e2"
    dacl = [_ace(sid, 0x20, "deny", guid=member), _ace(sid, 0x20)]
    # all-properties write minus the member attribute is still a broad write
    assert (sid, "GenericWrite") in rights_from_descriptor({"dacl": dacl}, "group")


def test_rights_carry_their_evidence():
    sid = f"{DOM}-1105"
    [(s, right, ev)] = rights_with_evidence({"dacl": [_ace(sid, 0x00040000, flags=0x10)]}, "user")
    assert right == "WriteDACL" and ev["kind"] == "ace" and ev["ace"] == "Allow"
    assert ev["mask"] == "0x00040000" and ev["inherited"] is True and ev["sid"] == sid


# ── Account hygiene ──────────────────────────────────────────────────────────

def _user(sam, rid, **attrs):
    a = {"userAccountControl": "512"}
    a.update(attrs)
    return {"dn": f"CN={sam},CN=USERS,DC=CORP,DC=LOCAL", "sam_account_name": sam, "sid": f"{DOM}-{rid}",
            "object_type": "User", "description": attrs.pop("description", ""), "attributes": a}


def test_password_in_description_is_found_and_masked():
    u = _user("SQLSERVICE", 1110)
    u["description"] = "SQL svc - password is MYpassword123#"
    [f] = hygiene.detect_password_in_description([u], [])
    assert f["finding_type"] == "password_in_description" and "SQLSERVICE" in f["affected_objects"]
    assert "MYpassword123#" not in str(f) and "MY" in f["evidence"][0]["value"]
    assert hygiene.detect_password_in_description([_user("BOB", 1111)], []) == []


def test_rc4_service_accounts_only_when_attribute_collected():
    spn = {"servicePrincipalName": ["MSSQL/sql01"]}
    old_scan = _user("SVC1", 1201, **spn)                                         # attribute absent
    rc4 = _user("SVC2", 1202, **spn, **{"msDS-SupportedEncryptionTypes": ""})      # not set -> RC4
    aes = _user("SVC3", 1203, **spn, **{"msDS-SupportedEncryptionTypes": "24"})    # AES only
    found = hygiene.detect_weak_kerberos_encryption([old_scan, rc4, aes], [])
    assert len(found) == 1 and found[0]["affected_objects"] == ["SVC2"]


def test_stale_and_never_used_accounts():
    old = _user("OLD", 1301, last_logon=(NOW - timedelta(days=400)).isoformat())
    never = _user("NEVER", 1302, last_logon="", when_created=(NOW - timedelta(days=200)).isoformat())
    fresh = _user("NEW", 1303, last_logon="", when_created=(NOW - timedelta(days=5)).isoformat())
    [f] = hygiene.detect_stale_enabled_users([old, never, fresh], now=NOW)
    assert sorted(f["affected_objects"]) == ["NEVER", "OLD"]


def test_admincount_orphans_and_old_admin_passwords():
    admin = _user("TSTARK", 1401, adminCount="1", pwd_last_set=(NOW - timedelta(days=500)).isoformat())
    orphan = _user("FORMERADMIN", 1402, adminCount="1")
    da = {"dn": "CN=DOMAIN ADMINS,CN=USERS,DC=CORP,DC=LOCAL", "sam_account_name": "Domain Admins",
          "object_type": "Group", "members": [admin["dn"]], "attributes": {}}
    [o] = hygiene.detect_admincount_orphans([admin, orphan], [da])
    assert o["affected_objects"] == ["FORMERADMIN"]
    [p] = hygiene.detect_privileged_old_passwords([admin, orphan], [da], now=NOW)
    assert p["affected_objects"] == ["TSTARK"]


def test_guest_and_sid_history():
    guest = _user("Guest", 501)
    assert hygiene.detect_guest_enabled([guest])
    assert not hygiene.detect_guest_enabled([_user("Guest", 501, userAccountControl="514")])
    migrated = _user("MIGRATED", 1501, sid_history=["S-1-5-21-9-9-9-1104"])
    backdoor = _user("BACKDOOR", 1502, sid_history=[f"{DOM}-512"])
    assert hygiene.detect_sid_history([migrated], DOM)[0]["severity"] == "High"
    assert hygiene.detect_sid_history([migrated, backdoor], DOM)[0]["severity"] == "Critical"


def test_weak_certificate_mapping_esc14():
    weak = _user("ALICE", 1601, altSecurityIdentities=["X509:<I>DC=local,DC=corp,CN=CA<S>CN=alice"])
    strong = _user("BOB", 1602, altSecurityIdentities=["X509:<I>DC=local,DC=corp,CN=CA<SR>1200000000"])
    [f] = hygiene.detect_weak_certificate_mapping([weak, strong])
    assert f["finding_type"] == "adcs_esc14" and f["affected_objects"] == ["ALICE"]


# ── Built-in groups ──────────────────────────────────────────────────────────

def _group(name, members):
    return {"dn": f"CN={name.upper()},CN=USERS,DC=CORP,DC=LOCAL", "sam_account_name": name,
            "object_type": "Group", "members": members, "attributes": {}}


def test_dangerous_builtin_groups():
    assert hygiene.detect_dnsadmins([_group("DnsAdmins", [])]) == []
    assert hygiene.detect_dnsadmins([_group("DnsAdmins", ["CN=HELPDESK1,CN=USERS,DC=CORP,DC=LOCAL"])])
    ea_default = _group("Enterprise Admins", ["CN=Administrator,CN=Users,DC=CORP,DC=LOCAL"])
    assert hygiene.detect_tier0_groups_not_empty([ea_default]) == []          # built-in Administrator only
    ea_used = _group("Enterprise Admins", ["CN=Administrator,CN=Users,DC=CORP,DC=LOCAL", "CN=TSTARK,CN=USERS,DC=CORP,DC=LOCAL"])
    assert hygiene.detect_tier0_groups_not_empty([ea_used])[0]["affected_objects"] == ["TSTARK"]
    pre = _group("Pre-Windows 2000 Compatible Access",
                 ["CN=S-1-5-7,CN=ForeignSecurityPrincipals,DC=CORP,DC=LOCAL"])
    assert hygiene.detect_pre2000_compatible_access([pre])[0]["severity"] == "High"
    msol = _user("MSOL_0123abcd", 1701)
    assert hygiene.detect_entra_connect_accounts([msol])[0]["finding_type"] == "entra_connect_accounts"


# ── AD CS ESC9 / ESC13 / ESC15 ────────────────────────────────────────────────

def _template(name, **kw):
    du = {"sid": f"{DOM}-513", "principal": "DOMAIN USERS", "type": "allow", "rights": mask_to_rights(0x130, GUID_ENROLL)}
    t = {"name": name, "dn": f"CN={name},CN=Certificate Templates", "enabled": True, "schema_version": 2,
         "ekus": ["1.3.6.1.5.5.7.3.2"], "enrollee_supplies_subject": False, "requires_manager_approval": False,
         "authorized_signatures_required": 0, "security": {"owner": f"{DOM}-519", "aces": [du]}}
    t.update(kw)
    return t


def _types(raw):
    data = adcs.normalize_adcs(dict({"checked": True, "cas": []}, **raw))
    return {f["finding_type"] for f in adcs.run_adcs_detections(data, [], [])}, adcs.detect_adcs_paths(data, [], [])


def test_esc9_no_security_extension():
    types, _ = _types({"templates": [_template("NOSEC", enrollment_flag=0x80000)]})
    assert "adcs_esc9" in types
    types, _ = _types({"templates": [_template("NORMAL")]})
    assert "adcs_esc9" not in types


def test_esc13_issuance_policy_linked_to_admin_group():
    t = _template("LINKED", issuance_policies=["1.3.6.1.4.1.311.21.8.1.2"])
    links = {"1.3.6.1.4.1.311.21.8.1.2": {"group_dn": "CN=Domain Admins,CN=Users,DC=CORP,DC=LOCAL", "policy": "HighAssurance"}}
    types, paths = _types({"templates": [t], "oid_group_links": links})
    assert "adcs_esc13" in types
    assert any(p["path_type"] == "adcs_esc13" and p["target"] == "DOMAIN ADMINS" and p["severity"] == "Critical" for p in paths)


def test_esc15_v1_template_with_supplied_subject():
    web = _template("WEBSERVER", schema_version=1, enrollee_supplies_subject=True, ekus=["1.3.6.1.5.5.7.3.1"])
    types, paths = _types({"templates": [web]})
    assert "adcs_esc15" in types and "adcs_esc1" not in types
    assert any(p["path_type"] == "adcs_esc15" for p in paths)


# ── Trusts ───────────────────────────────────────────────────────────────────

def test_trust_classification():
    assert classify_attributes(0x20) == {"trust_scope": "within_forest", "sid_history_allowed": True}
    assert classify_attributes(0x8) == {"trust_scope": "forest", "sid_history_allowed": False}
    assert classify_attributes(0x8 | 0x40)["sid_history_allowed"] is True
    assert classify_attributes(0x4)["sid_history_allowed"] is False      # quarantined external trust
    assert classify_attributes(0x0)["sid_history_allowed"] is True       # external trust, filtering off
    assert classify_sharphound("ParentChild", True)["trust_scope"] == "within_forest"
    assert classify_sharphound("External", False)["sid_history_allowed"] is True


def test_trust_path_only_when_their_accounts_can_sign_in():
    G = nx.DiGraph()
    G.add_node("DC=CORP,DC=LOCAL", sam="CORP.LOCAL", object_type="Domain", is_hvt=True)
    _add_trust_edges(G, [
        {"trust_partner": "PARTNER.COM", "trust_direction": "Bidirectional", "trust_scope": "external", "sid_history_allowed": True},
        {"trust_partner": "OUTSIDE.COM", "trust_direction": "Inbound", "trust_scope": "external", "sid_history_allowed": True},
        {"trust_partner": "SAFE.COM", "trust_direction": "Outbound", "trust_scope": "forest", "sid_history_allowed": False},
    ])
    paths = detect_trust_paths(G)
    assert [p["source"] for p in paths] == ["PARTNER.COM"] and paths[0]["severity"] == "Critical"


# ── GPO chains ───────────────────────────────────────────────────────────────

def test_gpo_edit_rights_reach_objects_in_linked_ous():
    G = nx.DiGraph()
    dc_dn = "CN=HYDRA-DC,OU=DOMAIN CONTROLLERS,DC=CORP,DC=LOCAL"
    gpo = "CN={31B2F340},CN=POLICIES,CN=SYSTEM,DC=CORP,DC=LOCAL"
    G.add_node("U", sam="FCASTLE", object_type="User")
    G.add_node(gpo, sam="DC Baseline", object_type="GPO")
    G.add_node(dc_dn, sam="HYDRA-DC", object_type="Computer", is_domain_controller=True, is_hvt=True)
    G.add_edge("U", gpo, edge_type="GenericWrite")
    ous = [{"dn": "OU=Domain Controllers,DC=CORP,DC=LOCAL", "linked_gpos": [{"dn": gpo}]}]
    _add_gpo_control_edges(G, ous, [{"dn": dc_dn, "object_type": "Computer", "sam_account_name": "HYDRA-DC$"}])
    assert G.edges[gpo, dc_dn]["edge_type"] == "GPOControls"
    [p] = [p for p in detect_domain_admin_paths(G) if p["source"] == "FCASTLE"]
    assert p["path"] == ["FCASTLE", "DC Baseline", "HYDRA-DC"]


# ── Evidence and verification ────────────────────────────────────────────────

def test_path_edges_carry_evidence_and_dns():
    G = nx.DiGraph()
    G.add_node("A", sam="ALICE", object_type="User")
    G.add_node("G", sam="IT", object_type="Group")
    G.add_edge("A", "G", edge_type="MemberOf")
    [e] = _path_to_edges(G, ["A", "G"])
    assert e["from_dn"] == "A" and e["to_dn"] == "G"
    assert e["evidence"] == {"kind": "attribute", "object": "G", "attribute": "member", "value": "A"}


def test_verify_commands_are_read_only():
    cmds = [verify_command(t, "ALICE", "HYDRA-DC", "CN=X,DC=CORP,DC=LOCAL", {})
            for t in ("MemberOf", "GenericAll", "DCSync", "AdminTo", "HasSession", "GPOControls", "SIDHistoryTrust")]
    findings = [{"finding_type": "generic_all_on_user", "affected_objects": ["PPARKER", "TSTARK"]},
                {"finding_type": "krbtgt_password_age", "affected_objects": ["KRBTGT"]}]
    add_finding_verification(findings)
    cmds += [f["verify"] for f in findings]
    assert all(cmds)
    for c in cmds:
        for verb in ("Set-", "Add-", "Remove-", "New-", "Reset", "Disable-", "Enable-", "Clear-"):
            assert verb not in c, c


def test_password_phrasings_and_false_friends():
    def hit(text):
        u = _user("X", 1801); u["description"] = text
        return bool(hygiene.detect_password_in_description([u], []))
    assert hit("Password id Password123")           # seen in a real lab (typo for "is")
    assert hit("pwd=Summer2024!") and hit("Password: hunter2") and hit("the password is Winter#1")
    assert not hit("Password never expires") and not hit("Reset password via helpdesk")
    assert not hit("Built-in account for administering the computer/domain")


def test_nested_groups_report_only_non_default_nesting():
    from misconfig_detector import detect_nested_group_escalation
    da = _group("Domain Admins", ["CN=AVENGERS-IT,CN=USERS,DC=CORP,DC=LOCAL"])
    admins = _group("Administrators", [da["dn"], "CN=ENTERPRISE ADMINS,CN=USERS,DC=CORP,DC=LOCAL"])
    ea = _group("Enterprise Admins", [])
    denied = _group("Denied RODC Password Replication Group", [da["dn"], ea["dn"]])
    it = _group("AVENGERS-IT", ["CN=SROGERS,CN=USERS,DC=CORP,DC=LOCAL"])
    found = detect_nested_group_escalation(nx.DiGraph(), [da, admins, ea, denied, it])
    assert [f["title"] for f in found] == ["Group AVENGERS-IT is nested inside Domain Admins"]
    assert found[0]["severity"] == "High"
