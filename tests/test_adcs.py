"""Tests for AD CS (ESC1-ESC8) detection: SD parser, detectors, paths, fixers, registration."""
import copy
import os
import struct
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import adcs  # noqa: E402  (import also registers adcs_kb everywhere)
import sd_parser  # noqa: E402
from adcs import run_adcs_detections, detect_adcs_paths, normalize_adcs, ADCS_FINDING_FIXERS  # noqa: E402
from adcs_kb import ADCS_CONFIG_APPLIERS, ADCS_PLAYBOOKS, ADCS_STAGE_STEPS  # noqa: E402
from walkthrough import build_walkthrough  # noqa: E402
import walkthrough_kb  # noqa: E402
import mitre_mapping  # noqa: E402
import remediation  # noqa: E402


# ── Binary SD builder (test-only) ────────────────────────────────────────────

def make_sid(s: str) -> bytes:
    parts = s.split("-")
    authority = int(parts[2])
    subs = [int(p) for p in parts[3:]]
    return bytes([1, len(subs)]) + authority.to_bytes(6, "big") + b"".join(
        struct.pack("<I", x) for x in subs)


def make_ace(sid: str, mask: int, ace_type: int = 0x00, object_guid: str = None) -> bytes:
    sid_b = make_sid(sid)
    if ace_type in (0x05, 0x06):
        flags = 0x1 if object_guid else 0x0
        guid_b = b""
        if object_guid:
            p = object_guid.split("-")
            guid_b = struct.pack("<IHH", int(p[0], 16), int(p[1], 16), int(p[2], 16)) \
                     + bytes.fromhex(p[3]) + bytes.fromhex(p[4])
        body = struct.pack("<II", mask, flags) + guid_b + sid_b
    else:
        body = struct.pack("<I", mask) + sid_b
    return bytes([ace_type, 0x00]) + struct.pack("<H", 4 + len(body)) + body


def make_sd(owner_sid: str, aces: list) -> bytes:
    acl_body = b"".join(aces)
    acl = bytes([2, 0]) + struct.pack("<HHH", 8 + len(acl_body), len(aces), 0) + acl_body
    owner = make_sid(owner_sid)
    # header(20) + dacl + owner
    off_dacl, off_owner = 20, 20 + len(acl)
    header = bytes([1, 0]) + struct.pack("<H", 0x8004) + struct.pack("<IIII", off_owner, 0, 0, off_dacl)
    return header + acl + owner


DA_SID = "S-1-5-21-111-222-333-512"
DU_SID = "S-1-5-21-111-222-333-513"
USER_SID = "S-1-5-21-111-222-333-1104"
GUID_ENROLL = "0e10c968-78fb-11d2-90d4-00c04f79dc55"


# ── sd_parser ────────────────────────────────────────────────────────────────

def test_sd_parser_owner_and_plain_ace():
    sd = make_sd(DA_SID, [make_ace(DU_SID, 0x10000000)])
    parsed = sd_parser.parse_security_descriptor(sd)
    assert parsed["owner_sid"] == DA_SID
    assert len(parsed["dacl"]) == 1
    ace = parsed["dacl"][0]
    assert ace["sid"] == DU_SID and ace["ace_type"] == "allow"
    assert "GenericAll" in sd_parser.mask_to_rights(ace["mask"])


def test_sd_parser_object_ace_with_enroll_guid():
    sd = make_sd(DA_SID, [make_ace(DU_SID, 0x100, ace_type=0x05, object_guid=GUID_ENROLL)])
    parsed = sd_parser.parse_security_descriptor(sd)
    assert len(parsed["dacl"]) == 1
    ace = parsed["dacl"][0]
    assert ace["object_type_guid"] == GUID_ENROLL
    assert sd_parser.mask_to_rights(ace["mask"], ace["object_type_guid"]) == ["Enroll"]


@pytest.mark.parametrize("junk", [None, b"", b"xx", b"\x01" * 19, b"garbagegarbagegarbagegarbage",
                                   "not-bytes", 12345, make_sd(DA_SID, [make_ace(DU_SID, 0x100)])[:-5]])
def test_sd_parser_never_raises(junk):
    parsed = sd_parser.parse_security_descriptor(junk)
    assert isinstance(parsed, dict) and "owner_sid" in parsed and "dacl" in parsed


def test_mask_to_rights_variants():
    assert "WriteDacl" in sd_parser.mask_to_rights(0x40000)
    assert "WriteOwner" in sd_parser.mask_to_rights(0x80000)
    assert "WriteProperty" in sd_parser.mask_to_rights(0x20)
    assert "ControlAccess" in sd_parser.mask_to_rights(0x100)
    assert sd_parser.mask_to_rights("junk") == []


def test_security_from_sd_shape():
    sd = make_sd(DA_SID, [make_ace(DU_SID, 0x100, ace_type=0x05, object_guid=GUID_ENROLL)])
    sec = sd_parser.security_from_sd(sd, {DU_SID: "DOMAIN USERS"})
    assert sec["owner"] == DA_SID
    assert sec["aces"][0]["principal"] == "DOMAIN USERS"
    assert sec["aces"][0]["rights"] == ["Enroll"]


# ── Fixtures ─────────────────────────────────────────────────────────────────

USERS = [
    {"dn": "CN=PSPECTOR,CN=USERS,DC=M,DC=L", "sam_account_name": "PSPECTOR",
     "sid": USER_SID, "object_type": "User", "attributes": {"is_admin": False}},
    {"dn": "CN=ADMINISTRATOR,CN=USERS,DC=M,DC=L", "sam_account_name": "ADMINISTRATOR",
     "sid": "S-1-5-21-111-222-333-500", "object_type": "User", "attributes": {"is_admin": True}},
]
GROUPS = [
    {"dn": "CN=DOMAIN USERS,CN=USERS,DC=M,DC=L", "sam_account_name": "DOMAIN USERS",
     "sid": DU_SID, "object_type": "Group", "attributes": {"is_privileged": False}},
    {"dn": "CN=DOMAIN ADMINS,CN=USERS,DC=M,DC=L", "sam_account_name": "DOMAIN ADMINS",
     "sid": DA_SID, "object_type": "Group", "attributes": {"is_privileged": True}},
]

TPL_DN = "CN=VULNUSER,CN=CERTIFICATE TEMPLATES,CN=PUBLIC KEY SERVICES,CN=SERVICES,CN=CONFIGURATION,DC=M,DC=L"
CA_DN = "CN=M-CA,CN=ENROLLMENT SERVICES,CN=PUBLIC KEY SERVICES,CN=SERVICES,CN=CONFIGURATION,DC=M,DC=L"


def esc1_template(**over):
    t = {
        "name": "VULNUSER", "display_name": "Vuln User", "dn": TPL_DN,
        "enabled": True, "schema_version": 2, "ekus": ["1.3.6.1.5.5.7.3.2"],
        "enrollee_supplies_subject": True, "requires_manager_approval": False,
        "authorized_signatures_required": 0, "enrollment_agent_eku": False,
        "authentication_eku": True,
        "security": {"owner": DA_SID,
                     "aces": [{"sid": DU_SID, "principal": "DOMAIN USERS",
                               "rights": ["Enroll"], "type": "allow"}]},
    }
    t.update(over)
    return t


def make_adcs(templates=None, cas=None, checked=True):
    return normalize_adcs({"checked": checked, "templates": templates or [], "cas": cas or []})


def ftypes(findings):
    return {f["finding_type"] for f in findings}


# ── Detectors: each ESC fires ────────────────────────────────────────────────

def test_esc1_fires():
    f = run_adcs_detections(make_adcs([esc1_template()]), USERS, GROUPS)
    assert "adcs_esc1" in ftypes(f)
    esc1 = next(x for x in f if x["finding_type"] == "adcs_esc1")
    assert esc1["severity"] == "Critical"
    assert esc1["adcs_dn"] == TPL_DN
    assert "DOMAIN USERS" in esc1["affected_objects"]


def test_esc2_fires_and_escalates_with_san():
    base = esc1_template(name="ANYP", ekus=[], enrollee_supplies_subject=False, authentication_eku=False)
    f = run_adcs_detections(make_adcs([base]), USERS, GROUPS)
    esc2 = [x for x in f if x["finding_type"] == "adcs_esc2"]
    assert esc2 and esc2[0]["severity"] == "High"
    f2 = run_adcs_detections(make_adcs([esc1_template(name="ANYP2", ekus=["2.5.29.37.0"])]), USERS, GROUPS)
    esc2b = [x for x in f2 if x["finding_type"] == "adcs_esc2"]
    assert esc2b and esc2b[0]["severity"] == "Critical"


def test_esc3_fires():
    t = esc1_template(name="AGENT", ekus=["1.3.6.1.4.1.311.20.2.1"],
                      enrollee_supplies_subject=False, enrollment_agent_eku=True,
                      authentication_eku=False)
    f = run_adcs_detections(make_adcs([t]), USERS, GROUPS)
    assert "adcs_esc3" in ftypes(f)


def test_esc4_fires_on_lowpriv_write():
    t = esc1_template(name="WRITEME", enrollee_supplies_subject=False,
                      security={"owner": DA_SID, "aces": [
                          {"sid": USER_SID, "principal": "PSPECTOR",
                           "rights": ["WriteDacl"], "type": "allow"}]})
    f = run_adcs_detections(make_adcs([t]), USERS, GROUPS)
    esc4 = [x for x in f if x["finding_type"] == "adcs_esc4"]
    assert esc4 and esc4[0]["severity"] == "Critical"  # enabled template
    t["enabled"] = False
    f2 = run_adcs_detections(make_adcs([t]), USERS, GROUPS)
    assert [x for x in f2 if x["finding_type"] == "adcs_esc4"][0]["severity"] == "High"


def make_ca(**over):
    ca = {"name": "M-CA", "dn": CA_DN, "dns_hostname": "ca.m.l", "flags": 0,
          "user_specified_san_enabled": None, "web_enrollment": None,
          "security": {"owner": DA_SID, "aces": []}}
    ca.update(over)
    return ca


def test_esc5_fires():
    ca = make_ca(security={"owner": DA_SID, "aces": [
        {"sid": DU_SID, "principal": "DOMAIN USERS", "rights": ["GenericAll"], "type": "allow"}]})
    f = run_adcs_detections(make_adcs(cas=[ca]), USERS, GROUPS)
    assert "adcs_esc5" in ftypes(f)


def test_esc6_fires_only_when_true():
    assert "adcs_esc6" in ftypes(run_adcs_detections(
        make_adcs(cas=[make_ca(user_specified_san_enabled=True)]), USERS, GROUPS))
    assert "adcs_esc6" not in ftypes(run_adcs_detections(
        make_adcs(cas=[make_ca(user_specified_san_enabled=None)]), USERS, GROUPS))
    assert "adcs_esc6" not in ftypes(run_adcs_detections(
        make_adcs(cas=[make_ca(user_specified_san_enabled=False)]), USERS, GROUPS))


def test_esc7_fires():
    ca = make_ca(security={"owner": DA_SID, "aces": [
        {"sid": USER_SID, "principal": "PSPECTOR", "rights": ["ManageCA"], "type": "allow"}]})
    f = run_adcs_detections(make_adcs(cas=[ca]), USERS, GROUPS)
    esc7 = [x for x in f if x["finding_type"] == "adcs_esc7"]
    assert esc7 and esc7[0]["severity"] == "Critical"


def test_esc8_fires_only_when_true():
    assert "adcs_esc8" in ftypes(run_adcs_detections(
        make_adcs(cas=[make_ca(web_enrollment=True)]), USERS, GROUPS))
    assert "adcs_esc8" not in ftypes(run_adcs_detections(
        make_adcs(cas=[make_ca(web_enrollment=None)]), USERS, GROUPS))


# ── Detectors: must NOT fire ─────────────────────────────────────────────────

def test_nothing_when_not_checked():
    adcs_data = make_adcs([esc1_template()], [make_ca(web_enrollment=True)], checked=False)
    assert run_adcs_detections(adcs_data, USERS, GROUPS) == []
    assert detect_adcs_paths(adcs_data, USERS, GROUPS) == []


def test_privileged_only_enroll_is_not_a_finding():
    t = esc1_template(security={"owner": DA_SID, "aces": [
        {"sid": DA_SID, "principal": "DOMAIN ADMINS", "rights": ["Enroll"], "type": "allow"},
        {"sid": "S-1-5-21-111-222-333-500", "principal": "ADMINISTRATOR",
         "rights": ["GenericAll"], "type": "allow"}]})
    f = run_adcs_detections(make_adcs([t]), USERS, GROUPS)
    assert "adcs_esc1" not in ftypes(f) and "adcs_esc4" not in ftypes(f)


def test_esc1_requires_every_condition():
    for over in ({"enabled": False}, {"enrollee_supplies_subject": False},
                 {"requires_manager_approval": True}, {"authorized_signatures_required": 1}):
        f = run_adcs_detections(make_adcs([esc1_template(**over)]), USERS, GROUPS)
        assert "adcs_esc1" not in ftypes(f), over


def test_deny_ace_and_unknown_sid_do_not_fire():
    t = esc1_template(security={"owner": DA_SID, "aces": [
        {"sid": DU_SID, "principal": "DOMAIN USERS", "rights": ["Enroll"], "type": "deny"},
        {"sid": "S-1-5-21-999-999-999-9999", "principal": "S-1-5-21-999-999-999-9999",
         "rights": ["Enroll"], "type": "allow"}]})
    f = run_adcs_detections(make_adcs([t]), USERS, GROUPS)
    assert "adcs_esc1" not in ftypes(f)


# ── Paths & walkthroughs ─────────────────────────────────────────────────────

REQUIRED_PATH_KEYS = {"path", "path_dns", "edges", "chain", "severity", "description",
                      "mitre_techniques", "length", "source", "target", "target_type",
                      "path_type", "custom_fix_items", "exploit_cost", "ease"}


def full_adcs():
    return make_adcs(
        [esc1_template(),
         esc1_template(name="AGENT", dn=TPL_DN.replace("VULNUSER", "AGENT"),
                       ekus=["1.3.6.1.4.1.311.20.2.1"], enrollment_agent_eku=True,
                       enrollee_supplies_subject=False, authentication_eku=False),
         esc1_template(name="WRITEME", dn=TPL_DN.replace("VULNUSER", "WRITEME"),
                       enrollee_supplies_subject=False,
                       security={"owner": DA_SID, "aces": [
                           {"sid": USER_SID, "principal": "PSPECTOR",
                            "rights": ["GenericAll"], "type": "allow"}]})],
        [make_ca(user_specified_san_enabled=True, web_enrollment=True,
                 security={"owner": DA_SID, "aces": [
                     {"sid": USER_SID, "principal": "PSPECTOR",
                      "rights": ["ManageCA"], "type": "allow"}]})])


def test_paths_shape_and_walkthroughs():
    paths = detect_adcs_paths(full_adcs(), USERS, GROUPS)
    assert {p["path_type"] for p in paths} >= {"adcs_esc1", "adcs_esc3", "adcs_esc4",
                                                "adcs_esc6", "adcs_esc7", "adcs_esc8"}
    for p in paths:
        assert REQUIRED_PATH_KEYS <= set(p.keys()), p["path_type"]
        assert p["length"] == 0 and p["edges"] == []
        fi = p["custom_fix_items"]
        assert len(fi) == 1 and fi[0]["kind"] == "config"
        assert fi[0]["id"].startswith("config|adcs_")
        assert fi[0]["config_kind"] in ADCS_CONFIG_APPLIERS
        assert p["mitre_techniques"], p["path_type"]
        assert any(t["id"] == "T1649" for t in p["mitre_techniques"]) or p["path_type"] == "adcs_esc8"
        wt = build_walkthrough(p, index=0)
        assert wt["steps"], p["path_type"]
        for st in wt["steps"]:
            for field in ("summary", "gains", "why", "title"):
                assert "{src}" not in st[field] and "{tgt}" not in st[field]


def test_walkthrough_templates_schema():
    for key, tpl in ADCS_STAGE_STEPS.items():
        for field in ("title", "tactic", "summary", "gains", "why", "prereqs", "events", "fix", "mitre"):
            assert field in tpl, f"{key} missing {field}"
        assert 1 <= tpl["difficulty"] <= 5 and 1 <= tpl["noise"] <= 5
        assert tpl["visibility"] in ("low", "medium", "high")


# ── Fixers / appliers resolve the findings ───────────────────────────────────

def test_appliers_remove_paths_and_findings():
    data = full_adcs()
    before_f = run_adcs_detections(data, USERS, GROUPS)
    before_p = detect_adcs_paths(data, USERS, GROUPS)
    assert before_f and before_p
    ctx = {"adcs": copy.deepcopy(data), "users": [], "groups": [], "computers": [],
           "G": None, "domain_info": {}}
    for p in before_p:
        fi = p["custom_fix_items"][0]
        ADCS_CONFIG_APPLIERS[fi["config_kind"]](ctx, fi["from_dn"])
    after_p = detect_adcs_paths(ctx["adcs"], USERS, GROUPS)
    # esc2 variant of VULNUSER dies with esc1 fix (approval), esc5 not in path set
    assert not [p for p in after_p if p["path_type"] in {x["path_type"] for x in before_p}]


def test_finding_fixers_resolve_each_type():
    data = full_adcs()
    findings = run_adcs_detections(data, USERS, GROUPS)
    ctx = {"adcs": copy.deepcopy(data), "users": [], "groups": [], "computers": [],
           "G": None, "domain_info": {}}
    for f in findings:
        assert f["finding_type"] in ADCS_FINDING_FIXERS
        ADCS_FINDING_FIXERS[f["finding_type"]](f, ctx)
    after = run_adcs_detections(ctx["adcs"], USERS, GROUPS)
    assert not {f["finding_type"] for f in after} & {f["finding_type"] for f in findings}


# ── Registration ─────────────────────────────────────────────────────────────

def test_registration_into_knowledge_bases():
    for pt in [f"adcs_esc{i}" for i in range(1, 9)]:
        assert pt in walkthrough_kb.PLAYBOOKS
        play = walkthrough_kb.PLAYBOOKS[pt]
        for key in play["entry"] + play["impact"]:
            assert key in walkthrough_kb.STAGE_STEPS, f"{pt} references missing stage {key}"
        assert pt in remediation.REMEDIATION_TEMPLATES
        assert pt in mitre_mapping.FINDING_TO_TECHNIQUES
        assert pt in mitre_mapping.PATH_TYPE_TECHNIQUES
    assert "T1649" in mitre_mapping.MITRE_TECHNIQUES
    assert "T1557" in mitre_mapping.MITRE_TECHNIQUES
    assert ADCS_PLAYBOOKS  # exported for the orchestrator


def test_remediation_enrichment_uses_adcs_templates():
    from remediation import enrich_findings_with_remediation
    f = run_adcs_detections(make_adcs([esc1_template()]), USERS, GROUPS)
    enriched = enrich_findings_with_remediation(f, domain="M.L")
    esc1 = next(x for x in enriched if x["finding_type"] == "adcs_esc1")
    assert "ENROLLEE_SUPPLIES_SUBJECT" in esc1["remediation"] or "Subject Name" in esc1["remediation"]
    assert esc1["powershell_fix"]
