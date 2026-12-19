"""Tests for finding-based hardening fixes in the what-if simulator."""
import copy
import json
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import main  # noqa: E402
from normalizer import normalize_all  # noqa: E402
from simulation import chokepoints, simulate  # noqa: E402
import hardening  # noqa: E402
import hardening_fixes  # noqa: E402
import fixitems  # noqa: E402


@pytest.fixture(scope="module")
def session():
    with open(os.path.join(ROOT, "sample_data", "marvel_sample.json"), encoding="utf-8") as fh:
        data = json.load(fh)
    return main._run_ad_pipeline(normalize_all(data), "MARVEL.local", "10.0.0.1")


def _ck(session):
    return chokepoints(
        session.get("attack_paths", []), G=session.get("_graph_obj"),
        findings=session.get("findings", []), users=session.get("users", []),
        groups=session.get("groups", []), computers=session.get("computers", []),
        domain_info=session.get("domain_info", {}),
    )


def _item(session, finding_type):
    return next((i for i in _ck(session)["hardening_items"] if i["finding_type"] == finding_type), None)


# ── Chokepoints carry hardening items ────────────────────────────────────────

def test_chokepoints_includes_hardening_items_and_legacy_keys(session):
    ck = _ck(session)
    for key in ("totals", "items", "plan", "hardening_items"):
        assert key in ck
    assert ck["totals"]["paths"] == len(session["attack_paths"])
    items = ck["hardening_items"]
    assert items, "sample domain should produce at least one hardening fix item"
    for it in items:
        assert it["kind"] == "finding"
        assert it["id"].startswith("finding|")
        for k in ("label", "finding_id", "finding_type", "severity", "affected", "fix_kind"):
            assert k in it
    pu = _item(session, "privileged_not_protected")
    assert pu is not None, "sample has privileged accounts outside Protected Users"
    assert "Protected Users" in pu["label"]


def test_chokepoints_without_findings_arg_is_backward_compatible(session):
    ck = chokepoints(session.get("attack_paths", []), G=session.get("_graph_obj"))
    assert ck["hardening_items"] == []
    assert ck["totals"]["paths"] == len(session["attack_paths"])


# ── Simulating a finding fix resolves the finding ────────────────────────────

def test_simulate_protected_users_fix(session):
    pu = _item(session, "privileged_not_protected")
    assert pu is not None
    res = simulate(session, [pu["id"]], main._extract_domain_admins)
    for key in ("applied", "before", "after", "delta", "paths_eliminated",
                "paths_eliminated_total", "paths_remaining", "paths_new", "findings_resolved"):
        assert key in res
    assert any(a["id"] == pu["id"] for a in res["applied"])
    resolved_ids = {f["id"] for f in res["findings_resolved"]}
    assert pu["finding_id"] in resolved_ids
    assert res["after"]["risk_score"] <= res["before"]["risk_score"]
    assert res["after"]["findings"] < res["before"]["findings"]


def test_simulate_krbtgt_fix_if_present(session):
    it = _item(session, "krbtgt_password_age")
    if it is None:
        pytest.skip("sample does not fire the krbtgt age finding")
    res = simulate(session, [it["id"]], main._extract_domain_admins)
    assert it["finding_id"] in {f["id"] for f in res["findings_resolved"]}


# ── Fixer unit tests on synthetic data ───────────────────────────────────────

def _user(sam, uac, is_admin=True, extra=None):
    return {"dn": f"CN={sam},CN=USERS,DC=T,DC=LOCAL", "sam_account_name": sam,
            "object_type": "User", "member_of": [], "members": [],
            "attributes": {"userAccountControl": uac, "is_admin": is_admin,
                           "is_disabled": False, **(extra or {})}}


def test_krbtgt_rotate_fixer_clears_age_finding():
    old = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
    users = [_user("KRBTGT", 514, extra={"pwd_last_set": old})]
    assert hardening.detect_krbtgt_password_age(users)
    ctx = {"users": users, "groups": [], "computers": [], "G": None, "domain_info": {}}
    hardening_fixes.FINDING_FIXERS["krbtgt_rotate"]({}, ctx)
    assert hardening.detect_krbtgt_password_age(users) == []


def test_clear_flag_fixers():
    users = [_user("SVC1", 0x200 | 0x20 | 0x80)]  # normal + notreqd + reversible
    found = {f["finding_type"] for f in hardening.detect_dangerous_uac_flags(users)}
    assert {"passwd_notreqd", "reversible_encryption"} <= found
    ctx = {"users": users, "groups": [], "computers": [], "G": None, "domain_info": {}}
    hardening_fixes.FINDING_FIXERS["clear_passwd_notreqd"]({}, ctx)
    found = {f["finding_type"] for f in hardening.detect_dangerous_uac_flags(users)}
    assert "passwd_notreqd" not in found and "reversible_encryption" in found
    hardening_fixes.FINDING_FIXERS["clear_reversible"]({}, ctx)
    found = {f["finding_type"] for f in hardening.detect_dangerous_uac_flags(users)}
    assert "reversible_encryption" not in found


def test_protected_users_fixer_creates_group_and_members():
    users = [_user("ADM1", 512), _user("KRBTGT", 514)]
    groups = []
    assert hardening.detect_privileged_not_protected(users, groups)
    ctx = {"users": users, "groups": groups, "computers": [], "G": None, "domain_info": {}}
    hardening_fixes.FINDING_FIXERS["protected_users"]({}, ctx)
    assert hardening.detect_privileged_not_protected(users, groups) == []
    pu = next(g for g in groups if g["sam_account_name"] == "PROTECTED USERS")
    assert users[0]["dn"] in pu["members"]
    assert not any(users[1]["dn"] in pu["members"] for _ in [0])  # krbtgt excluded


def test_mark_not_delegated_and_domain_info_fixers():
    users = [_user("ADM2", 512)]
    assert hardening.detect_privileged_delegable(users)
    ctx = {"users": users, "groups": [], "computers": [], "G": None,
           "domain_info": {"machine_account_quota": 10, "functional_level": 4}}
    hardening_fixes.FINDING_FIXERS["mark_not_delegated"]({}, ctx)
    assert hardening.detect_privileged_delegable(users) == []
    assert hardening.detect_machine_account_quota(ctx["domain_info"])
    hardening_fixes.FINDING_FIXERS["maq_zero"]({}, ctx)
    assert hardening.detect_machine_account_quota(ctx["domain_info"]) == []
    assert hardening.detect_functional_level(ctx["domain_info"])
    hardening_fixes.FINDING_FIXERS["raise_functional_level"]({}, ctx)
    assert hardening.detect_functional_level(ctx["domain_info"]) == []


# ── Mixing path and finding fixes ────────────────────────────────────────────

def test_mixed_edge_and_finding_fix(session):
    ck = _ck(session)
    edge_item = next((i for i in ck["items"] if i["kind"] == "edge"), None)
    pu = _item(session, "privileged_not_protected")
    assert edge_item is not None and pu is not None
    res = simulate(session, [edge_item["id"], pu["id"]], main._extract_domain_admins)
    applied_ids = {a["id"] for a in res["applied"]}
    assert {edge_item["id"], pu["id"]} <= applied_ids
    assert pu["finding_id"] in {f["id"] for f in res["findings_resolved"]}


def test_unknown_finding_fix_id_raises(session):
    with pytest.raises(KeyError):
        simulate(session, ["finding|nope|MISSING"], main._extract_domain_admins)


def test_custom_fix_items_passthrough():
    item = {"id": "config|adcs_x|CN=T", "kind": "config", "label": "x", "from": "A", "to": "B",
            "from_dn": "CN=T", "to_dn": "CN=T", "edge_type": None, "path_type": "adcs_esc1",
            "config_kind": "adcs_x", "by_design": False, "edge_index": None}
    path = {"path_type": "adcs_esc1", "custom_fix_items": [item], "path_dns": [], "edges": []}
    out = fixitems.fix_items_for_path(path)
    assert out == [item] and out[0] is not item  # copied
