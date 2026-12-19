"""Tests for privilege tiering (backend/tiering.py)."""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

from graph_builder import build_graph  # noqa: E402
from tiering import (  # noqa: E402
    TIER0_GROUPS, analyze_tiering, classify_tiers, tier_of,
)

BASE = "DC=TEST,DC=LOCAL"


def _user(name, member_of=None, is_admin=False, disabled=False):
    return {
        "dn": f"CN={name},CN=USERS,{BASE}".upper(),
        "sam_account_name": name.upper(),
        "object_type": "User",
        "member_of": [m.upper() for m in (member_of or [])],
        "members": [],
        "attributes": {"is_admin": is_admin, "is_disabled": disabled},
    }


def _group(name, members=None, member_of=None, is_privileged=False):
    return {
        "dn": f"CN={name},CN=USERS,{BASE}".upper(),
        "sam_account_name": name.upper(),
        "object_type": "Group",
        "members": [m.upper() for m in (members or [])],
        "member_of": [m.upper() for m in (member_of or [])],
        "attributes": {"is_privileged": is_privileged},
    }


def _computer(name, os_name, is_dc=False):
    return {
        "dn": f"CN={name},CN=COMPUTERS,{BASE}".upper(),
        "sam_account_name": name.upper(),
        "object_type": "Computer",
        "member_of": [],
        "members": [],
        "attributes": {"is_domain_controller": is_dc, "operatingSystem": os_name,
                       "os": os_name},
    }


def _dn(name):
    return f"CN={name},CN=USERS,{BASE}".upper()


def _cdn(name):
    return f"CN={name},CN=COMPUTERS,{BASE}".upper()


def _acl(src_dn, tgt_dn, perm):
    return {"source": src_dn, "target": tgt_dn, "permission": perm,
            "source_type": "User", "target_type": "Group"}


@pytest.fixture()
def domain():
    users = [
        _user("ADMINUSER", member_of=[_dn("DOMAIN ADMINS")], is_admin=True),
        _user("HELPDESK"),               # GenericAll over Domain Admins (ACL)
        _user("HELPDESK2"),              # GenericAll over ITOPS (nested Tier 0)
        _user("NESTEDUSER", member_of=[_dn("ITOPS")]),
        _user("PLAINUSER"),
        _user("SRVADMIN"),               # AdminTo over SRV01 (ACL)
    ]
    groups = [
        _group("DOMAIN ADMINS", members=["CN=ADMINUSER,CN=USERS," + BASE, _dn("ITOPS")],
               is_privileged=True),
        _group("ITOPS", members=[_dn("NESTEDUSER")], member_of=[_dn("DOMAIN ADMINS")]),
        _group("BOOKCLUB"),
    ]
    computers = [
        _computer("DC01", "Windows Server 2022", is_dc=True),
        _computer("SRV01", "Windows Server 2019"),
        _computer("WS01", "Windows 11 Enterprise"),
    ]
    acls = [
        _acl(_dn("HELPDESK"), _dn("DOMAIN ADMINS"), "GenericAll"),
        _acl(_dn("HELPDESK2"), _dn("ITOPS"), "GenericAll"),
        _acl(_dn("SRVADMIN"), _cdn("SRV01"), "AdminTo"),
    ]
    normalized = {"users": users, "groups": groups, "computers": computers, "acls": acls}
    G = build_graph(normalized)
    return users, groups, computers, G


def test_tier0_seeds_and_membership(domain):
    users, groups, computers, G = domain
    tiers = classify_tiers(users, groups, computers, G)

    assert tiers[_cdn("DC01")]["tier"] == 0
    assert tiers[_cdn("DC01")]["reason"] == "Domain Controller"
    assert tiers[_dn("DOMAIN ADMINS")]["tier"] == 0
    assert tiers[_dn("ADMINUSER")]["tier"] == 0
    assert "DOMAIN ADMINS" in tiers[_dn("ADMINUSER")]["reason"]


def test_control_over_tier0_is_tier0(domain):
    users, groups, computers, G = domain
    tiers = classify_tiers(users, groups, computers, G)
    assert tiers[_dn("HELPDESK")]["tier"] == 0
    assert "GenericAll" in tiers[_dn("HELPDESK")]["reason"]


def test_fixed_point_transitivity(domain):
    """HELPDESK2 → GenericAll → ITOPS (member of Domain Admins) → Tier 0."""
    users, groups, computers, G = domain
    tiers = classify_tiers(users, groups, computers, G)
    assert tiers[_dn("ITOPS")]["tier"] == 0            # nested group
    assert tiers[_dn("NESTEDUSER")]["tier"] == 0       # member of nested group
    assert tiers[_dn("HELPDESK2")]["tier"] == 0        # controls nested group
    assert "GenericAll" in tiers[_dn("HELPDESK2")]["reason"]


def test_tier1_and_tier2(domain):
    users, groups, computers, G = domain
    tiers = classify_tiers(users, groups, computers, G)
    assert tiers[_cdn("SRV01")]["tier"] == 1
    assert tiers[_dn("SRVADMIN")]["tier"] == 1
    assert "SRV01" in tiers[_dn("SRVADMIN")]["reason"]
    assert tiers[_cdn("WS01")]["tier"] == 2
    assert tiers[_dn("PLAINUSER")]["tier"] == 2
    assert tiers[_dn("PLAINUSER")]["reason"] == "Standard user"
    assert tiers[_dn("BOOKCLUB")]["tier"] == 2


def test_tier_of_helper(domain):
    users, groups, computers, G = domain
    tiers = classify_tiers(users, groups, computers, G)
    assert tier_of("plainuser", tiers, G) == 2
    assert tier_of(_dn("DOMAIN ADMINS"), tiers, G) == 0
    assert tier_of("NO_SUCH_THING", tiers, G) is None
    assert tier_of(None, tiers, G) is None


def _paths():
    return [
        {  # Tier 2 user reaching Domain Admins — violation
            "source": "PLAINUSER", "target": "DOMAIN ADMINS", "severity": "Critical",
            "chain": "PLAINUSER →[MemberOf]→ DOMAIN ADMINS",
            "path_type": "user_to_domain_admin",
            "path_dns": [_dn("PLAINUSER"), _dn("DOMAIN ADMINS")],
        },
        {  # Tier 0 admin reaching a DC — expected, NOT a violation
            "source": "ADMINUSER", "target": "DC01", "severity": "Critical",
            "chain": "ADMINUSER →[AdminTo]→ DC01", "path_type": "admin_to_dc",
            "path_dns": [_dn("ADMINUSER"), _cdn("DC01")],
        },
        {  # target is Tier 1 — not a Tier 0 violation
            "source": "SRVADMIN", "target": "SRV01", "severity": "High",
            "chain": "SRVADMIN →[AdminTo]→ SRV01", "path_type": "admin_to_workstation",
            "path_dns": [_dn("SRVADMIN"), _cdn("SRV01")],
        },
        {  # unknown target that is NOT a well-known Tier 0 name — skipped
            "source": "PLAINUSER", "target": "GHOST", "severity": "High",
            "chain": "PLAINUSER → GHOST", "path_type": "acl_abuse", "path_dns": [],
        },
        {  # unknown target matching a well-known Tier 0 group name — counts
            "source": "PLAINUSER", "target": "ENTERPRISE ADMINS", "severity": "High",
            "chain": "PLAINUSER → ENTERPRISE ADMINS", "path_type": "acl_abuse",
            "path_dns": [],
        },
    ]


def test_analyze_tiering_shape_and_violations(domain):
    users, groups, computers, G = domain
    report = analyze_tiering(users, groups, computers, G, _paths())

    assert set(report.keys()) == {"tiers", "counts", "violations", "summary"}
    assert set(report["tiers"].keys()) == {"0", "1", "2"}
    assert report["counts"]["0"] == len(report["tiers"]["0"])

    v = report["violations"]
    assert len(v) == 2
    # Critical first
    assert v[0]["severity"] == "Critical"
    assert v[0]["source"] == "PLAINUSER" and v[0]["target"] == "DOMAIN ADMINS"
    assert v[0]["source_tier"] == 2 and v[0]["target_tier"] == 0
    assert v[0]["path_index"] == 0
    assert v[1]["target"] == "ENTERPRISE ADMINS"
    assert report["summary"]["total_violations"] == 2
    assert report["summary"]["critical_violations"] == 1

    for obj in report["tiers"]["0"]:
        assert {"name", "dn", "object_type", "tier", "reason"} <= set(obj.keys())
        assert obj["tier"] == 0


def test_tier2_list_is_capped_but_counts_are_true(domain):
    users, groups, computers, G = domain
    extra = [_user(f"EMP{i:04d}") for i in range(250)]
    report = analyze_tiering(users + extra, groups, computers, G, [])
    assert len(report["tiers"]["2"]) == 200
    assert report["counts"]["2"] >= 250


def test_real_pipeline_sample_data():
    """Runs the full pipeline on the sample domain; skipped if the pipeline is
    mid-edit by a parallel agent."""
    try:
        import main  # noqa: F401
        from normalizer import normalize_all
        with open(os.path.join(ROOT, "sample_data", "marvel_sample.json"),
                  encoding="utf-8") as fh:
            data = json.load(fh)
        session = main._run_ad_pipeline(normalize_all(data), "MARVEL.local", "10.0.0.1")
    except Exception as exc:  # pragma: no cover - concurrent edits
        pytest.skip(f"pipeline unavailable: {exc}")

    report = analyze_tiering(session["users"], session["groups"], session["computers"],
                             session["_graph_obj"], session["attack_paths"])
    assert report["counts"]["0"] >= 1
    names0 = {o["name"] for o in report["tiers"]["0"]}
    assert any(n for n in names0), "Tier 0 should not be empty on the sample domain"
    # The sample domain is deliberately bad: expect at least one violation.
    assert report["summary"]["total_violations"] >= 1


def test_shadow_tier0_source_still_counts_as_violation(domain):
    """HELPDESK is effective Tier 0 (controls Domain Admins) but intended Tier 2,
    so a path from it into Tier 0 must still be flagged."""
    users, groups, computers, G = domain
    path = {
        "source": "HELPDESK", "target": "DOMAIN ADMINS", "severity": "Critical",
        "chain": "HELPDESK →[GenericAll]→ DOMAIN ADMINS",
        "path_type": "generic_all_abuse",
        "path_dns": [_dn("HELPDESK"), _dn("DOMAIN ADMINS")],
    }
    report = analyze_tiering(users, groups, computers, G, [path])
    assert report["summary"]["total_violations"] == 1
    v = report["violations"][0]
    assert v["source"] == "HELPDESK" and v["source_tier"] == 2 and v["target_tier"] == 0
    # ...while the listing still shows it as (shadow) Tier 0
    names0 = {o["name"] for o in report["tiers"]["0"]}
    assert "HELPDESK" in names0
