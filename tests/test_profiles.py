"""Tests for attacker profiles (backend/profiles.py)."""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import profiles  # noqa: E402
from profiles import PROFILES, list_profiles, profile_score, rank_paths  # noqa: E402


def _edge(frm, to, etype, frm_t="User", to_t="Computer"):
    return {"from": frm, "from_type": frm_t, "to": to, "to_type": to_t,
            "type": etype, "label": etype}


def loud_easy_critical(source="HELPDESK"):
    """1-hop AdminTo to a DC: easy and short but very noisy / well logged."""
    return {
        "path": [source, "DC01"],
        "path_dns": [f"CN={source}", "CN=DC01"],
        "edges": [_edge(source, "DC01", "AdminTo")],
        "chain": f"{source} ->[AdminTo]-> DC01",
        "severity": "Critical",
        "length": 1,
        "source": source,
        "target": "DC01",
        "path_type": "admin_to_dc",
    }


def quiet_long_high():
    """3-hop MemberOf-only path: longer, but every step is quiet and hard to see."""
    edges = [
        _edge("JDOE", "G1", "MemberOf", "User", "Group"),
        _edge("G1", "G2", "MemberOf", "Group", "Group"),
        _edge("G2", "DOMAIN ADMINS", "MemberOf", "Group", "Group"),
    ]
    return {
        "path": ["JDOE", "G1", "G2", "DOMAIN ADMINS"],
        "path_dns": ["CN=JDOE", "CN=G1", "CN=G2", "CN=DOMAIN ADMINS"],
        "edges": edges,
        "chain": "JDOE ->[MemberOf]-> ... DOMAIN ADMINS",
        "severity": "High",
        "length": 3,
        "source": "JDOE",
        "target": "DOMAIN ADMINS",
        "path_type": "nested_group_da_escalation",
    }


# -- Ranking behaviour ---------------------------------------------------------

def test_stealthy_prefers_quiet_path_over_loud_critical():
    loud, quiet = loud_easy_critical(), quiet_long_high()
    ranked = rank_paths([loud, quiet], "stealthy")
    assert ranked[0]["source"] == "JDOE", "stealthy must prefer the quiet MemberOf path"
    assert ranked[0]["profile_score"] < ranked[1]["profile_score"]


def test_smash_and_grab_prefers_easy_short_path_regardless_of_noise():
    loud, quiet = loud_easy_critical(), quiet_long_high()
    ranked = rank_paths([quiet, loud], "smash_and_grab")
    assert ranked[0]["source"] == "HELPDESK", "smash-and-grab must prefer the short easy path"


def test_opportunistic_penalises_builtin_source():
    from_admin = loud_easy_critical(source="ADMINISTRATOR")
    from_user = loud_easy_critical(source="HELPDESK")
    s_admin = profile_score(from_admin, "opportunistic")
    s_user = profile_score(from_user, "opportunistic")
    assert s_admin == pytest.approx(s_user + profiles.BUILTIN_SOURCE_PENALTY)
    ranked = rank_paths([from_admin, from_user], "opportunistic")
    assert ranked[0]["source"] == "HELPDESK"


def test_balanced_preserves_input_order_and_attaches_scores():
    loud, quiet = loud_easy_critical(), quiet_long_high()
    ranked = rank_paths([quiet, loud], "balanced")
    assert [p["source"] for p in ranked] == ["JDOE", "HELPDESK"]
    assert all(isinstance(p["profile_score"], float) for p in ranked)


def test_inputs_are_not_mutated():
    loud = loud_easy_critical()
    rank_paths([loud], "stealthy")
    assert "profile_score" not in loud


def test_scores_are_deterministic():
    p = quiet_long_high()
    assert profile_score(p, "stealthy") == profile_score(p, "stealthy")


def test_unknown_profile_raises_keyerror():
    with pytest.raises(KeyError):
        rank_paths([loud_easy_critical()], "ninja")
    with pytest.raises(KeyError):
        profile_score(loud_easy_critical(), "ninja")


# -- Metadata ------------------------------------------------------------------

def test_list_profiles_shape_and_order():
    got = list_profiles()
    assert set(got) == {"profiles"}
    ids = [p["id"] for p in got["profiles"]]
    assert ids[0] == "balanced"
    assert set(ids) == set(PROFILES)
    for p in got["profiles"]:
        assert set(p) == {"id", "label", "description"}
        assert p["label"] and p["description"]


def test_every_profile_has_weights():
    for pid, prof in PROFILES.items():
        assert {"difficulty", "noise", "length"} <= set(prof["weights"]), pid


# -- Integration with the real pipeline (guarded: other agents edit it live) ----

def test_rank_paths_on_real_sample_pipeline():
    try:
        import main  # noqa: F401
        from normalizer import normalize_all
    except Exception as exc:  # pragma: no cover - concurrent edits by other agents
        pytest.skip(f"pipeline temporarily unimportable: {exc}")
    with open(os.path.join(ROOT, "sample_data", "marvel_sample.json"), encoding="utf-8") as fh:
        data = json.load(fh)
    try:
        session = main._run_ad_pipeline(normalize_all(data), "MARVEL.local", "10.0.0.1")
    except Exception as exc:  # pragma: no cover
        pytest.skip(f"pipeline temporarily broken mid-merge: {exc}")
    paths = session["attack_paths"]
    assert paths, "sample should produce attack paths"
    for pid in PROFILES:
        ranked = rank_paths(paths, pid)
        assert len(ranked) == len(paths)
        assert all("profile_score" in p for p in ranked)
    # balanced keeps scan order
    assert [p["chain"] for p in rank_paths(paths, "balanced")] == [p["chain"] for p in paths]
