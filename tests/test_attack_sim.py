"""Attack simulator: verdicts follow the scan data, telemetry uses the environment's names, no attacker commands."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
import main  # noqa: E402
from normalizer import normalize_all  # noqa: E402
from attack_sim import simulate_attacks, TECHNIQUES  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


@pytest.fixture(scope="module")
def sample():
    with open(os.path.join(ROOT, "sample_data", "marvel_sample.json"), encoding="utf-8") as fh:
        return main._run_ad_pipeline(normalize_all(json.load(fh)), "MARVEL.local", "10.0.0.1")


def _by_id(result):
    return {t["id"]: t for t in result["techniques"]}


def test_every_technique_is_evaluated(sample):
    r = simulate_attacks(sample)
    assert len(r["techniques"]) == len(TECHNIQUES)
    assert sum(r["counts"].values()) == len(TECHNIQUES)
    for t in r["techniques"]:
        assert t["verdict"] in ("exposed", "not_exposed", "unknown") and t["verdict_reason"]
        assert t["stages"] and t["fixes"] and t["telemetry"] and t["sigma"].startswith("title:")


def test_verdicts_follow_the_data(sample):
    t = _by_id(simulate_attacks(sample))
    assert t["kerberoasting"]["verdict"] == "exposed" and "BBANNER" in t["kerberoasting"]["targets"]
    assert t["acl_takeover"]["verdict"] == "exposed"
    assert any("PPARKER" in x for x in t["acl_takeover"]["targets"])
    assert t["adcs_abuse"]["verdict"] == "exposed"
    assert t["asrep_roasting"]["verdict"] == "not_exposed"
    assert t["lateral_movement"]["verdict"] == "unknown"      # no SharpHound data in the sample


def test_missing_data_is_unknown_not_safe():
    empty = simulate_attacks({"summary": {"domain": "X.LOCAL"}})
    t = _by_id(empty)
    for tid in ("password_spraying", "acl_takeover", "adcs_abuse", "gpo_abuse", "lateral_movement", "shadow_credentials"):
        assert t[tid]["verdict"] == "unknown", tid


def test_telemetry_uses_environment_names(sample):
    t = _by_id(simulate_attacks(sample))
    ev = t["kerberoasting"]["telemetry"][0]
    assert ev["event_id"] == "4769" and ev["fields"]["ServiceName"] == "BBANNER"
    assert "MARVEL.LOCAL" in ev["fields"]["TargetUserName"]


def test_no_attack_tool_commands(sample):
    text = json.dumps(simulate_attacks(sample)).lower()
    for tool in ("rubeus", "mimikatz", "impacket", "getuserspns", "secretsdump", "certipy", "hashcat", "john ",
                 "bloodyad", "pywhisker", "crackmapexec", "netexec", "invoke-", "powerview"):
        assert tool not in text, tool


def test_endpoint(sample):
    from fastapi.testclient import TestClient
    from conftest import AUTH
    main.SESSION_STORE["s" * 64] = sample
    r = TestClient(main.app, headers=AUTH).get("/api/attack-sim/" + "s" * 64)
    assert r.status_code == 200 and r.json()["counts"]["exposed"] >= 4


def test_console_uses_scan_data_and_masks_secrets(sample):
    import re
    t = _by_id(simulate_attacks(sample))
    k = t["kerberoasting"]["console"]
    assert any("HTTP/bbanner.MARVEL.local" in l["text"] for st in k for l in st["lines"])   # real SPN from the scan
    text = json.dumps([x["console"] for x in t.values()])
    assert not re.search(r"(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])", text.replace("aad3b435b51404eeaad3b435b51404ee", ""))
    for x in t.values():
        for st in x["console"]:
            for l in st["lines"]:
                if l["kind"] == "cmd":
                    assert l["text"].startswith("# "), l      # plain-language actions, not tool syntax
    dc = t["dcsync"]["console"][0]["lines"]
    assert "only the DCs" in dc[1]["text"]                      # sample has a route, not direct rights
