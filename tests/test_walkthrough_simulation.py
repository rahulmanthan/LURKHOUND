"""Tests for the walkthrough builder, chokepoint analysis and what-if simulator.

Runs the real pipeline on sample_data/marvel_sample.json (no domain controller needed).
"""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import main  # noqa: E402
from normalizer import normalize_all  # noqa: E402
from simulation import chokepoints, simulate, collect_fix_items  # noqa: E402
from walkthrough import build_walkthrough, export_sigma, path_rank_metrics  # noqa: E402
from walkthrough_kb import EDGE_STEPS, STAGE_STEPS, PLAYBOOKS  # noqa: E402
from attack_paths import find_weighted_shortest_path  # noqa: E402


@pytest.fixture(scope="module")
def session():
    with open(os.path.join(ROOT, "sample_data", "marvel_sample.json"), encoding="utf-8") as fh:
        data = json.load(fh)
    return main._run_ad_pipeline(normalize_all(data), "MARVEL.local", "10.0.0.1")


# ── Knowledge base integrity ─────────────────────────────────────────────────

def test_playbooks_reference_existing_stage_templates():
    for name, play in PLAYBOOKS.items():
        for key in play["entry"] + play["impact"]:
            assert key in STAGE_STEPS, f"{name} references missing stage '{key}'"


@pytest.mark.parametrize("tpl", list(EDGE_STEPS.values()) + list(STAGE_STEPS.values()))
def test_templates_are_complete_and_in_range(tpl):
    for field in ("title", "tactic", "summary", "gains", "why", "prereqs", "events", "fix", "mitre"):
        assert field in tpl
    assert 1 <= tpl["difficulty"] <= 5
    assert 1 <= tpl["noise"] <= 5
    assert tpl["visibility"] in ("low", "medium", "high")


# ── Walkthrough ──────────────────────────────────────────────────────────────

def test_every_discovered_path_has_a_walkthrough(session):
    for i, p in enumerate(session["attack_paths"]):
        wt = build_walkthrough(p, index=i, G=session["_graph_obj"])
        assert wt["steps"], f"no steps for {p['path_type']}"
        assert wt["summary"]["steps"] == len(wt["steps"])
        for st in wt["steps"]:
            assert "{src}" not in st["summary"] and "{tgt}" not in st["summary"]


def test_paths_are_ranked_by_exploit_cost_within_severity(session):
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    keys = [(order[p["severity"]], p["exploit_cost"], p["length"]) for p in session["attack_paths"]]
    assert keys == sorted(keys)
    assert path_rank_metrics(session["attack_paths"][0])["exploit_cost"] == session["attack_paths"][0]["exploit_cost"]


def test_sigma_export_is_wellformed(session):
    text = export_sigma(session["attack_paths"][0])
    assert "title:" in text and "detection:" in text and "condition:" in text


# ── Chokepoints ──────────────────────────────────────────────────────────────

def test_chokepoint_plan_is_monotonic_and_excludes_by_design(session):
    ck = chokepoints(session["attack_paths"], G=session["_graph_obj"])
    pcts = [s["cumulative_pct"] for s in ck["plan"]]
    assert pcts == sorted(pcts) and pcts[-1] <= 100
    items = collect_fix_items(session["attack_paths"], session["_graph_obj"])
    plan_ids = {s["id"] for s in ck["plan"]}
    assert all(not items[i]["by_design"] for i in plan_ids)


# ── Simulation ───────────────────────────────────────────────────────────────

def test_simulating_the_plan_reduces_risk(session):
    ck = chokepoints(session["attack_paths"], G=session["_graph_obj"])
    res = simulate(session, [s["id"] for s in ck["plan"]], main._extract_domain_admins)
    assert res["after"]["paths"] < res["before"]["paths"]
    assert res["after"]["risk_score"] <= res["before"]["risk_score"]
    assert res["paths_new"] == []


def test_simulation_does_not_mutate_session(session):
    before_edges = session["_graph_obj"].number_of_edges()
    before_paths = len(session["attack_paths"])
    ck = chokepoints(session["attack_paths"], G=session["_graph_obj"])
    simulate(session, [ck["plan"][0]["id"]], main._extract_domain_admins)
    assert session["_graph_obj"].number_of_edges() == before_edges
    assert len(session["attack_paths"]) == before_paths


def test_unknown_fix_id_is_rejected(session):
    with pytest.raises(KeyError):
        simulate(session, ["edge|nope|nope|GenericAll"], main._extract_domain_admins)


# ── Weighted pathing ─────────────────────────────────────────────────────────

def test_weighted_path_finds_a_route(session):
    G = session["_graph_obj"]
    admins = [n for n, d in G.nodes(data=True) if d.get("sam", "").upper() == "DOMAIN ADMINS"]
    users = [n for n, d in G.nodes(data=True) if d.get("object_type") == "User"]
    found = [find_weighted_shortest_path(G, u, admins[0]) for u in users]
    assert any(found)


# ── HTTP API ─────────────────────────────────────────────────────────────────

def test_api_endpoints(session):
    from fastapi.testclient import TestClient
    sid = "t" * 64
    main.SESSION_STORE[sid] = session
    client = TestClient(main.app, headers={"Authorization": "Bearer " + os.environ["LURKHOUND_API_TOKEN"]})
    try:
        r = client.get(f"/api/walkthrough/{sid}", params={"index": 0})
        assert r.status_code == 200 and r.json()["steps"]
        assert client.get(f"/api/walkthrough/{sid}", params={"index": 9999}).status_code == 404
        assert "title:" in client.get(f"/api/walkthrough/{sid}/sigma", params={"index": 0}).text
        ck = client.get(f"/api/chokepoints/{sid}").json()
        assert ck["plan"]
        sim = client.post(f"/api/simulate/{sid}", json={"fixes": [ck["plan"][0]["id"]]})
        assert sim.status_code == 200 and "after" in sim.json()
        assert client.post(f"/api/simulate/{sid}", json={"fixes": ["bogus"]}).status_code == 400
        assert client.post(f"/api/simulate/{sid}", json={"fixes": []}).status_code == 422
        assert client.get("/api/walkthrough/doesnotexist", params={"index": 0}).status_code == 401
        users = [d["sam"] for _, d in session["_graph_obj"].nodes(data=True) if d.get("object_type") == "User"]
        w = client.get(f"/api/path/{sid}", params={"source": users[0], "target": "DOMAIN ADMINS", "mode": "weighted"})
        assert w.status_code == 200
    finally:
        main.SESSION_STORE.pop(sid, None)


def test_html_report_contains_walkthroughs(session):
    from report_generator import generate_html_report
    html = generate_html_report(session)
    assert "Step-by-step walkthroughs" in html
    for section in ("summary", "actions", "findings", "paths", "tiering", "compliance", "appendix"):
        assert f'id="{section}"' in html, section
    assert "Fastest route to Tier 0" in html and "Stop it here" in html


def test_report_survives_an_empty_session():
    from report_generator import generate_html_report, generate_json_report
    html = generate_html_report({"summary": {}, "findings": [], "attack_paths": []})
    assert "No findings were detected" in html and "No attack paths were discovered" in html
    assert generate_json_report({})["statistics"]["total_findings"] == 0


def test_report_escapes_directory_content(session):
    """Object names come from AD and must never become markup in the report."""
    from report_generator import generate_html_report
    evil = dict(session)
    evil["findings"] = [dict(session["findings"][0], title="<script>alert(1)</script>",
                             affected_objects=["<img src=x onerror=alert(1)>"])]
    html = generate_html_report(evil)
    assert "<script>alert(1)" not in html and "<img src=x" not in html


def test_pdf_html_uses_only_css_xhtml2pdf_understands(session):
    """xhtml2pdf (Windows) crashes on var(), and misreads #rgb / #rrggbbaa colours."""
    import re
    from report_generator import generate_html_report
    html = generate_html_report(session, for_pdf=True)
    for bad in ("var(", "rgba(", "gradient", "@media", "calc(", "color-mix", "fonts.googleapis"):
        assert bad not in html, bad
    assert not re.findall(r"#[0-9a-fA-F]{8}\b", html)
    assert not re.findall(r"#[0-9a-fA-F]{3}\b(?![0-9a-fA-F])", html)
    assert "var(--border)" in generate_html_report(session)   # the on-screen report keeps the full design
