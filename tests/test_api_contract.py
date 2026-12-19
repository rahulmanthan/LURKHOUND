"""API contract: every JSON endpoint declares a response model, returns valid data, and the models
never drop or rename fields the backend produces."""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

from fastapi.encoders import jsonable_encoder  # noqa: E402
from fastapi.routing import APIRoute  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
import scan_history  # noqa: E402
from conftest import AUTH  # noqa: E402
from normalizer import normalize_all  # noqa: E402
from walkthrough import build_walkthrough  # noqa: E402

# Endpoints that return files or plain text, not JSON documents
RAW = {"/api/walkthrough/{session_id}/sigma", "/api/report/{session_id}", "/api/export/bloodhound/{session_id}"}


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    db = tmp_path_factory.mktemp("db")
    scan_history.DB_PATH, scan_history.DB_DIR = str(db / "h.db"), str(db)   # never touch the real history
    c = TestClient(main.app, headers=AUTH)
    with open(os.path.join(ROOT, "sample_data", "marvel_sample.json"), encoding="utf-8") as fh:
        sample = main._run_ad_pipeline(normalize_all(json.load(fh)), "MARVEL.local", "10.0.0.1")
    main.SESSION_STORE["a" * 64] = sample
    a, b = scan_history.save_scan(sample), scan_history.save_scan(sample)
    from test_sharphound_import import zipped
    r = c.post("/api/import/sharphound", files={"files": ("c.zip", zipped(), "application/zip")})
    assert r.status_code == 200, r.text
    return c, {"sample": "a" * 64, "sharphound": r.json()["session_id"]}, (a, b)


def test_every_json_route_declares_a_response_model():
    missing = [r.path for r in main.app.routes
               if isinstance(r, APIRoute) and r.path not in RAW and r.response_model is None]
    assert not missing, f"routes without response_model: {missing}"


@pytest.mark.parametrize("which", ["sample", "sharphound"])
def test_all_session_endpoints_answer(client, which):
    c, sids, _ = client
    sid = sids[which]
    s = main.SESSION_STORE[sid]
    obj = s["users"][0]["sam_account_name"]
    urls = [f"/api/summary/{sid}", f"/api/users/{sid}", f"/api/groups/{sid}", f"/api/computers/{sid}", f"/api/acls/{sid}",
            f"/api/attack-paths/{sid}", f"/api/attack-paths/{sid}?profile=stealthy", f"/api/compliance/{sid}",
            f"/api/tiering/{sid}", f"/api/findings/{sid}", f"/api/graph/{sid}", f"/api/data/{sid}",
            f"/api/object/{sid}/{obj}", f"/api/chokepoints/{sid}", f"/api/finding-status/{sid}",
            f"/api/path/{sid}?source={obj}&target=DOMAIN%20ADMINS&mode=weighted"]
    urls += [f"/api/walkthrough/{sid}?index={i}" for i in range(len(s["attack_paths"]))]
    for u in urls:
        r = c.get(u)
        assert r.status_code == 200, (u, r.text[:300])
    ck = c.get(f"/api/chokepoints/{sid}").json()
    fixes = [i["id"] for i in ck["items"][:2]] + [h["id"] for h in ck["hardening_items"][:1]]
    if fixes:
        assert c.post(f"/api/simulate/{sid}", json={"fixes": fixes}).status_code == 200
    fid = s["findings"][0]["id"]
    assert c.post(f"/api/finding-status/{sid}", json={"finding_id": fid, "status": "fixed"}).json()["status"] == "fixed"


def test_global_endpoints_answer(client):
    c, _, (a, b) = client
    for u in ["/", "/health", "/api/auth/status", "/api/profiles", "/api/mitre-techniques", "/api/scans",
              f"/api/scans/{a}", f"/api/scans/diff/{a}/{b}", "/api/drift/latest", f"/api/drift/{a}/{b}"]:
        r = c.get(u)
        assert r.status_code == 200, (u, r.text[:300])
    assert c.post("/api/drift/webhook-test").json()["sent"] is False


@pytest.mark.parametrize("which", ["sample", "sharphound"])
def test_models_do_not_drop_or_rename_fields(client, which):
    """With extra='allow' and exclude_unset, a response must equal exactly what the backend produced."""
    c, sids, _ = client
    sid = sids[which]
    s = main.SESSION_STORE[sid]
    data = c.get(f"/api/data/{sid}").json()
    for key in ("users", "groups", "computers", "attack_paths", "findings", "graph", "summary",
                "gpos", "ous", "trusts", "password_policies"):
        assert data[key] == jsonable_encoder(s.get(key, [])), key
    for i, p in enumerate(s["attack_paths"][:10]):
        wt = c.get(f"/api/walkthrough/{sid}?index={i}").json()
        assert wt == jsonable_encoder(build_walkthrough(p, index=i, G=s["_graph_obj"]))
    ranked = c.get(f"/api/attack-paths/{sid}").json()["attack_paths"]
    assert all(isinstance(p.pop("profile_score"), (int, float)) for p in ranked)   # the endpoint adds this one field
    assert ranked == jsonable_encoder(s["attack_paths"])


def test_path_edges_keep_their_from_key(client):
    c, sids, _ = client
    p = c.get(f"/api/attack-paths/{sids['sample']}").json()["attack_paths"]
    e = next(x for x in p if x["edges"])["edges"][0]
    assert "from" in e and "from_" not in e


def test_generated_typescript_types_are_up_to_date():
    """frontend-next/src/types/api.generated.ts must match backend/schemas.py.
    If this fails, run: python backend/scripts/generate_ts_types.py"""
    sys.path.insert(0, os.path.join(ROOT, "backend", "scripts"))
    import generate_ts_types as gen
    with open(gen.OUT, encoding="utf-8") as fh:
        current = fh.read().replace("\r\n", "\n")
    assert current == gen.render(), "TypeScript types are stale: run python backend/scripts/generate_ts_types.py"


def test_generator_rules():
    sys.path.insert(0, os.path.join(ROOT, "backend", "scripts"))
    import generate_ts_types as gen
    out = gen.render()
    assert "    from: string\n" in out                       # aliases keep the wire name
    assert "    exploit_cost?: number | null" in out          # optional + nullable
    assert '    kind: "entry" | "edge" | "impact"' in out     # Literal → union
    assert "Record<string, number>" in out                    # Dict → Record
    assert "export type FindingStatus =" in out
