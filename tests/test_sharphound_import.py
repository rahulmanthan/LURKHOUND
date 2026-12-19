"""SharpHound CE import: host data (local admins, sessions) and ACEs drive real attack paths."""
import io
import json
import os
import sys
import zipfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import main  # noqa: E402
import scan_history  # noqa: E402
from normalizer import normalize_all  # noqa: E402
from sharphound_import import SharpHoundImportError, import_upload, load_archive  # noqa: E402
from walkthrough import build_walkthrough  # noqa: E402
from simulation import collect_fix_items, simulate  # noqa: E402
from conftest import AUTH  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

D = "S-1-5-21-7-8-9"
SID = {"alice": f"{D}-1104", "bob": f"{D}-1105", "svc_sync": f"{D}-1106", "carol": f"{D}-1107",
       "da": f"{D}-512", "du": f"{D}-513", "dc_grp": f"{D}-516", "ws01": f"{D}-2001", "dc01": f"{D}-1000"}


def _user(name, sid, **props):
    p = {"name": f"{name.upper()}@CORP.LOCAL", "samaccountname": name, "enabled": True,
         "distinguishedname": f"CN={name.upper()},CN=USERS,DC=CORP,DC=LOCAL", **props}
    return {"ObjectIdentifier": sid, "Properties": p, "PrimaryGroupSID": SID["du"], "Aces": [], "AllowedToDelegate": []}


def collection():
    users = [
        _user("alice", SID["alice"]),
        _user("bob", SID["bob"], admincount=True, pwdneverexpires=True),
        _user("svc_sync", SID["svc_sync"]),
        _user("carol", SID["carol"], enabled=False, dontreqpreauth=True),
    ]
    groups = [
        {"ObjectIdentifier": SID["da"], "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL", "admincount": True,
                                                         "distinguishedname": "CN=DOMAIN ADMINS,CN=USERS,DC=CORP,DC=LOCAL"},
         "Members": [{"ObjectIdentifier": SID["bob"], "ObjectType": "User"}],
         "Aces": [{"PrincipalSID": SID["da"], "RightName": "GenericAll", "IsInherited": False}]},
        {"ObjectIdentifier": SID["du"], "Properties": {"name": "DOMAIN USERS@CORP.LOCAL",
                                                         "distinguishedname": "CN=DOMAIN USERS,CN=USERS,DC=CORP,DC=LOCAL"},
         "Members": [], "Aces": []},
        {"ObjectIdentifier": SID["dc_grp"], "Properties": {"name": "DOMAIN CONTROLLERS@CORP.LOCAL",
                                                             "distinguishedname": "CN=DOMAIN CONTROLLERS,CN=USERS,DC=CORP,DC=LOCAL"},
         "Members": [{"ObjectIdentifier": SID["dc01"], "ObjectType": "Computer"}], "Aces": []},
    ]
    computers = [
        {"ObjectIdentifier": SID["ws01"], "PrimaryGroupSID": f"{D}-515",
         "Properties": {"name": "WS01.CORP.LOCAL", "enabled": True, "operatingsystem": "Windows 11 Enterprise",
                        "haslaps": False, "distinguishedname": "CN=WS01,OU=WORKSTATIONS,DC=CORP,DC=LOCAL"},
         "LocalAdmins": {"Collected": True, "Results": [{"ObjectIdentifier": SID["alice"], "ObjectType": "User"},
                                                        {"ObjectIdentifier": SID["da"], "ObjectType": "Group"}]},
         "Sessions": {"Collected": True, "Results": [{"UserSID": SID["bob"], "ComputerSID": SID["ws01"]}]},
         "PrivilegedSessions": {"Collected": True, "Results": []},
         "RegistrySessions": {"Collected": True, "Results": []},
         "RemoteDesktopUsers": {"Collected": True, "Results": [{"ObjectIdentifier": "CORP.LOCAL-S-1-5-11", "ObjectType": "Group"}]},
         "PSRemoteUsers": {"Collected": True, "Results": []}, "DcomUsers": {"Collected": True, "Results": []},
         "AllowedToAct": [], "AllowedToDelegate": [], "Aces": []},
        {"ObjectIdentifier": SID["dc01"], "PrimaryGroupSID": SID["dc_grp"],
         "Properties": {"name": "DC01.CORP.LOCAL", "enabled": True, "isdc": True, "unconstraineddelegation": True,
                        "operatingsystem": "Windows Server 2022 Standard", "distinguishedname": "CN=DC01,OU=DOMAIN CONTROLLERS,DC=CORP,DC=LOCAL"},
         "LocalAdmins": {"Collected": False, "Results": []}, "Sessions": {"Collected": True, "Results": []},
         "Aces": []},
    ]
    domains = [{"ObjectIdentifier": D, "Properties": {"name": "CORP.LOCAL", "distinguishedname": "DC=CORP,DC=LOCAL",
                                                       "functionallevel": "2016"},
                "Aces": [{"PrincipalSID": SID["svc_sync"], "RightName": "GetChanges"},
                         {"PrincipalSID": SID["svc_sync"], "RightName": "GetChangesAll"},
                         {"PrincipalSID": SID["dc_grp"], "RightName": "GetChangesAll"},
                         {"PrincipalSID": "CORP.LOCAL-S-1-5-9", "RightName": "GetChanges"}],
                "Trusts": [{"TargetDomainName": "PARTNER.LOCAL", "TrustDirection": 3, "SidFilteringEnabled": False, "TrustType": 2}]}]
    meta = lambda t, n: {"methods": 0, "type": t, "count": n, "version": 6}
    return {"users": users, "groups": groups, "computers": computers, "domains": domains}, meta


def zipped() -> bytes:
    coll, meta = collection()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for kind, items in coll.items():
            z.writestr(f"20261219_{kind}.json", json.dumps({"data": items, "meta": meta(kind, len(items))}))
    return buf.getvalue()


@pytest.fixture(scope="module")
def session():
    raw = import_upload("collection.zip", zipped())
    return main._run_ad_pipeline(normalize_all(raw), "CORP.LOCAL", "SharpHound import")


# ── conversion ────────────────────────────────────────────────────────────────

def test_account_flags_survive_import(session):
    u = {x["sam_account_name"]: x["attributes"] for x in session["users"]}
    assert u["BOB"]["is_password_never_expires"] and u["BOB"]["is_admin"]
    assert u["CAROL"]["is_disabled"] and u["CAROL"]["is_asrep_roastable"]
    assert not u["ALICE"]["is_admin"]
    c = {x["sam_account_name"]: x["attributes"] for x in session["computers"]}
    assert c["DC01"]["is_domain_controller"] and not c["WS01"]["is_domain_controller"]
    assert c["WS01"]["laps_checked"] and not c["WS01"]["laps_enabled"]


def test_host_data_becomes_edges(session):
    G = session["_graph_obj"]
    ws = "CN=WS01,OU=WORKSTATIONS,DC=CORP,DC=LOCAL"
    alice, bob = "CN=ALICE,CN=USERS,DC=CORP,DC=LOCAL", "CN=BOB,CN=USERS,DC=CORP,DC=LOCAL"
    assert G.edges[alice, ws]["edge_type"] == "AdminTo" and not G.edges[alice, ws].get("inferred")
    assert G.edges[ws, bob]["edge_type"] == "HasSession"
    assert G.edges["WELLKNOWN:S-1-5-11", ws]["edge_type"] == "CanRDP"
    assert G.edges["CN=SVC_SYNC,CN=USERS,DC=CORP,DC=LOCAL", "DC=CORP,DC=LOCAL"]["edge_type"] == "DCSync"
    # domain controllers / enterprise DCs replicating is by design: no edge
    assert not G.has_edge("CN=DOMAIN CONTROLLERS,CN=USERS,DC=CORP,DC=LOCAL", "DC=CORP,DC=LOCAL")
    assert G.nodes["DC=CORP,DC=LOCAL"]["object_type"] == "Domain"


def test_primary_group_and_trusts_and_domain_settings(session):
    du = next(g for g in session["groups"] if g["sam_account_name"] == "DOMAIN USERS")
    assert "CN=ALICE,CN=USERS,DC=CORP,DC=LOCAL" in du["members"]
    assert session["domain_info"]["functional_level"] == 7
    assert any(t["trust_direction"] == "Bidirectional" and t["sid_filtering_disabled"] for t in session["trusts"])


# ── analysis on imported data ─────────────────────────────────────────────────

def test_classic_session_chain_to_domain_admin(session):
    want = ["ALICE", "WS01", "BOB", "DOMAIN ADMINS"]
    path = next((p for p in session["attack_paths"] if p["path"] == want), None)
    assert path, [p["chain"] for p in session["attack_paths"]]
    assert path["severity"] == "Critical"
    assert [e["type"] for e in path["edges"]] == ["AdminTo", "HasSession", "MemberOf"]
    wt = build_walkthrough(path, G=session["_graph_obj"])
    titles = [s["title"] for s in wt["steps"]]
    assert "Steal BOB's credentials from WS01" in titles
    assert all("{" not in s["summary"] for s in wt["steps"])


def test_dcsync_rights_path_and_findings(session):
    assert any(p["path_type"] == "dcsync_rights" and p["source"] == "SVC_SYNC" for p in session["attack_paths"])
    types = {f["finding_type"]: f for f in session["findings"]}
    assert types["dcsync_rights"]["severity"] == "Critical" and "SVC_SYNC" in types["dcsync_rights"]["affected_objects"]
    assert "BOB" in types["privileged_session_exposure"]["affected_objects"]
    assert types["broad_group_rights"]["severity"] in ("High", "Critical")   # RDP for Authenticated Users


def test_simulating_the_session_fix_breaks_the_chain(session):
    chain = next(p for p in session["attack_paths"] if p["path"] == ["ALICE", "WS01", "BOB", "DOMAIN ADMINS"])
    items = collect_fix_items(session["attack_paths"], session["_graph_obj"])
    fix = next(i for i in items.values() if i["edge_type"] == "HasSession" and i["to"] == "BOB")
    assert "Keep BOB from signing in to WS01" in fix["label"]
    res = simulate(session, [fix["id"]], main._extract_domain_admins)
    assert chain["chain"] in [p["chain"] for p in res["paths_eliminated"]]
    assert any(f["id"] == "EXPOSURE_PRIVILEGED_SESSIONS" for f in res["findings_resolved"])


# ── input handling ────────────────────────────────────────────────────────────

def test_legacy_combined_json_and_single_files():
    coll, meta = collection()
    raw = import_upload("x.json", json.dumps({"data": coll}).encode())
    assert len(raw["users"]) == 4
    raw = import_upload("users.json", json.dumps({"data": coll["users"], "meta": meta("users", 4)}).encode())
    assert len(raw["users"]) == 4 and raw["computers"] == []


@pytest.mark.parametrize("payload,msg", [
    (b"not a zip and not json", "not valid JSON"),
    (b"PK\x03\x04garbage", "not a valid zip"),
    (b"[]", "does not look like SharpHound"),
    (json.dumps({"data": [], "meta": {"type": "users"}}).encode(), "No users, groups or computers"),
])
def test_bad_input_is_rejected_with_a_clear_message(payload, msg):
    with pytest.raises(SharpHoundImportError, match=msg):
        import_upload("upload.bin", payload)


def test_archive_limits_and_encryption():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("readme.txt", "hello")
    with pytest.raises(SharpHoundImportError, match="no SharpHound JSON"):
        load_archive(buf.getvalue())
    data = bytearray(zipped())
    # mark the first entry as encrypted (general-purpose flag bit 0) in the local and central headers
    data[6] |= 0x1
    cd = data.rfind(b"PK\x01\x02", 0, len(data))
    first_cd = data.find(b"PK\x01\x02")
    data[first_cd + 8] |= 0x1
    with pytest.raises(SharpHoundImportError, match="Password-protected"):
        load_archive(bytes(data))


def test_upload_endpoint(tmp_path, monkeypatch):
    monkeypatch.setattr(scan_history, "DB_PATH", str(tmp_path / "history.db"))   # never touch the real history
    monkeypatch.setattr(scan_history, "DB_DIR", str(tmp_path))
    c = TestClient(main.app, headers=AUTH)
    r = c.post("/api/import/sharphound", files={"files": ("collection.zip", zipped(), "application/zip")})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["summary"]["domain"] == "CORP.LOCAL" and body["summary"]["attack_paths_found"] > 0
    assert c.get(f"/api/attack-paths/{body['session_id']}").status_code == 200
    bad = c.post("/api/import/sharphound", files={"files": ("x.zip", b"PK\x03\x04junk", "application/zip")})
    assert bad.status_code == 400 and "zip" in bad.json()["detail"]
    assert TestClient(main.app).post("/api/import/sharphound", files={"files": ("c.zip", zipped())}).status_code == 401
