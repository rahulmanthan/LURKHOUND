"""Permission collection from binary security descriptors, and how it reaches the graph."""
import os
import struct
import sys
import uuid

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import acl_collect  # noqa: E402
import acl_rights as R  # noqa: E402
from sd_parser import parse_security_descriptor  # noqa: E402
from normalizer import normalize_all  # noqa: E402
from graph_builder import build_graph  # noqa: E402

DOM = "S-1-5-21-1111-2222-3333"


# ── a tiny builder for self-relative security descriptors ─────────────────────

def sid_bytes(sid: str) -> bytes:
    parts = sid.split("-")
    subs = [int(x) for x in parts[3:]]
    return bytes([1, len(subs)]) + int(parts[2]).to_bytes(6, "big") + b"".join(struct.pack("<I", s) for s in subs)


def ace(sid: str, mask: int, obj: str = None, inh: str = None, flags: int = 0, deny: bool = False) -> bytes:
    body = struct.pack("<I", mask)
    if obj or inh:
        oflags = (1 if obj else 0) | (2 if inh else 0)
        body += struct.pack("<I", oflags)
        if obj:
            body += uuid.UUID(obj).bytes_le
        if inh:
            body += uuid.UUID(inh).bytes_le
        atype = 0x06 if deny else 0x05
    else:
        atype = 0x01 if deny else 0x00
    body += sid_bytes(sid)
    return struct.pack("<BBH", atype, flags, 4 + len(body)) + body


def sd(aces, owner: str = None) -> bytes:
    acl_body = b"".join(aces)
    acl = struct.pack("<BBHHH", 4, 0, 8 + len(acl_body), len(aces), 0) + acl_body
    owner_b = sid_bytes(owner) if owner else b""
    off_owner = 20 if owner else 0
    off_dacl = 20 + len(owner_b)
    return struct.pack("<BBHIIII", 1, 0, 0x8004, off_owner, 0, 0, off_dacl) + owner_b + acl


def rights(aces, cls, owner=None, laps=()):
    return sorted(R.rights_from_descriptor(parse_security_descriptor(sd(aces, owner)), cls, laps))


HELPDESK = f"{DOM}-1105"
ALICE = f"{DOM}-1104"


# ── rights mapping ────────────────────────────────────────────────────────────

def test_generic_all_and_friends():
    assert rights([ace(ALICE, 0x000F01FF)], "user") == [(ALICE, "GenericAll")]
    assert rights([ace(ALICE, R.GENERIC_ALL)], "group") == [(ALICE, "GenericAll")]
    assert rights([ace(ALICE, R.WRITE_DAC | R.WRITE_OWNER)], "user") == [(ALICE, "WriteDACL"), (ALICE, "WriteOwner")]
    assert rights([ace(ALICE, R.DS_WRITE_PROP)], "computer") == [(ALICE, "GenericWrite")]


def test_property_and_extended_rights_need_the_right_target():
    assert rights([ace(HELPDESK, R.DS_WRITE_PROP, obj=R.MEMBER)], "group") == [(HELPDESK, "AddMember")]
    assert rights([ace(HELPDESK, R.DS_WRITE_PROP, obj=R.MEMBER)], "user") == []
    assert rights([ace(HELPDESK, R.DS_SELF, obj=R.MEMBER)], "group") == [(HELPDESK, "AddSelf")]
    assert rights([ace(HELPDESK, R.DS_WRITE_PROP, obj=R.SERVICE_PRINCIPAL_NAME)], "user") == [(HELPDESK, "WriteSPN")]
    assert rights([ace(HELPDESK, R.DS_WRITE_PROP, obj=R.KEY_CREDENTIAL_LINK)], "computer") == [(HELPDESK, "AddKeyCredentialLink")]
    assert rights([ace(HELPDESK, R.DS_WRITE_PROP, obj=R.ALLOWED_TO_ACT)], "computer") == [(HELPDESK, "WriteAccountRestrictions")]
    assert rights([ace(HELPDESK, R.DS_CONTROL_ACCESS, obj=R.FORCE_CHANGE_PASSWORD)], "user") == [(HELPDESK, "ForceChangePassword")]
    assert rights([ace(HELPDESK, R.DS_CONTROL_ACCESS)], "user") == [(HELPDESK, "AllExtendedRights")]


def test_laps_readers_use_the_forest_specific_attribute_guid():
    laps = str(uuid.uuid4())
    a = ace(HELPDESK, R.DS_CONTROL_ACCESS | R.DS_READ_PROP, obj=laps)
    assert rights([a], "computer", laps=[laps]) == [(HELPDESK, "ReadLAPSPassword")]
    assert rights([a], "computer", laps=[]) == []


def test_dcsync_needs_both_replication_rights():
    svc = f"{DOM}-1200"
    only_one = [ace(svc, R.DS_CONTROL_ACCESS, obj=R.GET_CHANGES)]
    both = only_one + [ace(svc, R.DS_CONTROL_ACCESS, obj=R.GET_CHANGES_ALL)]
    assert rights(only_one, "domain") == []
    assert rights(both, "domain") == [(svc, "DCSync")]
    assert (svc, "DCSync") in rights([ace(svc, R.GENERIC_ALL)], "domain")


def test_inheritance_rules():
    # INHERIT_ONLY: applies to children, not to this object
    assert rights([ace(ALICE, R.GENERIC_ALL, flags=R.INHERIT_ONLY_ACE)], "user") == []
    # scoped to computers: ignored on a user, applied on a computer
    scoped = ace(ALICE, R.DS_WRITE_PROP, obj=R.KEY_CREDENTIAL_LINK, inh=R.CLASS_GUIDS["computer"])
    assert rights([scoped], "user") == []
    assert rights([scoped], "computer") == [(ALICE, "AddKeyCredentialLink")]


def test_builtin_principals_and_deny_aces_are_ignored():
    builtin = [ace("S-1-5-18", R.GENERIC_ALL), ace(f"{DOM}-512", R.GENERIC_ALL), ace("S-1-5-32-544", R.GENERIC_ALL),
               ace("S-1-5-10", R.GENERIC_ALL), ace(f"{DOM}-519", R.GENERIC_ALL)]
    assert rights(builtin, "group") == []
    assert rights([ace(ALICE, R.GENERIC_ALL, deny=True)], "user") == []


def test_owner_and_generic_all_supersedes_narrower_rights():
    assert rights([], "group", owner=ALICE) == [(ALICE, "Owns")]
    assert rights([], "group", owner=f"{DOM}-512") == []        # Domain Admins owning things is normal
    got = rights([ace(ALICE, R.GENERIC_ALL), ace(ALICE, R.DS_WRITE_PROP, obj=R.MEMBER)], "group")
    assert got == [(ALICE, "GenericAll")]


def test_broad_groups_and_sharphound_sid_prefix():
    assert R.broad_group_name(f"{DOM}-513") == "Domain Users"
    assert R.broad_group_name("S-1-5-11") == "Authenticated Users"
    assert R.normalize_sid("CORP.LOCAL-S-1-5-11") == "S-1-5-11"
    assert R.is_builtin_principal("CORP.LOCAL-S-1-5-18")


def test_readers_from_descriptor():
    desc = parse_security_descriptor(sd([ace(ALICE, 0x10), ace(HELPDESK, 0xF01FF), ace(ALICE, 1, deny=True)]))
    assert R.readers_from_descriptor(desc) == sorted([ALICE, HELPDESK])


def test_parser_reports_ace_flags():
    parsed = parse_security_descriptor(sd([ace(ALICE, R.GENERIC_ALL, flags=0x10)]))
    assert parsed["dacl"][0]["flags"] == 0x10


# ── live collection against a fake directory ──────────────────────────────────

class Attr:
    def __init__(self, values):
        self.values = values if isinstance(values, list) else [values]
        self.raw_values = [v for v in self.values if isinstance(v, (bytes, bytearray))]
        self.value = self.values[0] if self.values else None


class Entry:
    def __init__(self, dn, **attrs):
        self.entry_dn = dn
        self._a = {k: Attr(v) for k, v in attrs.items()}

    def __getitem__(self, k):
        return self._a[k]

    def __contains__(self, k):
        return k in self._a


class FakeConn:
    """Answers the queries acl_collect makes; pages results two at a time to exercise paging."""

    def __init__(self, objects, domain_sd, laps_guid=None, page=2):
        self.objects, self.domain_sd, self.laps_guid, self.page = objects, domain_sd, laps_guid, page
        self.entries, self.result, self.calls = [], {}, []

    def search(self, search_base, search_filter, search_scope=None, attributes=None, controls=None,
               paged_size=None, paged_cookie=None, **_):
        self.calls.append(search_filter)
        if "lDAPDisplayName" in search_filter:
            rows = [Entry("CN=ms-Mcs-AdmPwd", schemaIDGUID=uuid.UUID(self.laps_guid).bytes_le)] if self.laps_guid else []
        elif search_scope == "BASE" or str(search_scope).upper().endswith("BASE"):
            rows = [Entry(search_base, objectSid=sid_bytes(DOM), nTSecurityDescriptor=self.domain_sd)]
        elif "GroupManagedServiceAccount" in search_filter:
            rows = []
        else:
            rows = self.objects
        start = int(paged_cookie or 0)
        if paged_size:
            self.entries = rows[start:start + self.page]
            nxt = start + self.page
            self.result = {"controls": {acl_collect.PAGED_OID: {"value": {"cookie": str(nxt).encode() if nxt < len(rows) else b""}}}}
        else:
            self.entries, self.result = rows, {}
        return True


def _raw_objects():
    users = [
        {"dn": "CN=ALICE,CN=USERS,DC=CORP,DC=LOCAL", "sam_account_name": "alice", "object_type": "User", "sid": ALICE,
         "member_of": [], "attributes": {"userAccountControl": "512", "primaryGroupID": "513"}},
        {"dn": "CN=HELPDESK1,CN=USERS,DC=CORP,DC=LOCAL", "sam_account_name": "helpdesk1", "object_type": "User",
         "sid": HELPDESK, "member_of": [], "attributes": {"userAccountControl": "512", "primaryGroupID": "513",
                                                           "msDS-AllowedToDelegateTo": ["cifs/ws01.corp.local"]}},
    ]
    groups = [
        {"dn": "CN=DOMAIN ADMINS,CN=USERS,DC=CORP,DC=LOCAL", "sam_account_name": "Domain Admins", "object_type": "Group",
         "sid": f"{DOM}-512", "members": [], "member_of": [], "attributes": {"adminCount": "1"}},
        {"dn": "CN=DOMAIN USERS,CN=USERS,DC=CORP,DC=LOCAL", "sam_account_name": "Domain Users", "object_type": "Group",
         "sid": f"{DOM}-513", "members": [], "member_of": [], "attributes": {}},
    ]
    computers = [
        {"dn": "CN=WS01,OU=WORKSTATIONS,DC=CORP,DC=LOCAL", "sam_account_name": "WS01$", "object_type": "Computer",
         "sid": f"{DOM}-2001", "member_of": [], "attributes": {"userAccountControl": "4096", "dNSHostName": "ws01.corp.local",
                                                              "rbcd_principals": [ALICE], "msDS-AllowedToActOnBehalfOfOtherIdentity": True}},
    ]
    return users, groups, computers


def _directory(laps_guid):
    users, groups, computers = _raw_objects()
    entries = [
        Entry(groups[0]["dn"], objectClass=["top", "group"],
              nTSecurityDescriptor=sd([ace(HELPDESK, R.DS_WRITE_PROP, obj=R.MEMBER), ace(f"{DOM}-512", R.GENERIC_ALL)])),
        Entry(users[0]["dn"], objectClass=["top", "person", "user"],
              nTSecurityDescriptor=sd([ace(HELPDESK, R.DS_CONTROL_ACCESS, obj=R.FORCE_CHANGE_PASSWORD)])),
        Entry(computers[0]["dn"], objectClass=["top", "person", "user", "computer"],
              nTSecurityDescriptor=sd([ace(HELPDESK, R.DS_CONTROL_ACCESS | R.DS_READ_PROP, obj=laps_guid)], owner=ALICE)),
        Entry("CN=NOSD,DC=CORP,DC=LOCAL", objectClass=["top", "user"]),
    ]
    domain_sd = sd([ace(f"{DOM}-1300", R.DS_CONTROL_ACCESS, obj=R.GET_CHANGES),
                    ace(f"{DOM}-1300", R.DS_CONTROL_ACCESS, obj=R.GET_CHANGES_ALL),
                    ace(f"{DOM}-516", R.DS_CONTROL_ACCESS, obj=R.GET_CHANGES_ALL)])
    return users, groups, computers, FakeConn(entries, domain_sd, laps_guid)


def test_live_collection_end_to_end():
    laps = str(uuid.uuid4())
    users, groups, computers, conn = _directory(laps)
    edges, domain = acl_collect.collect(conn, "DC=CORP,DC=LOCAL", users, groups, computers, [])
    got = {(e["source"].split(",")[0], e["permission"], e["target"].split(",")[0]) for e in edges}
    assert ("CN=HELPDESK1", "AddMember", "CN=DOMAIN ADMINS") in got
    assert ("CN=HELPDESK1", "ForceChangePassword", "CN=ALICE") in got
    assert ("CN=HELPDESK1", "ReadLAPSPassword", "CN=WS01") in got
    assert ("CN=ALICE", "Owns", "CN=WS01") in got
    assert ("CN=ALICE", "AllowedToAct", "CN=WS01") in got
    assert ("CN=HELPDESK1", "AllowedToDelegate", "CN=WS01") in got
    assert (f"SID:{DOM}-1300", "DCSync", "DC=CORP") in got           # unknown principal kept by SID
    assert not any(src.endswith("-516") or "DOMAIN ADMINS" == src for src, _, _ in got)
    assert domain == {"dn": "DC=CORP,DC=LOCAL", "name": "CORP.LOCAL", "sid": DOM}


def test_search_entries_follows_every_page():
    users, groups, computers, conn = _directory(str(uuid.uuid4()))
    conn.page = 1
    got = acl_collect.search_entries(conn, search_base="DC=CORP,DC=LOCAL", search_filter="(objectClass=user)", attributes=[])
    assert len(got) == 4                                                 # four objects, one per page


def test_well_known_principals_get_stable_pseudo_nodes():
    r = acl_collect.PrincipalResolver([])
    assert r.resolve("S-1-5-11") == ("WELLKNOWN:S-1-5-11", "Group", "AUTHENTICATED USERS")
    assert r.resolve(f"{DOM}-9999")[0] == f"SID:{DOM}-9999"


# ── normalizer + graph ────────────────────────────────────────────────────────

def _pipeline_input(extra_acls=(), computers_attrs=None):
    users, groups, computers = _raw_objects()
    if computers_attrs:
        computers[0]["attributes"].update(computers_attrs)
    groups[0]["members"] = []
    return {"users": users, "groups": groups, "computers": computers, "acls": list(extra_acls),
            "domains": [{"dn": "DC=CORP,DC=LOCAL", "name": "CORP.LOCAL", "sid": DOM}]}


def test_primary_group_membership_is_added():
    n = normalize_all(_pipeline_input())
    alice = next(u for u in n["users"] if u["sam_account_name"] == "ALICE")
    assert "CN=DOMAIN USERS,CN=USERS,DC=CORP,DC=LOCAL" in alice["member_of"]
    du = next(g for g in n["groups"] if g["sam_account_name"] == "DOMAIN USERS")
    assert alice["dn"] in du["members"]


def test_graph_has_domain_node_and_broad_group_membership():
    acl = {"source": "WELLKNOWN:S-1-5-11", "source_type": "Group", "source_name": "AUTHENTICATED USERS",
           "target": "CN=DOMAIN ADMINS,CN=USERS,DC=CORP,DC=LOCAL", "target_type": "Group", "permission": "GenericAll"}
    G = build_graph(normalize_all(_pipeline_input([acl])))
    assert G.nodes["DC=CORP,DC=LOCAL"]["object_type"] == "Domain" and G.nodes["DC=CORP,DC=LOCAL"]["is_hvt"]
    alice = "CN=ALICE,CN=USERS,DC=CORP,DC=LOCAL"
    assert G.edges[alice, "WELLKNOWN:S-1-5-11"]["edge_type"] == "MemberOf"
    assert G.edges[alice, "WELLKNOWN:S-1-5-11"]["inferred"] is True


def test_rights_for_everyone_become_a_critical_finding_and_path():
    import main
    acl = {"source": "CN=DOMAIN USERS,CN=USERS,DC=CORP,DC=LOCAL", "source_type": "Group", "source_name": "DOMAIN USERS",
           "target": "CN=DOMAIN ADMINS,CN=USERS,DC=CORP,DC=LOCAL", "target_type": "Group", "permission": "GenericAll"}
    s = main._run_ad_pipeline(normalize_all(_pipeline_input([acl])), "CORP.LOCAL", "10.0.0.1")
    f = next(x for x in s["findings"] if x["finding_type"] == "broad_group_rights")
    assert f["severity"] == "Critical" and f["remediation"] and f["mitre_techniques"]
    assert any(p["source"] == "ALICE" and p["target"] == "DOMAIN ADMINS" for p in s["attack_paths"])


def test_inferred_admin_rights_are_skipped_when_real_data_exists():
    inp = _pipeline_input()
    inp["groups"][0]["members"] = ["CN=ALICE,CN=USERS,DC=CORP,DC=LOCAL"]
    da, alice, ws = ("CN=DOMAIN ADMINS,CN=USERS,DC=CORP,DC=LOCAL", "CN=ALICE,CN=USERS,DC=CORP,DC=LOCAL",
                     "CN=WS01,OU=WORKSTATIONS,DC=CORP,DC=LOCAL")
    G = build_graph(normalize_all(inp))
    # inferred admin rights start at the group; the member reaches the host through MemberOf
    assert G.edges[da, ws]["inferred"] is True
    assert G.edges[alice, da]["edge_type"] == "MemberOf"
    assert not G.has_edge(alice, ws)
    inp = _pipeline_input(computers_attrs={"local_admins_collected": True})
    inp["groups"][0]["members"] = [alice]
    G = build_graph(normalize_all(inp))
    assert not G.has_edge(da, ws)
