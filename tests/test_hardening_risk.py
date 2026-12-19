"""Tests for the baseline hardening checks and the v2 risk model."""
import json
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import hardening as h  # noqa: E402
import risk  # noqa: E402
from remediation import REMEDIATION_TEMPLATES, generate_remediation  # noqa: E402
from mitre_mapping import FINDING_TO_TECHNIQUES, MITRE_TECHNIQUES  # noqa: E402

NOW = datetime(2026, 12, 16, tzinfo=timezone.utc)


def user(sam, dn=None, **attrs):
    return {"dn": dn or f"CN={sam},DC=T,DC=LOCAL", "sam_account_name": sam, "member_of": [],
            "attributes": attrs}


def computer(sam, **attrs):
    return {"dn": f"CN={sam},DC=T,DC=LOCAL", "sam_account_name": sam + "$", "attributes": attrs}


# ── LAPS ─────────────────────────────────────────────────────────────────────

def test_laps_unknown_when_not_collected():
    assert h.detect_laps_coverage([computer("WS1"), computer("WS2")]) == []


def test_laps_ignores_dcs_and_flags_missing():
    comps = [computer("DC", is_domain_controller=True, laps_checked=True, laps_enabled=False),
             computer("WS1", laps_checked=True, laps_enabled=False),
             computer("WS2", laps_checked=True, laps_enabled=True)]
    f = h.detect_laps_coverage(comps)
    assert len(f) == 1 and f[0]["affected_objects"] == ["WS1"]
    assert f[0]["severity"] == "Medium"          # 50% covered -> not below 50


def test_laps_severity_high_when_mostly_missing():
    comps = [computer(f"WS{i}", laps_checked=True, laps_enabled=(i == 0)) for i in range(5)]
    assert h.detect_laps_coverage(comps)[0]["severity"] == "High"


def test_laps_full_coverage_is_clean():
    assert h.detect_laps_coverage([computer("WS1", laps_checked=True, laps_enabled=True)]) == []


# ── Domain-level checks ──────────────────────────────────────────────────────

def test_machine_account_quota():
    assert h.detect_machine_account_quota({}) == []
    assert h.detect_machine_account_quota({"machine_account_quota": 0}) == []
    assert h.detect_machine_account_quota({"machine_account_quota": 10})[0]["finding_type"] == "machine_account_quota"


def test_functional_level():
    assert h.detect_functional_level({"functional_level": 7}) == []
    assert h.detect_functional_level({"functional_level": 3})[0]["severity"] == "Low"
    assert h.detect_functional_level({}) == []


# ── krbtgt ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("days,expected", [(30, None), (181, "High"), (800, "Critical")])
def test_krbtgt_age(days, expected):
    when = (NOW - timedelta(days=days)).isoformat()
    f = h.detect_krbtgt_password_age([user("KRBTGT", pwd_last_set=when)], now=NOW)
    assert (f[0]["severity"] if f else None) == expected


def test_krbtgt_missing_or_unknown_time_is_ignored():
    assert h.detect_krbtgt_password_age([user("BOB")], now=NOW) == []
    assert h.detect_krbtgt_password_age([user("KRBTGT", pwd_last_set="")], now=NOW) == []


# ── Privileged account protections ───────────────────────────────────────────

def test_privileged_not_protected_and_protected():
    adm = user("ADM", is_admin=True, is_disabled=False)
    pu = {"dn": "CN=PROTECTED USERS,DC=T,DC=LOCAL", "sam_account_name": "PROTECTED USERS", "members": []}
    assert h.detect_privileged_not_protected([adm], [pu])
    pu["members"] = [adm["dn"]]
    assert h.detect_privileged_not_protected([adm], [pu]) == []


def test_disabled_and_ordinary_users_not_flagged():
    users = [user("A", is_admin=True, is_disabled=True), user("B", is_admin=False, is_disabled=False)]
    assert h.detect_privileged_not_protected(users, []) == []


def test_privileged_delegable_respects_flag():
    flagged = user("A", is_admin=True, is_disabled=False, userAccountControl="1049088")   # 512 | NOT_DELEGATED
    open_ = user("B", is_admin=True, is_disabled=False, userAccountControl="512")
    f = h.detect_privileged_delegable([flagged, open_])
    assert f[0]["affected_objects"] == ["B"]


def test_dangerous_uac_flags():
    users = [user("NOPW", userAccountControl=str(512 | 0x20), is_disabled=False),
             user("REV", userAccountControl=str(512 | 0x80), is_disabled=False),
             user("DES", userAccountControl=str(512 | 0x200000), is_disabled=False),
             user("OFF", userAccountControl=str(512 | 0x20), is_disabled=True),
             user("OK", userAccountControl="512", is_disabled=False)]
    ids = {f["id"]: f for f in h.detect_dangerous_uac_flags(users)}
    assert set(ids) == {"HARD_PASSWD_NOTREQD", "HARD_REVERSIBLE_ENCRYPTION", "HARD_DES_ONLY"}
    assert ids["HARD_PASSWD_NOTREQD"]["affected_objects"] == ["NOPW"]   # disabled account excluded


# ── EOL operating systems ────────────────────────────────────────────────────

def test_eol_os():
    comps = [computer("OLD", operatingSystem="Windows Server 2008 R2 Standard", is_domain_controller=True),
             computer("NEW", operatingSystem="Windows 11 Pro"),
             computer("W10", operatingSystem="Windows 10 Pro")]
    f = h.detect_eol_operating_systems(comps)
    assert len(f) == 1 and f[0]["severity"] == "Critical"
    assert len(f[0]["affected_objects"]) == 1


def test_eol_os_workstation_is_high():
    f = h.detect_eol_operating_systems([computer("XP", operatingSystem="Windows 7 Professional")])
    assert f[0]["severity"] == "High"


def test_no_data_means_no_findings():
    assert h.run_hardening_checks([user("X")], [], [computer("C")], {}) == []


# ── Remediation / MITRE coverage for every hardening finding type ────────────

HARD_TYPES = ["laps_missing", "machine_account_quota", "krbtgt_password_age", "privileged_not_protected",
              "privileged_delegable", "passwd_notreqd", "reversible_encryption", "des_only_kerberos",
              "eol_operating_system", "low_functional_level"]


@pytest.mark.parametrize("ftype", HARD_TYPES)
def test_every_hardening_type_has_remediation_and_mitre_entry(ftype):
    assert ftype in REMEDIATION_TEMPLATES
    assert ftype in FINDING_TO_TECHNIQUES
    assert all(t in MITRE_TECHNIQUES for t in FINDING_TO_TECHNIQUES[ftype])
    rem = generate_remediation({"finding_type": ftype, "affected_objects": ["ACCT"]})
    assert rem["powershell_fix"] and "{source}" not in rem["powershell_fix"]


# ── Risk model v2 ────────────────────────────────────────────────────────────

def P(sev, ease, src="U1"):
    return {"severity": sev, "ease": ease, "source": src}


def F(sev):
    return {"severity": sev}


def test_clean_domain_scores_zero():
    assert risk.calculate_risk_score([], [], [], []) == (0, "Low")


def test_wrapper_matches_breakdown():
    b = risk.calculate_risk_breakdown([F("High")], [P("High", "Easy")], [], [])
    assert risk.calculate_risk_score([F("High")], [P("High", "Easy")], [], []) == (b["score"], b["level"])
    assert set(b["components"]) == {"findings", "paths", "privilege"} and b["model_version"] == 2


def test_score_is_bounded_and_monotonic_in_findings():
    prev = -1
    for n in range(0, 60, 5):
        s = risk.calculate_risk_score([F("Critical")] * n, [], [], [])[0]
        assert 0 <= s <= 100 and s >= prev
        prev = s


def test_findings_do_not_saturate_at_three_criticals():
    three = risk.calculate_risk_score([F("Critical")] * 3, [], [], [])[0]
    nine = risk.calculate_risk_score([F("Critical")] * 9, [], [], [])[0]
    assert nine > three


def test_easier_paths_score_higher_than_harder_ones():
    easy = risk.calculate_risk_score([], [P("High", "Easy", f"U{i}") for i in range(4)], [], [])[0]
    hard = risk.calculate_risk_score([], [P("High", "Hard", f"U{i}") for i in range(4)], [], [])[0]
    assert easy > hard


def test_many_routes_from_one_account_count_less_than_many_accounts():
    one_source = risk.calculate_risk_score([], [P("High", "Easy", "SAME") for _ in range(6)], [], [])[0]
    many_sources = risk.calculate_risk_score([], [P("High", "Easy", f"U{i}") for i in range(6)], [], [])[0]
    assert many_sources > one_source


def test_floor_for_easy_critical_path_from_ordinary_account():
    b = risk.calculate_risk_breakdown([], [P("Critical", "Easy", "ALICE")], [], [])
    assert b["score"] >= risk.FLOOR_EASY_CRITICAL and b["floor"]["applied"] and b["level"] in ("High", "Critical")


def test_by_design_paths_do_not_trigger_floor():
    for src in ("Domain Admins", "Administrator"):
        b = risk.calculate_risk_breakdown([], [P("Critical", "Easy", src)], [], [])
        assert not b["floor"]["applied"] and b["score"] < risk.FLOOR_ANY_CRITICAL


def test_privilege_sprawl_only_counts_above_baseline():
    admins = [{"attributes": {"is_admin": True}} for _ in range(3)]
    assert risk.calculate_risk_breakdown([], [], admins, ["a", "b"])["components"]["privilege"]["score"] == 0
    sprawl = [{"attributes": {"is_admin": True}} for _ in range(10)]
    assert risk.calculate_risk_breakdown([], [], sprawl, list("abcdef"))["components"]["privilege"]["score"] > 0


def test_paths_without_ease_still_score():
    assert risk.calculate_risk_score([], [{"severity": "High", "source": "U"}], [], [])[0] > 0


def test_drivers_are_ranked_and_capped():
    paths = [P("Critical", "Easy", f"U{i}") for i in range(9)] + [P("Low", "Hard", "LOW")]
    d = risk.calculate_risk_breakdown([], paths, [], [])["drivers"]
    assert len(d) == 5 and d == sorted(d, key=lambda x: -x["weight"])


# ── Pipeline integration on the sample dataset ───────────────────────────────

def test_pipeline_surfaces_hardening_findings_and_breakdown():
    import main
    from normalizer import normalize_all
    with open(os.path.join(ROOT, "sample_data", "marvel_sample.json"), encoding="utf-8") as fh:
        s = main._run_ad_pipeline(normalize_all(json.load(fh)), "MARVEL.local", "10.0.0.1")
    ids = {f["id"] for f in s["findings"]}
    assert {"HARD_LAPS_COVERAGE", "HARD_MACHINE_ACCOUNT_QUOTA"} <= ids
    assert s["summary"]["risk_breakdown"]["score"] == s["summary"]["risk_score"]
    assert all(f.get("powershell_fix") for f in s["findings"] if f["id"].startswith("HARD_"))


# ── LDAP collection helpers (stub connection; no real domain needed) ─────────

class _Val:
    def __init__(self, v): self.value = v


class _Entry:
    def __init__(self, **kw): self._d = kw
    def __getitem__(self, k): return _Val(self._d[k])
    def __getattr__(self, k):
        if k in self._d: return _Val(self._d[k])
        raise AttributeError(k)


class _Conn:
    """Minimal stand-in for ldap3.Connection."""
    def __init__(self, handler): self.handler, self.entries, self.result = handler, [], {"result": 0}
    def search(self, **kw):
        self.entries, self.result = self.handler(kw)
        return self.result.get("result") == 0


def test_enumerate_laps_collects_dns_from_either_attribute():
    import ldap_enum

    def handler(kw):
        if "ms-Mcs-AdmPwdExpirationTime" in kw["search_filter"]:
            return [_Entry(distinguishedName="CN=WS1,DC=T")], {"result": 0}
        return [_Entry(distinguishedName="CN=WS2,DC=T")], {"result": 0}

    out = ldap_enum.enumerate_laps(_Conn(handler), "DC=T")
    assert out["checked"] and out["with_laps"] == {"cn=ws1,dc=t", "cn=ws2,dc=t"}


def test_enumerate_laps_is_unknown_when_every_probe_fails():
    import ldap_enum

    def boom(kw): raise RuntimeError("schema does not define attribute")
    out = ldap_enum.enumerate_laps(_Conn(boom), "DC=T")
    assert out["checked"] is False and out["with_laps"] == set()

    def denied(kw): return [], {"result": 50}      # insufficient access
    assert ldap_enum.enumerate_laps(_Conn(denied), "DC=T")["checked"] is False


def test_enumerate_domain_info():
    import ldap_enum
    ok = _Conn(lambda kw: ([_Entry(**{"ms-DS-MachineAccountQuota": 10, "msDS-Behavior-Version": 7})], {"result": 0}))
    assert ldap_enum.enumerate_domain_info(ok, "DC=T") == {"machine_account_quota": 10, "functional_level": 7}
    broken = _Conn(lambda kw: (_ for _ in ()).throw(RuntimeError("x")))
    assert ldap_enum.enumerate_domain_info(broken, "DC=T") == {"machine_account_quota": None, "functional_level": None}


def test_time_conversion():
    import ldap_enum
    assert ldap_enum._time_to_iso(None) == "" and ldap_enum._time_to_iso(0) == ""
    assert ldap_enum._time_to_iso(datetime(1601, 1, 1, tzinfo=timezone.utc)) == ""      # AD "never set"
    assert ldap_enum._time_to_iso(NOW).startswith("2026-12-16")
    assert ldap_enum._time_to_iso(133000000000000000).startswith("20")                  # FILETIME integer
