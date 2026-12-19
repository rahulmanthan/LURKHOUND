"""Tests for posture drift alerts and webhook notifications (backend/drift.py).

No network and no real scan_history.db: scan_history functions and
urllib.request.urlopen are monkeypatched.
"""
import os
import sys
import urllib.request

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import drift  # noqa: E402
import scan_history  # noqa: E402


# ── Helpers ──────────────────────────────────────────────────────────────────

def _path(source="PSPECTOR", target="DOMAIN ADMINS", severity="Critical", chain=None, ptype="user_to_domain_admin"):
    return {"source": source, "target": target, "severity": severity,
            "chain": chain or f"{source} ->[MemberOf]-> {target}",
            "description": f"{source} escalates to {target}", "path_type": ptype}


def _finding(fid="F1", title="Some finding", severity="High"):
    return {"id": fid, "title": title, "severity": severity, "description": "d"}


def _scan(scan_id=1, risk=10, paths=None, findings=None, users=None, domain="MARVEL.local", ts="2026-01-01T00:00:00+00:00"):
    return {"id": scan_id, "domain": domain, "timestamp": ts, "risk_score": risk,
            "attack_paths": paths or [], "findings": findings or [], "users": users or []}


def _by_kind(alerts, kind):
    return [a for a in alerts if a["kind"] == kind]


# ── compute_drift ────────────────────────────────────────────────────────────

def test_new_critical_path_produces_critical_alert():
    old = _scan(1, risk=10)
    new = _scan(2, risk=10, paths=[_path(severity="Critical")])
    alerts = drift.compute_drift(old, new)
    hits = _by_kind(alerts, "new_path")
    assert len(hits) == 1
    assert hits[0]["severity"] == "Critical"
    assert "PSPECTOR" in hits[0]["title"] and "DOMAIN ADMINS" in hits[0]["title"]


def test_resolved_paths_and_findings_are_info_rollups():
    old = _scan(1, paths=[_path()], findings=[_finding()])
    new = _scan(2)
    alerts = drift.compute_drift(old, new)
    rp = _by_kind(alerts, "resolved_paths")
    rf = _by_kind(alerts, "resolved_findings")
    assert len(rp) == 1 and rp[0]["severity"] == "Info" and "1" in rp[0]["title"]
    assert len(rf) == 1 and rf[0]["severity"] == "Info"


def test_new_finding_alert_carries_finding_severity():
    alerts = drift.compute_drift(_scan(1), _scan(2, findings=[_finding(severity="Medium")]))
    hits = _by_kind(alerts, "new_finding")
    assert len(hits) == 1 and hits[0]["severity"] == "Medium"


@pytest.mark.parametrize("old_risk,new_risk,expected_sev", [
    (10, 25, "High"),     # +15 -> High
    (10, 20, "High"),     # +10 boundary -> High
    (10, 12, "Medium"),   # +2 -> Medium
    (10, 11, "Medium"),   # +1 boundary -> Medium
    (50, 30, "Info"),     # -20 -> Info (improved)
])
def test_risk_change_thresholds(old_risk, new_risk, expected_sev):
    alerts = drift.compute_drift(_scan(1, risk=old_risk), _scan(2, risk=new_risk))
    hits = _by_kind(alerts, "risk_change")
    assert len(hits) == 1
    assert hits[0]["severity"] == expected_sev


def test_no_risk_alert_when_unchanged():
    alerts = drift.compute_drift(_scan(1, risk=42), _scan(2, risk=42))
    assert _by_kind(alerts, "risk_change") == []


def test_new_privileged_account_detected():
    old = _scan(1, users=[{"sam_account_name": "ADMIN1", "attributes": {"is_admin": True}}])
    new = _scan(2, users=[
        {"sam_account_name": "ADMIN1", "attributes": {"is_admin": True}},
        {"sam_account_name": "EVILSVC", "attributes": {"is_admin": True}},
        {"sam_account_name": "NORMAL", "attributes": {"is_admin": False}},
    ])
    alerts = drift.compute_drift(old, new)
    hits = _by_kind(alerts, "new_privileged_account")
    assert len(hits) == 1
    assert hits[0]["severity"] == "High" and "EVILSVC" in hits[0]["title"]


def test_alerts_ordered_by_severity():
    old = _scan(1, risk=10, paths=[_path(chain="gone")])
    new = _scan(2, risk=25,
                paths=[_path(severity="Critical"), _path(source="B", severity="Medium", chain="b-chain")],
                findings=[_finding(severity="Low")])
    alerts = drift.compute_drift(old, new)
    ranks = [drift.SEVERITY_ORDER[a["severity"]] for a in alerts]
    assert ranks == sorted(ranks)
    assert alerts[0]["severity"] == "Critical"


def test_more_than_20_new_findings_rolls_up():
    findings = [_finding(fid=f"F{i}", severity="High") for i in range(25)]
    alerts = drift.compute_drift(_scan(1), _scan(2, findings=findings))
    items = _by_kind(alerts, "new_finding")
    rollup = _by_kind(alerts, "new_finding_rollup")
    assert len(items) == 20
    assert len(rollup) == 1 and "5" in rollup[0]["title"]
    assert rollup[0]["severity"] == "High"


def test_more_than_20_new_paths_rolls_up():
    paths = [_path(source=f"U{i}", chain=f"chain-{i}") for i in range(23)]
    alerts = drift.compute_drift(_scan(1), _scan(2, paths=paths))
    assert len(_by_kind(alerts, "new_path")) == 20
    assert len(_by_kind(alerts, "new_path_rollup")) == 1


def test_compute_drift_never_raises_on_garbage():
    assert drift.compute_drift({}, {}) == []
    assert isinstance(drift.compute_drift({"attack_paths": None}, {"findings": None}), list)


# ── format_payload ───────────────────────────────────────────────────────────

SAMPLE_ALERTS = [
    {"severity": "Critical", "kind": "new_path", "title": "New attack path: A -> B", "detail": "chain"},
    {"severity": "Info", "kind": "resolved_paths", "title": "1 path resolved", "detail": ""},
]
META = {"domain": "MARVEL.local", "baseline_id": 1, "current_id": 2}


def test_slack_payload_shape():
    p = drift.format_payload(SAMPLE_ALERTS, META, "slack")
    assert "text" in p and "blocks" in p
    assert p["blocks"][0]["type"] == "header"
    assert len(p["blocks"]) <= 11  # header + max 10 sections
    assert any("New attack path" in b["text"]["text"] for b in p["blocks"][1:])


def test_teams_payload_shape():
    p = drift.format_payload(SAMPLE_ALERTS, META, "teams")
    assert p["@type"] == "MessageCard"
    assert "@context" in p and "themeColor" in p and "summary" in p
    assert p["sections"][0]["facts"]
    assert p["themeColor"] == "EF4444"  # worst severity = Critical


def test_generic_payload_shape():
    p = drift.format_payload(SAMPLE_ALERTS, META, "generic")
    assert p["domain"] == "MARVEL.local"
    assert p["baseline_id"] == 1 and p["current_id"] == 2
    assert p["alerts"] == SAMPLE_ALERTS


# ── send_webhook ─────────────────────────────────────────────────────────────

class _FakeResponse:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_send_not_configured(monkeypatch):
    monkeypatch.delenv("DRIFT_WEBHOOK_URL", raising=False)
    assert drift.send_webhook(SAMPLE_ALERTS, META) == {"sent": False, "error": "not configured"}
    assert drift.webhook_config() == {"configured": False, "kind": None}


def test_send_success(monkeypatch):
    monkeypatch.setenv("DRIFT_WEBHOOK_URL", "https://hooks.example.test/abc")
    monkeypatch.setenv("DRIFT_WEBHOOK_KIND", "slack")
    captured = {}

    def fake_urlopen(req, timeout=None):
        captured["url"] = req.full_url
        captured["content_type"] = req.get_header("Content-type")
        captured["body"] = req.data
        return _FakeResponse()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    res = drift.send_webhook(SAMPLE_ALERTS, META)
    assert res == {"sent": True, "error": None}
    assert captured["url"] == "https://hooks.example.test/abc"
    assert captured["content_type"] == "application/json"
    assert b"blocks" in captured["body"]
    assert drift.webhook_config() == {"configured": True, "kind": "slack"}


def test_send_uses_no_redirects_and_never_raises(monkeypatch):
    monkeypatch.setenv("DRIFT_WEBHOOK_URL", "https://hooks.example.test/abc")

    def boom(req, timeout=None):
        raise OSError("net down")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    assert drift.send_webhook(SAMPLE_ALERTS, META) == {"sent": False, "error": "OSError"}


def test_send_reflects_other_exception_types(monkeypatch):
    monkeypatch.setenv("DRIFT_WEBHOOK_URL", "https://hooks.example.test/abc")

    def boom(req, timeout=None):
        raise ValueError("bad payload")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    assert drift.send_webhook(SAMPLE_ALERTS, META) == {"sent": False, "error": "ValueError"}


def test_send_rejects_non_http_url(monkeypatch):
    monkeypatch.setenv("DRIFT_WEBHOOK_URL", "ftp://hooks.example.test/abc")
    called = []
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: called.append(1))
    assert drift.send_webhook(SAMPLE_ALERTS, META) == {"sent": False, "error": "invalid url"}
    assert not called


def test_webhook_kind_falls_back_to_slack(monkeypatch):
    monkeypatch.setenv("DRIFT_WEBHOOK_URL", "https://x.test/h")
    monkeypatch.setenv("DRIFT_WEBHOOK_KIND", "carrier-pigeon")
    assert drift.webhook_config() == {"configured": True, "kind": "slack"}


# ── drift_report / latest_drift (faked scan_history) ─────────────────────────

SCANS_DB = {
    1: _scan(1, risk=10, domain="MARVEL.local", ts="2026-01-01T00:00:00+00:00"),
    2: _scan(2, risk=30, domain="MARVEL.local", ts="2026-01-02T00:00:00+00:00",
             paths=[_path(severity="Critical")]),
    3: _scan(3, risk=5, domain="OTHER.local", ts="2026-01-03T00:00:00+00:00"),
}


def _fake_history(monkeypatch):
    def fake_get(scan_id):
        return SCANS_DB.get(scan_id)

    def fake_list(limit=50):
        rows = [{"id": s["id"], "domain": s["domain"], "timestamp": s["timestamp"],
                 "risk_score": s["risk_score"]} for s in SCANS_DB.values()]
        return sorted(rows, key=lambda r: -r["id"])[:limit]

    monkeypatch.setattr(scan_history, "get_scan", fake_get)
    monkeypatch.setattr(scan_history, "list_scans", fake_list)


def test_drift_report_between_two_scans(monkeypatch):
    _fake_history(monkeypatch)
    monkeypatch.delenv("DRIFT_WEBHOOK_URL", raising=False)
    rep = drift.drift_report(1, 2)
    assert rep["baseline"]["id"] == 1 and rep["current"]["id"] == 2
    assert rep["current"]["risk_score"] == 30
    kinds = {a["kind"] for a in rep["alerts"]}
    assert "new_path" in kinds and "risk_change" in kinds
    assert rep["webhook"] == {"configured": False, "kind": None}


def test_drift_report_missing_scan(monkeypatch):
    _fake_history(monkeypatch)
    rep = drift.drift_report(1, 999)
    assert rep["baseline"] is None and rep["current"] is None
    assert rep["alerts"] == [] and rep["message"] == "scan not found"


def test_latest_drift_pairs_two_most_recent_of_domain(monkeypatch):
    _fake_history(monkeypatch)
    rep = drift.latest_drift("marvel.LOCAL")  # case-insensitive
    assert rep["baseline"]["id"] == 1 and rep["current"]["id"] == 2


def test_latest_drift_without_domain_uses_newest_two(monkeypatch):
    _fake_history(monkeypatch)
    rep = drift.latest_drift()
    assert rep["current"]["id"] == 3 and rep["baseline"]["id"] == 2


def test_latest_drift_needs_two_scans(monkeypatch):
    _fake_history(monkeypatch)
    rep = drift.latest_drift("OTHER.local")
    assert rep["baseline"] is None and rep["message"] == "need at least two scans"


# ── notify_after_scan ────────────────────────────────────────────────────────

def test_notify_sends_on_significant_drift(monkeypatch):
    _fake_history(monkeypatch)
    monkeypatch.setenv("DRIFT_WEBHOOK_URL", "https://hooks.example.test/abc")
    sent = {}

    def fake_urlopen(req, timeout=None):
        sent["body"] = req.data
        return _FakeResponse()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    res = drift.notify_after_scan(2)  # scan 2 adds a Critical path + risk jump vs scan 1
    assert res["sent"] is True
    assert sent["body"]


def test_notify_skips_when_not_configured(monkeypatch):
    _fake_history(monkeypatch)
    monkeypatch.delenv("DRIFT_WEBHOOK_URL", raising=False)
    res = drift.notify_after_scan(2)
    assert res["sent"] is False and res["error"] == "not configured"


def test_notify_skips_without_significant_alerts(monkeypatch):
    _fake_history(monkeypatch)
    monkeypatch.setenv("DRIFT_WEBHOOK_URL", "https://hooks.example.test/abc")
    # Scan 4 identical to scan 2 -> no drift at all
    SCANS_DB[4] = dict(SCANS_DB[2], id=4, timestamp="2026-01-04T00:00:00+00:00")
    called = []
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: called.append(1))
    try:
        res = drift.notify_after_scan(4)
    finally:
        del SCANS_DB[4]
    assert res["sent"] is False and res["error"] == "no significant drift"
    assert not called


def test_notify_skips_first_scan_of_domain(monkeypatch):
    _fake_history(monkeypatch)
    monkeypatch.setenv("DRIFT_WEBHOOK_URL", "https://hooks.example.test/abc")
    res = drift.notify_after_scan(3)  # only scan of OTHER.local
    assert res["sent"] is False and res["error"] == "no previous scan"


def test_notify_never_raises(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("db exploded")

    monkeypatch.setattr(scan_history, "get_scan", boom)
    res = drift.notify_after_scan(1)
    assert res["sent"] is False and res["error"] == "RuntimeError"


# ── test_webhook helper ──────────────────────────────────────────────────────

def test_test_webhook(monkeypatch):
    monkeypatch.setenv("DRIFT_WEBHOOK_URL", "https://hooks.example.test/abc")
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=None: _FakeResponse())
    assert drift.test_webhook() == {"sent": True, "error": None}
    monkeypatch.delenv("DRIFT_WEBHOOK_URL", raising=False)
    assert drift.test_webhook()["sent"] is False
