"""
Posture drift alerts
====================
Compares scans saved in scan history and turns the differences into ordered,
human-readable alerts ("what changed since the last scan?"), optionally pushed
to a Slack / Microsoft Teams / generic JSON webhook.

Configuration (environment / .env):
  DRIFT_WEBHOOK_URL   - incoming-webhook URL; empty or unset = not configured.
  DRIFT_WEBHOOK_KIND  - "slack" (default), "teams" or "generic".

Design rules
------------
* Pure stdlib (urllib) - no new dependencies.
* No public function in this module ever raises: a scan that cannot be loaded
  or a webhook that cannot be reached is reported in the return value, never
  as an exception, because drift notification must not break a scan.
"""
import json
import logging
import os
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

import scan_history

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
MAX_ITEM_ALERTS = 20          # per-item alerts before rolling up
MAX_PAYLOAD_ALERTS = 10       # alerts rendered inside a webhook payload

_SEVERITY_COLORS = {"Critical": "EF4444", "High": "F97316", "Medium": "EAB308",
                    "Low": "22C55E", "Info": "64748B"}


# ── Configuration ────────────────────────────────────────────────────────────

def _webhook_url() -> str:
    return (os.getenv("DRIFT_WEBHOOK_URL") or "").strip()


def _webhook_kind() -> str:
    kind = (os.getenv("DRIFT_WEBHOOK_KIND") or "slack").strip().lower()
    return kind if kind in ("slack", "teams", "generic") else "slack"


def webhook_config() -> Dict[str, Any]:
    """Whether a drift webhook is configured, and which payload format it uses."""
    url = _webhook_url()
    return {"configured": bool(url), "kind": _webhook_kind() if url else None}


# ── Drift computation ────────────────────────────────────────────────────────

def _alert(severity: str, kind: str, title: str, detail: str) -> Dict[str, str]:
    return {"severity": severity, "kind": kind, "title": title, "detail": detail}


def _path_key(p: Dict) -> str:
    return p.get("chain") or f"{p.get('source','?')}->{p.get('target','?')}:{p.get('path_type','')}"


def _finding_key(f: Dict) -> str:
    return f.get("id") or f.get("title", "")


def _admin_sams(scan: Dict) -> set:
    out = set()
    for u in scan.get("users", []) or []:
        if (u.get("attributes") or {}).get("is_admin"):
            sam = u.get("sam_account_name") or ""
            if sam:
                out.add(sam.upper())
    return out


def compute_drift(old_scan: Dict, new_scan: Dict) -> List[Dict[str, str]]:
    """Alerts describing what changed between two scans, highest severity first."""
    alerts: List[Dict[str, str]] = []
    try:
        old_paths = {_path_key(p): p for p in old_scan.get("attack_paths", []) or []}
        new_paths = {_path_key(p): p for p in new_scan.get("attack_paths", []) or []}
        old_findings = {_finding_key(f): f for f in old_scan.get("findings", []) or []}
        new_findings = {_finding_key(f): f for f in new_scan.get("findings", []) or []}

        # New attack paths
        added_paths = [p for k, p in new_paths.items() if k not in old_paths]
        for p in added_paths[:MAX_ITEM_ALERTS]:
            alerts.append(_alert(
                p.get("severity", "Low"), "new_path",
                f"New attack path: {p.get('source', '?')} \u2192 {p.get('target', '?')}",
                p.get("chain") or p.get("description", ""),
            ))
        if len(added_paths) > MAX_ITEM_ALERTS:
            rest = added_paths[MAX_ITEM_ALERTS:]
            worst = min(rest, key=lambda p: SEVERITY_ORDER.get(p.get("severity", "Low"), 3))
            alerts.append(_alert(
                worst.get("severity", "Low"), "new_path_rollup",
                f"{len(rest)} further new attack paths",
                "More new paths than can be listed individually - open the scan comparison for the full list.",
            ))

        # Resolved paths (rollup)
        removed_paths = [p for k, p in old_paths.items() if k not in new_paths]
        if removed_paths:
            alerts.append(_alert(
                "Info", "resolved_paths",
                f"{len(removed_paths)} attack path(s) resolved",
                "; ".join(_path_key(p) for p in removed_paths[:5])
                + ("..." if len(removed_paths) > 5 else ""),
            ))

        # New findings
        added_findings = [f for k, f in new_findings.items() if k not in old_findings]
        for f in added_findings[:MAX_ITEM_ALERTS]:
            alerts.append(_alert(
                f.get("severity", "Low"), "new_finding",
                f"New finding: {f.get('title', f.get('id', '?'))}",
                (f.get("description") or "")[:300],
            ))
        if len(added_findings) > MAX_ITEM_ALERTS:
            rest = added_findings[MAX_ITEM_ALERTS:]
            worst = min(rest, key=lambda f: SEVERITY_ORDER.get(f.get("severity", "Low"), 3))
            alerts.append(_alert(
                worst.get("severity", "Low"), "new_finding_rollup",
                f"{len(rest)} further new findings",
                "More new findings than can be listed individually - open the scan comparison for the full list.",
            ))

        # Resolved findings (rollup)
        removed_findings = [f for k, f in old_findings.items() if k not in new_findings]
        if removed_findings:
            alerts.append(_alert(
                "Info", "resolved_findings",
                f"{len(removed_findings)} finding(s) resolved",
                "; ".join(f.get("title", f.get("id", "?")) for f in removed_findings[:5])
                + ("..." if len(removed_findings) > 5 else ""),
            ))

        # Risk score movement
        old_risk = int(old_scan.get("risk_score") or 0)
        new_risk = int(new_scan.get("risk_score") or 0)
        delta = new_risk - old_risk
        if delta >= 10:
            alerts.append(_alert("High", "risk_change",
                                 f"Risk score jumped {old_risk} \u2192 {new_risk}",
                                 f"The domain risk score rose by {delta} points since the previous scan."))
        elif delta >= 1:
            alerts.append(_alert("Medium", "risk_change",
                                 f"Risk score increased {old_risk} \u2192 {new_risk}",
                                 f"The domain risk score rose by {delta} point(s) since the previous scan."))
        elif delta <= -10:
            alerts.append(_alert("Info", "risk_change",
                                 f"Risk score improved {old_risk} \u2192 {new_risk}",
                                 f"The domain risk score fell by {-delta} points since the previous scan."))

        # New privileged accounts
        old_admins = _admin_sams(old_scan)
        for sam in sorted(_admin_sams(new_scan) - old_admins):
            alerts.append(_alert(
                "High", "new_privileged_account",
                f"New privileged account: {sam}",
                f"{sam} is flagged privileged (adminCount) in this scan but was not in the previous one.",
            ))

        alerts.sort(key=lambda a: SEVERITY_ORDER.get(a.get("severity", "Info"), 4))
    except Exception as exc:  # noqa: BLE001 - drift must never break the pipeline
        logger.error(f"[drift] compute_drift failed: {exc}", exc_info=True)
    return alerts


# ── Reports ──────────────────────────────────────────────────────────────────

def _scan_meta(scan: Dict) -> Dict[str, Any]:
    return {"id": scan.get("id"), "timestamp": scan.get("timestamp"),
            "risk_score": int(scan.get("risk_score") or 0)}


def drift_report(old_id: int, new_id: int) -> Dict[str, Any]:
    """Drift between two specific scans."""
    try:
        old_scan = scan_history.get_scan(old_id)
        new_scan = scan_history.get_scan(new_id)
        if not old_scan or not new_scan:
            return {"baseline": None, "current": None, "alerts": [],
                    "webhook": webhook_config(), "message": "scan not found"}
        return {
            "baseline": _scan_meta(old_scan),
            "current": _scan_meta(new_scan),
            "alerts": compute_drift(old_scan, new_scan),
            "webhook": webhook_config(),
        }
    except Exception as exc:  # noqa: BLE001
        logger.error(f"[drift] drift_report failed: {exc}", exc_info=True)
        return {"baseline": None, "current": None, "alerts": [],
                "webhook": webhook_config(), "message": f"error: {type(exc).__name__}"}


def latest_drift(domain: Optional[str] = None) -> Dict[str, Any]:
    """Drift between the two most recent scans (optionally of one domain)."""
    try:
        scans = scan_history.list_scans(limit=200)
        if domain:
            scans = [s for s in scans if str(s.get("domain", "")).lower() == domain.lower()]
        if len(scans) < 2:
            return {"baseline": None, "current": None, "alerts": [],
                    "webhook": webhook_config(), "message": "need at least two scans"}
        current, baseline = scans[0], scans[1]          # list_scans is newest-first
        return drift_report(baseline["id"], current["id"])
    except Exception as exc:  # noqa: BLE001
        logger.error(f"[drift] latest_drift failed: {exc}", exc_info=True)
        return {"baseline": None, "current": None, "alerts": [],
                "webhook": webhook_config(), "message": f"error: {type(exc).__name__}"}


# ── Webhook delivery ─────────────────────────────────────────────────────────

def format_payload(alerts: List[Dict], scan_meta: Dict[str, Any], kind: str) -> Dict[str, Any]:
    """Build the webhook body for one of the supported formats."""
    domain = scan_meta.get("domain", "?")
    shown = alerts[:MAX_PAYLOAD_ALERTS]
    summary = f"LURKHOUND drift: {len(alerts)} change(s) detected in {domain}"

    if kind == "teams":
        worst = min((a.get("severity", "Info") for a in alerts),
                    key=lambda s: SEVERITY_ORDER.get(s, 4), default="Info")
        return {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "themeColor": _SEVERITY_COLORS.get(worst, "64748B"),
            "summary": summary,
            "title": summary,
            "sections": [{
                "facts": [{"name": f"[{a['severity']}] {a['title']}", "value": a.get("detail", "")}
                          for a in shown],
            }],
        }
    if kind == "generic":
        return {
            "domain": domain,
            "baseline_id": scan_meta.get("baseline_id"),
            "current_id": scan_meta.get("current_id"),
            "alerts": alerts,
        }
    # slack (default)
    blocks: List[Dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": summary[:150]}}
    ]
    for a in shown:
        blocks.append({"type": "section",
                       "text": {"type": "mrkdwn",
                                "text": f"*[{a['severity']}]* {a['title']}\n{a.get('detail', '')}"[:2900]}})
    return {"text": summary, "blocks": blocks}


def send_webhook(alerts: List[Dict], scan_meta: Dict[str, Any]) -> Dict[str, Any]:
    """POST the alerts to the configured webhook. Never raises."""
    url = _webhook_url()
    if not url:
        return {"sent": False, "error": "not configured"}
    try:
        scheme = urllib.parse.urlparse(url).scheme.lower()
        if scheme not in ("http", "https"):
            return {"sent": False, "error": "invalid url"}
        payload = format_payload(alerts, scan_meta, _webhook_kind())
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "LURKHOUND-drift"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10):
            pass
        return {"sent": True, "error": None}
    except Exception as exc:  # noqa: BLE001 - notification must never raise
        logger.warning(f"[drift] webhook delivery failed: {type(exc).__name__}: {exc}")
        return {"sent": False, "error": type(exc).__name__}


def notify_after_scan(scan_id: int) -> Dict[str, Any]:
    """Called after a scan is saved: notify the webhook when the posture drifted.

    Sends only when a webhook is configured AND at least one alert is Medium or
    worse, so routine identical re-scans stay quiet. Never raises.
    """
    try:
        cfg = webhook_config()
        new_scan = scan_history.get_scan(scan_id)
        if not new_scan:
            return {"sent": False, "error": "scan not found"}
        domain = str(new_scan.get("domain", ""))

        previous_id = None
        for s in scan_history.list_scans(limit=200):
            if s["id"] != scan_id and str(s.get("domain", "")).lower() == domain.lower() \
                    and s["id"] < scan_id:
                previous_id = s["id"] if previous_id is None else max(previous_id, s["id"])
        if previous_id is None:
            return {"sent": False, "error": "no previous scan"}

        old_scan = scan_history.get_scan(previous_id)
        if not old_scan:
            return {"sent": False, "error": "no previous scan"}

        alerts = compute_drift(old_scan, new_scan)
        if not cfg["configured"]:
            return {"sent": False, "error": "not configured", "alerts": len(alerts)}
        significant = [a for a in alerts
                       if SEVERITY_ORDER.get(a.get("severity", "Info"), 4) <= SEVERITY_ORDER["Medium"]]
        if not significant:
            return {"sent": False, "error": "no significant drift", "alerts": len(alerts)}

        meta = {"domain": domain, "baseline_id": previous_id, "current_id": scan_id}
        result = send_webhook(alerts, meta)
        result["alerts"] = len(alerts)
        return result
    except Exception as exc:  # noqa: BLE001
        logger.error(f"[drift] notify_after_scan failed: {exc}", exc_info=True)
        return {"sent": False, "error": type(exc).__name__}


def test_webhook() -> Dict[str, Any]:
    """Send a short static test message to the configured webhook. Never raises."""
    alerts = [_alert("Info", "test", "LURKHOUND webhook test",
                     "If you can read this, drift notifications are wired up correctly.")]
    return send_webhook(alerts, {"domain": "webhook-test", "baseline_id": None, "current_id": None})
