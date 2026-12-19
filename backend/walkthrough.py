"""
Attack-path walkthrough builder
===============================
Turns a discovered attack path into an ordered, human-readable sequence of
steps ("how the attack happens"), each with: what the attacker gains, why it
works, prerequisites, what defenders would see, and how to fix it.

Also provides:
  * path_exploit_cost()  - cheap heuristic used to rank paths by ease of abuse
  * export_sigma()       - Sigma-style detection rules for every step in a path
"""
from typing import Dict, List, Any, Optional

from evidence import verify_command
from walkthrough_kb import (
    EDGE_STEPS, STAGE_STEPS, PLAYBOOKS, DEFAULT_PLAYBOOK,
    DIFFICULTY_LABELS, NOISE_LABELS,
)
from fixitems import fix_items_for_path


class _Safe(dict):
    def __missing__(self, key):  # leave unknown placeholders readable
        return "{" + key + "}"


def _fmt(text: str, ctx: Dict[str, str]) -> str:
    try:
        return text.format_map(_Safe(ctx))
    except (ValueError, IndexError):
        return text


def _plan_steps(path: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Choose the ordered list of step templates for a path (no text formatting)."""
    ptype = path.get("path_type", "")
    play = PLAYBOOKS.get(ptype, DEFAULT_PLAYBOOK)
    plan: List[Dict[str, Any]] = []

    for key in play.get("entry", []):
        plan.append({"kind": "entry", "key": key, "tpl": STAGE_STEPS[key], "edge": None, "edge_index": None})

    if play.get("edges", True):
        for i, e in enumerate(path.get("edges") or []):
            etype = e.get("type", "")
            if etype == "StaleCredential":
                continue
            if e.get("to_type") == "GPO":
                key = "GPOWrite"
            elif etype in EDGE_STEPS:
                key = etype
            else:
                key = "HasPermission"
            plan.append({"kind": "edge", "key": key, "tpl": EDGE_STEPS[key], "edge": e, "edge_index": i})

    for key in play.get("impact", []):
        plan.append({"kind": "impact", "key": key, "tpl": STAGE_STEPS[key], "edge": None, "edge_index": None})
    return plan


def path_exploit_cost(path: Dict[str, Any]) -> int:
    """Sum of step difficulties: lower means an easier path for an attacker."""
    return sum(int(s["tpl"]["difficulty"]) for s in _plan_steps(path)) or 0


def _ease_label(avg: float) -> str:
    return "Easy" if avg <= 2.0 else "Moderate" if avg <= 3.0 else "Hard"


def path_rank_metrics(path: Dict[str, Any]) -> Dict[str, Any]:
    """Cheap ranking metrics attached to every discovered path."""
    plan = _plan_steps(path)
    cost = sum(int(s["tpl"]["difficulty"]) for s in plan)
    avg = cost / len(plan) if plan else 0.0
    return {"exploit_cost": cost, "ease": _ease_label(avg) if plan else "n/a"}


def build_walkthrough(path: Dict[str, Any], index: Optional[int] = None, G=None) -> Dict[str, Any]:
    plan = _plan_steps(path)
    fix_items = fix_items_for_path(path, G)
    edge_fix: Dict[int, Dict[str, Any]] = {}
    for it in fix_items:
        if it["kind"] != "edge":
            continue
        cur = edge_fix.get(it["edge_index"])
        if cur is None or (cur["by_design"] and not it["by_design"]):
            edge_fix[it["edge_index"]] = it
    config_fix = next((it for it in fix_items if it["kind"] == "config"), None)

    src = path.get("source", "")
    tgt = path.get("target", "")
    steps: List[Dict[str, Any]] = []

    for n, item in enumerate(plan):
        tpl, e = item["tpl"], item["edge"]
        if e:
            ctx = {"src": e.get("from", src), "tgt": e.get("to", tgt), "edge": e.get("type", ""),
                   "src_type": e.get("from_type", ""), "tgt_type": e.get("to_type", "")}
            frm = {"name": e.get("from", src), "type": e.get("from_type", "Unknown")}
            to = {"name": e.get("to", tgt), "type": e.get("to_type", "Unknown")}
        else:
            ctx = {"src": src, "tgt": tgt, "edge": "", "src_type": "", "tgt_type": path.get("target_type", "")}
            first = (path.get("edges") or [{}])[0]
            frm = {"name": src, "type": first.get("from_type") or path.get("target_type", "Unknown")}
            to = {"name": tgt, "type": path.get("target_type", "Unknown")} if item["kind"] == "impact" else None

        fix_it = None
        if item["kind"] == "edge":
            fix_it = edge_fix.get(item["edge_index"])
        elif tpl.get("fix_item"):
            fix_it = config_fix

        events = [{**ev, "name": _fmt(ev["name"], ctx)} for ev in tpl.get("events", [])]
        d, nz = int(tpl["difficulty"]), int(tpl["noise"])
        steps.append({
            "index": n,
            "number": n + 1,
            "kind": item["kind"],
            "key": item["key"],
            "title": _fmt(tpl["title"], ctx),
            "tactic": tpl["tactic"],
            "edge_type": e.get("type") if e else None,
            "from": frm,
            "to": to,
            "summary": _fmt(tpl["summary"], ctx),
            "gains": _fmt(tpl["gains"], ctx),
            "why": _fmt(tpl["why"], ctx),
            "prerequisites": [_fmt(p, ctx) for p in tpl.get("prereqs", [])],
            "difficulty": {"score": d, "label": DIFFICULTY_LABELS.get(d, str(d))},
            "noise": {"score": nz, "label": NOISE_LABELS.get(nz, str(nz))},
            "visibility": tpl.get("visibility", "low"),
            "detection": {
                "events": events,
                "notes": _fmt(tpl.get("detect_notes", ""), ctx),
                "has_sigma": bool(tpl.get("sigma")),
            },
            "mitre": list(tpl.get("mitre", [])),
            "fix": {
                "text": _fmt(tpl.get("fix", ""), ctx),
                "item_id": fix_it["id"] if fix_it else None,
                "item_label": fix_it["label"] if fix_it else None,
                "by_design": bool(fix_it and fix_it.get("by_design")),
            },
            "evidence": (e or {}).get("evidence"),
            "inferred": bool((e or {}).get("inferred")),
            "verify": verify_command(e.get("type", ""), e.get("from", ""), e.get("to", ""), e.get("to_dn", ""),
                                     e.get("evidence")) if e else "",
        })

    total = len(steps)
    diffs = [s["difficulty"]["score"] for s in steps]
    avg = (sum(diffs) / total) if total else 0.0
    max_noise = max((s["noise"]["score"] for s in steps), default=0)
    seen = sum(1 for s in steps if s["visibility"] in ("medium", "high"))

    return {
        "index": index,
        "path_type": path.get("path_type", ""),
        "severity": path.get("severity", ""),
        "source": src,
        "target": tgt,
        "description": path.get("description", ""),
        "summary": {
            "steps": total,
            "exploit_cost": sum(diffs),
            "avg_difficulty": round(avg, 1),
            "ease": _ease_label(avg) if total else "n/a",
            "max_noise": max_noise,
            "noise_label": NOISE_LABELS.get(max_noise, "n/a"),
            "visible_steps": seen,
            "visibility_pct": round(100 * seen / total) if total else 0,
            "fixable_steps": sum(1 for s in steps if s["fix"]["item_id"] and not s["fix"]["by_design"]),
        },
        "steps": steps,
    }


# ── Sigma export ─────────────────────────────────────────────────────────────

def _yq(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return "'" + str(value).replace("'", "''") + "'"


def _yaml(value: Any, indent: int = 0) -> List[str]:
    pad = "  " * indent
    lines: List[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(v, (dict, list)):
                lines.append(f"{pad}{k}:")
                lines.extend(_yaml(v, indent + 1))
            else:
                lines.append(f"{pad}{k}: {_yq(v)}")
    elif isinstance(value, list):
        for v in value:
            if isinstance(v, (dict, list)):
                lines.append(f"{pad}-")
                lines.extend(_yaml(v, indent + 1))
            else:
                lines.append(f"{pad}- {_yq(v)}")
    return lines


def export_sigma(path: Dict[str, Any]) -> str:
    """Multi-document Sigma YAML for every step of a path that has a rule."""
    plan = _plan_steps(path)
    seen, docs = set(), []
    for item in plan:
        sg = item["tpl"].get("sigma")
        if not sg or sg["title"] in seen:
            continue
        seen.add(sg["title"])
        doc = {"title": sg["title"], "status": "experimental", "description": sg["description"],
               "author": "LURKHOUND", "logsource": sg["logsource"], "detection": sg["detection"],
               "falsepositives": sg["falsepositives"], "level": sg["level"], "tags": sg["tags"]}
        docs.append("\n".join(_yaml(doc)))
    header = (f"# LURKHOUND detection rules for path: {path.get('source','?')} -> {path.get('target','?')}\n"
              f"# Path type: {path.get('path_type','?')}. Rules assume the matching Windows audit policies are enabled.\n"
              "# Review and tune against your environment before deploying.\n")
    if not docs:
        return header + "# No Sigma rules are available for the steps in this path.\n"
    return header + "\n---\n".join(docs) + "\n"
