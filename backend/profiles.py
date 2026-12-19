"""
Attacker profiles
=================
Re-rank discovered attack paths for different attacker mindsets. The scan's
default order (severity first, then exploit cost) answers "what is worst on
paper"; a real intrusion is shaped by what the attacker optimises for, so each
profile scores paths with its own weights:

* balanced      - the scan's own ranking, unchanged (scores are still attached).
* stealthy      - avoids detection: noise dominates, and every step that is
                  well visible in logs adds a penalty.
* smash_and_grab- fastest easy win: difficulty and path length matter, noise
                  is ignored entirely.
* opportunistic - prefers short paths that start from ordinary accounts; paths
                  from built-in privileged principals are heavily penalised
                  because they assume access the attacker rarely starts with.

Deliberately, severity is NOT the primary sort key for non-balanced profiles:
a stealthy attacker may well prefer a quiet High path over a loud Critical one.
That re-ordering is the feature, not a bug.

Scoring (deterministic, lower = more attractive to that attacker):

    score = sum over plan steps of (difficulty * w_difficulty
                                    + noise      * w_noise
                                    + visibility_bonus[step.visibility])
            + path_length * w_length
            + source_penalty            (opportunistic only, built-in sources)

Plan steps come from the same walkthrough templates that power the step-by-step
view, so the numbers shown there and the profile ranking always agree.
Pure functions - nothing here touches a directory or mutates its inputs.
"""
from typing import Any, Dict, List

from walkthrough import _plan_steps
from fixitems import BUILTIN_SOURCES

_SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

BUILTIN_SOURCE_PENALTY = 4.0

PROFILES: Dict[str, Dict[str, Any]] = {
    "balanced": {
        "id": "balanced",
        "label": "Balanced",
        "description": "The scan's default ranking: severity first, then how easy the path is to abuse.",
        "weights": {"difficulty": 1.0, "noise": 0.0, "length": 0.2},
        "visibility_bonus": {},
        "source_penalty": False,
    },
    "stealthy": {
        "id": "stealthy",
        "label": "Stealthy operator",
        "description": "Avoids detection: quiet steps and low log visibility outweigh raw severity.",
        "weights": {"difficulty": 0.6, "noise": 2.0, "length": 0.3},
        "visibility_bonus": {"high": 1.5, "medium": 0.5},
        "source_penalty": False,
    },
    "smash_and_grab": {
        "id": "smash_and_grab",
        "label": "Smash and grab",
        "description": "The fastest easy win: short, low-difficulty paths - noise is ignored entirely.",
        "weights": {"difficulty": 1.5, "noise": 0.0, "length": 1.0},
        "visibility_bonus": {},
        "source_penalty": False,
    },
    "opportunistic": {
        "id": "opportunistic",
        "label": "Opportunistic",
        "description": "Short paths from ordinary accounts; routes that assume built-in admin access are discounted.",
        "weights": {"difficulty": 1.0, "noise": 0.5, "length": 1.5},
        "visibility_bonus": {},
        "source_penalty": True,
    },
}

_PROFILE_ORDER = ["balanced", "stealthy", "smash_and_grab", "opportunistic"]


def _is_builtin_source(path: Dict[str, Any]) -> bool:
    src = str(path.get("source", "")).lower()
    return src in BUILTIN_SOURCES or src == "administrator"


def profile_score(path: Dict[str, Any], profile_id: str) -> float:
    """Score `path` for one profile (see module docstring for the formula).

    Deterministic: depends only on the path's walkthrough plan (step difficulty,
    noise and visibility from the knowledge base), its length, and - for the
    opportunistic profile - whether the source is a built-in principal.
    Lower = more attractive to that attacker.
    """
    prof = PROFILES[profile_id]  # KeyError on unknown profile is intentional
    w = prof["weights"]
    vis_bonus = prof["visibility_bonus"]

    score = 0.0
    for step in _plan_steps(path):
        tpl = step["tpl"]
        score += int(tpl["difficulty"]) * w["difficulty"]
        score += int(tpl["noise"]) * w["noise"]
        score += vis_bonus.get(tpl.get("visibility", "low"), 0.0)

    score += float(path.get("length", 0) or 0) * w["length"]

    if prof["source_penalty"] and _is_builtin_source(path):
        score += BUILTIN_SOURCE_PENALTY
    return score


def rank_paths(paths: List[Dict[str, Any]], profile_id: str) -> List[Dict[str, Any]]:
    """Return a NEW list of shallow-copied paths with `profile_score` attached.

    'balanced' keeps the input order (the scan already ranked by severity and
    exploit cost); every other profile sorts ascending by its own score, with
    severity and length only as tie-breakers. Raises KeyError for an unknown
    profile. Input dicts are never mutated.
    """
    if profile_id not in PROFILES:
        raise KeyError(profile_id)

    out: List[Dict[str, Any]] = []
    for p in paths:
        q = dict(p)  # shallow copy - inputs stay untouched
        q["profile_score"] = round(profile_score(p, profile_id), 1)
        out.append(q)

    if profile_id == "balanced":
        return out

    out.sort(key=lambda q: (q["profile_score"],
                            _SEV_ORDER.get(q.get("severity", "Low"), 4),
                            q.get("length", 0) or 0))
    return out


def list_profiles() -> Dict[str, List[Dict[str, str]]]:
    """Profile metadata for the UI, in a stable order (balanced first)."""
    return {"profiles": [
        {"id": PROFILES[pid]["id"], "label": PROFILES[pid]["label"],
         "description": PROFILES[pid]["description"]}
        for pid in _PROFILE_ORDER
    ]}
