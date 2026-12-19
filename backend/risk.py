"""
Risk Score Calculator (model v2)
================================
Produces a 0-100 score, a level, and a *breakdown* explaining where the score
comes from, so the number can be defended in an interview or an audit.

What changed from v1
--------------------
v1 saturated quickly (3 critical findings = maximum) and counted every attack
path equally. v2 instead:

* Findings: severity-weighted with diminishing returns, so the 20th finding
  still matters but less than the 1st (no hard saturation).
* Attack paths: each path is weighted by severity AND how easy it is to abuse
  (the exploit-cost "ease" from the walkthrough model). Paths are grouped by
  the principal they start from, because ten variants of the same route from
  one account are one problem, while ten different starting accounts are ten.
* By-design privilege: paths that start from built-in privileged principals
  (Domain Admins, the built-in Administrator, ...) are heavily discounted -
  they can't be "fixed", and counting them at full weight just raises every
  domain's baseline.
* Privilege sprawl: only privileged accounts beyond a small, reasonable
  baseline are penalised.
* A floor: a single easy path from an ordinary account to Tier 0 means the
  domain is effectively compromised, so the score can't be low however clean
  the rest looks.

All constants are named and documented so the model can be tuned and tested.
"""
import math
from typing import Dict, List, Tuple, Any

from fixitems import BUILTIN_SOURCES

MODEL_VERSION = 2

FINDING_WEIGHT = {"Critical": 10.0, "High": 5.0, "Medium": 2.0, "Low": 0.5}
PATH_WEIGHT = {"Critical": 10.0, "High": 6.0, "Medium": 3.0, "Low": 1.0}
EASE_FACTOR = {"Easy": 1.0, "Moderate": 0.7, "Hard": 0.4}
DEFAULT_EASE_FACTOR = 0.7          # paths from older scans have no ease rating
BY_DESIGN_FACTOR = 0.3             # paths that start from built-in privileged principals
SECONDARY_PATH_FACTOR = 0.25       # extra routes from the same starting principal

FINDING_SCALE = 45.0               # raw weight at which the findings component reaches ~63
PATH_SCALE = 45.0                  # raw weight at which the path component reaches ~63

COMPONENT_WEIGHTS = {"findings": 0.40, "paths": 0.50, "privilege": 0.10}

PRIV_BASELINE_DA = 2               # Domain Admins members considered reasonable
PRIV_BASELINE_ADMINS = 3           # privileged (adminCount) accounts considered reasonable

FLOOR_EASY_CRITICAL = 50           # easy Critical path from an ordinary account
FLOOR_ANY_CRITICAL = 35            # any Critical path from an ordinary account

LEVELS = ((75, "Critical"), (50, "High"), (25, "Medium"), (0, "Low"))


def _level(score: int) -> str:
    return next(name for floor, name in LEVELS if score >= floor)


def _saturate(raw: float, scale: float) -> float:
    """Diminishing returns: 0 -> 0, large -> approaches 100."""
    return 100.0 * (1.0 - math.exp(-raw / scale)) if raw > 0 else 0.0


def _is_builtin_source(path: Dict[str, Any]) -> bool:
    src = str(path.get("source", "")).lower()
    return src in BUILTIN_SOURCES or src == "administrator"


def _path_weight(path: Dict[str, Any]) -> float:
    w = PATH_WEIGHT.get(path.get("severity", "Low"), 1.0)
    w *= EASE_FACTOR.get(path.get("ease", ""), DEFAULT_EASE_FACTOR)
    if _is_builtin_source(path):
        w *= BY_DESIGN_FACTOR
    return w


def calculate_risk_breakdown(findings: List[Dict], attack_paths: List[Dict],
                             users: List[Dict], domain_admins: List[str]) -> Dict[str, Any]:
    # -- Findings -------------------------------------------------------------
    by_sev: Dict[str, int] = {}
    raw_findings = 0.0
    for f in findings:
        sev = f.get("severity", "Low")
        by_sev[sev] = by_sev.get(sev, 0) + 1
        raw_findings += FINDING_WEIGHT.get(sev, 0.5)
    findings_score = _saturate(raw_findings, FINDING_SCALE)

    # -- Attack paths, grouped by starting principal --------------------------
    per_source: Dict[str, List[Dict[str, Any]]] = {}
    for p in attack_paths:
        per_source.setdefault(p.get("source", "?"), []).append(p)

    raw_paths = 0.0
    drivers: List[Dict[str, Any]] = []
    for source, plist in per_source.items():
        weights = sorted((_path_weight(p) for p in plist), reverse=True)
        contribution = weights[0] + SECONDARY_PATH_FACTOR * sum(weights[1:])
        raw_paths += contribution
        best = max(plist, key=_path_weight)
        drivers.append({
            "source": source,
            "severity": best.get("severity", "Low"),
            "ease": best.get("ease", "n/a"),
            "paths": len(plist),
            "by_design": _is_builtin_source(best),
            "weight": round(contribution, 2),
        })
    drivers.sort(key=lambda d: -d["weight"])
    paths_score = _saturate(raw_paths, PATH_SCALE)

    # -- Privilege sprawl -----------------------------------------------------
    priv_count = len([u for u in users if u.get("attributes", {}).get("is_admin")])
    da_count = len(domain_admins)
    raw_priv = (max(0, da_count - PRIV_BASELINE_DA) * 20
                + max(0, priv_count - PRIV_BASELINE_ADMINS) * 10)
    priv_score = min(100.0, float(raw_priv))

    weighted = (findings_score * COMPONENT_WEIGHTS["findings"]
                + paths_score * COMPONENT_WEIGHTS["paths"]
                + priv_score * COMPONENT_WEIGHTS["privilege"])

    # -- Floor: an easy route from an ordinary account to Tier 0 --------------
    floor, floor_reason = 0, ""
    ordinary_critical = [p for p in attack_paths
                         if p.get("severity") == "Critical" and not _is_builtin_source(p)]
    if any(p.get("ease") == "Easy" for p in ordinary_critical):
        floor, floor_reason = FLOOR_EASY_CRITICAL, "An easy Critical attack path starts from an ordinary account"
    elif ordinary_critical:
        floor, floor_reason = FLOOR_ANY_CRITICAL, "A Critical attack path starts from an ordinary account"

    score = max(0, min(100, int(round(max(weighted, floor)))))

    return {
        "model_version": MODEL_VERSION,
        "score": score,
        "level": _level(score),
        "components": {
            "findings": {"score": round(findings_score), "weight": COMPONENT_WEIGHTS["findings"],
                         "by_severity": by_sev},
            "paths": {"score": round(paths_score), "weight": COMPONENT_WEIGHTS["paths"],
                      "total": len(attack_paths), "distinct_sources": len(per_source)},
            "privilege": {"score": round(priv_score), "weight": COMPONENT_WEIGHTS["privilege"],
                          "domain_admins": da_count, "privileged_accounts": priv_count},
        },
        "floor": {"applied": floor > weighted, "value": floor, "reason": floor_reason},
        "drivers": drivers[:5],
    }


def calculate_risk_score(findings: list, attack_paths: list, users: list, domain_admins: list) -> Tuple[int, str]:
    """Backwards-compatible wrapper: returns (risk_score, risk_level)."""
    b = calculate_risk_breakdown(findings, attack_paths, users, domain_admins)
    return b["score"], b["level"]
