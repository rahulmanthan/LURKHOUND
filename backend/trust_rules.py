"""
How a domain trust treats SID history, from its trustAttributes / SharpHound trust type.

* within the forest (parent-child, tree root, shortcut): no SID filtering, by design - the forest
  is the security boundary, so a compromised child domain can become Enterprise Admin.
* forest trust: SID filtering is on unless SID history was enabled (TREAT_AS_EXTERNAL, 0x40).
* external trust: SID filtering is on when the trust is quarantined (0x4).

Only trusts that let the other domain's accounts in (our side trusts them: outbound or
bidirectional) can carry injected SIDs into this domain.
"""
from typing import Any, Dict

TRUST_ATTRIBUTE_QUARANTINED_DOMAIN = 0x4
TRUST_ATTRIBUTE_FOREST_TRANSITIVE = 0x8
TRUST_ATTRIBUTE_WITHIN_FOREST = 0x20
TRUST_ATTRIBUTE_TREAT_AS_EXTERNAL = 0x40


def classify_attributes(attrs: int) -> Dict[str, Any]:
    if attrs & TRUST_ATTRIBUTE_WITHIN_FOREST:
        return {"trust_scope": "within_forest", "sid_history_allowed": True}
    if attrs & TRUST_ATTRIBUTE_FOREST_TRANSITIVE:
        return {"trust_scope": "forest", "sid_history_allowed": bool(attrs & TRUST_ATTRIBUTE_TREAT_AS_EXTERNAL)}
    return {"trust_scope": "external", "sid_history_allowed": not attrs & TRUST_ATTRIBUTE_QUARANTINED_DOMAIN}


def classify_sharphound(trust_type: str, sid_filtering_enabled: Any) -> Dict[str, Any]:
    t = str(trust_type or "").lower()
    if t in ("parentchild", "treeroot", "crosslink", "shortcut", "0", "1"):
        return {"trust_scope": "within_forest", "sid_history_allowed": True}
    scope = "forest" if t in ("forest", "2") else "external"
    return {"trust_scope": scope, "sid_history_allowed": sid_filtering_enabled is False}


def lets_them_in(direction: str) -> bool:
    """Our domain trusts theirs, so their accounts can authenticate here."""
    return str(direction) in ("Outbound", "Bidirectional", "2", "3")
