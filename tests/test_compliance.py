"""Tests for the compliance mapping (ISO 27001 / NIST 800-53 / CIS v8)."""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

from compliance import (  # noqa: E402
    FRAMEWORKS, CONTROL_NAMES, FINDING_CONTROL_MAP,
    build_compliance, control_reference,
)


def _finding(fid, ftype, severity):
    return {"id": fid, "title": fid, "severity": severity, "finding_type": ftype,
            "description": "", "impact": "", "affected_objects": []}


# ── Structure ────────────────────────────────────────────────────────────────

def test_build_compliance_structure():
    findings = [
        _finding("GENERIC_ALL_A_B", "generic_all_on_user", "Critical"),
        _finding("HARD_LAPS_COVERAGE", "laps_missing", "Medium"),
    ]
    rep = build_compliance(findings)

    assert set(rep["frameworks"]) == {"iso27001", "nist_800_53", "cis_v8"}
    for fw_id, fw in rep["frameworks"].items():
        assert fw["id"] == fw_id and fw["label"] and fw["version"]
        assert fw["failed"] + fw["passed"] == fw["total"] == len(fw["controls"])
        assert fw["failed"] >= 1
        # fail-first ordering
        statuses = [c["status"] for c in fw["controls"]]
        assert statuses == sorted(statuses, key=lambda s: 0 if s == "fail" else 1)

    # finding_controls populated for both findings
    assert set(rep["finding_controls"]) == {"GENERIC_ALL_A_B", "HARD_LAPS_COVERAGE"}
    assert rep["finding_controls"]["GENERIC_ALL_A_B"]["nist_800_53"] == ["AC-3", "AC-6"]

    # the Critical finding's controls carry Critical as max severity
    iso = {c["id"]: c for c in rep["frameworks"]["iso27001"]["controls"]}
    assert iso["A.5.15"]["status"] == "fail"
    assert iso["A.5.15"]["max_severity"] == "Critical"
    assert "GENERIC_ALL_A_B" in iso["A.5.15"]["finding_ids"]
    assert iso["A.5.15"]["finding_count"] == len(iso["A.5.15"]["finding_ids"])
    # laps_missing is Medium → its ISO control A.8.9 is at most... shared control check
    cis = {c["id"]: c for c in rep["frameworks"]["cis_v8"]["controls"]}
    assert cis["4.1"]["status"] == "fail" and cis["4.1"]["max_severity"] == "Medium"

    assert rep["unmapped_finding_types"] == []


def test_shared_control_takes_highest_severity():
    rep = build_compliance([
        _finding("F1", "weak_password_policy", "High"),
        _finding("F2", "asrep_roastable", "Critical"),
    ])
    # both map to CIS 5.2
    cis = {c["id"]: c for c in rep["frameworks"]["cis_v8"]["controls"]}
    assert cis["5.2"]["max_severity"] == "Critical"
    assert cis["5.2"]["finding_count"] == 2


def test_empty_findings_all_pass():
    rep = build_compliance([])
    for fw in rep["frameworks"].values():
        assert fw["failed"] == 0
        assert all(c["status"] == "pass" and c["max_severity"] is None for c in fw["controls"])
    assert rep["finding_controls"] == {}


def test_unmapped_finding_types_reported():
    rep = build_compliance([_finding("X", "made_up_type", "Low")])
    assert rep["unmapped_finding_types"] == ["made_up_type"]
    assert "X" not in rep["finding_controls"]


def test_tolerates_missing_keys():
    rep = build_compliance([{"finding_type": "write_dacl"}, {}])
    assert any(c["status"] == "fail" for c in rep["frameworks"]["iso27001"]["controls"])


def test_control_reference():
    ref = control_reference("cis_v8", "5.4")
    assert ref["id"] == "5.4" and "Administrator" in ref["name"]
    assert control_reference("iso27001", "A.99.99")["name"] == "A.99.99"  # graceful fallback


# ── Coverage: every finding type the code can emit is mapped ─────────────────

def _emitted_finding_types():
    types = set()
    pat = re.compile(r'"([a-z][a-z0-9_]*)"')
    for fname in ("misconfig_detector.py", "hardening.py", "exposure.py", "hygiene.py"):
        path = os.path.join(ROOT, "backend", fname)
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if "finding_type=" in stripped or stripped.startswith('ft = '):
                    types.update(pat.findall(stripped))
    # UAC-flag checks in hardening.py declare their finding types in a tuple table
    import remediation
    import hardening_remediation
    types.update(remediation.REMEDIATION_TEMPLATES.keys())
    types.update(hardening_remediation.HARDENING_FINDING_TECHNIQUES.keys())
    import hygiene   # hygiene checks pass their finding type positionally
    types.update(hygiene.HYGIENE_FINDING_TECHNIQUES.keys())
    return types


def test_every_emitted_finding_type_is_mapped():
    missing = sorted(t for t in _emitted_finding_types() if t not in FINDING_CONTROL_MAP)
    assert not missing, f"finding types without a compliance mapping: {missing}"


def test_adcs_types_are_mapped():
    for i in range(1, 9):
        assert f"adcs_esc{i}" in FINDING_CONTROL_MAP


def test_every_mapped_control_has_a_name():
    for ftype, fmap in FINDING_CONTROL_MAP.items():
        assert set(fmap) == set(FRAMEWORKS), f"{ftype} missing a framework"
        for fw, ids in fmap.items():
            assert ids, f"{ftype}/{fw} maps to no controls"
            for cid in ids:
                assert cid in CONTROL_NAMES[fw], f"{ftype}: {fw} control {cid} has no name"
