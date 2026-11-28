"""Phase 10 ATT&CK coverage and gap analysis tests."""

from __future__ import annotations

from malguard.security_intelligence.attack.coverage import (
    CoverageState,
    build_coverage_navigator_layer,
    build_coverage_report,
    build_detector_mappings,
    collect_observed_techniques,
)


class _T:
    def __init__(self, tid, name, tactic):
        self.technique_id = tid
        self.name = name
        self.tactic = tactic
        self.domain = "enterprise-attack"
        self.deprecated = False
        self.revoked = False
        self.platforms = ["Windows"]


class _Dataset:
    version = "test-dataset"
    digest = "d" * 64
    techniques = {
        "T1059": _T("T1059", "Command and Scripting Interpreter", "execution"),
        "T1486": _T("T1486", "Data Encrypted for Impact", "impact"),
        "T9999": _T("T9999", "Fictional Technique", "impact"),
    }


def test_build_detector_mappings_explicit_yara_and_capa_refs_only():
    mappings = build_detector_mappings(
        dataset=_Dataset(),
        yara_rules=[{"rule_id": "MALGUARD_RANSOMWARE_001"}],
        capa_matches=[
            {"rule_name": "run shell", "attck_references": ["T1059"]},
            {"rule_name": "no refs", "attck_references": []},
        ],
        capa_available=True,
    )
    pairs = {(m.detector_type, m.technique_id) for m in mappings}
    assert ("yara_rule", "T1486") in pairs
    assert ("capa_capability", "T1059") in pairs
    assert all(m.provenance for m in mappings)
    assert all(m.confidence for m in mappings)


def test_collect_observed_techniques_uses_only_stored_evidence():
    summaries = [
        {
            "analysis_id": "a1",
            "file_type": "exe",
            "security_intelligence": {
                "attack_mappings": [
                    {"technique_id": "T1059", "confidence": "strong_static", "evidence_ids": ["ev1"]}
                ],
                "evidence": {"evidence": [{"evidence_id": "ev1", "engine": "capa", "attck_technique_id": "T1059"}]},
            },
        }
    ]
    observed = collect_observed_techniques(summaries, dataset=_Dataset())
    assert observed["scanned_analyses"] == 1
    assert observed["techniques"][0]["technique_id"] == "T1059"
    assert observed["techniques"][0]["observed_count"] >= 1


def test_build_coverage_report_gap_and_metrics():
    dataset = _Dataset()
    mappings = build_detector_mappings(
        dataset=dataset,
        yara_rules=[{"rule_id": "MALGUARD_RANSOMWARE_001"}],
        capa_matches=[{"rule_name": "run shell", "attck_references": ["T1059"]}],
    )
    observed = collect_observed_techniques(
        [
            {
                "analysis_id": "a1",
                "file_type": "exe",
                "security_intelligence": {
                    "attack_mappings": [{"technique_id": "T1059", "evidence_ids": ["ev1"]}],
                    "evidence": {"evidence": []},
                },
            },
            {
                "analysis_id": "a2",
                "file_type": "exe",
                "security_intelligence": {
                    "attack_mappings": [{"technique_id": "T9999", "evidence_ids": ["ev2"]}],
                    "evidence": {"evidence": []},
                },
            },
        ],
        dataset=dataset,
    )
    report = build_coverage_report(dataset=dataset, detector_mappings=mappings, observed=observed)
    by_id = {r["technique_id"]: r for r in report["techniques"]}
    assert by_id["T1059"]["coverage_state"] == CoverageState.ACTIVE.value
    assert by_id["T9999"]["coverage_state"] == CoverageState.NO_DECLARED_COVERAGE.value
    assert report["metrics"]["observed_techniques"] == 2
    assert report["metrics"]["observed_gap_techniques"] == 1
    assert report["metrics"]["coverage_rate_observed"] == 0.5
    assert all(r["auto_apply"] is False for r in report["recommendations"])
    layer = build_coverage_navigator_layer(report)
    assert layer["versions"]["attack"] == "test-dataset"
    assert any(t["techniqueID"] == "T9999" for t in layer["techniques"])
