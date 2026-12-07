"""Worker-supplied engine output must be consumed without rereading the file."""

from __future__ import annotations

import sys
import types
import unittest
from pathlib import Path

# The checkout has pre-existing deletions/locked files; stub only what the
# orchestration module imports at module scope. No application file is touched.
_audit = types.ModuleType("malguard.db.models.audit_event")
_audit.AuditEvent = type("AuditEvent", (), {})  # type: ignore[attr-defined]
sys.modules.setdefault("malguard.db.models.audit_event", _audit)
_yara_rules = types.ModuleType("malguard.forensics.yara_rules")
_yara_rules.yara_rule_store = object()  # type: ignore[attr-defined]
sys.modules.setdefault("malguard.forensics.yara_rules", _yara_rules)

from malguard.security_intelligence.capa.runner import CapaMatch  # noqa: E402
from malguard.security_intelligence.evidence import EvidenceCollector, EvidenceStore  # noqa: E402
from malguard.security_intelligence.pipeline import SecurityIntelligenceService  # noqa: E402


class WorkerEnrichmentPipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.service = SecurityIntelligenceService()
        self.analysis_id = "worker-enrichment-pipeline-01"
        self.store = EvidenceStore(analysis_id=self.analysis_id, file_sha256="a" * 64)
        self.collector = EvidenceCollector(analysis_id=self.analysis_id, file_sha256="a" * 64)

    def test_ioc_payload_is_used_instead_of_reading_the_upload(self) -> None:
        ioc = {
            "indicator_type": "domain",
            "original_value": "evil.example",
            "normalized_value": "evil.example",
            "content_origin": "original",
        }
        verdict = self.service._run_ioc(
            self.store,
            self.collector,
            str(Path("C:/does/not/exist") / "sample.ps1"),
            "script",
            "a" * 64,
            self.analysis_id,
            worker_ioc={"status": "completed_with_findings", "iocs": [ioc]},
        )
        self.assertEqual(verdict.status, "completed_with_findings")
        self.assertEqual(verdict.evidence_count, 1)
        self.assertEqual(self.store.count(), 1)

    def test_unavailable_ioc_payload_is_not_reported_as_success(self) -> None:
        verdict = self.service._run_ioc(
            self.store,
            self.collector,
            str(Path("C:/does/not/exist") / "sample.ps1"),
            "script",
            "a" * 64,
            self.analysis_id,
            worker_ioc={"status": "error", "error": "extraction failed", "iocs": []},
        )
        self.assertEqual(verdict.status, "error")
        self.assertEqual(verdict.evidence_count, 0)
        self.assertEqual(self.store.count(), 0)

    def test_capa_payload_preserves_unsupported_status(self) -> None:
        verdict = self.service._run_capa(
            self.store,
            self.collector,
            str(Path("C:/does/not/exist") / "sample.zip"),
            "archive",
            "a" * 64,
            self.analysis_id,
            worker_capa={
                "status": "unsupported_input",
                "matches": [],
                "error": None,
                "runtime_ms": 0.5,
            },
        )
        self.assertEqual(verdict.status, "unsupported_input")
        self.assertEqual(self.store.count(), 0)

    def test_capa_payload_builds_evidence_from_worker_matches(self) -> None:
        match = CapaMatch(
            rule_name="Detect Something",
            namespace="malware",
            capability_description="reads a file",
            attck_references=["T1005"],
        )
        verdict = self.service._run_capa(
            self.store,
            self.collector,
            str(Path("C:/does/not/exist") / "sample.exe"),
            "pe",
            "a" * 64,
            self.analysis_id,
            worker_capa={
                "status": "completed_with_findings",
                "matches": [match.to_dict()],
                "error": None,
                "runtime_ms": 2.5,
            },
        )
        self.assertEqual(verdict.status, "completed_with_findings")
        self.assertEqual(self.store.count(), 1)
        self.assertEqual(self.store.all()[0].matched_rule, "Detect Something")


    def test_yara_worker_payload_is_accepted_without_an_api_sample_path(self) -> None:
        item = self.collector.yara_finding(
            engine="yara",
            component="yara_scanner",
            finding_type="yara_match",
            description="worker YARA rule matched",
            severity="high",
            matched_rule="MALGUARD_TEST_RULE",
            matched_rule_version="1.0",
            source_reference="yara_x:test:MALGUARD_TEST_RULE",
            tags=["yara"],
            raw_evidence_reference="test:MALGUARD_TEST_RULE",
            rule_source_sha256="b" * 64,
        ).to_dict()
        verdict = self.service._run_yara_from_worker(
            self.store,
            {
                "status": "completed_with_findings",
                "runtime_ms": 1.5,
                "evidence": [item],
            },
            "a" * 64,
            self.analysis_id,
        )
        self.assertEqual(verdict.status, "completed_with_findings")
        self.assertEqual(verdict.evidence_count, 1)
        self.assertEqual(self.store.count(), 1)
        self.assertEqual(self.store.all()[0].matched_rule, "MALGUARD_TEST_RULE")

    def test_yara_worker_evidence_from_another_analysis_is_rejected(self) -> None:
        item = self.collector.yara_finding(
            engine="yara",
            component="yara_scanner",
            description="foreign evidence",
            matched_rule="FOREIGN_RULE",
        ).to_dict()
        item["analysis_id"] = "another-analysis"
        verdict = self.service._run_yara_from_worker(
            self.store,
            {
                "status": "completed_with_findings",
                "runtime_ms": 1.0,
                "evidence": [item],
            },
            "a" * 64,
            self.analysis_id,
        )
        self.assertEqual(verdict.status, "error")
        self.assertEqual(verdict.evidence_count, 0)
        self.assertEqual(self.store.count(), 0)

    def test_missing_yara_worker_result_is_not_reported_as_clean(self) -> None:
        verdict = self.service._run_yara_from_worker(
            self.store, None, "a" * 64, self.analysis_id
        )
        self.assertEqual(verdict.status, "error")
        self.assertEqual(self.store.count(), 0)


    def test_partial_yara_result_keeps_worker_evidence_and_reports_limitation(self) -> None:
        item = self.collector.yara_finding(
            engine="yara",
            component="yara_scanner",
            finding_type="yara_match",
            description="partial worker YARA match",
            severity="medium",
            matched_rule="PARTIAL_RULE",
            matched_rule_version="1.0",
            source_reference="yara_x:test:PARTIAL_RULE",
            tags=["yara"],
            raw_evidence_reference="test:PARTIAL_RULE",
            rule_source_sha256="c" * 64,
        ).to_dict()
        verdict = self.service._run_yara_from_worker(
            self.store,
            {
                "status": "partial_analysis",
                "runtime_ms": 4.0,
                "error": "one active rule failed to compile",
                "evidence": [item],
            },
            "a" * 64,
            self.analysis_id,
        )
        self.assertEqual(verdict.status, "partial_analysis")
        self.assertEqual(verdict.evidence_count, 1)
        self.assertEqual(self.store.count(), 1)



if __name__ == "__main__":
    unittest.main()
