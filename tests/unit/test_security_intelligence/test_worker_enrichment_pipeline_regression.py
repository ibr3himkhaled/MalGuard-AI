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

    def test_capa_timeout_payload_stays_timeout_with_diagnostics(self) -> None:
        verdict = self.service._run_capa(
            self.store,
            self.collector,
            None,
            "pe",
            "a" * 64,
            self.analysis_id,
            worker_capa={
                "status": "timeout",
                "matches": [],
                "error": "capa timed out after 60.0s",
                "runtime_ms": 60012.73,
                "diagnostics": {
                    "exit_code": 15,
                    "timed_out": True,
                    "timeout_seconds": 60.0,
                    "stderr_excerpt": "This sample appears to be an installer.",
                },
            },
        )
        self.assertEqual(verdict.status, "timeout")
        self.assertEqual(verdict.error, "capa timed out after 60.0s")
        self.assertEqual(verdict.runtime_ms, 60012.73)
        self.assertTrue(verdict.diagnostics["timed_out"])
        self.assertIn("installer", verdict.diagnostics["stderr_excerpt"])
        self.assertEqual(self.store.count(), 0)


if __name__ == "__main__":
    unittest.main()
