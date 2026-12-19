"""Enrichment must run inside the framed worker, never fabricate evidence."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from malguard.execution import worker
from malguard.execution.contracts import AnalysisJob


def _job(path: Path, file_type: str = "script") -> AnalysisJob:
    return AnalysisJob(
        analysis_id="enrichment-regression-01",
        storage_path=str(path),
        file_name=path.name,
        file_type=file_type,
        sha256="a" * 64,
        file_size=path.stat().st_size if path.is_file() else 0,
    )


class WorkerEnrichmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "sample.ps1"
        self.path.write_text("Write-Output 'hello'", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_result_frame_carries_enrichment_without_api_file_reads(self) -> None:
        frames: list[dict] = []
        ioc = mock.Mock()
        ioc.to_dict.return_value = {
            "indicator_type": "url",
            "original_value": "http://example.test/a",
            "normalized_value": "http://example.test/a",
            "content_origin": "original",
        }
        deob = mock.Mock()
        deob.to_dict.return_value = {"status": "not_detected", "decoded": False}
        with mock.patch.object(worker, "_bounded_deobfuscation", return_value=deob.to_dict()), \
             mock.patch("malguard.security_intelligence.ioc.extractor.IOCExtractor.extract_from_bytes", return_value=[ioc]), \
             mock.patch("malguard.security_intelligence.capa.runner.CapaRunner.is_available", return_value=False):
            worker.run_job(_job(self.path), frames.append, enrich=True)
        result = frames[-1]
        self.assertTrue(result["ok"])
        enrichment = result["enrichment"]
        self.assertEqual(enrichment["ioc"]["status"], "completed_with_findings")
        self.assertEqual(len(enrichment["ioc"]["iocs"]), 1)
        # A script is not a capa-supported format, so input compatibility
        # decides the state even though the binary is also absent here.
        self.assertEqual(
            enrichment["capa"]["status"], "unsupported_input"
        )
        self.assertEqual(enrichment["deobfuscation"]["status"], "not_detected")

    def test_unsupported_format_is_decided_before_tool_availability(self) -> None:
        """A format capa cannot read is 'unsupported', not a missing service.

        The binary is absent here, so availability is also False. The input
        answer must still be unsupported_input and capa must never be invoked.
        """
        with mock.patch(
            "malguard.security_intelligence.capa.runner.CapaRunner.is_available",
            return_value=False,
        ), mock.patch(
            "malguard.security_intelligence.capa.runner.CapaRunner.run",
            side_effect=AssertionError("capa must not run for an unsupported input"),
        ):
            enrichment = worker._enrichment(
                _job(self.path, "ooxml"), self.path, {}
            )
        self.assertEqual(enrichment["capa"]["status"], "unsupported_input")
        self.assertEqual(enrichment["capa"]["matches"], [])

    def test_supported_format_with_missing_binary_is_unavailable(self) -> None:
        """A supported format with no binary is a genuine missing service."""
        with mock.patch(
            "malguard.security_intelligence.capa.runner.CapaRunner.is_available",
            return_value=False,
        ):
            enrichment = worker._enrichment(_job(self.path, "pe"), self.path, {})
        self.assertEqual(
            enrichment["capa"]["status"], "external_service_unavailable"
        )

    def test_supported_format_with_binary_invokes_capa(self) -> None:
        payload = {
            "status": "completed_no_findings",
            "matches": [],
            "error": None,
            "runtime_ms": 1.0,
        }
        with mock.patch(
            "malguard.security_intelligence.capa.runner.CapaRunner"
        ) as runner_cls:
            runner = runner_cls.return_value
            runner.is_format_supported.return_value = True
            runner.is_available.return_value = True
            runner.run.return_value.to_dict.return_value = payload
            enrichment = worker._enrichment(_job(self.path, "pe"), self.path, {})
        runner.run.assert_called_once()
        self.assertEqual(enrichment["capa"]["status"], "completed_no_findings")

    def test_engine_failures_are_explicit_not_empty_success(self) -> None:
        frames: list[dict] = []
        with mock.patch.object(
            worker, "_bounded_deobfuscation", side_effect=RuntimeError("boom")
        ), mock.patch(
            "malguard.security_intelligence.ioc.extractor.IOCExtractor.extract_from_bytes",
            side_effect=RuntimeError("boom"),
        ), mock.patch(
            "malguard.security_intelligence.capa.runner.CapaRunner.run",
            side_effect=RuntimeError("boom"),
        ), mock.patch(
            "malguard.security_intelligence.capa.runner.CapaRunner.is_available",
            return_value=True,
        ), mock.patch(
            "malguard.security_intelligence.capa.runner.CapaRunner.is_format_supported",
            return_value=True,
        ):
            worker.run_job(_job(self.path), frames.append, enrich=True)
        enrichment = frames[-1]["enrichment"]
        self.assertEqual(enrichment["ioc"]["status"], "error")
        self.assertEqual(enrichment["capa"]["status"], "error")
        self.assertEqual(enrichment["deobfuscation"]["status"], "error")
        self.assertEqual(enrichment["ioc"]["iocs"], [])

    def test_apk_inference_is_carried_by_the_worker_result(self) -> None:
        path = self.path.parent / "sample.apk"
        path.write_bytes(b"PK\x03\x04")
        payload = {
            "status": "completed",
            "prediction": "Suspicious",
            "probability": 0.9,
            "model": "apk_lamda_v030",
            "model_version": "0.3.0",
            "active_features": 42,
            "feature_count": 4556,
        }
        analyzer = mock.Mock()
        analyzer.file_type = "apk"
        analyzer.extract_features.return_value = {"apk_size": 4}
        frames: list[dict] = []
        with mock.patch(
            "malguard.core.analyzer_router.analyzer_router.get_analyzer",
            return_value=analyzer,
        ), mock.patch.object(
            worker, "_structural_validation_evidence", return_value={"status": "validated"}
        ), mock.patch.object(
            worker, "_extraction_provenance", return_value={}
        ), mock.patch.object(worker, "_apk_result", return_value=payload), mock.patch.object(
            worker, "_bounded_deobfuscation", return_value=None
        ), mock.patch(
            "malguard.security_intelligence.ioc.extractor.IOCExtractor.extract_from_bytes",
            return_value=[],
        ), mock.patch(
            "malguard.security_intelligence.capa.runner.CapaRunner.is_available",
            return_value=False,
        ):
            worker.run_job(_job(path, "apk"), frames.append, enrich=True)
        result = frames[-1]
        self.assertTrue(result["ok"])
        self.assertEqual(result["enrichment"]["apk"], payload)

    def test_missing_upload_fails_without_enrichment(self) -> None:
        path = self.path.parent / "gone.ps1"
        frames: list[dict] = []
        worker.run_job(_job(path), frames.append, enrich=True)
        result = frames[-1]
        self.assertFalse(result["ok"])
        self.assertEqual(result["error_kind"], "missing_upload")
        self.assertNotIn("enrichment", result)


class ValidatorStatusTests(unittest.TestCase):
    def _validation(self, file_type: str, path: Path, import_error: str | None = None):
        import importlib

        original = importlib.import_module

        def fake_import(name: str, *args, **kwargs):
            if import_error and name.startswith("malguard.validation."):
                raise ImportError(import_error, name=import_error)
            return original(name, *args, **kwargs)

        with mock.patch("importlib.import_module", side_effect=fake_import):
            return worker._structural_validation_evidence(file_type, path)

    def test_missing_validator_module_is_not_checked(self) -> None:
        # Every supported type now has a validator module, so this exercises the
        # registry mechanism itself: a type whose module cannot be imported is
        # "not checked", never a fabricated verdict. Patching the registry keeps
        # the test independent of which modules happen to exist.
        import malguard.execution.worker as worker_module

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            worker_module._FORMAT_VALIDATORS,
            {"not_a_real_type": "malguard.validation.does_not_exist:validate"},
            clear=False,
        ):
            result = self._validation("not_a_real_type", Path(tmp) / "sample.bin")
        self.assertEqual(result["status"], "not_checked")
        self.assertEqual(result["checks"], [])

    def test_a_validator_that_cannot_read_the_file_is_indeterminate(self) -> None:
        # The MSI validator exists now; a path it cannot open must read
        # indeterminate with a reason rather than not_checked or validated.
        with tempfile.TemporaryDirectory() as tmp:
            result = self._validation("msi", Path(tmp) / "missing.msi")
        self.assertEqual(result["status"], "indeterminate")
        self.assertTrue(result["reason"])

    def test_missing_parser_dependency_is_unsupported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = self._validation(
                "elf", Path(tmp) / "sample.elf", import_error="lief"
            )
        self.assertEqual(result["status"], "unsupported")
        self.assertFalse(result["parser_available"])
        self.assertFalse(result["downstream_eligible"])
        self.assertTrue(result["reason"])


if __name__ == "__main__":
    unittest.main()
