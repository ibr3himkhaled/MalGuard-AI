"""The worker must build secondary model features and fingerprints in-process.

Format-dedicated extractors and the similarity fingerprinter used to reread the
upload in the API process. These tests pin the worker half of that move: the
bundle is produced beside the analyzer, one section's failure is recorded
against that section, and the rest of the analysis is unaffected.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from malguard.execution import secondary_features, worker
from malguard.execution.contracts import AnalysisJob


def _job(path: Path, file_type: str = "unknown", name: str | None = None) -> AnalysisJob:
    return AnalysisJob(
        analysis_id="an-secondary",
        storage_path=str(path),
        file_name=name or path.name,
        file_type=file_type,
        sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        file_size=path.stat().st_size,
    )


def test_fingerprints_are_built_inside_the_worker(tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"primary features are enough for a fingerprint")

    sections = secondary_features.collect_secondary_features(
        sample, sample.name, "unknown", {"feature": "value"}
    )

    assert "fingerprints_error" not in sections
    fingerprints = sections["fingerprints"]
    assert any(fp["algorithm"] == "sha256_exact" for fp in fingerprints)


def test_one_broken_parser_is_isolated_from_the_rest(
    tmp_path: Path, monkeypatch
) -> None:
    sample = tmp_path / "not-a-package.docx"
    sample.write_bytes(b"definitely not an OPC archive")

    def explode(*args, **kwargs):
        raise RuntimeError("OOXML parser crashed")

    monkeypatch.setattr(secondary_features, "_ooxml", explode)

    sections = secondary_features.collect_secondary_features(
        sample, sample.name, "ooxml", {"feature": "value"}
    )

    error = secondary_features.section_error(sections.get("ooxml"))
    assert error and "OOXML parser crashed" in error
    # Fingerprinting still ran despite the failed package parser.
    assert isinstance(sections.get("fingerprints"), list)


def test_enrichment_carries_the_secondary_bundle(tmp_path: Path, monkeypatch) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x" * 64)
    monkeypatch.setattr(worker, "_bounded_deobfuscation", lambda *a, **k: {"status": "skipped"})

    seen: dict = {}

    def fake_collect(*args, **kwargs):
        seen["args"] = args
        return {"fingerprints": []}

    monkeypatch.setattr(secondary_features, "collect_with_errors", fake_collect)

    enrichment = worker._enrichment(_job(sample), sample, {"feature": "value"})

    assert enrichment["secondary"] == {"fingerprints": []}
    assert seen["args"][0] == sample


def test_enrichment_records_a_secondary_failure_without_raising(
    tmp_path: Path, monkeypatch
) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x" * 64)
    monkeypatch.setattr(worker, "_bounded_deobfuscation", lambda *a, **k: {"status": "skipped"})

    def explode(*args, **kwargs):
        raise RuntimeError("extractor crashed")

    monkeypatch.setattr(secondary_features, "collect_with_errors", explode)

    enrichment = worker._enrichment(_job(sample), sample, {})

    assert "extractor crashed" in enrichment["secondary"]["_error"]


def test_script_inference_payload_is_built_in_the_worker(
    tmp_path: Path, monkeypatch
) -> None:
    from malguard.mobile.script_inference import ScriptInferenceResult

    sample = tmp_path / "sample.ps1"
    sample.write_text("Write-Output 'hello'", encoding="utf-8")
    expected = ScriptInferenceResult(
        file_name=sample.name,
        sha256=hashlib.sha256(sample.read_bytes()).hexdigest(),
        detected_language="powershell",
        status="completed",
        inference_status="completed",
        prediction="Suspicious",
        probability=0.97,
        threshold=0.5,
        ai_model_available=True,
        ai_model_active=True,
        language_eligible=True,
        governance={"name": "powershell_candidate_v0.1.0", "version": "0.1.0"},
    )

    class FakeScriptService:
        def analyze(self, path: Path):
            assert path == sample
            return expected

    class FakeCapaRunner:
        def is_available(self):
            return False

    monkeypatch.setattr(
        "malguard.mobile.script_inference.ScriptInferenceService",
        FakeScriptService,
    )
    monkeypatch.setattr(secondary_features, "collect_with_errors", lambda *a, **k: {})
    monkeypatch.setattr(worker, "_bounded_deobfuscation", lambda *a, **k: None)
    monkeypatch.setattr(
        "malguard.security_intelligence.capa.runner.CapaRunner",
        FakeCapaRunner,
    )

    enrichment = worker._enrichment(_job(sample, "script"), sample, {})

    assert enrichment["script"] == expected.as_dict()
    assert enrichment["script"]["governance"] == {
        "name": "powershell_candidate_v0.1.0",
        "version": "0.1.0",
    }


def test_script_inference_payload_is_built_in_the_worker(
    tmp_path: Path, monkeypatch
) -> None:
    from malguard.mobile.script_inference import ScriptInferenceResult

    sample = tmp_path / "sample.ps1"
    sample.write_text("Write-Output 'hello'", encoding="utf-8")
    expected = ScriptInferenceResult(
        file_name=sample.name,
        sha256=hashlib.sha256(sample.read_bytes()).hexdigest(),
        detected_language="powershell",
        status="completed",
        inference_status="completed",
        prediction="Suspicious",
        probability=0.97,
        threshold=0.5,
        ai_model_available=True,
        ai_model_active=True,
        language_eligible=True,
        governance={"name": "powershell_candidate_v0.1.0", "version": "0.1.0"},
    )

    class FakeScriptService:
        def analyze(self, path: Path):
            assert path == sample
            return expected

    class FakeCapaRunner:
        def is_available(self):
            return False

    monkeypatch.setattr(
        "malguard.mobile.script_inference.ScriptInferenceService",
        FakeScriptService,
    )
    monkeypatch.setattr(secondary_features, "collect_with_errors", lambda *a, **k: {})
    monkeypatch.setattr(worker, "_bounded_deobfuscation", lambda *a, **k: None)
    monkeypatch.setattr(
        "malguard.security_intelligence.capa.runner.CapaRunner",
        FakeCapaRunner,
    )

    enrichment = worker._enrichment(_job(sample, "script"), sample, {})

    assert enrichment["script"] == expected.as_dict()
    assert enrichment["script"]["governance"] == {
        "name": "powershell_candidate_v0.1.0",
        "version": "0.1.0",
    }
