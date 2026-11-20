"""Dedicated PDF pipeline routing tests (Phase 5).

Executor-level routing matrix through the REAL production executor:

- PDF features route to the dedicated ``pdf`` family (fail-closed sidecar
  threshold applied post-hoc on ``MLResult.threshold``).
- PE features keep their existing PE routing (never the pdf family).
- A missing active PDF model or a threshold-less sidecar degrades to
  ``withheld`` — never a silent benign.
- The compatibility matrix: universal no longer supports pdf but still
  supports pe; the pdf family supports only pdf.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from malguard.execution.executor import AnalysisExecutor
from malguard.ml.compatibility import get_compatibility, is_supported
from malguard.ml.universal_schema import FEATURE_NAMES

ZERO_FEATURES = {name: 0.0 for name in FEATURE_NAMES}


@pytest.fixture(scope="module")
def executor() -> AnalysisExecutor:
    return AnalysisExecutor()


def test_pdf_routes_to_dedicated_pdf_model(executor: AnalysisExecutor) -> None:
    result, error, outcome = executor._predict(ZERO_FEATURES, "pdf", "probe.pdf")
    assert outcome == "predicted", (outcome, error)
    assert result.model_name == "pdf_candidate"
    assert result.model_version == "0.3.0"
    assert result.threshold is not None
    assert result.prediction == int(result.confidence >= result.threshold)


def test_pe_routing_never_uses_the_pdf_family(executor: AnalysisExecutor) -> None:
    # PE routes through its own path; whatever the active PE surface is, the
    # dedicated PDF model must never answer a PE upload.
    result, _error, outcome = executor._predict(ZERO_FEATURES, "pe", "probe.exe")
    assert outcome in ("predicted", "withheld", "unavailable")
    if result is not None:
        assert result.model_name != "pdf_candidate"


def test_compatibility_split() -> None:
    universal = get_compatibility("universal")
    pdf = get_compatibility("pdf")
    assert universal is not None and pdf is not None
    # PE model separation task: PE is served by the dedicated per-subtype
    # family, so the universal record supports nothing at all.
    assert not universal.supports("pe") and not universal.supports("pdf")
    assert pdf.supports("pdf") and not pdf.supports("pe")
    for family in ("apk", "script", "legacy_office", "legacy_word", "elf", "win64"):
        assert not is_supported(family, "pdf"), family


def test_missing_active_pdf_model_is_withheld(
    executor: AnalysisExecutor, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = executor.inference_service.engine

    def _no_active(target_analyzer: str):
        if target_analyzer == "pdf":
            return None
        return engine.registry.get_active_for_analyzer(target_analyzer)

    monkeypatch.setattr(engine.registry, "get_active_for_analyzer", _no_active)
    result, error, outcome = executor._predict(ZERO_FEATURES, "pdf", "probe.pdf")
    assert outcome == "withheld"
    assert result is None
    assert "no active PDF model" in (error or "")


def test_thresholdless_pdf_model_is_withheld_fail_closed(
    executor: AnalysisExecutor, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pdf model whose sidecar declares no usable threshold is never served."""
    engine = executor.inference_service.engine
    record = engine.registry.get_active_for_analyzer("pdf")
    assert record is not None
    real_threshold = AnalysisExecutor._legacy_threshold

    def _no_threshold(rec):
        if rec.name == "pdf_candidate":
            return None
        return real_threshold(rec)

    monkeypatch.setattr(AnalysisExecutor, "_legacy_threshold", staticmethod(_no_threshold))
    result, error, outcome = executor._predict(ZERO_FEATURES, "pdf", "probe.pdf")
    assert outcome == "withheld"
    assert result is None
    assert "threshold" in (error or "").lower()
