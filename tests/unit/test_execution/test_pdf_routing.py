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
from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts


ZERO_FEATURES = {name: 0.0 for name in FEATURE_NAMES}


def _in_domain_pdf_features() -> dict[str, float]:
    """A vector that clears the PDF applicability rule (>=70 non-zero, >=2048 B).

    The rule is documented in ``malguard/ml/applicability.py``; a bare zero
    vector is now intentionally out of domain, so a routing test that wants a
    prediction must supply an in-domain input.
    """
    features = {name: 0.0 for name in FEATURE_NAMES}
    for name in FEATURE_NAMES[:80]:
        features[name] = 1.0
    features["file_size"] = 65536.0
    return features


@pytest.fixture(scope="module")
def executor() -> AnalysisExecutor:
    return AnalysisExecutor()


def test_pdf_routes_to_dedicated_pdf_model(executor: AnalysisExecutor) -> None:
    selected = executor._resolve_selected_model("pdf")
    assert selected is not None
    expected_name, expected_version, _sidecar = selected
    result, error, outcome = executor._predict(
        _in_domain_pdf_features(), "pdf", "probe.pdf"
    )
    assert outcome == "predicted", (outcome, error)
    assert result.model_name == expected_name
    assert result.model_version == expected_version
    assert result.model_name.startswith("pdf_")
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
    """No eligible PDF model → ML withheld, never a silent benign.

    The selection manager (not ``get_active_for_analyzer``) is the source of
    truth for which model answers a route, so we simulate the manager finding
    no eligible candidate.
    """
    mgr = executor.selection_manager

    def _no_selection(route: str):
        if route == "pdf":
            return None
        return mgr.resolve_for_inference(route)

    monkeypatch.setattr(mgr, "resolve_for_inference", _no_selection)
    result, error, outcome = executor._predict(ZERO_FEATURES, "pdf", "probe.pdf")
    assert outcome == "withheld"
    assert result is None
    assert "no eligible PDF model" in (error or "")


def test_thresholdless_pdf_model_is_withheld_fail_closed(
    executor: AnalysisExecutor, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pdf model whose sidecar declares no usable threshold is never served."""
    import json as _json

    resolved = executor._resolve_selected_model("pdf")
    assert resolved is not None
    model_name, model_version, sidecar_path = resolved
    real_threshold = AnalysisExecutor._legacy_threshold

    def _no_threshold(sp: Path):
        try:
            meta = _json.loads(sp.read_text(encoding="utf-8-sig"))
        except Exception:
            return real_threshold(sp)
        if str(meta.get("name") or "") == model_name:
            return None, ""
        return real_threshold(sp)

    monkeypatch.setattr(AnalysisExecutor, "_legacy_threshold", staticmethod(_no_threshold))
    result, error, outcome = executor._predict(ZERO_FEATURES, "pdf", "probe.pdf")
    assert outcome == "withheld"
    assert result is None
    assert "threshold" in (error or "").lower()
