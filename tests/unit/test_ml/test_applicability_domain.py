"""Applicability-domain (out-of-distribution) gate tests.

The gate withholds a model score for structurally degenerate PDF/PE inputs
instead of presenting it as evidence. These tests pin the thresholds, the
all-zero exception, the non-gated formats, and the fact that a gated PE is
withheld *without running inference*. Artifact-independent; the thresholds are
documented in `malguard/ml/applicability.py`.
"""

from __future__ import annotations

from pathlib import Path

from malguard.ml.applicability import (
    PDF_MIN_FILE_SIZE,
    PDF_MIN_NONZERO_FEATURES,
    PE_MIN_FILE_SIZE,
    PE_MIN_NONZERO_FEATURES,
    assess_applicability,
    nonzero_feature_count,
)


def _features(nonzero: int, *, extra: dict | None = None) -> dict:
    """A feature dict with exactly ``nonzero`` non-zero entries."""
    base = {f"f{i}": 0.0 for i in range(400)}
    for i in range(nonzero):
        base[f"f{i}"] = 1.0
    if extra:
        base.update(extra)
    return base


def test_nonzero_count_handles_floats_bools_and_text() -> None:
    assert nonzero_feature_count({}) == 0
    assert nonzero_feature_count({"a": 0.0, "b": 0, "c": False, "d": "", "e": None}) == 0
    assert nonzero_feature_count({"a": 1.0, "b": 0.5, "c": True, "d": "x"}) == 4


def test_all_zero_vector_is_not_gated() -> None:
    """A synthetic all-zero probe carries no domain signal and is left alone."""
    for fmt in ("pe", "pdf"):
        decision = assess_applicability(fmt, _features(0), file_size=0)
        assert decision.in_domain is True
        assert decision.reason is None


def test_degenerate_pe_is_out_of_domain() -> None:
    decision = assess_applicability("pe", _features(PE_MIN_NONZERO_FEATURES - 1), file_size=1_024)
    assert decision.in_domain is False
    assert decision.reason and "validated domain" in decision.reason

    # Small file, otherwise rich: still out of domain.
    decision = assess_applicability(
        "pe", _features(PE_MIN_NONZERO_FEATURES + 50), file_size=PE_MIN_FILE_SIZE - 1
    )
    assert decision.in_domain is False


def test_representative_pe_is_in_domain() -> None:
    decision = assess_applicability("pe", _features(PE_MIN_NONZERO_FEATURES + 40), file_size=64_000)
    assert decision.in_domain is True and decision.reason is None


def test_degenerate_pdf_is_out_of_domain() -> None:
    decision = assess_applicability("pdf", _features(PDF_MIN_NONZERO_FEATURES - 1), file_size=1_085)
    assert decision.in_domain is False
    assert decision.reason and "validated domain" in decision.reason


def test_representative_pdf_is_in_domain() -> None:
    decision = assess_applicability(
        "pdf", _features(PDF_MIN_NONZERO_FEATURES + 10), file_size=PDF_MIN_FILE_SIZE + 1
    )
    assert decision.in_domain is True


def test_other_formats_are_never_gated() -> None:
    for fmt in ("elf", "zip", "ooxml", "script"):
        assert assess_applicability(fmt, _features(1), file_size=16).in_domain is True


def test_gated_pe_withholds_the_surfaced_score(monkeypatch, tmp_path: Path) -> None:
    """A scored degenerate PE must not surface that score: it is withheld."""
    from malguard.common.types import MLResult
    from malguard.execution.executor import AnalysisExecutor

    executor = AnalysisExecutor()
    stub = MLResult(
        prediction=1,
        confidence=0.9891,
        model_name="win32_candidate",
        model_version="0.3.0",
        report_only=True,
    )
    monkeypatch.setattr(executor.inference_service, "predict", lambda *a, **k: stub)
    file_stub = tmp_path / "stub.exe"
    file_stub.write_bytes(b"MZ" + b"\x00" * 1_024)
    features = {"file_size": 1_026.0, "is_pe": 1.0, "machine": 332.0}

    result, error, outcome = executor._predict(
        features, "pe", "stub.exe", storage_path=str(file_stub)
    )

    assert outcome == "withheld"
    assert result is None
    assert error and "validated domain" in error
