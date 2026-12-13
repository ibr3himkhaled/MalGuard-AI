"""Applicability-domain gate tests.

Covers the model-keyed rule contract, the feature-contract count, the
missing-evidence abstention, and — critically — that the PE preflight runs
**before** inference: ``predict()`` is never invoked for an out-of-domain input
and is invoked exactly once, for the same resolved model, for an in-domain one.
Artifact-independent.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from malguard.common.types import MLResult
from malguard.ml.applicability import (
    PDF_DOMAIN_RULES,
    PE_DOMAIN_RULES,
    OutOfDomainInput,
    assess_applicability,
    nonzero_feature_count,
)
from malguard.ml.pe_routing import RoutingDecision, RoutingOutcome
from malguard.ml.pe_schema import FEATURE_NAMES as PE_FEATURE_NAMES
from malguard.ml.pe_subtypes import PESubtype
from malguard.ml.universal_schema import FEATURE_NAMES as UNIVERSAL_FEATURE_NAMES


def _features(feature_names, nonzero: int, *, extra: dict | None = None) -> dict:
    base = {name: 0.0 for name in feature_names}
    for name in list(feature_names)[:nonzero]:
        base[name] = 1.0
    if extra:
        base.update(extra)
    return base


# --------------------------------------------------------------------- counting


def test_nonzero_count_only_sees_the_model_contract() -> None:
    metadata = {"meta_alpha": 1, "meta_beta": 2, "meta_gamma": "x", "meta_delta": 3.5}
    assert not (set(metadata) & set(PE_FEATURE_NAMES))
    features = _features(PE_FEATURE_NAMES, 0)
    features.update(metadata)
    # All model features are zero; unrelated metadata must not inflate the count.
    assert nonzero_feature_count(features, PE_FEATURE_NAMES) == 0
    # Without a contract the generic count sees the metadata.
    assert nonzero_feature_count(features) >= len(metadata)


def test_removing_a_model_feature_lowers_the_count() -> None:
    features = _features(PE_FEATURE_NAMES, 120)
    assert nonzero_feature_count(features, PE_FEATURE_NAMES) == 120
    del features[PE_FEATURE_NAMES[119]]
    # The missing feature is the zero-fill the vectoriser would apply.
    assert nonzero_feature_count(features, PE_FEATURE_NAMES) == 119


def test_extra_metadata_does_not_change_the_gate_decision() -> None:
    metadata = {"meta_alpha": 1, "meta_beta": 500, "meta_gamma": "hot"}
    assert not (set(metadata) & set(PE_FEATURE_NAMES))
    sparse = _features(PE_FEATURE_NAMES, 78)
    noisy = dict(sparse)
    noisy.update(metadata)
    a = assess_applicability(
        "pe",
        sparse,
        model_name="win32_candidate",
        subtype="win32",
        feature_names=PE_FEATURE_NAMES,
        file_size=1024,
    )
    b = assess_applicability(
        "pe",
        noisy,
        model_name="win32_candidate",
        subtype="win32",
        feature_names=PE_FEATURE_NAMES,
        file_size=1024,
    )
    assert a.in_domain is False and b.in_domain is False
    assert a.nonzero_features == b.nonzero_features == 78


# --------------------------------------------------------------- rule matching


def test_win32_rule_applies_only_to_the_win32_contract() -> None:
    sparse = _features(PE_FEATURE_NAMES, 78)
    # Win32 candidate, Win32 subtype: ruled and out of domain.
    ruled = assess_applicability(
        "pe",
        sparse,
        model_name="win32_candidate",
        subtype="win32",
        feature_names=PE_FEATURE_NAMES,
        file_size=1024,
    )
    assert ruled.rule_applied is True and ruled.in_domain is False
    # A different model must NOT inherit the Win32 thresholds.
    other_model = assess_applicability(
        "pe",
        sparse,
        model_name="win64_candidate",
        subtype="win64",
        feature_names=PE_FEATURE_NAMES,
        file_size=1024,
    )
    assert other_model.rule_applied is False and other_model.in_domain is True
    # Same model, different subtype: also not the Win32 rule.
    other_subtype = assess_applicability(
        "pe",
        sparse,
        model_name="win32_candidate",
        subtype="win64",
        feature_names=PE_FEATURE_NAMES,
        file_size=1024,
    )
    assert other_subtype.rule_applied is False and other_subtype.in_domain is True


def test_pdf_rule_is_separate_from_pe() -> None:
    assert {r.model_name for r in PDF_DOMAIN_RULES} == {"pdf_xgboost_unified_candidate"}
    assert {r.model_name for r in PE_DOMAIN_RULES} == {"win32_candidate"}
    sparse_pdf = _features(UNIVERSAL_FEATURE_NAMES, 59)
    decision = assess_applicability(
        "pdf",
        sparse_pdf,
        model_name="pdf_xgboost_unified_candidate",
        feature_names=UNIVERSAL_FEATURE_NAMES,
        file_size=1085,
    )
    assert decision.rule_applied is True and decision.in_domain is False


def test_non_gated_formats_are_never_restricted() -> None:
    for fmt in ("elf", "zip", "ooxml", "script"):
        d = assess_applicability(fmt, {"a": 1.0}, model_name="whatever", file_size=1)
        assert d.in_domain is True and d.rule_applied is False


# --------------------------------------------------- missing / unknown evidence


def test_missing_size_is_a_documented_abstention_not_a_pass() -> None:
    features = _features(PE_FEATURE_NAMES, 150)  # otherwise rich
    features.pop("file_size", None)  # size is genuinely unknown
    d = assess_applicability(
        "pe",
        features,
        model_name="win32_candidate",
        subtype="win32",
        feature_names=PE_FEATURE_NAMES,
        file_size=None,
    )
    assert d.in_domain is False
    assert d.reason and "size is unavailable" in d.reason


def test_zero_size_is_abstained_not_treated_as_unknown() -> None:
    features = _features(PE_FEATURE_NAMES, 150)
    d = assess_applicability(
        "pe",
        features,
        model_name="win32_candidate",
        subtype="win32",
        feature_names=PE_FEATURE_NAMES,
        file_size=0,
    )
    assert d.in_domain is False


def test_all_zero_model_vector_is_out_of_domain_for_a_real_file() -> None:
    # A real uploaded file has a known size; an all-zero model vector is not a
    # free pass and must not be scored.
    d = assess_applicability(
        "pe",
        _features(PE_FEATURE_NAMES, 0),
        model_name="win32_candidate",
        subtype="win32",
        feature_names=PE_FEATURE_NAMES,
        file_size=4096,
    )
    assert d.in_domain is False and d.nonzero_features == 0


# ------------------------------------------------- preflight invocation proofs


class _FakeRegistry:
    def __init__(self, feature_names):
        self._feature_names = list(feature_names)

    def load(self, name, version):
        return SimpleNamespace(feature_names=list(self._feature_names))


class _FakeEngine:
    def __init__(self, feature_names):
        self.registry = _FakeRegistry(feature_names)
        self.predict_calls: list[dict] = []

    def check_compatibility(self, features, model_name=None, model_version=None):
        return SimpleNamespace(compatible=True, schema_id="test", describe=lambda: "ok")

    def predict(self, features, model_name=None, model_version=None, **kwargs):
        self.predict_calls.append({"model_name": model_name, "model_version": model_version})
        return MLResult(
            prediction=1,
            confidence=0.9,
            model_name=model_name,
            model_version=model_version,
            report_only=True,
        )


def _service_with(monkeypatch, model_label: str, subtype: PESubtype, feature_names):
    from malguard.ml.inference import InferenceService

    service = InferenceService()
    engine = _FakeEngine(feature_names)
    monkeypatch.setattr(service, "_is_active_pe_model", lambda label: True)
    monkeypatch.setattr(service, "_engine_holding", lambda name, version: engine)
    monkeypatch.setattr(
        InferenceService,
        "_apply_sidecar_threshold",
        staticmethod(lambda engine, name, version, result: result),
    )
    decision = RoutingDecision(
        outcome=RoutingOutcome.PREDICT, subtype=subtype, model_label=model_label
    )
    return service, engine, decision


def test_out_of_domain_pe_never_calls_predict(monkeypatch) -> None:
    service, engine, decision = _service_with(
        monkeypatch, "win32_candidate v0.3.0", PESubtype.WIN32, PE_FEATURE_NAMES
    )
    features = _features(PE_FEATURE_NAMES, 78, extra={"file_size": 1024.0})

    with pytest.raises(OutOfDomainInput) as excinfo:
        service._score_with(decision, features, file_size=1024)

    assert engine.predict_calls == []  # inference was never invoked
    assert "validated" in str(excinfo.value) and "domain" in str(excinfo.value)


def test_in_domain_pe_scores_once_with_the_resolved_model(monkeypatch) -> None:
    service, engine, decision = _service_with(
        monkeypatch, "win32_candidate v0.3.0", PESubtype.WIN32, PE_FEATURE_NAMES
    )
    features = _features(PE_FEATURE_NAMES, 150, extra={"file_size": 65536.0})

    result = service._score_with(decision, features, file_size=65536)

    assert len(engine.predict_calls) == 1
    assert engine.predict_calls[0]["model_name"] == "win32_candidate"
    assert engine.predict_calls[0]["model_version"] == "0.3.0"
    assert result.model_name == "win32_candidate"


def test_missing_size_never_calls_predict(monkeypatch) -> None:
    service, engine, decision = _service_with(
        monkeypatch, "win32_candidate v0.3.0", PESubtype.WIN32, PE_FEATURE_NAMES
    )
    features = _features(PE_FEATURE_NAMES, 150)  # no file_size key

    with pytest.raises(OutOfDomainInput):
        service._score_with(decision, features, file_size=None)
    assert engine.predict_calls == []


def test_unruled_model_is_not_gated_and_scores(monkeypatch) -> None:
    service, engine, decision = _service_with(
        monkeypatch, "win64_candidate v0.3.0", PESubtype.WIN64, PE_FEATURE_NAMES
    )
    features = _features(PE_FEATURE_NAMES, 20, extra={"file_size": 1024.0})

    result = service._score_with(decision, features, file_size=1024)

    # No rule for win64: the Win32 thresholds must not be inherited.
    assert len(engine.predict_calls) == 1
    assert result.model_name == "win64_candidate"


def test_pdf_gate_runs_before_engine_predict(monkeypatch, tmp_path: Path) -> None:
    from malguard.execution.executor import AnalysisExecutor

    executor = AnalysisExecutor()
    engine = _FakeEngine(UNIVERSAL_FEATURE_NAMES)
    fake_service = SimpleNamespace(
        engine=engine,
        check=lambda *a, **k: None,
        predict=lambda *a, **k: (_ for _ in ()).throw(AssertionError("unused")),
        _experimental=lambda: engine,
    )
    monkeypatch.setattr(executor, "inference_service", fake_service)
    monkeypatch.setattr(
        executor,
        "_resolve_selected_model",
        lambda route: ("pdf_xgboost_unified_candidate", "1.0.0", tmp_path / "s.json"),
    )
    monkeypatch.setattr(
        AnalysisExecutor,
        "_legacy_threshold",
        staticmethod(lambda p: (0.5, "sidecar.threshold")),
    )
    # Governance is exercised elsewhere; keep this test focused on call order.
    monkeypatch.setattr(
        AnalysisExecutor,
        "_govern_ml_result",
        staticmethod(lambda result, sidecar=None: result),
    )

    sparse = _features(UNIVERSAL_FEATURE_NAMES, 59, extra={"file_size": 1085.0})
    result, error, outcome = executor._predict(sparse, "pdf", "benign.pdf")
    assert outcome == "withheld" and result is None
    assert "validated" in (error or "")
    assert engine.predict_calls == []  # engine.predict never ran

    rich = _features(UNIVERSAL_FEATURE_NAMES, 90, extra={"file_size": 30000.0})
    result, error, outcome = executor._predict(rich, "pdf", "big.pdf")
    assert outcome == "predicted", error
    assert len(engine.predict_calls) == 1
