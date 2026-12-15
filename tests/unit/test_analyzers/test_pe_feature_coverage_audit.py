"""Regression coverage for the Win32 PE feature coverage audit.

Pins the proven byteentropy extraction defect and the evidence distinctions
that made it look like an optional zero-fill:

* raw->feature mapping and 373-column ordering for Win32/Win64 EXE/DLL;
* measured zero vs policy-filled zero, and optional defaults vs training;
* standalone vs shared-context extraction parity and provenance counts;
* the 373-column model input and the exact vector SHAP receives;
* Win32/Win64 central route resolution and Capability Matrix labels.
"""

from __future__ import annotations

import struct
from types import SimpleNamespace

import numpy as np
import pytest

import malguard.ml.engine as engine_module
from malguard.analyzers.pe.analyzer import PEAnalyzer
from malguard.analyzers.pe.context import PEExtractionContext
from malguard.analyzers.pe.raw_record import (
    _byteentropy,
    extract_pe_contract_features,
)
from malguard.ml.engine import MLEngine
from malguard.ml.explainability.local_explanation import LocalExplanation
from malguard.ml.pe_features import (
    flatten_pe_features,
    required_pe_feature_keys,
    vectorize_pe_record,
)
from malguard.ml.pe_schema import FEATURE_NAMES as PE_FEATURE_NAMES
from malguard.ml.pe_schema import PE_SCHEMA, REQUIRED_KEYS
from malguard.ml.pe_subtypes import PESubtype, detect_pe_subtype
from malguard.ml.schema import FeatureSchemaMismatch
from malguard.validation.extraction import build_extraction_record
from tests.support.minimal_pe import build_minimal_pe
from tests.win64_pe_fixture import build_win64_pe

_BENT_NAMES = tuple(
    [f"bent_{i}" for i in range(64)]
    + ["bent_max", "bent_mean", "bent_min", "bent_std"]
)
_OVERLAY_NAMES = {"overlay_entropy", "overlay_size", "overlay_size_ratio"}


def _with_dll_flag(data: bytes) -> bytes:
    buf = bytearray(data)
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    characteristics = e_lfanew + 4 + 18
    value = struct.unpack_from("<H", buf, characteristics)[0] | 0x2000
    struct.pack_into("<H", buf, characteristics, value)
    return bytes(buf)


def _win32_exe() -> bytes:
    return build_minimal_pe()


def _win32_dll() -> bytes:
    return _with_dll_flag(build_minimal_pe())


def _win64_exe() -> bytes:
    return build_win64_pe()


def _win64_dll() -> bytes:
    return _with_dll_flag(build_win64_pe())


@pytest.fixture
def win32_contract(tmp_path):
    path = tmp_path / "sample.exe"
    path.write_bytes(build_minimal_pe())
    row, zero_filled, raw = extract_pe_contract_features(
        path, PE_FEATURE_NAMES
    )
    return row, zero_filled, raw


@pytest.mark.parametrize(
    ("label", "builder", "expected_subtype"),
    [
        ("win32_exe", _win32_exe, PESubtype.WIN32),
        ("win32_dll", _win32_dll, PESubtype.WIN32),
        ("win64_exe", _win64_exe, PESubtype.WIN64),
        ("win64_dll", _win64_dll, PESubtype.WIN64),
    ],
)
def test_pe_contract_extracts_measured_byteentropy_for_all_four_shapes(
    tmp_path, label, builder, expected_subtype
) -> None:
    data = builder()
    path = tmp_path / f"{label}.bin"
    path.write_bytes(data)
    row, zero_filled, raw = extract_pe_contract_features(
        path, PE_FEATURE_NAMES
    )

    assert len(PE_FEATURE_NAMES) == 373
    assert len(set(PE_FEATURE_NAMES)) == 373
    assert len(row) == 373
    assert len(raw["byteentropy"]) == 256
    assert sum(raw["byteentropy"]) == len(data)
    assert set(zero_filled) == _OVERLAY_NAMES
    assert not (set(zero_filled) & set(_BENT_NAMES))

    flat = flatten_pe_features(raw)
    assert [flat.get(name, 0.0) for name in PE_FEATURE_NAMES] == row
    assert set(PE_FEATURE_NAMES) - set(flat) == set(zero_filled)
    assert detect_pe_subtype(flat).subtype is expected_subtype

    bent = raw["byteentropy"]
    expected = {
        **{f"bent_{i}": float(value) for i, value in enumerate(bent[:64])},
        "bent_mean": sum(bent) / 256,
        "bent_max": float(max(bent)),
        "bent_min": float(min(bent)),
    }
    mean = expected["bent_mean"]
    expected["bent_std"] = (
        sum((float(v) - mean) ** 2 for v in bent) / 256
    ) ** 0.5
    for name, value in expected.items():
        assert flat[name] == value, name


@pytest.mark.parametrize(
    "length", [0, 1, 17, 1024, 2047, 2048, 2049, 3072, 4096, 10000]
)
def test_byteentropy_matches_thrember_windowed_algorithm(length: int) -> None:
    data = bytes((i * 37 + 11) % 256 for i in range(length))
    output = _byteentropy(data)

    assert len(output) == 256
    assert all(isinstance(value, int) for value in output)
    if length == 0:
        assert output == [0] * 256
    else:
        from malguard.analyzers.pe.raw_record import _ensure_signify_compatibility

        _ensure_signify_compatibility()
        thrember_features = pytest.importorskip("thrember.features")
        reference = thrember_features.PEFeatureExtractor().raw_features(data)
        assert output == list(reference["byteentropy"])

    if length < 2048:
        expected_sum = length
    else:
        expected_sum = ((length - 2048) // 1024 + 1) * 2048
    assert sum(output) == expected_sum


def test_bent_keys_are_measured_when_raw_present_and_policy_zero_when_absent() -> None:
    assert not (set(_BENT_NAMES) & required_pe_feature_keys())
    assert set(_BENT_NAMES) <= set(PE_FEATURE_NAMES)

    absent = {"general": {"size": 0}}
    assert not (set(_BENT_NAMES) & set(flatten_pe_features(absent)))
    absent_row, absent_policy = vectorize_pe_record(absent, PE_FEATURE_NAMES)
    assert set(_BENT_NAMES) <= set(absent_policy)
    assert all(
        absent_row[PE_FEATURE_NAMES.index(name)] == 0.0
        for name in _BENT_NAMES
    )

    present = {"general": {"size": 4}, "byteentropy": [0] * 256}
    flat = flatten_pe_features(present)
    assert set(_BENT_NAMES) <= set(flat)
    assert all(flat[name] == 0.0 for name in _BENT_NAMES)
    present_row, present_policy = vectorize_pe_record(present, PE_FEATURE_NAMES)
    assert not (set(_BENT_NAMES) & set(present_policy))
    assert all(
        present_row[PE_FEATURE_NAMES.index(name)] == 0.0
        for name in _BENT_NAMES
    )


@pytest.mark.parametrize(
    ("label", "builder"),
    [
        ("win32_exe", _win32_exe),
        ("win32_dll", _win32_dll),
        ("win64_exe", _win64_exe),
        ("win64_dll", _win64_dll),
    ],
)
def test_analyzer_shared_context_parity_and_evidence_counts(
    tmp_path, label, builder
) -> None:
    path = tmp_path / f"{label}.bin"
    path.write_bytes(builder())
    defaults: set[str] = set()
    contract_defaults: set[str] = set()
    standalone = PEAnalyzer().extract_features(
        path,
        defaults_out=defaults,
        contract_defaults_out=contract_defaults,
    )
    context = PEExtractionContext.from_file(path)
    shared = PEAnalyzer().extract_features(path, context=context)

    assert shared == standalone
    assert defaults == set()
    assert contract_defaults == _OVERLAY_NAMES
    assert set(_BENT_NAMES) <= set(standalone)
    assert not (set(_BENT_NAMES) & contract_defaults)
    assert set(PE_FEATURE_NAMES) <= set(standalone)
    expected_keys = 396 if "win32" in label else 2964
    assert len(standalone) == expected_keys

    record = build_extraction_record(
        "pe",
        standalone,
        contract=PE_SCHEMA,
        contract_default_value_names=contract_defaults,
    ).as_dict()
    assert record["status"] == "complete"
    assert record["observed_count"] == expected_keys
    assert record["defaulted_names"] == []
    assert record["unavailable_names"] == []
    assert record["default_value_count"] == 0
    assert set(record["contract_default_value_names"]) == _OVERLAY_NAMES
    assert record["contract_default_value_count"] == 3
    assert not (set(_BENT_NAMES) & set(record["contract_default_value_names"]))


def test_standalone_and_shared_contract_extraction_are_identical(
    tmp_path, win32_contract
) -> None:
    standalone_row, standalone_zero, standalone_raw = win32_contract
    path = tmp_path / "sample.exe"
    context = PEExtractionContext.from_file(path)
    shared_row, shared_zero, shared_raw = extract_pe_contract_features(
        path, PE_FEATURE_NAMES, context=context
    )

    assert shared_row == standalone_row
    assert shared_zero == standalone_zero
    assert shared_raw["byteentropy"] == standalone_raw["byteentropy"]


def test_engine_vectorize_builds_the_373_float64_model_input(
    win32_contract,
) -> None:
    row, _, _ = win32_contract
    features = dict(zip(PE_FEATURE_NAMES, row))
    omitted = "overlay_size"
    features.pop(omitted)
    vector = MLEngine()._vectorize(
        features, list(PE_FEATURE_NAMES), zero_fill=PE_SCHEMA.optional_keys
    )

    assert vector.shape == (1, 373)
    assert vector.dtype == np.float64
    expected = [features.get(name, 0.0) for name in PE_FEATURE_NAMES]
    assert np.array_equal(vector[0], np.asarray(expected, dtype=np.float64))
    assert vector[0, PE_FEATURE_NAMES.index("bent_0")] == row[
        PE_FEATURE_NAMES.index("bent_0")
    ]
    assert vector[0, PE_FEATURE_NAMES.index(omitted)] == 0.0

    required_name = next(iter(REQUIRED_KEYS))
    features.pop(required_name)
    with pytest.raises(FeatureSchemaMismatch):
        MLEngine()._vectorize(
            features, list(PE_FEATURE_NAMES), zero_fill=PE_SCHEMA.optional_keys
        )


def test_shap_receives_the_exact_373_model_input(
    monkeypatch, win32_contract
) -> None:
    row, _, _ = win32_contract
    features = dict(zip(PE_FEATURE_NAMES, row))
    omitted = "overlay_size"
    features.pop(omitted)
    captured: dict[str, object] = {}

    class FakeModel:
        name = "fake_pe"
        version = "1.0"
        target_analyzer = "pe"
        feature_names = list(PE_FEATURE_NAMES)
        supported_pe_subtypes = ("win32",)
        enforcement = None
        calibration_status = "not_recorded"
        model = object()

        def predict(self, X):
            captured["predict_X"] = np.array(X, copy=True)
            return np.array([0])

        def predict_proba(self, X):
            return np.array([[0.75, 0.25]])

        def get_feature_importance(self):
            return {"bent_0": 1.0}

    model = FakeModel()

    def fake_explain(native, X, feature_names, *, cache_key=None):
        captured["shap_native"] = native
        captured["shap_X"] = np.array(X, copy=True)
        captured["shap_names"] = list(feature_names)
        captured["cache_key"] = cache_key
        bent_index = feature_names.index("bent_0")
        overlay_index = feature_names.index(omitted)
        return LocalExplanation(
            method="shap",
            contributions=(("bent_0", 0.5), (omitted, -0.25)),
            feature_values=(
                ("bent_0", float(X[0, bent_index])),
                (omitted, float(X[0, overlay_index])),
            ),
            verified=True,
        )

    monkeypatch.setattr(
        engine_module,
        "local_explainer",
        SimpleNamespace(explain=fake_explain),
    )
    engine = MLEngine.__new__(MLEngine)
    engine.registry = None
    monkeypatch.setattr(engine, "_resolve_model", lambda *args, **kwargs: model)

    result = engine._predict_once(
        features,
        model_name=None,
        model_version="latest",
        target_analyzer=None,
        enforce_pe_subtypes=True,
    )

    assert captured["shap_native"] is model.model
    shap_x = captured["shap_X"]
    assert isinstance(shap_x, np.ndarray)
    assert shap_x.shape == (1, 373)
    assert shap_x.dtype == np.float64
    assert np.array_equal(shap_x, captured["predict_X"])
    assert captured["shap_names"] == list(PE_FEATURE_NAMES)
    assert captured["cache_key"] == (model.name, model.version)
    assert shap_x[0, PE_FEATURE_NAMES.index("bent_0")] == row[
        PE_FEATURE_NAMES.index("bent_0")
    ]
    assert shap_x[0, PE_FEATURE_NAMES.index(omitted)] == 0.0

    explanation = result.local_explanation
    assert explanation is not None
    assert [
        (p.feature, p.position, p.measurement_status)
        for p in explanation.feature_provenance
    ] == [
        ("bent_0", PE_FEATURE_NAMES.index("bent_0"), "measured"),
        (omitted, PE_FEATURE_NAMES.index(omitted), "policy_default_zero"),
    ]
    assert explanation.detail["model_feature_count"] == 373
