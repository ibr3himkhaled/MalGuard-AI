"""Win64 / EMBER PE feature-contract regression tests.

Root cause of the reported Win64 schema mismatch: the frozen ``thrember`` wheel
slices ``SignedData.certificates`` (``certs[:-1]``), but Signify 0.9.x returns a
``CertificateStore`` that is iterable and sized yet not indexable. On any
Authenticode-signed PE the Authenticode feature stage raised
``TypeError: 'CertificateStore' object is not subscriptable``; for the Win64
EMBER contract every one of the 2,568 columns is required, so the whole vector
was dropped and the model schema (``b3c53a162dfdaeb7``) matched 0 features.

These tests pin the compatibility shim and the full feature contract. A real
signed-sample check is opt-in via ``MALGUARD_WIN64_ACCEPTANCE_SAMPLE`` so no
private binary is committed.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from malguard.ml.ember_pe_features import EMBER_PE_FEATURE_NAMES, extract_ember_pe_features
from malguard.ml.ember_pe_schema import EMBER_PE_SCHEMA

_SAMPLE_ENV = "MALGUARD_WIN64_ACCEPTANCE_SAMPLE"


def test_certificate_store_is_sliceable_for_the_frozen_wheel() -> None:
    """The exact operation thrember performs (``certs[:-1]``) must work.

    Fails before the shim with ``TypeError: 'CertificateStore' object is not
    subscriptable``; passes once indexing is restored.
    """
    from signify.authenticode.signed_data import CertificateStore

    from malguard.ml.universal_features import _ensure_thrember_signify_compatibility

    _ensure_thrember_signify_compatibility()

    first, second = object(), object()
    store = CertificateStore([first, second])
    assert len(store) == 2
    assert store[:-1] == [first]
    assert store[0] is first


def test_ember_schema_is_the_2568_win64_contract() -> None:
    assert len(EMBER_PE_FEATURE_NAMES) == 2568
    assert EMBER_PE_SCHEMA.required_keys == frozenset(EMBER_PE_FEATURE_NAMES)
    assert EMBER_PE_SCHEMA.dtype == "float32"
    assert EMBER_PE_FEATURE_NAMES[:2] == ("ember_pe_general_0", "ember_pe_general_1")
    # The schema id is a computed digest, not the model sidecar's informational
    # `schema_id`; binding is by ordered feature names (which the model lists
    # identically). Assert a stable digest is produced rather than pinning the
    # sidecar value, which is recorded from a different manifest recipe.
    assert len(EMBER_PE_SCHEMA.schema_id) == 16


def test_extractor_emits_every_contract_column_for_a_minimal_pe() -> None:
    """The extractor output must be the full ordered contract, not a subset."""
    from tests.unit.test_validation.test_pe_validator import build_valid_pe

    features = extract_ember_pe_features(build_valid_pe())
    assert set(features) == set(EMBER_PE_FEATURE_NAMES)
    assert len(features) == 2568


@pytest.mark.skipif(
    not os.environ.get(_SAMPLE_ENV),
    reason=f"set {_SAMPLE_ENV} to a signed Win64 PE to run the real-sample check",
)
def test_signed_win64_sample_reaches_win64_inference() -> None:
    """End-to-end on a real signed Win64 PE: full contract + real model result.

    Uses the actual ``win64_candidate v0.3.0`` artifact (not a mock) when the
    model deployment is present. Skips when the artifacts are absent.
    """
    sample = Path(os.environ[_SAMPLE_ENV])
    if not sample.is_file():
        pytest.skip(f"{_SAMPLE_ENV} does not point at a file")

    from malguard.analyzers.pe.analyzer import PEAnalyzer
    from malguard.ml.inference import InferenceService
    from malguard.ml.pe_subtypes import detect_pe_subtype_from_path

    detection = detect_pe_subtype_from_path(sample)
    assert detection.subtype.value == "win64"

    features = PEAnalyzer().extract_features(sample)
    ember = {k: v for k, v in features.items() if k.startswith("ember_pe_")}
    assert len(ember) == 2568, "the signed sample must produce the full EMBER contract"

    service = InferenceService()
    result = service.predict(
        features,
        file_type="pe",
        target_analyzer="pe",
        pe_detection=detection,
        file_size=sample.stat().st_size,
    )
    assert result.model_name == "win64_candidate"
    assert result.model_version == "0.3.0"
    assert result.confidence is not None and 0.0 <= result.confidence <= 1.0
    assert result.threshold == pytest.approx(0.468)
    assert result.prediction == int(result.confidence >= result.threshold)
    assert result.prediction_is_advisory is True
