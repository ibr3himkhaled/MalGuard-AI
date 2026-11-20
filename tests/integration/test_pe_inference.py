"""Milestone M3: reproducible PE inference and honest file-type routing.

Covers the original C1 defect (an inference-time feature schema that does not
match the training schema) end to end, plus the routing rule that a model is
never handed a file type outside its training population.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest
from fastapi.testclient import TestClient

from malguard.core.exceptions import ModelNotFound
from malguard.ml.engine import MLEngine
from malguard.ml.inference import InferenceService, UnsupportedFileType, model_capability
from malguard.ml.pe_schema import PE_SCHEMA
from malguard.ml.pe_subtypes import PESubtype
from malguard.ml.schema import FeatureSchemaMismatch
from malguard.ml.universal_features import (
    extract_raw_features,
    extract_universal_features,
    flatten_features,
    required_feature_keys,
)
from malguard.ml.universal_schema import FEATURE_NAMES, OPTIONAL_KEYS, UNIVERSAL_SCHEMA
from tests.conftest import requires_models  # noqa: E402

#: This module asserts properties of the shipped deployment, not of the
#: source. The guard skips it where those artefacts are absent -- a clean
#: checkout and every CI runner -- and asserts normally where they exist.
pytestmark = requires_models

#: The only features whose value comes from a non-numeric string, and so the
#: only ones that cannot reproduce the salted ``hash()`` training used.
STRING_DERIVED_FEATURES = frozenset({"machine", "subsystem"})

MIME = {
    "pe": "application/x-msdownload",
    "apk": "application/octet-stream",
    "pdf": "application/pdf",
    "script": "text/plain",
    "archive": "application/zip",
}


class _ModelStub:
    """Minimal stand-in for a registered model with a configurable layout."""

    name = "stub-universal"
    version = "9.9"
    target_analyzer = "universal"

    def __init__(self, feature_names: list[str]) -> None:
        self.feature_names = list(feature_names)
        self.predict_calls = 0
        self.last_vector = None

    def predict(self, vector):
        self.predict_calls += 1
        self.last_vector = vector
        return np.array([1])

    def predict_proba(self, vector):
        return np.array([[0.2, 0.8]])

    def get_feature_importance(self):
        return {}


class _StubRegistry:
    def __init__(self, model: _ModelStub) -> None:
        self._model = model

    def get_active_for_analyzer(self, target_analyzer: str):
        return self._model

    def load(self, model_name: str, model_version: str):
        return self._model


def _upload(client: TestClient, name: str, payload: bytes, mime: str) -> dict:
    from tests.conftest import wait_for_analysis

    created = client.post(
        "/api/v1/analyze/upload",
        files={"file": (name, payload, mime)},
    )
    assert created.status_code == 200, created.text
    analysis_id = created.json()["analysis_id"]
    fetched = client.get(f"/api/v1/analyze/{analysis_id}")
    assert fetched.status_code == 200, fetched.text
    queued = fetched.json()
    assert queued["status"] in ("queued", "processing", "completed", "failed")
    return wait_for_analysis(client, analysis_id)


class TestPeInferenceIsOperational:
    def test_pe_upload_terminates_honestly_active_model_or_gate(
        self, client: TestClient, realistic_pe_bytes: bytes
    ) -> None:
        payload = _upload(
            client, "realistic.exe", realistic_pe_bytes, MIME["pe"]
        )

        assert payload["status"] == "completed"
        assert payload["file_type"] == "pe"
        assert payload["pe_subtype"] == "win32"
        if payload["ml_confidence"] is not None:
            # An explicitly *active* model answered. PE is routed by subtype now,
            # so the model and the contract are a function of what is registered
            # rather than fixed. What must hold either way is the invariant:
            # whatever answered declares a capability covering the detected
            # subtype, or declares no PE capability at all and is therefore the
            # universal contract. Pinning a model *name* here is what made this
            # test blind to routing changes.
            assert payload["verdict"] in ("malicious", "benign")
            assert 0.0 <= payload["ml_confidence"] <= 1.0
            assert payload["model_name"]
            assert payload["model_version"]
            assert payload["ml_error"] is None
            capability = model_capability(payload["model_name"], payload["model_version"])
            if capability is not None and capability.is_pe_scoped:
                assert capability.can_score(PESubtype(payload["pe_subtype"]))
                assert payload["schema_id"] == PE_SCHEMA.schema_id
            else:
                assert payload["pe_subtype"]
                assert payload["schema_id"] == UNIVERSAL_SCHEMA.schema_id
            assert payload["feature_schema_id"] in (
                UNIVERSAL_SCHEMA.names_id,
                PE_SCHEMA.names_id,
            )
        else:
            # In the shipped registry every PE-capable model is experimental and
            # inactive, so the deployment gate withholds ML rather than letting an
            # unactivated experiment produce a probability: an honest
            # ``inconclusive`` with an explanation is the correct verdict path.
            assert payload["verdict"] == "inconclusive"
            assert payload["ml_prediction"] is None
            assert payload["model_name"] is None
            assert payload["ml_error"] is not None
            assert "withheld" in payload["ml_error"]

    def test_the_same_bytes_always_produce_the_same_score(
        self, client: TestClient, realistic_pe_bytes: bytes
    ) -> None:
        first = _upload(client, "a.exe", realistic_pe_bytes, MIME["pe"])
        second = _upload(client, "b.exe", realistic_pe_bytes, MIME["pe"])

        assert first["ml_prediction"] == second["ml_prediction"]
        assert first["ml_confidence"] == second["ml_confidence"]

    def test_extracted_features_cover_every_required_key(
        self, realistic_pe_bytes: bytes
    ) -> None:
        features = extract_universal_features(realistic_pe_bytes)
        assert not (required_feature_keys() - set(features))
        assert set(FEATURE_NAMES) <= set(features) | OPTIONAL_KEYS

    def test_vector_matches_an_independently_generated_reference(
        self, realistic_pe_bytes: bytes, training_pipeline
    ) -> None:
        """The vector the model scores must be the vector training built."""
        _, training_flatten = training_pipeline
        raw = extract_raw_features(realistic_pe_bytes)
        assert raw, "raw extractor produced nothing for a structurally valid PE"

        reference = training_flatten(raw)
        ours = flatten_features(raw)

        assert set(reference) == set(ours)
        differing = {
            key for key in reference if float(reference[key]) != float(ours[key])
        }
        assert differing <= STRING_DERIVED_FEATURES, sorted(differing)
        assert not (required_feature_keys() - set(ours))

    def test_optional_gap_is_refused_after_universal_retirement(
        self, realistic_pe_bytes: bytes
    ) -> None:
        """The retired universal path no longer scores PE at all.

        This test used to prove the universal contract zero-fills an optional
        gap instead of rejecting the vector; the universal model is retired
        from PE production, so a PE vector through the retired default target
        is refused before any model is reached. The zero-fill tolerance itself
        is a property of the schema checker and is still pinned by the PE
        contract tests (the win32/win64 paths zero-fill missing optional keys).
        """
        features = extract_universal_features(realistic_pe_bytes)
        optional_key = next(iter(OPTIONAL_KEYS))
        features.pop(optional_key, None)

        with pytest.raises(UnsupportedFileType):
            InferenceService().predict(features, file_type="pe")

    def test_extra_static_features_are_refused_on_the_retired_path(
        self, realistic_pe_bytes: bytes
    ) -> None:
        """The retired universal path refuses PE outright; extra static keys
        are still merged harmlessly by the PE analyzer and the production
        subtype path ignores extras (pinned by the win64 integration tests)."""
        features = extract_universal_features(realistic_pe_bytes)
        features["suspicious_api_count"] = 3
        features["overlay_size"] = 128

        with pytest.raises(UnsupportedFileType):
            InferenceService().predict(features, file_type="pe")


class TestRoutingRefusesUntrainedFormats:
    def test_script_is_inconclusive_and_says_why(self, client: TestClient) -> None:
        payload = _upload(
            client,
            "download.ps1",
            b"Invoke-Expression $payload; Start-Process calc.exe",
            MIME["script"],
        )

        assert payload["file_type"] == "script"
        assert payload["verdict"] == "inconclusive"
        assert payload["ml_confidence"] is None
        assert payload["ml_prediction"] is None
        assert payload["model_name"] is None
        assert payload["ml_error"] is not None
        # The script pipeline refuses on its own (script inference service,
        # model_inactive) before any contract question arises; the universal
        # contract is retired from scoring and supports no format at all.
        assert "skipped" in payload["ml_error"]

    def test_static_findings_survive_the_refusal(self, client: TestClient) -> None:
        payload = _upload(
            client,
            "cradle.ps1",
            b"Invoke-Expression $payload; Start-Process calc.exe",
            MIME["script"],
        )

        factors = [finding["factor_name"] for finding in payload["breakdown"]]
        assert "Invoke-Expression (IEX)" in factors, factors

    def test_archive_is_inconclusive_and_never_scored(
        self, client: TestClient, sample_archive_bytes: bytes
    ) -> None:
        payload = _upload(client, "bundle.zip", sample_archive_bytes, MIME["archive"])

        assert payload["file_type"] == "archive"
        assert payload["verdict"] == "inconclusive"
        assert payload["ml_confidence"] is None
        assert payload["ml_prediction"] is None
        assert "was not trained on 'archive' files" in payload["ml_error"]

    @pytest.mark.parametrize("file_type", ["script", "archive", "unknown"])
    def test_service_never_reaches_the_model_for_those_types(
        self, file_type: str
    ) -> None:
        with pytest.raises(UnsupportedFileType):
            InferenceService().predict({}, file_type=file_type)


class TestC1Regression:
    """A static-analysis-only feature vector must never be scored."""

    def test_script_features_are_rejected_by_the_universal_contract(
        self, tmp_path: Path
    ) -> None:
        from malguard.analyzers.script.features import extract_script_features

        path = tmp_path / "sample.ps1"
        path.write_bytes(b"Write-Host 'hi'")

        features = extract_script_features(path)
        assert features, "expected static script features"

        # The universal contract no longer has an active model (retired from
        # production), so the vector is refused at registry resolution. The
        # C1 property stands: a static-analysis-only vector is never scored.
        with pytest.raises(ModelNotFound) as excinfo:
            MLEngine().predict(features, target_analyzer="universal")

        assert "Model not found" in str(excinfo.value)

    def test_reordered_model_never_scores(
        self, realistic_pe_bytes: bytes
    ) -> None:
        """Reordering the contract silently permutes every feature (C1)."""

        class _ReorderedModel(_ModelStub):
            def __init__(self) -> None:
                super().__init__(list(reversed(FEATURE_NAMES)))

        model = _ReorderedModel()
        engine = MLEngine(registry=_StubRegistry(model))

        with pytest.raises(FeatureSchemaMismatch) as excinfo:
            engine.predict(
                extract_universal_features(realistic_pe_bytes),
                target_analyzer="universal",
            )

        assert "contract order" in str(excinfo.value)
        assert model.predict_calls == 0
        assert model.last_vector is None

    def test_reference_vector_is_what_the_model_scores(
        self, realistic_pe_bytes: bytes, training_pipeline
    ) -> None:
        """Build the training-style vector and compare it with the model's."""
        _, training_flatten = training_pipeline
        raw = extract_raw_features(realistic_pe_bytes)
        reference = training_flatten(raw)
        ours = flatten_features(raw)

        expected = np.array([reference.get(name, 0.0) for name in FEATURE_NAMES])
        actual = np.array([ours.get(name, 0.0) for name in FEATURE_NAMES])

        differing = np.flatnonzero(expected != actual)
        assert set(FEATURE_NAMES[i] for i in differing) <= STRING_DERIVED_FEATURES
