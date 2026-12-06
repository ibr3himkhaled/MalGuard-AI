"""Final ML capability readiness pass: the compact negative test matrix.

This module exists to pin the *readiness* contract spelled out in
``docs/ml/ML_CAPABILITY_READINESS_REPORT.md``, item by item (matrix A-J):

A. known type + **active** production capability -> the production route.
B. known type + **inactive** experimental candidate -> candidate is never
   invoked; safe fallback.
C. known type + incompatible model -> rejected before any probability.
D. unknown / ambiguous type -> no ML runs; inconclusive / unsupported.
E. document inputs -> no document model is ever connected to production.
F. ELF signals handed to a PE model -> rejected / inconclusive, never scored.
G. APK handed to a document model -> rejected (document contracts serve nothing).
H. archive candidate in report-only mode -> heuristic score recorded,
   enforcement withheld.
I. feature-schema mismatch -> rejected before the model is called.
J. malformed input -> safe failure, never a fabricated verdict.

Three layers, on purpose:

1. **Pure capability/router layer** -- ``route``/``route_pe`` on hand-built
   capabilities. No artifacts, no I/O: this is where A/C/F/G/J are pinned.
2. **Deployment gate layer** -- a real :class:`InferenceService` bound to a tmp
   deployment with an active universal stub and an inactive Win32 candidate, so
   B/I/D exercise the exact code the executor calls.
3. **End-to-end layer** -- the HTTP API and the real executor, so D/E/H/B/J are
   pinned as the operator sees them.
"""

from __future__ import annotations

import numpy as np
import pytest
from fastapi.testclient import TestClient

from malguard.ml.capability import EvidenceState, ModelCapability
from malguard.ml.engine import MLEngine
from malguard.ml.inference import (
    EXPERIMENTAL_INACTIVE_HEADLINE,
    ExperimentalCandidateInactive,
    InferenceService,
    UnsupportedFileType,
)
from malguard.ml.models.xgboost_model import XGBoostModel
from malguard.ml.pe_schema import FEATURE_NAMES as PE_FEATURE_NAMES
from malguard.ml.pe_subtypes import PESubtype
from malguard.ml.registry.model_registry import ModelRegistry
from malguard.ml.routing import ModelCandidate, route
from malguard.ml.schema import FeatureSchemaMismatch
from malguard.ml.universal_features import required_feature_keys
from malguard.ml.universal_schema import FEATURE_NAMES as UNIVERSAL_NAMES
from tests.conftest import (
    requires_model_artifacts,
    requires_models,
    wait_for_analysis,
)

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")

MACHINE_I386 = 332.0
CLR_HEADER_SIZE = 72.0

WIN32_CANDIDATE = "win32_test_candidate"
UNIVERSAL_MODEL = "universal_test_model"


# ---------------------------------------------------------------- pure fixtures


def _pe_capability(
    *subtypes: str,
    state: EvidenceState = EvidenceState.VALIDATED,
    is_active: bool = False,
    name: str = "pe_fixture",
    version: str = "1.0",
) -> ModelCapability:
    return ModelCapability(
        supported_format="pe",
        supported_subtypes=tuple(PESubtype(s) for s in subtypes),
        supported_subtypes_state=state,
        name=name,
        version=version,
        is_active=is_active,
    )


def _universal_capability(
    *, name: str = "universal_fixture", version: str = "1.0", is_active: bool = True
) -> ModelCapability:
    """A universal-contract capability; formats come from the compatibility policy."""
    return ModelCapability.from_sidecar(
        {
            "name": name,
            "version": version,
            "model_type": "xgboost",
            "target_analyzer": "universal",
            "feature_names": ["f0", "f1", "f2"],
            "is_active": is_active,
            "metrics": {},
            "provenance": {
                "artifact_sha256": "unused",
                "split_description": "not recorded",
                "worst_evidence_class": "D",
                "defects": [],
            },
        },
        artifact_state="verified",
    )


def _family_capability(
    contract: str,
    *,
    name: str | None = None, version: str = "1.0", is_active: bool = True
) -> ModelCapability:
    """A single-format family capability; formats come from the compatibility policy."""
    return ModelCapability.from_sidecar(
        {
            "name": name or f"{contract}_fixture",
            "version": version,
            "model_type": "xgboost",
            "target_analyzer": contract,
            "feature_names": ["f0", "f1", "f2"],
            "is_active": is_active,
            "metrics": {},
            "provenance": {
                "artifact_sha256": "unused",
                "split_description": "not recorded",
                "worst_evidence_class": "D",
                "defects": [],
            },
        },
        artifact_state="verified",
    )


def _document_capability(
    *, name: str = "document_malware_candidate", version: str = "0.1.0"
) -> ModelCapability:
    return ModelCapability(supported_format="document_malware", name=name, version=version)


def _candidate(capability: ModelCapability, *, label: str, kind: str = "production",
               active: bool | None = None) -> ModelCandidate:
    return ModelCandidate(
        label=label,
        capability=capability,
        registry_kind=kind,
        is_active=capability.is_active if active is None else active,
    )


# =========================================== 1. pure capability / router layer


class TestPureRoutingMatrix:
    """The contract at the layer with no models loaded (matrix A/C/F/G/J)."""

    def test_a_known_type_with_an_active_production_capability_is_the_production_route(
        self,
    ) -> None:
        """A: known type + active production capability -> PREDICT on production.

        APK and pdf moved to their own dedicated contracts; the universal
        target is PE-only and, without a subtype claim, is not a PE route
        either — so the production routes are the family contracts.
        """
        for contract in ("apk", "pdf"):
            candidate = _candidate(
                _family_capability(contract, is_active=True),
                label=f"{contract}_candidate v1.0",
                kind="production",
            )
            decision = route(contract, [candidate])
            assert decision.outcome.value == "predict"
            assert decision.may_predict is True
            assert decision.candidate is not None
            assert decision.candidate.is_active is True
            assert decision.candidate.registry_kind == "production"
            assert decision.model_label == f"{contract}_candidate v1.0"

    def test_a_universal_candidate_is_not_the_apk_or_pdf_route_any_more(self) -> None:
        """The universal contract's served population is PE only."""
        candidate = _candidate(
            _universal_capability(is_active=True),
            label=f"{UNIVERSAL_MODEL} v1.0",
            kind="production",
        )
        for fmt in ("apk", "pdf"):
            decision = route(fmt, [candidate])
            assert decision.outcome.value == "unsupported_format"

    def test_c_a_known_type_with_an_incompatible_model_is_rejected(self) -> None:
        """C: a PE-scoped model may not answer an APK; the route refuses."""
        candidate = _candidate(
            _pe_capability("win32", is_active=True),
            label=f"{WIN32_CANDIDATE} v0.1.0",
            kind="experimental",
            active=True,
        )
        decision = route("apk", [candidate])
        assert decision.outcome.value == "unsupported_format"
        assert decision.may_predict is False
        assert any(WIN32_CANDIDATE in reason for reason in decision.reasons)

    def test_f_elf_signals_never_route_to_a_pe_model(self) -> None:
        """F: an ELF feature vector carries no PE subtype signal -> no PREDICT."""
        candidate = _candidate(
            _pe_capability("win32"),
            label=f"{WIN32_CANDIDATE} v0.1.0",
            kind="experimental",
        )
        elf_features = {
            "elf_class": 2.0,
            "elf_machine": 62.0,
            "section_count": 9.0,
        }
        decision = route("pe", [candidate], features=elf_features)
        # Not a recognised PE subtype: the detection is inconclusive and the
        # candidate must never be selected, let alone scored.
        assert decision.may_predict is False
        assert decision.outcome.value == "inconclusive_subtype"

    def test_g_a_document_candidate_cannot_score_apk(self) -> None:
        """G: a document-malware contract serves nothing in production routing."""
        capability = _document_capability()
        assert capability.can_score_format("apk") is False
        assert capability.is_pe_scoped is False
        decision = route(
            "apk", [_candidate(capability, label="document_malware_candidate v0.1.0")]
        )
        assert decision.outcome.value == "unsupported_format"
        assert decision.may_predict is False

    def test_j_a_malformed_pe_with_an_unknown_machine_is_inconclusive(self) -> None:
        """J: an unclassifiable PE is inconclusive, not a guessed verdict."""
        candidate = _candidate(
            _pe_capability("win32"), label=f"{WIN32_CANDIDATE} v0.1.0",
        )
        malformed = {"machine": 99999.0, "dd_15_size": 0.0}
        decision = route("pe", [candidate], features=malformed)
        assert decision.outcome.value == "inconclusive_subtype"
        assert decision.may_predict is False


# =================================================== 2. deployment gate layer


def _universal_vector() -> dict[str, float]:
    return {name: 0.0 for name in UNIVERSAL_NAMES}


def _pe_vector() -> dict[str, float]:
    vector = {name: float(index % 7) / 8.0 for index, name in enumerate(PE_FEATURE_NAMES)}
    vector["machine"] = MACHINE_I386
    vector["dd_15_size"] = 0.0
    return vector


def _fit_stub(feature_names: list[str]) -> XGBoostModel:
    rng = np.random.default_rng(0)
    X = rng.random((24, len(feature_names)))
    y = (X[:, 0] > 0.5).astype(int)
    wrapper = XGBoostModel(n_estimators=4, max_depth=2, n_jobs=1)
    wrapper.train(X, y)
    wrapper._feature_names = list(feature_names)
    return wrapper


def _service_for(models: object, experiments: object) -> InferenceService:
    return InferenceService(
        engine=MLEngine(registry=ModelRegistry(models)),
        experimental_engine=MLEngine(registry=ModelRegistry(experiments)),
    )


@pytest.fixture
def deployment(tmp_path) -> tuple:
    """A tmp deployment: active universal stub + inactive Win32 candidate."""
    models, experiments = tmp_path / "models", tmp_path / "experiments"
    models.mkdir()
    experiments.mkdir()
    registry = ModelRegistry(models)
    registry.register(
        _fit_stub(list(UNIVERSAL_NAMES)),
        UNIVERSAL_MODEL, "1.0", "xgboost", "universal", list(UNIVERSAL_NAMES),
        {"roc_auc": 0.9}, activate=False, require_full_provenance=False,
    )
    registry.activate(UNIVERSAL_MODEL, "1.0", "universal")
    win32 = _fit_stub(list(PE_FEATURE_NAMES))
    ModelRegistry(experiments).register(
        win32,
        WIN32_CANDIDATE, "0.1.0", "xgboost", "pe", list(PE_FEATURE_NAMES),
        {"roc_auc": 0.99}, activate=False, require_full_provenance=False,
        supported_pe_subtypes=["win32"],
        provenance={
            "evaluation_evidence": (
                "synthetic deployment-gate fixture only; not production evidence"
            ),
            "evaluation_subtypes": ["win32"],
        },
    )
    return models, experiments, win32


def _explode(*_args, **_kwargs):
    raise AssertionError("an inactive experimental model was invoked")


class TestDeploymentGate:
    """B/I/D against the exact :class:`InferenceService` the executor calls."""

    def test_b_an_inactive_experimental_candidate_is_never_invoked(
        self, deployment, monkeypatch
    ) -> None:
        models, _experiments, win32 = deployment
        service = _service_for(models, _experiments)
        monkeypatch.setattr(win32, "predict", _explode)

        with pytest.raises(ExperimentalCandidateInactive) as caught:
            service.predict(_pe_vector(), file_type="pe", target_analyzer="pe")

        assert WIN32_CANDIDATE in str(caught.value)
        assert "inactive" in str(caught.value)
        assert EXPERIMENTAL_INACTIVE_HEADLINE in str(caught.value)

    def test_b2_the_deployment_gate_refusal_is_a_safe_unsupported_file_type(self) -> None:
        """The refusal is the exception the executor maps to ml_error / no score."""
        assert issubclass(ExperimentalCandidateInactive, UnsupportedFileType)

    def test_a2_an_active_universal_model_refuses_apk_and_pdf_at_the_gate(
        self, deployment
    ) -> None:
        """A: APK and pdf moved to their own dedicated families; the active
        universal production model refuses both before any model call."""
        models, experiments, _ = deployment
        service = _service_for(models, experiments)
        for fmt in ("apk", "pdf"):
            with pytest.raises(UnsupportedFileType):
                service.predict(_universal_vector(), file_type=fmt)

    def test_a3_schema_mismatch_is_rejected_before_any_model_call(
        self, deployment
    ) -> None:
        """I: a vector missing a required key never reaches ``predict``.

        Pinned on a pdf-family deployment stub, the format the pdf pipeline
        mission dedicated its own contract to."""
        models, experiments = deployment[0], deployment[1]
        registry = ModelRegistry(models)
        registry.register(
            _fit_stub(list(UNIVERSAL_NAMES)),
            "pdf_test_model", "1.0", "lightgbm", "pdf", list(UNIVERSAL_NAMES),
            {"roc_auc": 0.9}, activate=False, require_full_provenance=False,
        )
        registry.activate("pdf_test_model", "1.0", "pdf")
        service = _service_for(models, experiments)
        missing = next(iter(required_feature_keys()))
        vector = _universal_vector()
        vector.pop(missing, None)

        with pytest.raises(FeatureSchemaMismatch):
            service.predict(vector, file_type="pdf", target_analyzer="pdf")

    def test_d_an_unknown_file_type_runs_no_ml(self) -> None:
        """D: an unknown type is refused before anything is scored."""
        with pytest.raises(UnsupportedFileType):
            InferenceService().predict({}, file_type="unknown")


# =================================================== 3. end-to-end layer


class TestEndToEndSafeFallbacks:
    """D/E/H/B/J as the operator sees them over the HTTP API."""

    def test_d2_an_unknown_file_is_rejected_before_any_analysis(
        self, client: TestClient
    ) -> None:
        response = client.post(
            "/api/v1/analyze/analyze",
            files={"file": ("mystery.xyz", b"data", "application/octet-stream")},
        )
        assert response.status_code in (400, 415, 422)
        body = response.json()
        assert "verdict" not in body
        assert "ml_confidence" not in body

    def test_e_a_document_upload_is_rejected_before_any_document_model(
        self, client: TestClient
    ) -> None:
        """E: documents have no analyzer or servable model; no ML path exists."""
        response = client.post(
            "/api/v1/analyze/analyze",
            files={
                "file": (
                    "paper.docx",
                    b"data",
                    "application/vnd.openxmlformats-officedocument"
                    ".wordprocessingml.document",
                )
            },
        )
        assert response.status_code in (400, 415, 422)
        body = response.json()
        assert "verdict" not in body
        assert "ml_confidence" not in body

    @requires_model_artifacts
    def test_h_an_archive_is_scored_report_only(
        self, client: TestClient, sample_archive_bytes: bytes
    ) -> None:
        """H: the archive candidate is report-only; nothing is enforced."""
        created = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("bundle.zip", sample_archive_bytes, "application/zip")},
        )
        assert created.status_code == 200
        payload = wait_for_analysis(client, created.json()["analysis_id"])

        assert payload["file_type"] == "archive"
        assert payload["ml_prediction"] in (0, 1)
        assert payload["ml_confidence"] is not None
        assert payload["model_name"] is not None
        assert payload["verdict"] == (
            "malicious" if payload["ml_prediction"] == 1 else "benign"
        )
        assert "report-only" in payload["risk_score_basis"]

    @requires_models
    def test_b3_a_pe_upload_uses_active_win32_production_model(
        self, client: TestClient, realistic_pe_bytes: bytes
    ) -> None:
        """B: the active Win32 production model is invoked for a PE upload."""
        created = client.post(
            "/api/v1/analyze/upload",
            files={
                "file": ("probe.exe", realistic_pe_bytes, "application/x-msdownload")
            },
        )
        assert created.status_code == 200
        payload = wait_for_analysis(client, created.json()["analysis_id"])

        assert payload["file_type"] == "pe"
        assert payload["pe_subtype"] == "win32"
        # The active Win32 production model should produce a prediction
        assert payload["verdict"] in ("malicious", "benign")
        assert payload["ml_prediction"] is not None
        assert payload["ml_confidence"] is not None
        assert 0.0 <= payload["ml_confidence"] <= 1.0
        assert payload["model_name"] == "win32_candidate"
        assert payload["model_version"] == "0.3.0"
        assert payload["ml_error"] is None

    def test_j2_a_malformed_pe_never_produces_a_model_verdict(
        self, client: TestClient
    ) -> None:
        """J: an MZ-only stub terminates safely; no probability is invented."""
        created = client.post(
            "/api/v1/analyze/upload",
            files={
                "file": ("broken.exe", b"MZ" + b"\x00" * 200, "application/x-msdownload")
            },
        )
        assert created.status_code == 200
        payload = wait_for_analysis(client, created.json()["analysis_id"])

        assert payload["status"] in ("completed", "failed")
        assert payload["ml_confidence"] is None
        assert payload["ml_prediction"] is None
        if payload["status"] == "completed":
            assert payload["verdict"] == "inconclusive"
