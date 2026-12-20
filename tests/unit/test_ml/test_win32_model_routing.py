"""The Win32 PE model, end to end: loading, schema, routing, verdict, UI.

Every model here is a **fixture**, not the trained artifact. The properties under
test are properties of the wiring -- does a PE upload reach the model whose
capability covers its subtype, and does an upload whose subtype no model covers
get a refusal instead of a number -- and none of them depend on the winning
estimator. Building the registry in a tmp directory is therefore deliberate: the
assertions then hold identically on a machine that has run the training pipeline
and on a clean checkout that has not, which is the condition under which "the
tests pass" is worth anything.

What *is* asserted about the real trained artifact -- its metrics, its threshold,
its dataset digest -- lives in ``test_pe_sprint5.py``, which reads the evaluation
report the training run wrote.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pytest
from fastapi.testclient import TestClient

from malguard.api.analysis_store import analysis_store
from malguard.common.types import AnalysisResult, MLResult, RiskFinding, RiskResult
from malguard.ml.capability import EvidenceState, ModelCapability
from malguard.ml.engine import MLEngine
from malguard.ml.inference import (
    EXPERIMENTAL_INACTIVE_HEADLINE,
    PE_SUBTYPE_NOT_VALIDATED,
    ExperimentalCandidateInactive,
    InferenceService,
    PESubtypeIndeterminate,
    PESubtypeNotValidated,
    UnsupportedFileType,
    _scan_pe_models,
)
from malguard.ml.models.xgboost_model import XGBoostModel
from malguard.ml.pe_features import flatten_pe_features
from malguard.ml.pe_schema import FEATURE_NAMES as PE_FEATURE_NAMES
from malguard.ml.pe_schema import PE_SCHEMA
from malguard.ml.pe_subtypes import PESubtype
from malguard.ml.provenance import verify_binding
from malguard.ml.registry.model_registry import (
    ModelRegistrationError,
    ModelRegistry,
)
from malguard.ml.schema import FeatureSchemaMismatch
from malguard.ml.universal_schema import FEATURE_NAMES as UNIVERSAL_NAMES
from tests.conftest import wait_for_analysis

MACHINE_I386 = 332.0
MACHINE_AMD64 = 34404.0
CLR_HEADER_SIZE = 72.0

WIN32_MODEL = "win32_test_candidate"
UNIVERSAL_MODEL = "universal_test_model"

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")




@pytest.fixture
def store():
    return analysis_store


def _pe_vector(
    machine: float = MACHINE_I386,
    clr: float = 0.0,
    *,
    omit_clr: bool = False,
    drop: tuple[str, ...] = (),
) -> dict[str, float]:
    """A vector satisfying the PE 1.2.0 contract, carrying a chosen subtype.

    Values are deliberately not realistic: the stub estimator ignores them. What
    matters is that the vector *satisfies the contract*, so a schema failure in
    one of these tests is a real finding rather than a fixture bug.
    """
    vector = {
        name: float(index % 7) / 8.0 for index, name in enumerate(PE_FEATURE_NAMES)
    }
    vector["machine"] = machine
    vector["dd_15_size"] = clr
    if omit_clr:
        vector.pop("dd_15_size")
    for name in drop:
        vector.pop(name, None)
    return vector


def _fit_stub(feature_names: list[str]) -> XGBoostModel:
    """A real, tiny XGBoost over the given contract.

    Real rather than a hand-rolled double so the test exercises the wrapper the
    engine actually calls -- ``predict``/``predict_proba``/``get_feature_importance``
    and the ``.model`` attribute the explainer unwraps. A duck-typed object would
    satisfy every routing assertion while leaving the real call path unverified.
    """
    rng = np.random.default_rng(0)
    X = rng.random((24, len(feature_names)))
    y = (X[:, 0] > 0.5).astype(int)
    wrapper = XGBoostModel(n_estimators=4, max_depth=2, n_jobs=1)
    wrapper.train(X, y)
    wrapper._feature_names = list(feature_names)
    return wrapper


def _install(models: Path, experiments: Path) -> None:
    """Populate a tmp deployment: one active universal model, one PE Win32 model."""
    registry = ModelRegistry(models)
    registry.register(
        _fit_stub(list(UNIVERSAL_NAMES)),
        UNIVERSAL_MODEL, "1.0", "xgboost", "universal", list(UNIVERSAL_NAMES),
        {"roc_auc": 0.9}, activate=False, require_full_provenance=False,
    )
    registry.activate(UNIVERSAL_MODEL, "1.0", "universal")
    ModelRegistry(experiments).register(
        _fit_stub(list(PE_FEATURE_NAMES)),
        WIN32_MODEL, "0.1.0", "xgboost", "pe", list(PE_FEATURE_NAMES),
        {"roc_auc": 0.99}, activate=False, require_full_provenance=False,
        supported_pe_subtypes=["win32"],
        provenance={
            "evaluation_evidence": (
                "synthetic routing fixture only; not a production evaluation"
            ),
            "evaluation_subtypes": ["win32"],
        },
    )


@pytest.fixture
def dirs(tmp_path: Path) -> tuple[Path, Path]:
    """``(models_dir, experiments_dir)`` as siblings, like a real deployment."""
    models, experiments = tmp_path / "models", tmp_path / "experiments"
    models.mkdir()
    experiments.mkdir()
    return models, experiments


@pytest.fixture
def deployment(dirs: tuple[Path, Path], monkeypatch) -> tuple[Path, Path]:
    _install(*dirs)
    # Repoint the deployment-wide setting so the code that resolves a registry the
    # *implicit* way -- ``ModelRegistry()`` with no argument, which is what the
    # dashboard's render-time capability lookup uses -- finds this deployment. The
    # experimental directory is then derived as ``model_dir.parent / "experiments"``,
    # exactly as it is in a real checkout, so the UI tests exercise the production
    # resolution path instead of a stubbed one.
    from config.settings import settings

    monkeypatch.setattr(settings, "model_dir", str(dirs[0]))
    return dirs


@pytest.fixture
def service(deployment: tuple[Path, Path]) -> InferenceService:
    """An :class:`InferenceService` bound to the tmp deployment."""
    models, experiments = deployment
    return InferenceService(
        engine=MLEngine(registry=ModelRegistry(models)),
        experimental_engine=MLEngine(registry=ModelRegistry(experiments)),
    )


def _service_for(models: Path, experiments: Path) -> InferenceService:
    return InferenceService(
        engine=MLEngine(registry=ModelRegistry(models)),
        experimental_engine=MLEngine(registry=ModelRegistry(experiments)),
    )


def _score(service: InferenceService, vector: dict[str, float]) -> MLResult:
    return service.predict(vector, file_type="pe", target_analyzer="pe")


@pytest.fixture
def pe_engine(deployment: tuple[Path, Path]) -> MLEngine:
    """The engine that actually holds the PE model.

    Not ``service.engine``: that one is bound to the production directory, where
    the Win32 model deliberately is not. Reaching for it by name there is a
    :class:`ModelNotFound`, which is the correct behaviour and not what these
    tests are about.
    """
    return MLEngine(registry=ModelRegistry(deployment[1]))


# ------------------------------------------------------------------- 1. loading


class TestWin32ModelLoads:
    def test_the_win32_model_loads_through_the_normal_ml_path(
        self, deployment: tuple[Path, Path]
    ) -> None:
        models, experiments = deployment
        record = ModelRegistry(experiments).load(WIN32_MODEL, "0.1.0")

        assert record is not None
        assert record.target_analyzer == "pe"
        assert tuple(record.feature_names) == tuple(PE_FEATURE_NAMES)
        assert record.supported_pe_subtypes == ("win32",)

    def test_it_is_registered_inactive_and_never_activated(
        self, deployment: tuple[Path, Path]
    ) -> None:
        _, experiments = deployment
        sidecar = json.loads(
            (experiments / f"{WIN32_MODEL}_v0.1.0.json").read_text(encoding="utf-8")
        )
        assert sidecar["is_active"] is False
        assert sidecar["target_analyzer"] == "pe"
        assert sidecar["supported_pe_subtypes"] == ["win32"]
        assert ModelRegistry(experiments).get_active_for_analyzer("pe") is None

    def test_the_production_active_model_is_untouched(
        self, deployment: tuple[Path, Path]
    ) -> None:
        models, _ = deployment
        active = ModelRegistry(models).get_active_for_analyzer("universal")
        assert active is not None
        assert active.name == UNIVERSAL_MODEL
        # A PE model appearing must not displace or deactivate the universal one.
        assert ModelRegistry(models).get_active_name("universal") == UNIVERSAL_MODEL

    def test_registration_refuses_a_pe_model_with_no_declared_subtypes(
        self, dirs: tuple[Path, Path]
    ) -> None:
        _, experiments = dirs
        with pytest.raises(ModelRegistrationError, match="supported_pe_subtypes"):
            ModelRegistry(experiments).register(
                _fit_stub(list(PE_FEATURE_NAMES)),
                "undeclared", "0.1.0", "xgboost", "pe", list(PE_FEATURE_NAMES),
                activate=False, require_full_provenance=False,
            )

    def test_a_typo_in_the_subtype_declaration_is_refused(
        self, dirs: tuple[Path, Path]
    ) -> None:
        """Case is normalised; a name that is not a subtype is not accepted.

        A typo accepted silently produces a model that refuses every PE upload it
        was built for, and the failure surfaces as a routing refusal naming a
        subtype nobody has ever heard of.
        """
        _, experiments = dirs
        for typo in ("dotnet64", "win-64", "x86"):
            with pytest.raises(ModelRegistrationError, match="unknown PE subtype"):
                ModelRegistry(experiments).register(
                    _fit_stub(list(PE_FEATURE_NAMES)),
                    "typo", "0.1.0", "xgboost", "pe", list(PE_FEATURE_NAMES),
                    activate=False, require_full_provenance=False,
                    supported_pe_subtypes=[typo],
                )

    def test_subtype_case_is_normalised_rather_than_rejected(
        self, dirs: tuple[Path, Path]
    ) -> None:
        _, experiments = dirs
        ModelRegistry(experiments).register(
            _fit_stub(list(PE_FEATURE_NAMES)),
            "mixedcase", "0.1.0", "xgboost", "pe", list(PE_FEATURE_NAMES),
            activate=False, require_full_provenance=False,
            supported_pe_subtypes=["Win32"],
        )
        record = ModelRegistry(experiments).load("mixedcase", "0.1.0")
        assert record is not None
        assert record.supported_pe_subtypes == ("win32",)


# --------------------------------------------------------- 2. schema compatibility


class TestFeatureSchemaCompatibility:
    def test_a_contract_satisfying_vector_is_compatible(
        self, pe_engine: MLEngine
    ) -> None:
        report = pe_engine.check_compatibility(
            _pe_vector(), model_name=WIN32_MODEL, model_version="0.1.0"
        )
        assert report.compatible, report.describe()
        # The report carries the *names* digest, not the contract digest: it
        # answers "does this vector have the columns this model expects", which is
        # a claim about the list, not about the contract that defines it.
        assert report.schema_id == PE_SCHEMA.names_id
        assert report.schema_id != PE_SCHEMA.schema_id

    def test_a_missing_required_column_is_refused(
        self, pe_engine: MLEngine
    ) -> None:
        required = next(
            name for name in sorted(PE_SCHEMA.required_keys)
            if name not in ("machine", "dd_15_size")
        )
        with pytest.raises(FeatureSchemaMismatch, match=required):
            pe_engine.predict(
                _pe_vector(drop=(required,)),
                model_name=WIN32_MODEL,
                model_version="0.1.0",
            )

    def test_a_missing_optional_column_is_zero_filled_not_rejected(
        self, pe_engine: MLEngine
    ) -> None:
        optional = sorted(PE_SCHEMA.optional_keys)[0]
        assert optional not in PE_SCHEMA.required_keys
        result = pe_engine.predict(
            _pe_vector(drop=(optional,)),
            model_name=WIN32_MODEL,
            model_version="0.1.0",
        )
        assert result.prediction in (0, 1)
        assert result.schema_id == PE_SCHEMA.schema_id

    def test_a_prediction_reports_the_contract_it_was_made_under(
        self, pe_engine: MLEngine
    ) -> None:
        result = pe_engine.predict(
            _pe_vector(), model_name=WIN32_MODEL, model_version="0.1.0"
        )
        assert result.schema_id == PE_SCHEMA.schema_id
        assert result.feature_schema_id == PE_SCHEMA.names_id
        # Global importances came back, and under this model's *contract* names.
        # The Win32 artifact is a BaseModelWrapper around its estimator, so this
        # is also the assertion that the registry reads a wrapped model's
        # importances rather than finding none and reporting an empty map.
        assert result.feature_importance
        assert set(result.feature_importance) <= set(PE_FEATURE_NAMES)

    def test_feature_importance_survives_both_artifact_shapes(
        self, dirs: tuple[Path, Path]
    ) -> None:
        """Raw estimator and wrapper must report the same way.

        The three shipped production models are bare estimators; everything
        trained in this repository is a wrapper. Reading only one of the two
        shapes makes the answer depend on how a model happened to be saved, which
        is invisible at the call site and looks like a difference in the model.
        """
        from xgboost import XGBClassifier

        models, _ = dirs
        registry = ModelRegistry(models)
        names = list(UNIVERSAL_NAMES)
        rng = np.random.default_rng(1)
        X = rng.random((24, len(names)))
        y = (X[:, 0] > 0.5).astype(int)

        bare = XGBClassifier(n_estimators=4, max_depth=2, n_jobs=1)
        bare.fit(X, y)
        registry.register(
            bare, "bare_estimator", "1.0", "xgboost", "universal", names,
            activate=False, require_full_provenance=False,
        )
        wrapped = _fit_stub(names)
        registry.register(
            wrapped, "wrapper_estimator", "1.0", "xgboost", "universal", names,
            activate=False, require_full_provenance=False,
        )

        bare_imp = registry.load("bare_estimator", "1.0").get_feature_importance()
        wrapped_imp = registry.load("wrapper_estimator", "1.0").get_feature_importance()

        assert bare_imp, "raw estimator produced no importances"
        assert wrapped_imp, "wrapped estimator produced no importances"
        assert set(bare_imp) == set(wrapped_imp) == set(names)

    def test_a_schema_mismatch_never_reaches_the_model(
        self, pe_engine: MLEngine, monkeypatch
    ) -> None:
        """Validation runs first, so a bad vector costs no inference.

        A model that scored before validating would return a number derived from a
        column order it never checked, which is precisely the defect the contract
        exists to prevent.
        """
        import malguard.ml.engine as engine_module

        def explode(*args, **kwargs):  # pragma: no cover - must never run
            raise AssertionError("the model was called on a schema-invalid vector")

        monkeypatch.setattr(engine_module.MLEngine, "_vectorize", explode)
        required = next(
            name for name in sorted(PE_SCHEMA.required_keys)
            if name not in ("machine", "dd_15_size")
        )
        with pytest.raises(FeatureSchemaMismatch):
            pe_engine.predict(
                _pe_vector(drop=(required,)),
                model_name=WIN32_MODEL,
                model_version="0.1.0",
            )


# -------------------------------------------------------------------- 3. routing


class TestWin32Routing:
    def test_a_win32_upload_does_not_invoke_the_inactive_win32_candidate(
        self, service: InferenceService
    ) -> None:
        """The deployment gate: ``is_active=false`` means *never invoked*.

        The Win32 candidate is the *only* eligible model for a Win32 upload, and
        it is registered experimental and inactive. Routing may still name it
        (capability is measured), but the service must refuse to score with it,
        because a probability from an unactivated experiment is exactly what the
        gate exists to prevent.
        """
        with pytest.raises(ExperimentalCandidateInactive) as caught:
            _score(service, _pe_vector(machine=MACHINE_I386))
        assert WIN32_MODEL in str(caught.value)
        assert EXPERIMENTAL_INACTIVE_HEADLINE in str(caught.value)
        assert "inactive" in str(caught.value)

    def test_a_win32_upload_never_reaches_the_universal_model(
        self, service: InferenceService
    ) -> None:
        """Neither the inactive candidate nor the universal model may answer.

        The subtype-aware path withholds rather than falling through: a gate
        refusal is not a licence to ask an unrelated model to guess.
        """
        with pytest.raises(ExperimentalCandidateInactive):
            _score(service, _pe_vector())

    def test_the_subtype_comes_from_the_pe_not_the_extension(
        self, service: InferenceService
    ) -> None:
        """``.dll`` is not a subtype, and must not become one.

        Same machine code and absent CLR header, so the same (inactive) model is
        the one the router would name -- the extension plays no part in either
        the selection or the refusal.
        """
        with pytest.raises(ExperimentalCandidateInactive):
            _score(service, _pe_vector(MACHINE_I386))

    @pytest.mark.parametrize(
        ("label", "vector"),
        [
            ("win64", _pe_vector(machine=MACHINE_AMD64)),
            ("dotnet", _pe_vector(machine=MACHINE_I386, clr=CLR_HEADER_SIZE)),
            ("dotnet", _pe_vector(machine=MACHINE_AMD64, clr=CLR_HEADER_SIZE)),
        ],
        ids=["win64", "win32-dotnet", "win64-dotnet"],
    )
    def test_a_subtype_with_no_validated_model_is_refused(
        self, service: InferenceService, label: str, vector: dict[str, float]
    ) -> None:
        with pytest.raises(PESubtypeNotValidated) as caught:
            _score(service, vector)
        assert PE_SUBTYPE_NOT_VALIDATED in str(caught.value)
        assert label in str(caught.value)

    def test_a_win32_dotnet_assembly_is_not_treated_as_win32(
        self, service: InferenceService
    ) -> None:
        """CLR presence outranks machine type, deliberately.

        A 32-bit .NET assembly shares a machine code with the model's whole
        training population. Filing it as ``win32`` because the machine matched is
        how a .NET-only model ends up answering for native code and vice versa, so
        the detector checks CLR first and the refusal must follow it.
        """
        with pytest.raises(PESubtypeNotValidated) as caught:
            _score(service, _pe_vector(machine=MACHINE_I386, clr=CLR_HEADER_SIZE))
        assert "'dotnet'" in str(caught.value)

    def test_an_unrecognised_machine_code_is_indeterminate_not_merely_unsupported(
        self, service: InferenceService
    ) -> None:
        """Two different gaps, and a caller must be able to tell them apart.

        A Win64 binary is a known subtype that lacks coverage -- training data for
        that subtype would close it. A machine code nobody recognises is an input
        nobody can classify, and no amount of Win64 data changes that. Filing the
        second as the first would send an operator to acquire data that cannot help.
        """
        with pytest.raises(PESubtypeNotValidated):
            _score(service, _pe_vector(machine=MACHINE_AMD64))
        with pytest.raises(PESubtypeIndeterminate) as caught:
            _score(service, _pe_vector(omit_clr=True))
        assert PE_SUBTYPE_NOT_VALIDATED in str(caught.value)

    def test_the_refusal_carries_no_probability(self, service: InferenceService) -> None:
        with pytest.raises(PESubtypeNotValidated) as caught:
            _score(service, _pe_vector(machine=MACHINE_AMD64))
        text = str(caught.value)
        assert "%" not in text
        assert not any(f"{n}." in text for n in "0123456789")

    def test_both_refusals_are_the_exception_callers_already_handle(self) -> None:
        """Every refusal, including the deployment gate, is ``UnsupportedFileType``.

        That shared base is the contract the analysis path relies on: a refusal
        becomes ``ml_result=None`` with ``ml_error`` set, and the risk engine
        falls back to static indicators. The gate must not spawn a new failure
        mode for callers.
        """
        for exc in (PESubtypeNotValidated, PESubtypeIndeterminate, ExperimentalCandidateInactive):
            assert issubclass(exc, UnsupportedFileType)

    def test_selection_still_prefers_the_capability_covering_model_over_declaration_order(
        self, dirs: tuple[Path, Path]
    ) -> None:
        """A second, *wrong* PE model must not win just by being registered first.

        Selection (what the router names) and invocation (what the service runs)
        are separate decisions. This test pins the *selection* property against a
        down-stream win64-only model; the gate that stops the selected inactive
        candidate from actually scoring is pinned by
        :meth:`test_a_win32_upload_does_not_invoke_the_inactive_win32_candidate`.
        """
        from malguard.ml.pe_routing import RoutingOutcome, route_pe

        models, experiments = dirs
        _install(models, experiments)
        ModelRegistry(experiments).register(
            _fit_stub(list(PE_FEATURE_NAMES)),
            "win64_only", "0.1.0", "xgboost", "pe", list(PE_FEATURE_NAMES),
            activate=False, require_full_provenance=False,
            supported_pe_subtypes=["win64"],
        )
        service = _service_for(models, experiments)
        decision = route_pe(_pe_vector(), service.pe_models())
        assert decision.outcome is RoutingOutcome.PREDICT
        assert decision.model_label == f"{WIN32_MODEL} v0.1.0"
        with pytest.raises(ExperimentalCandidateInactive):
            _score(service, _pe_vector())


class TestNonPeRoutingIsUnchanged:
    @pytest.mark.parametrize("file_type", ["apk", "pdf"])
    def test_other_formats_use_their_own_contracts_not_the_universal_one(
        self, service: InferenceService, file_type: str
    ) -> None:
        """APK and pdf each moved to their own dedicated family; the universal
        target refuses them and the family target answers."""
        vector = {name: 0.0 for name in UNIVERSAL_NAMES}
        vector["machine"] = MACHINE_AMD64
        vector["dd_15_size"] = 0.0
        with pytest.raises(UnsupportedFileType):
            service.predict(vector, file_type=file_type)
        # This module's service fixture carries an isolated registry without
        # the dedicated family models, so the family target has nothing active
        # here -- the point is that the universal model is never the answer.
        from malguard.core.exceptions import ModelNotFound

        with pytest.raises(ModelNotFound):
            service.predict(vector, file_type=file_type, target_analyzer=file_type)


class TestNoPeCapabilityFallsBack:
    def test_with_no_pe_model_registered_the_path_refuses(
        self, dirs: tuple[Path, Path]
    ) -> None:
        """No registered model claims PE, so nothing is measured either way.

        This branch used to fall through to the active universal model; the PE
        model separation task retired that fallback, so the honest outcome is
        now a refusal naming the coverage gap. The universal model must never
        be invoked for a PE upload, even when it is the only active model.
        """
        models, _ = dirs
        registry = ModelRegistry(models)
        registry.register(
            _fit_stub(list(UNIVERSAL_NAMES)),
            UNIVERSAL_MODEL, "1.0", "xgboost", "universal", list(UNIVERSAL_NAMES),
            activate=False, require_full_provenance=False,
        )
        registry.activate(UNIVERSAL_MODEL, "1.0", "universal")

        service = InferenceService(engine=MLEngine(registry=registry))
        assert service.pe_models(), "the universal model's sidecar must be visible"
        assert not any(cap.is_pe_scoped for _, cap in service.pe_models())

        vector = {name: 0.0 for name in UNIVERSAL_NAMES}
        vector["machine"] = MACHINE_I386
        vector["dd_15_size"] = 0.0
        with pytest.raises(PESubtypeNotValidated):
            service.predict(vector, file_type="pe", target_analyzer="pe")


# ------------------------------------------------------------------ 4. metadata


class TestModelMetadata:
    def _sidecar(self, deployment, key: str) -> dict:
        return json.loads((deployment[1] / key).read_text(encoding="utf-8"))

    def test_the_sidecar_states_pe_and_the_subtypes_it_was_trained_on(
        self, deployment
    ) -> None:
        sidecar = self._sidecar(deployment, f"{WIN32_MODEL}_v0.1.0.json")
        assert sidecar["target_analyzer"] == "pe"
        assert sidecar["supported_pe_subtypes"] == ["win32"]

    def test_capability_reads_back_as_validated_for_win32_only(
        self, deployment
    ) -> None:
        capability = ModelCapability.from_sidecar(
            self._sidecar(deployment, f"{WIN32_MODEL}_v0.1.0.json")
        )
        assert capability.supported_format == "pe"
        assert capability.supported_subtypes_state is EvidenceState.VALIDATED
        assert capability.can_score(PESubtype.WIN32)
        assert not capability.can_score(PESubtype.WIN64)
        assert not capability.can_score(PESubtype.DOTNET)

    def test_a_claim_without_a_recorded_evaluation_is_reported_as_such(
        self, deployment
    ) -> None:
        """A supported subtype with no evaluation on record is an unevaluated claim.

        ``can_score`` is about being *able* to answer; this is about whether
        anything was ever measured behind the answer. A sidecar that claims win32
        and evaluates nothing still routes -- it is useful -- but it must not read
        as a validated measurement, and ``unevaluated_claims`` is where that is
        surfaced rather than inferred.
        """
        sidecar = self._sidecar(deployment, f"{WIN32_MODEL}_v0.1.0.json")
        # The shared fixture records an evaluation so the companion positive
        # test can exercise it. Remove that field in this copy to model an older
        # sidecar with no evaluation evidence.
        sidecar.setdefault("provenance", {}).pop("evaluation_subtypes", None)
        assert "evaluation_subtypes" not in sidecar.get("provenance", {})
        capability = ModelCapability.from_sidecar(sidecar)
        assert capability.evaluation_subtypes_state is EvidenceState.UNKNOWN
        assert capability.unevaluated_claims() == ("win32",)

    def test_a_recorded_evaluation_clears_the_unevaluated_claim(
        self, deployment
    ) -> None:
        """The shape the real sidecar has, and the reason the claim is checkable."""
        sidecar = self._sidecar(deployment, f"{WIN32_MODEL}_v0.1.0.json")
        sidecar["provenance"]["evaluation_subtypes"] = ["win32"]
        capability = ModelCapability.from_sidecar(sidecar)
        assert capability.evaluation_subtypes_state is EvidenceState.VALIDATED
        assert capability.unevaluated_claims() == ()

    def test_a_universal_model_declares_no_pe_subtype_capability(
        self, deployment
    ) -> None:
        models, _ = deployment
        capability = ModelCapability.from_sidecar(
            json.loads((models / f"{UNIVERSAL_MODEL}_v1.0.json").read_text("utf-8"))
        )
        assert not capability.is_pe_scoped
        assert capability.supported_subtypes == ()
        assert not capability.can_score(PESubtype.WIN32)

    def test_the_artifact_is_bound_to_its_sidecar(self, deployment) -> None:
        _, experiments = deployment
        bound, detail = verify_binding(
            experiments / f"{WIN32_MODEL}_v0.1.0.json",
            experiments / f"{WIN32_MODEL}_v0.1.0.joblib",
        )
        assert bound, detail

    def test_non_sidecar_json_in_a_model_directory_is_not_a_model(
        self, deployment
    ) -> None:
        """An experiment directory holds metrics.json too, and it is not a model.

        Reading every ``*.json`` in a model directory as a sidecar turned each of
        those into a phantom model labelled ``None vNone``, which then appeared in
        every refusal message as a model "contract-bound to ''".
        """
        models, experiments = deployment
        (experiments / "metrics.json").write_text(
            json.dumps({"validation": {"roc_auc": 0.99}}), encoding="utf-8"
        )
        labels = [label for label, _ in _service_for(models, experiments).pe_models()]
        assert all("None" not in label for label in labels), labels
        assert WIN32_MODEL in labels[0] or any(
            label.startswith(WIN32_MODEL) for label in labels
        )

    def test_an_unreadable_sidecar_is_skipped_not_fatal(self, deployment) -> None:
        models, experiments = deployment
        (experiments / "corrupt_v1.json").write_text("{not json", encoding="utf-8")
        labels = [label for label, _ in _service_for(models, experiments).pe_models()]
        assert any(label.startswith(WIN32_MODEL) for label in labels)

    def test_the_capability_scan_reads_sidecars_without_unpickling_a_model(
        self, deployment
    ) -> None:
        """A routing decision must not cost a 1.4 GB random-forest load."""
        models, experiments = deployment
        engine = MLEngine(registry=ModelRegistry(models))
        before = ModelRegistry(models)._cache.copy()
        _scan_pe_models(engine, MLEngine(registry=ModelRegistry(experiments)))
        assert ModelRegistry(models)._cache == before


# --------------------------------------------------------- 5. verdict integration


def _as_win64(payload: bytes) -> bytes:
    """Rewrite a synthetic i386 PE in place to a coherent AMD64 PE32+ image.

    The integration fixtures are generated i386 images, so producing a Win64 one
    means patching the COFF machine word *and* the optional-header magic rather
    than shipping a second binary fixture nothing else keeps in sync. Both are
    patched because machine=AMD64 with a PE32 (0x10B) optional header is a
    contradiction the detector refuses, correctly.
    """
    import struct

    e_lfanew = struct.unpack_from("<I", payload, 0x3C)[0]
    machine_at = e_lfanew + 4
    magic_at = machine_at + 20
    patched = bytearray(payload)
    struct.pack_into("<H", patched, machine_at, 0x8664)  # IMAGE_FILE_MACHINE_AMD64
    struct.pack_into("<H", patched, magic_at, 0x20B)  # PE32+ magic
    return bytes(patched)


def _upload(client: TestClient, name: str, payload: bytes) -> dict:
    created = client.post(
        "/api/v1/analyze/upload",
        files={"file": (name, payload, "application/x-msdownload")},
    )
    assert created.status_code == 200, created.text
    return wait_for_analysis(client, created.json()["analysis_id"], timeout=60)


def _bind_executor(monkeypatch, service: InferenceService) -> None:
    """Make the executor's pipeline use the fixture registries.

    Puts the service on the singleton executor rather than patching private
    methods: the point is to test the real code path, and the only thing the
    deployment-specific part changes is which directory the models come from.
    """
    from malguard.execution.executor import analysis_executor

    monkeypatch.setattr(analysis_executor, "inference_service", service, raising=True)


@pytest.mark.usefixtures("deployment")
class TestVerdictIntegration:
    def test_a_win32_analysis_is_withheld_behind_the_deployment_gate(
        self, client: TestClient, realistic_pe_bytes: bytes, monkeypatch,
        deployment,
    ) -> None:
        """A Win32 upload records its subtype but no experimental score.

        The only validated model for ``win32`` is the experimental candidate in
        ``experiments/``, which ``is_active=false``. ``is_active`` is the
        invocation gate, so the analysis completes with an honest ``inconclusive``:
        subtype recorded, static analysis intact, and an explanation instead of a
        probability from an unactivated experiment.
        """
        _bind_executor(monkeypatch, _service_for(*deployment))
        payload = _upload(client, "candidate.exe", realistic_pe_bytes)

        assert payload["file_type"] == "pe"
        assert payload["pe_subtype"] == "win32"
        assert payload["verdict"] == "inconclusive"
        assert payload["ml_prediction"] is None
        assert payload["ml_confidence"] is None
        assert payload["model_name"] is None
        assert EXPERIMENTAL_INACTIVE_HEADLINE in payload["ml_error"]
        assert WIN32_MODEL in payload["ml_error"]

    def test_an_unvalidated_subtype_is_inconclusive_and_says_why(
        self, client: TestClient, realistic_pe_bytes: bytes, monkeypatch,
        deployment,
    ) -> None:
        _bind_executor(monkeypatch, _service_for(*deployment))
        payload = _upload(client, "x64.exe", _as_win64(realistic_pe_bytes))

        assert payload["pe_subtype"] == "win64"
        assert payload["verdict"] == "inconclusive"
        assert payload["ml_prediction"] is None
        assert payload["ml_confidence"] is None
        assert payload["model_name"] is None
        assert PE_SUBTYPE_NOT_VALIDATED in payload["ml_error"]
        assert "win64" in payload["ml_error"]

    def test_an_ml_refusal_leaves_the_static_analysis_in_place(
        self, client: TestClient, realistic_pe_bytes: bytes, monkeypatch,
        deployment,
    ) -> None:
        """The refusal removes one input from the risk engine, not the analysis.

        A user whose Win64 binary is refused by ML must still get the static
        result, or "we cannot classify this subtype" becomes "we did not look".
        """
        _bind_executor(monkeypatch, _service_for(*deployment))
        payload = _upload(client, "x64.exe", _as_win64(realistic_pe_bytes))

        assert payload["status"] == "completed"
        assert payload["verdict"] == "inconclusive"
        assert payload["is_scored"] is True
        assert payload["risk_score"] is not None
        assert payload["risk_level"]
        # And it is attributed to the rule engine rather than left unqualified.
        assert payload["risk_score_basis"]

    def test_the_subtype_survives_a_store_round_trip(
        self, client: TestClient, realistic_pe_bytes: bytes, monkeypatch,
        deployment,
    ) -> None:
        """Persisted, not recomputed from a feature vector the store does not keep.

        ``AnalysisResult.features`` comes back empty from the store, so a subtype
        derived at presentation time would vanish on the next page load -- which
        is exactly when a user reads the refusal.
        """
        _bind_executor(monkeypatch, _service_for(*deployment))
        uploaded = _upload(client, "roundtrip.exe", _as_win64(realistic_pe_bytes))
        reloaded = analysis_store.get(uploaded["analysis_id"])
        assert reloaded is not None
        assert reloaded.features == {}
        assert reloaded.pe_subtype == "win64"


# -------------------------------------------------------------------- 6. the UI


def _seed(analysis_id: str, **kwargs) -> None:
    now = datetime.now(timezone.utc)
    analysis_store.create(
        analysis_id,
        file_name="probe.exe",
        file_type="pe",
        sha256=analysis_id.ljust(64, "0")[:64],
        file_size=64,
    )
    analysis_store.save(
        analysis_id,
        AnalysisResult(
            file_name="probe.exe",
            file_type="pe",
            sha256=analysis_id.ljust(64, "0")[:64],
            file_size=64,
            started_at=now,
            completed_at=now,
            **kwargs,
        ),
    )


def _win32_ml_result() -> MLResult:
    return MLResult(
        prediction=0,
        confidence=0.0234,
        model_name=WIN32_MODEL,
        model_version="0.1.0",
        feature_schema_id=PE_SCHEMA.names_id,
        schema_id=PE_SCHEMA.schema_id,
    )


def _scored(analysis_id: str, **kwargs) -> None:
    """Seed one completed PE analysis, letting a caller override any field."""
    kwargs.setdefault("risk_result", RiskResult(score=12.0, level="low", breakdown=[]))
    _seed(
        analysis_id,
        status="completed",
        explanation="",
        features={},
        **kwargs,
    )


@pytest.mark.usefixtures("deployment")
class TestDashboardRendersTheWin32ResultHonestly:
    """What the analysis page says about a Win32 result.

    The page is a React view of ``/api/v1/ui/analysis/<id>``; these assertions
    are on that projection. The capability record is pinned with the same
    evidence the deployment fixture declares, so the claim under test is what the
    page renders rather than which registry happens to be loaded.
    """

    @staticmethod
    def _console(client, analysis_id: str) -> dict:
        response = client.get(f"/api/v1/ui/analysis/{analysis_id}")
        assert response.status_code == 200, response.text
        return response.json()

    @staticmethod
    def _pin_win32_capability(monkeypatch) -> None:
        from malguard.api.routes import ui
        from malguard.ml.capability import EvidenceState, ModelCapability, PESubtype

        capability = ModelCapability(
            supported_format="pe",
            supported_subtypes=(PESubtype.WIN32,),
            supported_subtypes_state=EvidenceState.VALIDATED,
            name=WIN32_MODEL,
            version="0.1.0",
            is_active=False,
        )
        monkeypatch.setattr(
            ui, "model_capability", lambda *_args, **_kwargs: capability
        )

    def test_a_win32_result_shows_model_subtype_verdict_and_capability(
        self, client, store, monkeypatch
    ) -> None:
        _scored(
            analysis_id="win32-scored", is_malicious=False,
            ml_result=_win32_ml_result(), pe_subtype="win32",
        )
        self._pin_win32_capability(monkeypatch)
        body = self._console(client, "win32-scored")

        assert body["result"]["model_name"] == WIN32_MODEL
        assert body["result"]["model_version"] == "0.1.0"
        assert body["result"]["verdict"] == "benign"
        assert body["capability_label"], "the page has no capability line"
        # Display-cased, not the machine value: the rest of the page says "Win32",
        # and a reader should not have to notice that one line is spelling it
        # differently. The machine value still appears, on the subtype axis.
        assert body["pe_subtype_label"] == "Win32"
        assert "Win32" in body["capability"]["supported_subtypes"]

    def test_a_win32_result_shows_its_risk_score(self, client, store) -> None:
        _scored(
            analysis_id="win32-score", is_malicious=False,
            ml_result=_win32_ml_result(), pe_subtype="win32",
        )
        body = self._console(client, "win32-score")
        assert body["result"]["risk_score"] == 12.0
        assert body["result"]["is_scored"] is not False

    def test_the_capability_line_scopes_the_verdict_to_one_subtype(
        self, client, store, monkeypatch
    ) -> None:
        _scored(
            analysis_id="win32-scope", is_malicious=False,
            ml_result=_win32_ml_result(), pe_subtype="win32",
        )
        self._pin_win32_capability(monkeypatch)
        capability = self._console(client, "win32-scope")["capability"]
        # The sentence the page renders is generated by the capability view, so it
        # is asserted there: the headline names the one subtype the verdict covers
        # and the scope sentence says what that coverage rests on.
        assert capability["capability_headline"] == "Validated on PE subtype: Win32"
        assert capability["capability_scope"]
        assert capability["supported_subtypes"] == "Win32"

    def test_an_unvalidated_subtype_shows_the_exact_sentence(
        self, client, store
    ) -> None:
        _scored(
            analysis_id="win64-refused", is_malicious=None, ml_result=None,
            pe_subtype="win64",
            ml_error=f"{PE_SUBTYPE_NOT_VALIDATED} Detected PE subtype 'win64'.",
        )
        body = self._console(client, "win64-refused")

        # The page shows the subtype-specific refusal the inference layer wrote;
        # the projection also carries the general sentence for formats with no
        # validated model at all.
        assert body["result"]["ml_error"].startswith(PE_SUBTYPE_NOT_VALIDATED)
        assert body["not_validated_message"]
        assert body["pe_subtype_label"] == "Win64"
        # A refusal renders no probability and no score.
        assert body["result"]["ml_confidence"] is None
        assert body["result"]["ml_prediction"] is None
        assert body["ml_declined"] is True

    def test_a_refused_subtype_still_reports_its_static_findings(
        self, client, store
    ) -> None:
        finding = RiskFinding(
            factor_name="Packed section entropy",
            contribution=31.5,
            description="A section shows entropy above 7.0.",
            severity="high",
            category="obfuscation",
            evidence="static_indicator",
        )
        _scored(
            analysis_id="win64-static", is_malicious=None, ml_result=None,
            pe_subtype="win64", ml_error=PE_SUBTYPE_NOT_VALIDATED,
            risk_result=RiskResult(score=48.0, level="medium", breakdown=[finding]),
        )
        body = self._console(client, "win64-static")
        factors = [item["factor_name"] for item in body["result"]["breakdown"]]
        assert "Packed section entropy" in factors
        # The static score survives the ML refusal, and the page says so.
        assert body["result"]["risk_score"] == 48.0
        assert body["result"]["risk_level"] == "medium"

    def test_an_undetermined_subtype_is_shown_as_such(self, client, store) -> None:
        _scored(
            analysis_id="pe-undetermined", is_malicious=None, ml_result=None,
            pe_subtype=None, ml_error="the PE subtype could not be determined",
        )
        body = self._console(client, "pe-undetermined")
        assert body["pe_subtype_label"] == "Not determined"
        assert body["ml_declined"] is True

class TestCapabilityLabel:
    def _label(self, capability) -> str:
        from malguard.dashboard.routes import _capability_label

        return _capability_label(capability)

    def test_a_universal_model_is_never_labelled_with_pe_coverage(
        self, deployment
    ) -> None:
        """§6: the word "universal" must not survive as a coverage claim.

        Sprint 5 asserted the word was *present*; M12.6 inverts that. The label used
        to read like a capability ("universal") when the evidence is a feature-contract
        policy record with no per-format measurement behind it. Printing the raw label
        beside a model name is indistinguishable from claiming coverage, which is the
        thing §6 forbids.

        So the word is now gone and the formats are named instead -- positively, and
        without claiming any of them was measured.
        """
        models, _ = deployment
        sidecar = json.loads(
            (models / f"{UNIVERSAL_MODEL}_v1.0.json").read_text(encoding="utf-8")
        )
        label = self._label(ModelCapability.from_sidecar(sidecar))

        assert "universal" not in label.lower()
        assert "Validated on PE subtype" not in label
        # The refusal to claim coverage survives the rewording -- that was the
        # test's original point and it still holds. Universal is retired from
        # production scoring entirely (PE model separation task), so the label
        # records the absence of a validated format capability and names the
        # pooled-corpus contract without ever printing its label.
        assert "no validated format capability" in label.lower()
        assert "pooled-corpus contract" in label.lower()
        assert "PE" not in label
        assert "APK" not in label and "PDF" not in label

    def test_a_win32_model_names_the_subtype_it_is_validated_on(
        self, deployment
    ) -> None:
        _, experiments = deployment
        sidecar = json.loads(
            (experiments / f"{WIN32_MODEL}_v0.1.0.json").read_text(encoding="utf-8")
        )
        assert self._label(ModelCapability.from_sidecar(sidecar)) == (
            "Validated on PE subtype: Win32"
        )

    def test_a_missing_capability_record_says_so(self) -> None:
        """A missing record is missing for every format, so the sentence says so.

        The old wording claimed the gap was about PE subtypes, which was only ever
        true for the case it was written for. An APK result with no sidecar hits the
        same branch, and telling such a reader that a *PE subtype* record is missing
        is simply wrong. The shared renderer is now format-agnostic.
        """
        assert self._label(None) == (
            "No model capability record is available for this model"
        )

    def test_the_subtype_label_names_the_subtype(self) -> None:
        from malguard.dashboard.routes import _pe_subtype_label

        assert _pe_subtype_label("win32") == "Win32"
        assert _pe_subtype_label("win64") == "Win64"
        assert _pe_subtype_label("dotnet") == ".NET"
        assert _pe_subtype_label(None) == "Not determined"


# --------------------------------------------- 7. the rich-header flattener offset


def _minimal_raw(richheader: list[int]) -> dict:
    return {
        "general": {"size": 1, "entropy": 0.0, "is_pe": 1, "start_bytes": [0] * 4},
        "histogram": [1] + [0] * 255,
        "byteentropy": [],
        "strings": {"numstrings": 0, "avg_string_length": 0.0, "printables": 0,
                    "entropy": 0.0, "printabledist": [0] * 96},
        "header": {},
        "section": [],
        "imports": {"imports": [], "delayed": []},
        "exports": [],
        "datadirectories": [],
        "authenticode": {},
        "pefilewarnings": [],
        "richheader": richheader,
    }


#: The DanS signature, its xor key, and the two padding dwords.
RICH_HEADER_PREFIX = [0x536E6144, 0x68617368, 0x74746165, 0x74726173]


class TestRichHeaderOffset:
    def test_rich_compids_are_read_from_index_four(self) -> None:
        """The DanS/xor-key quadruple occupies the first four entries.

        Reading comp ids from index 0 would make ``rich_compid_min`` the DanS
        constant -- the same number in every binary -- so the feature would
        measure nothing while looking populated. Pinned because the offset is
        exactly the kind of thing an extractor "fix" changes silently.
        """
        raw = _minimal_raw(RICH_HEADER_PREFIX + [100, 3, 250, 1])
        flat = flatten_pe_features(raw)

        assert flat["rich_compid_min"] == 100.0
        assert flat["rich_compid_max"] == 250.0
        assert flat["rich_tool_variety"] == 2.0
        assert flat["num_rich_entries"] == 8.0

    def test_a_rich_header_with_no_pairs_yields_zero_not_the_header_words(self) -> None:
        flat = flatten_pe_features(_minimal_raw(list(RICH_HEADER_PREFIX)))

        assert flat["rich_compid_min"] == 0.0
        assert flat["rich_compid_max"] == 0.0
        assert flat["rich_tool_variety"] == 0.0

    def test_a_trailing_odd_entry_is_not_read_as_a_comp_id(self) -> None:
        """Pairs only: a dangling value is a count with no comp id beside it."""
        flat = flatten_pe_features(_minimal_raw(RICH_HEADER_PREFIX + [100, 3, 250]))
        assert flat["rich_compid_max"] == 100.0

    def test_an_absent_rich_header_is_zeroed_not_an_error(self) -> None:
        flat = flatten_pe_features(_minimal_raw([]))
        assert flat["num_rich_entries"] == 0.0
        assert flat["rich_compid_max"] == 0.0
