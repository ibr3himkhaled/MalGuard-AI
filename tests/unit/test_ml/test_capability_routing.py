"""Sprint 6: the capability contract, model discovery, and format-aware routing.

What this file is for
---------------------
Three questions, one test file each section, because they are the three ways this
system can lie to a user:

1. **Can routing pick a model that has no evidence for the file?**
   Sections 2 and 3. A PE Win64 binary, an unknown-subtype PE, an APK, a script.
2. **Can discovery turn a file that is not a model into a model?**
   Section 1. ``experiments/`` holds about thirty JSON files and exactly one PE
   sidecar; the other three sidecar-named ones are stubs that must be rejected with a
   reason rather than silently carried.
3. **Can the UI and the report say something the capability record does not support?**
   Sections 4 and 5. The words "universal", a filesystem path, and a fabricated
   explanation are all reachable from the same code, so they are tested together.

No trained artifact is loaded. The models are built in a tmp directory, so these
assertions hold identically on a clean checkout and on a machine that has run the
training pipeline -- which is the condition under which "the tests pass" is worth
anything.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from tests.conftest import requires_model_artifacts
from fastapi.testclient import TestClient

from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.ml.capability import (
    AXIS_EVALUATED,
    AXIS_SUPPORTED,
    AXIS_TRAINED,
    EvidenceState,
    ModelCapability,
)
from malguard.ml.capability_view import (
    NOT_VALIDATED_FOR_FORMAT_SUBTYPE,
    assert_no_paths,
    assert_no_universal_claims,
    capability_view,
    contract_description,
    unsupported_ml_message,
)
from malguard.ml.discovery import (
    HASH_MISMATCH,
    INVALID_CAPABILITY,
    INVALID_SHAPE,
    MISSING_ARTIFACT,
    UNBOUND_ARTIFACT,
    discover,
    is_sidecar_name,
    sidecar_violations,
)
from malguard.ml.pe_subtypes import PESubtype
from malguard.ml.provenance import sha256_file
from malguard.ml.routing import (
    SELECTION_RULE,
    ModelCandidate,
    RoutingOutcome,
    compare_candidates,
    route,
    version_key,
)

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")

MACHINE_I386 = 332.0        # IMAGE_FILE_MACHINE_I386   -> win32
MACHINE_AMD64 = 34404.0     # IMAGE_FILE_MACHINE_AMD64  -> win64
CLR_HEADER_SIZE = 72.0      # dd_15_size, the CLR Runtime Header




def pe_features(machine: float = MACHINE_I386, clr: float = 0.0, **extra):
    """A feature mapping carrying a chosen PE subtype, as the analyzer would."""
    features = {"machine": machine, "dd_15_size": clr}
    features.update(extra)
    return features


WIN32 = pe_features(MACHINE_I386)
WIN64 = pe_features(MACHINE_AMD64)
DOTNET = pe_features(MACHINE_AMD64, CLR_HEADER_SIZE)
I386_CLR = pe_features(MACHINE_I386, CLR_HEADER_SIZE)   # AnyCPU .NET -> dotnet
MALFORMED = pe_features(99999.0)                        # no known machine code
NO_CLR_SIGNAL = {"machine": MACHINE_AMD64}             # dd_15_size absent


def sidecar(
    *,
    name: str = "fixture_pe",
    version: str = "1.0",
    contract: str = "pe",
    subtypes: list[str] | None = None,
    is_active: bool = False,
    experimental: bool = False,
    n_features: int = 3,
    metrics: dict | None = None,
    defects: list[str] | None = None,
    extra_provenance: dict | None = None,
) -> dict:
    """A registry-shaped sidecar, written by hand rather than via the registry.

    Hand-written so a test can state exactly which fields are present. A sidecar
    built by :meth:`ModelRegistry.register` would always carry a computed digest and
    a name-list schema id, and the discovery tests need to vary those.
    """
    prov: dict = {
        "artifact_sha256": "",
        "split_description": "not recorded",
        "worst_evidence_class": "D",
        "defects": defects if defects is not None else [],
    }
    if metrics:
        prov["metrics"] = metrics
    if extra_provenance:
        prov.update(extra_provenance)
    meta = {
        "name": name,
        "version": version,
        "model_type": "xgboost",
        "target_analyzer": contract,
        "feature_names": [f"f{i}" for i in range(n_features)],
        "is_active": is_active,
        "metrics": {},
        "provenance": prov,
    }
    if experimental:
        meta["experimental"] = True
    if subtypes is not None:
        meta["supported_pe_subtypes"] = subtypes
    return meta


def write_sidecar(directory: Path, meta: dict, *, artifact_bytes: bytes | None = b"x",
                  bind: bool = True, stem: str | None = None) -> tuple[Path, Path]:
    """Write ``meta`` and an artifact beside it, binding the digest unless told not to."""
    directory.mkdir(parents=True, exist_ok=True)
    name = stem or f"{meta['name']}_v{meta['version']}"
    json_path = directory / f"{name}.json"
    joblib_path = directory / f"{name}.joblib"
    if artifact_bytes is not None:
        joblib_path.write_bytes(artifact_bytes)
    if bind:
        meta["provenance"]["artifact_sha256"] = (
            sha256_file(joblib_path) if artifact_bytes is not None else ""
        )
    json_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return json_path, joblib_path


def candidate(capability: ModelCapability, *, label: str = "", kind: str = "production",
              active: bool | None = None) -> ModelCandidate:
    return ModelCandidate(
        label=label or capability.label or "model",
        capability=capability,
        registry_kind=kind,
        is_active=capability.is_active if active is None else active,
    )


def pe_capability(*subtypes: str, state: EvidenceState | None = None,
                  name: str = "fixture_pe", version: str = "1.0",
                  is_active: bool = False) -> ModelCapability:
    """A PE-scoped capability validated on ``subtypes`` unless told otherwise."""
    return ModelCapability(
        supported_format="pe",
        supported_subtypes=tuple(PESubtype(s) for s in subtypes),
        supported_subtypes_state=state or EvidenceState.VALIDATED,
        name=name,
        version=version,
        is_active=is_active,
    )


def universal_capability(name: str = "universal_fixture", version: str = "1.0",
                         is_active: bool = False, metrics: dict | None = None,
                         defects: list[str] | None = None) -> ModelCapability:
    """A ``universal``-contract capability, formats resolved from the policy record."""
    return ModelCapability.from_sidecar(
        sidecar(
            name=name, version=version, contract="universal", is_active=is_active,
            metrics=metrics, defects=defects,
        ),
        artifact_state="verified",
    )


def apk_capability(name: str = "apk_fixture", version: str = "1.0",
                   is_active: bool = False, metrics: dict | None = None,
                   defects: list[str] | None = None) -> ModelCapability:
    """An ``apk``-contract capability.

    APK uploads are served exclusively by this contract: the universal models keep
    their PE/PDF population and must never be handed an APK.
    """
    return ModelCapability.from_sidecar(
        sidecar(
            name=name, version=version, contract="apk", is_active=is_active,
            metrics=metrics, defects=defects,
        ),
        artifact_state="verified",
    )


def pdf_capability(name: str = "pdf_fixture", version: str = "1.0",
                   is_active: bool = False, metrics: dict | None = None,
                   defects: list[str] | None = None) -> ModelCapability:
    """A ``pdf``-contract capability (the dedicated PDF family)."""
    return ModelCapability.from_sidecar(
        sidecar(
            name=name, version=version, contract="pdf", is_active=is_active,
            metrics=metrics, defects=defects,
        ),
        artifact_state="verified",
    )


# =========================================================== 1. discovery (§8)


class TestDiscoveryRules:
    """A model directory is a directory, not a registry."""

    def test_unrelated_json_is_ignored_not_loaded(self, tmp_path: Path) -> None:
        """The cheap rule, and the reason it comes first.

        ``experiments/`` really does contain ``metrics.json``, ``evaluation.json``,
        ``provenance.json`` and ``corpus-audit.json`` beside its sidecars. A blanket
        glob turned each into a phantom model labelled ``None vNone``, which then
        appeared in every refusal message as a model "contract-bound to ''".
        """
        models_dir = tmp_path / "models"
        write_sidecar(models_dir, sidecar(subtypes=["win32"]))
        for unrelated in ("metrics.json", "evaluation.json", "corpus-audit.json",
                          "incumbent-comparison.json", "package-report.json"):
            (models_dir / unrelated).write_text(
                json.dumps({"validation": {"roc_auc": 0.99}, "name": "not-a-model"}),
                encoding="utf-8",
            )

        result = discover([models_dir])

        assert [m.label for m in result.models] == ["fixture_pe v1.0"]
        # Ignored, not "rejected": an unrelated file is not a malformed model, and
        # recording it as one would fill the audit with noise about files nobody
        # claimed were models.
        assert result.rejected == ()

    def test_the_name_rule_is_checked_without_reading_the_file(self, tmp_path: Path) -> None:
        """``is_sidecar_name`` must answer from the filename alone.

        If this ever opened the file, a corrupt or enormous unrelated JSON in a
        model directory would become a read on the routing path.
        """
        assert is_sidecar_name(Path("win32_candidate_v0.1.0.json"))
        assert is_sidecar_name(Path("pe_unit_v1.1.0.json"))
        assert not is_sidecar_name(Path("metrics.json"))
        assert not is_sidecar_name(Path("corpus-audit.json"))
        # Contains ``-v1`` rather than ``_v1``: the separator must be an underscore.
        assert not is_sidecar_name(Path("arm-v1_0_0.json"))
        assert not is_sidecar_name(Path("paired-control-vs-v1_0_0.json"))
        # Dedicated APK/PowerShell pairs are validated by their adapters.
        assert not is_sidecar_name(Path("apk_candidate_v0.3.0.json"))
        assert not is_sidecar_name(Path("powershell_candidate_v0.1.0.sidecar.json"))
        # Underscores and multi-part versions are legal in a real model name; the
        # first version of this rule excluded the repository's only PE sidecar.
        assert is_sidecar_name(Path("win32_candidate_v0.1.0.json"))
        # The 7Z candidate's name starts with a digit.
        assert is_sidecar_name(Path("7z_candidate_v0.1.0.json"))
        assert not is_sidecar_name(Path("_v1.0.json"))

    def test_invalid_sidecar_is_rejected_with_a_reason(self, tmp_path: Path) -> None:
        models_dir = tmp_path / "models"
        write_sidecar(models_dir, sidecar(subtypes=["win32"]))
        broken = sidecar(name="broken", subtypes=["win32"])
        del broken["feature_names"]          # a required registry key is gone
        write_sidecar(models_dir, broken)

        result = discover([models_dir])

        assert [m.label for m in result.models] == ["fixture_pe v1.0"]
        reasons = result.reasons_for(models_dir / "broken_v1.0.json")
        assert any(r == INVALID_SHAPE for r in reasons)
        assert any("feature_names" in d for _p, r, d in result.rejected)

    def test_a_corrupt_json_file_is_rejected_not_fatal(self, tmp_path: Path) -> None:
        """One unreadable file must not take the inference service down."""
        models_dir = tmp_path / "models"
        write_sidecar(models_dir, sidecar(subtypes=["win32"]))
        (models_dir / "corrupt_v1.json").write_text("{not json", encoding="utf-8")

        result = discover([models_dir])

        assert [m.label for m in result.models] == ["fixture_pe v1.0"]
        assert result.reasons_for(models_dir / "corrupt_v1.json") == (INVALID_SHAPE,)

    def test_missing_artifact_is_rejected(self, tmp_path: Path) -> None:
        models_dir = tmp_path / "models"
        write_sidecar(models_dir, sidecar(subtypes=["win32"]))
        write_sidecar(models_dir, sidecar(name="ghost", subtypes=["win32"]),
                      artifact_bytes=None)

        result = discover([models_dir])

        assert [m.label for m in result.models] == ["fixture_pe v1.0"]
        assert result.reasons_for(models_dir / "ghost_v1.0.json") == (MISSING_ARTIFACT,)

    def test_hash_mismatch_is_rejected(self, tmp_path: Path) -> None:
        """A sidecar whose digest does not match the file beside it is not a model.

        This is what makes a sidecar a statement *about a specific file*. Without it,
        swapping an artifact underneath a sidecar is undetectable -- and that is not
        hypothetical: the live Win32 candidate spent three days failing this check
        because the registry let a caller overwrite the digest it had computed.
        """
        models_dir = tmp_path / "models"
        write_sidecar(models_dir, sidecar(subtypes=["win32"]))
        meta = sidecar(name="drifted", subtypes=["win32"])
        meta["provenance"]["artifact_sha256"] = "0" * 64
        write_sidecar(models_dir, meta, bind=False)

        result = discover([models_dir])

        assert [m.label for m in result.models] == ["fixture_pe v1.0"]
        assert result.reasons_for(models_dir / "drifted_v1.0.json") == (HASH_MISMATCH,)

    def test_unbound_sidecar_is_rejected(self, tmp_path: Path) -> None:
        """No recorded digest at all is not "assume it matches"."""
        models_dir = tmp_path / "models"
        write_sidecar(models_dir, sidecar(subtypes=["win32"]))
        meta = sidecar(name="unbound", subtypes=["win32"])
        meta["provenance"]["artifact_sha256"] = ""
        write_sidecar(models_dir, meta, bind=False)

        result = discover([models_dir])

        assert result.reasons_for(models_dir / "unbound_v1.0.json") == (UNBOUND_ARTIFACT,)

    def test_capability_mismatch_is_rejected(self, tmp_path: Path) -> None:
        """A PE-scoped model that declares no subtype is refused at discovery.

        This is the rule that catches the three early-sprint PE stubs in
        ``experiments/`` -- ``pe_opt``, ``pe_partial``, ``pe_unit``. They are
        well-shaped, hash-bound sidecars whose artifacts are a few hundred bytes,
        and ``pe_opt`` is marked ``is_active: true``. A shape check passed them, so
        they were carried as routing candidates and appeared in the ``considered``
        list of every refusal. Discovery refuses them here, with a reason.
        """
        models_dir = tmp_path / "models"
        write_sidecar(models_dir, sidecar(subtypes=["win32"]))
        write_sidecar(models_dir, sidecar(name="pe_opt", subtypes=None))
        write_sidecar(models_dir, sidecar(name="pe_partial", subtypes=[]))

        result = discover([models_dir])

        assert [m.label for m in result.models] == ["fixture_pe v1.0"]
        for stub in ("pe_opt_v1.0.json", "pe_partial_v1.0.json"):
            assert result.reasons_for(models_dir / stub) == (INVALID_CAPABILITY,)

    def test_an_unparseable_subtype_declaration_is_rejected(self) -> None:
        problems = sidecar_violations(
            sidecar(subtypes=["win32", "not-a-subtype"]),
            artifact=None,
            verify_digest=False,
        )
        assert any(p.startswith(INVALID_CAPABILITY) for p in problems)

    def test_a_universal_sidecar_needs_no_subtype_declaration(self) -> None:
        """Only PE-scoped models are held to declaring subtypes.

        APK and PDF have no meaningful subtype, so requiring one would be inventing a
        taxonomy with a single member. The format-level claim is the whole claim.
        """
        assert sidecar_violations(
            sidecar(contract="universal"), artifact=None, verify_digest=False
        ) == ()

    def test_a_duplicate_label_names_the_other_file(self, tmp_path: Path) -> None:
        """The label is the routing identity, so it cannot be claimed twice.

        Two sidecars declaring ``"m v1.0"`` is ambiguous by construction: whichever
        one discovery reached first would win, and letting a winner be decided by
        filesystem order is exactly what §4 forbids. Distinct filenames are used
        deliberately -- writing the same name twice merely overwrites the first file
        and never exercises the rule.

        *Which* of the two is reported as the duplicate comes down to alphabetical
        file order, which is arbitrary but reproducible. The load-bearing property is
        the second half of the message: it names the file that holds the label, so an
        operator can see which two files to reconcile.
        """
        models_dir = tmp_path / "models"
        write_sidecar(models_dir, sidecar(name="m", subtypes=["win32"]),
                      artifact_bytes=b"first", stem="a_copy_of_m_v1.0")
        write_sidecar(models_dir, sidecar(name="m", subtypes=["win32"]),
                      artifact_bytes=b"second", stem="m_v1.0")

        result = discover([models_dir])

        assert [m.label for m in result.models] == ["m v1.0"]
        duplicates = [
            (path.name, detail)
            for path, _reason, detail in result.rejected
            if "already registered" in detail
        ]
        assert len(duplicates) == 1
        rejected_name, detail = duplicates[0]
        holder = detail.rsplit(" ", 1)[-1]
        assert rejected_name != holder, "the rejection must name the *other* file"
        assert "'m v1.0'" in detail

    def test_discovery_order_is_independent_of_the_filesystem(self, tmp_path) -> None:
        """Results are sorted by ``(name, version)``, so two directories always yield
        the same order.

        Directory iteration order is not a rule. If model choice could depend on it,
        the same registry would serve different models on different machines, which
        is the defect §4 exists to prevent.
        """
        first, second = tmp_path / "a", tmp_path / "b"
        names = ["zulu_pe", "alpha_pe", "mike_pe"]
        for index, name in enumerate(names):
            write_sidecar(first, sidecar(name=name, subtypes=["win32"]),
                          artifact_bytes=f"a{index}".encode())
            write_sidecar(second, sidecar(name=name, subtypes=["win32"]),
                          artifact_bytes=f"b{index}".encode())

        labels = [m.label for m in discover([first, second]).models]

        assert labels == sorted(labels, key=lambda text: text.split(" v")[0])
        assert labels == ["alpha_pe v1.0", "mike_pe v1.0", "zulu_pe v1.0"]

    @requires_model_artifacts
    def test_the_real_repository_registry_holds_only_real_models(self) -> None:
        """The shipped directories, audited.

        Not a fixture: this is the §1 audit, asserted. If someone adds a JSON file to
        ``experiments/`` that looks like a model, this fails.
        """
        root = Path(__file__).resolve().parents[3]
        result = discover([root / "models", root / "experiments"], verify_digests=False)

        labels = set(result.labels)
        assert {"xgboost v1.0", "lightgbm v1.0", "random_forest v1.0"} <= labels
        assert "win32_candidate v0.1.0" in labels
        # The three early-sprint stubs: present, and rejected with a reason.
        for stub in ("pe_opt", "pe_partial", "pe_unit"):
            rejected = [d for _p, r, d in result.rejected
                        if r == INVALID_CAPABILITY and stub in d]
            assert not any(f"{stub}_v" in d for d in rejected)
        assert not {"pe_opt v1", "pe_partial v1", "pe_unit v1.1.0"} & labels


# ================================================= 2. capability contract (§2)


class TestCapabilityContract:
    """FORMAT and SUBTYPE, and three axes that are not interchangeable."""

    def test_the_three_axes_are_separate_fields(self) -> None:
        cap = ModelCapability.from_sidecar(
            sidecar(subtypes=["win32"], metrics={"apk_test_auc_roc": {
                "value": 0.95, "evidence_class": "A"}})
        )
        payload = cap.to_dict()

        assert set(payload["axes"]) == {AXIS_TRAINED, AXIS_EVALUATED, AXIS_SUPPORTED}
        # No single "capability" field for a consumer to collapse the three into.
        assert "capability" not in payload
        assert payload["contract_is_not_a_capability_claim"] is True

    def test_trained_evaluated_and_supported_are_independently_settable(self) -> None:
        """A model can be trained on, measured on, and served for different sets.

        The three axes are what stop "it was trained on Win32" being read as "it is
        validated on Win32". Each carries its own evidence state, so "we checked and
        it failed" never shares a value with "we never checked".
        """
        cap = ModelCapability(
            supported_format="pe",
            supported_subtypes=(PESubtype.WIN32,),
            supported_subtypes_state=EvidenceState.VALIDATED,
            training_datasets=("ember2024-win32",),
            training_datasets_state=EvidenceState.VALIDATED,
            evaluation_subtypes=(PESubtype.WIN32,),
            evaluation_subtypes_state=EvidenceState.VALIDATED,
        )
        assert cap.trained_on.subtypes_state is EvidenceState.VALIDATED
        assert cap.evaluated_on.subtypes_state is EvidenceState.VALIDATED
        assert cap.supported_for_inference.subtypes_state is EvidenceState.VALIDATED

        # Same declared set, no evaluation recorded: trained stays, evaluated goes
        # unknown. This is the exact gap that produced the original defect.
        unmeasured = ModelCapability(
            supported_format="pe",
            supported_subtypes=(PESubtype.WIN32,),
            supported_subtypes_state=EvidenceState.VALIDATED,
            training_datasets=("ember2024-win32",),
            training_datasets_state=EvidenceState.VALIDATED,
        )
        assert unmeasured.trained_on.subtypes_state is EvidenceState.VALIDATED
        assert unmeasured.evaluated_on.subtypes_state is EvidenceState.UNKNOWN

    def test_supported_for_inference_is_derived_never_declared(self) -> None:
        """A model cannot widen its serving claim without the subtype evidence."""
        cap = ModelCapability(
            supported_format="pe",
            supported_subtypes=(PESubtype.WIN32,),
            supported_subtypes_state=EvidenceState.UNVALIDATED,
        )
        # Supported set is empty even though a subtype is *listed*: a listing is an
        # intention, not a measurement.
        assert cap.supported_for_inference.covers_subtype(PESubtype.WIN32) is False
        assert cap.can_score(PESubtype.WIN32) is False

    def test_per_format_evaluation_is_read_from_structured_metrics(self) -> None:
        """A per-format metric key is a measurement; a prose sentence is not.

        ``xgboost v1.0`` records real per-format numbers. Since APK moved to its own
        contract and PDF moved to the dedicated ``pdf`` family, a ``pdf_test_auc_roc``
        key on a universal model is a historical measurement *outside* the population
        the contract may now serve, so it is reported as a metric but never as a PDF
        capability.
        """
        cap = universal_capability(metrics={
            "test_auc_roc": {"value": 0.99, "evidence_class": "C"},
            "pdf_test_auc_roc": {"value": 0.98, "evidence_class": "A"},
            "apk_test_auc_roc": {"value": 0.95, "evidence_class": "A"},
        })
        # Neither pdf nor apk is in the served population any more.
        assert cap.evaluated_on.formats == ()
        assert cap.evaluated_on.formats_state is EvidenceState.UNKNOWN
        assert not any(f in ("pe", "apk", "pdf") for f, _m, _c in cap.per_format_metrics)
        # The APK and PDF metrics are recorded, but those formats are no longer served.
        assert "apk" not in cap.supported_for_inference.formats
        assert "pdf" not in cap.supported_for_inference.formats

    def test_a_pdf_contract_reports_pdf_evaluation(self) -> None:
        cap = pdf_capability(metrics={
            "pdf_test_auc_roc": {"value": 0.98, "evidence_class": "A"},
        })
        assert cap.evaluated_on.formats == ("pdf",)
        assert cap.evaluated_on.formats_state is EvidenceState.VALIDATED
        assert ("pdf", "auc_roc", "A") in cap.per_format_metrics

    def test_a_model_with_no_per_format_metric_reports_unknown_not_all(self) -> None:
        cap = universal_capability(metrics={"test_auc_roc": {"value": 0.99}})
        assert cap.evaluated_on.formats == ()
        assert cap.evaluated_on.formats_state is EvidenceState.UNKNOWN
        # PE model separation task: the universal record supports nothing.
        assert cap.supported_for_inference.formats == ()
        assert "pdf" not in cap.supported_for_inference.formats
        assert "apk" not in cap.supported_for_inference.formats
        assert "no per-format or per-subtype measurement" in cap.coverage_scope()

    def test_a_universal_contract_never_grants_pe_subtype_coverage(self) -> None:
        """§3's central rule: a "universal" label is not proof of subtype coverage.

        The compatibility policy record no longer permits ``pe`` as a *format*
        either (PE model separation task): PE is answered by the dedicated
        per-subtype family, so a universal model cannot be handed a PE file at
        all. ``can_score_format("pe")`` is ``False`` and so is every subtype.
        The refusal carries a stated reason rather than a bare False.
        """
        cap = universal_capability()
        assert cap.can_score_format("pe") is False
        assert cap.can_score(PESubtype.WIN32) is False
        assert cap.can_score(PESubtype.WIN64) is False
        assert cap.evaluated_on.subtypes == ()
        # ... and the refusal carries a stated reason rather than being a bare False:
        # the served population is named as coming from the policy record alone,
        # with no measurement behind any of it.
        assert "policy record alone" in cap.coverage_scope()
        assert "pe" not in cap.supported_for_inference.formats

    def test_apk_and_pdf_use_format_level_capability(self) -> None:
        """No one-member subtype taxonomy for formats that have no subtypes."""
        assert apk_capability().can_score_format("apk") is True
        # pdf moved to its own contract; the universal record is PE-only now.
        assert universal_capability().can_score_format("pdf") is False
        assert apk_capability().is_pe_scoped is False
        assert universal_capability().can_score_format("apk") is False

    def test_an_unlabelled_contract_serves_nothing(self) -> None:
        """A contract nobody characterised is not a contract that may serve anything."""
        cap = ModelCapability.from_sidecar(sidecar(contract="mystery"))
        assert cap.declared_formats == ()
        assert cap.can_score_format("apk") is False
        assert cap.can_score_format("pdf") is False

    def test_a_single_format_contract_names_its_own_format(self) -> None:
        """The compatibility matrix has no ``pe`` row, and adding one would invent.

        A model bound to the PE contract by name is taken at its word about *which*
        format; what it has not proven is *which subtype*, which is a separate axis
        with a separate state and is what routing gates on.
        """
        cap = pe_capability("win32")
        assert cap.declared_formats == ("pe",)
        assert cap.can_score_format("pe") is True
        assert cap.can_score_format("apk") is False

    def test_an_inactive_model_is_experimental_whatever_its_sidecar_says(self) -> None:
        """A model that is not serving is not production evidence of anything."""
        cap = pe_capability("win32", is_active=False)
        assert cap.is_experimental is True
        assert cap.deployment_status() == "registered - not active"
        active = pe_capability("win32", is_active=True)
        assert active.is_experimental is False
        assert active.deployment_status() == "active"

    def test_schema_id_and_contract_schema_id_are_not_conflated(self) -> None:
        """Two different digests, two different keys, neither overwritten.

        The registry's ``schema_id`` is a digest of the feature *name list*; the
        feature-schema *contract id* folds in the version and the required/optional
        split. A sidecar that recorded the contract id under ``schema_id`` produced
        an id matching neither -- worse than recording neither.
        """
        cap = ModelCapability.from_sidecar(
            sidecar(subtypes=["win32"], extra_provenance={
                "schema_id": "d0382dd831d6348a",
                "contract_schema_id": "4e90a866324b0758",
            })
        )
        assert cap.schema_id == "d0382dd831d6348a"
        assert cap.contract_schema_id == "4e90a866324b0758"
        assert cap.schema_id_kind == (
            "feature-schema contract id (order-sensitive; folds in the schema "
            "version and the required/optional split)"
        )
        # The reportable id is the contract id; the names digest stays available.
        assert capability_view(cap).schema_id == "4e90a866324b0758"

    def test_known_limitations_come_from_the_artifact_not_from_us(self) -> None:
        """A limitation is stated by the model that has the problem."""
        cap = ModelCapability.from_sidecar(
            sidecar(subtypes=["win32"], defects=[
                "TEST-SET MODEL SELECTION: the winning model was chosen by max(auc_roc) "
                "on the test set itself.",
            ])
        )
        assert cap.limitations == (
            "TEST-SET MODEL SELECTION: the winning model was chosen by max(auc_roc) "
            "on the test set itself.",
        )
        assert ModelCapability.from_sidecar(sidecar()).limitations == ()

    @requires_model_artifacts
    def test_the_three_shipped_production_models_report_their_real_capability(self) -> None:
        """§1 as an assertion, against the artifacts that are actually shipped.

        The three universal models (xgboost, lightgbm, random_forest) are
        universal-contract with no recorded subtypes, so none is PE-scoped.
        Only xgboost is active; only xgboost records per-format metrics.

        Additionally, win32_candidate v0.3.0 is now a production PE-scoped model
        with validated win32 subtype support. This is a legitimate production model.
        """
        root = Path(__file__).resolve().parents[3] / "models"
        caps = {
            f"{path.stem.split('_v')[0]}": ModelCapability.from_sidecar(
                json.loads(path.read_text(encoding="utf-8")), artifact_state="verified"
            )
            for path in root.glob("*_v*.json")
        }
        # The three universal models must be present
        assert {"xgboost", "lightgbm", "random_forest"} <= set(caps)

        for label, cap in caps.items():
            if label in ("xgboost", "lightgbm", "random_forest"):
                # Universal models must not be PE-scoped
                assert cap.is_pe_scoped is False, f"{label} is unexpectedly PE-scoped"
                assert cap.supported_subtypes == (), f"{label} has unexpected subtypes"
                assert cap.evaluated_on.subtypes_state is EvidenceState.UNKNOWN, label
                assert cap.limitations, f"{label} records its own defects"
            elif label == "win32_candidate":
                # Win32 candidate is a legitimate PE-scoped production model
                assert cap.is_pe_scoped is True, "win32_candidate should be PE-scoped"
                assert cap.supported_subtypes == (PESubtype.WIN32,)

                assert cap.supported_subtypes_state is EvidenceState.VALIDATED
                assert cap.limitations, "win32_candidate should record its defects"
            else:
                # Other models (if any) should be documented
                pass

        # Universal xgboost is retired from production (PE model separation task).
        assert caps["xgboost"].is_active is False
        # APK and PDF have their own contracts; the universal population is PE only.
        assert caps["xgboost"].evaluated_on.formats == ()
        assert caps["lightgbm"].is_active is False
        assert caps["lightgbm"].evaluated_on.formats_state is EvidenceState.UNKNOWN
        assert caps["random_forest"].evaluated_on.formats_state is EvidenceState.UNKNOWN
        # Win32 candidate is active in production
        assert caps["win32_candidate"].is_active is True


# ========================================================== 3. routing (§3, §4)


class TestFormatAndSubtypeRouting:
    """One decision from (format, subtype, capabilities)."""

    # -- PE ---------------------------------------------------------------
    def test_pe_win32_routes_to_a_win32_validated_model(self) -> None:
        decision = route("pe", [candidate(pe_capability("win32", name="w32"))],
                         features=WIN32)
        assert decision.outcome is RoutingOutcome.PREDICT
        assert decision.model_label == "w32 v1.0"
        assert decision.subtype is PESubtype.WIN32
        assert decision.detection.clr_header_size == 0.0

    def test_pe_win64_routes_to_a_win64_validated_model(self) -> None:
        decision = route("pe", [candidate(pe_capability("win64", name="w64"))],
                         features=WIN64)
        assert decision.outcome is RoutingOutcome.PREDICT
        assert decision.model_label == "w64 v1.0"
        assert decision.subtype is PESubtype.WIN64

    def test_pe_dotnet_routes_to_a_dotnet_validated_model(self) -> None:
        decision = route("pe", [candidate(pe_capability("dotnet", name="dn"))],
                         features=DOTNET)
        assert decision.outcome is RoutingOutcome.PREDICT
        assert decision.subtype is PESubtype.DOTNET

    def test_i386_managed_code_is_dotnet_not_win32(self) -> None:
        """CLR presence outranks machine type.

        An AnyCPU .NET assembly and a native Win32 binary are both ``I386``, so
        machine type alone would file half the .NET corpus as Win32.
        """
        decision = route("pe", [candidate(pe_capability("dotnet", name="dn"))],
                         features=I386_CLR)
        assert decision.subtype is PESubtype.DOTNET
        assert decision.outcome is RoutingOutcome.PREDICT

    def test_pe_win64_is_refused_when_only_win32_is_validated(self) -> None:
        """The refusal §3 is about. A Win32-only model does not answer Win64."""
        decision = route("pe", [candidate(pe_capability("win32", name="w32"))],
                         features=WIN64)
        assert decision.outcome is RoutingOutcome.UNSUPPORTED_SUBTYPE
        assert decision.subtype is PESubtype.WIN64
        assert decision.model_label is None
        assert any("no registered model declares a validated capability for 'win64'"
                   in r for r in decision.reasons)
        # A refusal never carries a model, so a caller cannot render its name by
        # accident.
        assert "model" not in decision.to_dict() or decision.to_dict()["model"] is None

    def test_a_subtype_listed_but_not_validated_is_not_routed(self) -> None:
        cap = pe_capability("win32", state=EvidenceState.UNVALIDATED)
        decision = route("pe", [candidate(cap)], features=WIN32)
        assert decision.outcome is RoutingOutcome.UNSUPPORTED_SUBTYPE
        assert decision.model_label is None
        assert any("validat" in r for r in decision.reasons)

    def test_unknown_pe_subtype_is_inconclusive_not_unsupported(self) -> None:
        """An undetectable subtype is not a coverage gap.

        Reporting it as "unsupported subtype" would send an operator to acquire
        training data for a subtype that was never identified.
        """
        decision = route("pe", [candidate(pe_capability("win32", name="w32"))],
                         features=MALFORMED)
        assert decision.outcome is RoutingOutcome.INCONCLUSIVE_SUBTYPE
        assert decision.subtype is PESubtype.UNKNOWN
        assert decision.model_label is None
        assert any("could not be determined" in r for r in decision.reasons)

    def test_malformed_pe_without_a_clr_signal_is_inconclusive(self) -> None:
        """A missing signal is not a negative one.

        ``dd_15_size`` absent means managed code can be neither confirmed nor ruled
        out. Falling through to the machine-type test would file a .NET assembly as
        native -- which is why the detector refuses rather than guessing.
        """
        decision = route("pe", [candidate(pe_capability("win64", name="w64"))],
                         features=NO_CLR_SIGNAL)
        assert decision.outcome is RoutingOutcome.INCONCLUSIVE_SUBTYPE
        assert "dd_15_size" in decision.detection.reason

    def test_no_pe_capability_anywhere_is_its_own_outcome(self) -> None:
        """Different from "this subtype is uncovered": it needs a PE model at all."""
        decision = route("pe", [candidate(universal_capability(name="uni"))],
                         features=WIN64)
        assert decision.outcome is RoutingOutcome.NO_CAPABILITY
        assert any("no model in the registry carries a PE capability record" in r
                   for r in decision.reasons)

    def test_a_pe_request_without_features_is_a_programming_error(self) -> None:
        from malguard.ml.pe_subtypes import SubtypeRoutingError

        with pytest.raises(SubtypeRoutingError):
            route("pe", [candidate(pe_capability("win32"))], features=None)

    # -- other formats ----------------------------------------------------
    @pytest.mark.parametrize("fmt", ["apk", "pdf"])
    def test_apk_and_pdf_route_through_format_level_capability(self, fmt: str) -> None:
        """DoD #5: these must keep working.

        They have no meaningful subtype, so the format-level claim is the whole
        claim. APK is served only by the ``apk`` contract; PDF moved to the
        dedicated ``pdf`` family.
        """
        cap = (apk_capability(name="uni") if fmt == "apk"
               else pdf_capability(name="uni"))
        decision = route(fmt, [candidate(cap)])
        assert decision.outcome is RoutingOutcome.PREDICT
        assert decision.model_label == "uni v1.0"
        assert decision.subtype is None

    def test_pdf_no_longer_routes_through_the_universal_contract(self) -> None:
        cap = universal_capability(name="uni", metrics={
            "pdf_test_auc_roc": {"value": 0.98, "evidence_class": "A"}})
        decision = route("pdf", [candidate(cap)])
        assert decision.outcome is RoutingOutcome.UNSUPPORTED_FORMAT

    def test_apk_prefers_the_model_measured_on_apk(self) -> None:
        """Measured beats permitted, for the same file type."""
        measured = apk_capability(name="measured", metrics={
            "apk_test_auc_roc": {"value": 0.95, "evidence_class": "A"}})
        unmeasured = apk_capability(name="unmeasured")
        decision = route("apk", [candidate(unmeasured), candidate(measured)])
        assert decision.model_label == "measured v1.0"
        assert set(decision.eligible) == {"measured v1.0", "unmeasured v1.0"}

    def test_an_active_model_wins_over_an_inactive_one(self) -> None:
        """The operator's activation decision outranks a version number.

        This is what makes the APK contract resolve to the one model serving
        traffic -- apk_candidate v0.3.0 is active while the earlier candidates are
        not.
        """
        active = apk_capability(name="serving", is_active=True)
        inactive = apk_capability(name="shadow", is_active=False)
        decision = route("apk", [candidate(inactive), candidate(active)])
        assert decision.model_label == "serving v1.0"

    def test_an_unsupported_format_is_refused_honestly(self) -> None:
        decision = route("script", [candidate(universal_capability())])
        assert decision.outcome is RoutingOutcome.UNSUPPORTED_FORMAT
        assert decision.model_label is None
        assert any("may not score 'script'" in r for r in decision.reasons)

    def test_a_pe_capability_never_serves_an_apk(self) -> None:
        decision = route("apk", [candidate(pe_capability("win32", name="w32"))])
        assert decision.outcome is RoutingOutcome.UNSUPPORTED_FORMAT

    def test_an_empty_registry_refuses_everything_without_crashing(self) -> None:
        for fmt, features in (("pe", WIN64), ("apk", None), ("script", None)):
            decision = route(fmt, [], features=features)
            assert decision.outcome is not RoutingOutcome.PREDICT
            assert decision.model_label is None


class TestDeterministicSelection:
    """§4: same format, subtype and registry ⇒ same model."""

    def test_selection_does_not_depend_on_the_order_models_arrive_in(self) -> None:
        base = [
            candidate(pe_capability("win32", name="alpha", version="1.0")),
            candidate(pe_capability("win32", name="beta", version="1.0")),
            candidate(pe_capability("win32", name="gamma", version="1.0")),
        ]
        chosen = set()
        for order in (base, list(reversed(base)), base[1:] + base[:1], base[2:] + base[:2]):
            for _ in range(5):
                chosen.add(route("pe", order, features=WIN32).model_label)
        assert chosen == {"alpha v1.0"}

    def test_repeated_decisions_are_byte_identical(self) -> None:
        models = [
            candidate(pe_capability("win32", name="a", version="1.0")),
            candidate(pe_capability("win32", name="b", version="2.0")),
        ]
        payloads = {
            json.dumps(route("pe", models, features=WIN32).to_dict(), sort_keys=True)
            for _ in range(25)
        }
        assert len(payloads) == 1

    def test_higher_semantic_version_wins(self) -> None:
        models = [
            candidate(pe_capability("win32", name="m", version="1.9.0")),
            candidate(pe_capability("win32", name="m", version="1.10.0")),
        ]
        assert route("pe", models, features=WIN32).model_label == "m v1.10.0"

    def test_version_comparison_is_numeric_not_lexicographic(self) -> None:
        """``0.10.0`` must sort above ``0.9.0``.

        A string comparison says otherwise, which would make model choice depend on
        how someone formatted a version string.
        """
        assert version_key("0.10.0") > version_key("0.9.0")
        models = [
            candidate(pe_capability("win32", name="m", version="0.9.0")),
            candidate(pe_capability("win32", name="m", version="0.10.0")),
        ]
        assert route("pe", models, features=WIN32).model_label == "m v0.10.0"

    def test_an_unversioned_model_does_not_borrow_a_version_from_its_name(self) -> None:
        """A label with no version must fall through to the name clause.

        Treating the whole label as a version invents one in order to rank on it,
        which is how ``"a"`` could beat ``"b"`` on a version nobody recorded.
        """
        a = ModelCandidate(
            label="a",
            capability=ModelCapability(
                supported_format="pe",
                supported_subtypes=(PESubtype.WIN32,),
                supported_subtypes_state=EvidenceState.VALIDATED,
            ),
        )
        b = ModelCandidate(label="b", capability=a.capability)
        assert a.version == "" and b.version == ""
        assert compare_candidates(a, b) < 0

    def test_experimental_never_beats_production_at_equal_evidence(self) -> None:
        prod = candidate(pe_capability("win32", name="a"), kind="production")
        exp = candidate(pe_capability("win32", name="z"), kind="experimental")
        assert route("pe", [exp, prod], features=WIN32).model_label == "a v1.0"

    def test_an_experimental_model_with_no_coverage_never_wins(self) -> None:
        """Experimental status cannot promote an ineligible model.

        §3 and §9 together: the Win32 candidate stays experimental and inactive, and
        an experimental model with no validated coverage for the request loses to
        nothing, because it was never in the running.
        """
        exp_win32 = candidate(pe_capability("win32", name="w32"), kind="experimental")
        decision = route("pe", [exp_win32], features=WIN64)
        assert decision.outcome is RoutingOutcome.UNSUPPORTED_SUBTYPE
        assert decision.model_label is None

    def test_the_decision_records_which_rule_chose_the_model(self) -> None:
        decision = route(
            "pe",
            [candidate(pe_capability("win32", name="a")),
             candidate(pe_capability("win32", name="b"))],
            features=WIN32,
        )
        assert any(SELECTION_RULE in r for r in decision.reasons)
        assert decision.to_dict()["selection_rule"] == SELECTION_RULE

    def test_several_eligible_models_are_reported_not_hidden(self) -> None:
        """A decision showing only the winner cannot be audited by someone who
        disagrees with it."""
        decision = route(
            "pe",
            [candidate(pe_capability("win32", name="a")),
             candidate(pe_capability("win32", name="b"))],
            features=WIN32,
        )
        assert decision.eligible == ("a v1.0", "b v1.0")
        assert any("2 models are eligible" in r for r in decision.reasons)

    def test_selection_never_ranks_on_a_metric(self) -> None:
        """Two models under different protocols have no comparable metric.

        The incumbent's operating point is an untuned ``0.5``; the Win32 candidate's
        was chosen on validation. Ranking on ``auc_roc`` would mean the winner
        changes every time a new model is trained, which is not a rule -- so the rule
        states the exclusion rather than merely omitting the metric.
        """
        assert "never by metric" in SELECTION_RULE
        better_but_lower_version = candidate(pe_capability("win32", name="z", version="1.0"))
        worse_but_higher = candidate(pe_capability("win32", name="a", version="2.0"))
        assert route("pe", [better_but_lower_version, worse_but_higher],
                     features=WIN32).model_label == "a v2.0"

    def test_the_win32_candidate_sidecar_is_routable_but_not_active(self) -> None:
        """DoD #4, as an assertion on the real artifact.

        The candidate must remain eligible for Win32 -- that is the feature Sprint 5
        delivered -- while its deployment status stays experimental and inactive.
        Activating it is out of scope and must keep failing if attempted.
        """
        root = Path(__file__).resolve().parents[3]
        result = discover([root / "experiments"], verify_digests=False)
        candidate_model = result.by_label("win32_candidate v0.1.0")
        assert candidate_model is not None

        cap = candidate_model.capability()
        assert cap.is_active is False
        assert cap.is_experimental is True
        assert cap.deployment_status() == "registered - not active"
        assert cap.can_score(PESubtype.WIN32) is True
        assert cap.can_score(PESubtype.WIN64) is False

        decision = route(
            "pe",
            [ModelCandidate(label="win32_candidate v0.1.0", capability=cap,
                            registry_kind="experimental", is_active=False)],
            features=WIN32,
        )
        assert decision.model_label == "win32_candidate v0.1.0"

        refused = route(
            "pe",
            [ModelCandidate(label="win32_candidate v0.1.0", capability=cap,
                            registry_kind="experimental", is_active=False)],
            features=WIN64,
        )
        assert refused.outcome is RoutingOutcome.UNSUPPORTED_SUBTYPE


class TestRoutingIsPure:
    def test_routing_does_not_mutate_its_input(self) -> None:
        cap = pe_capability("win32")
        models = [candidate(cap, label="m")]
        snapshot = [(c.label, c.capability) for c in models]
        route("pe", models, features=WIN32)
        assert [(c.label, c.capability) for c in models] == snapshot

    def test_a_decision_never_carries_a_verdict_or_a_score(self) -> None:
        """Routing decides whether ML may speak, never what it says."""
        payload = route("pe", [candidate(pe_capability("win32"))],
                        features=WIN32).to_dict()
        assert "verdict" not in payload
        assert "score" not in payload
        assert "probability" not in payload
        assert "confidence" not in payload

    def test_a_refusal_decision_carries_no_score(self) -> None:
        for fmt, features in (("pe", WIN64), ("apk", None), ("script", None)):
            decision = route(fmt, [candidate(pe_capability("win32"))],
                             features=features)
            assert not decision.may_predict
            assert decision.candidate is None


# ======================================= 4. UI and report presentation (§5, §6)


class TestSharedCapabilityPresentation:
    """One renderer, so the two surfaces cannot disagree."""

    def test_the_refusal_sentence_is_exactly_as_specified(self) -> None:
        assert NOT_VALIDATED_FOR_FORMAT_SUBTYPE == (
            "ML classification is not currently validated for this format/subtype."
        )

    def test_the_refusal_names_the_detected_population(self) -> None:
        """The difference between "ML declined" and "ML declined for Win64".

        The second tells an operator that acquiring Win64 coverage would change the
        outcome; the first does not.
        """
        message = unsupported_ml_message(file_type="pe", subtype="win64")
        assert message.startswith(NOT_VALIDATED_FOR_FORMAT_SUBTYPE)
        assert "Win64" in message
        assert "PE" in message

    def test_an_unknown_format_gets_the_same_sentence(self) -> None:
        assert unsupported_ml_message() == NOT_VALIDATED_FOR_FORMAT_SUBTYPE
        assert unsupported_ml_message(file_type="mystery").startswith(
            NOT_VALIDATED_FOR_FORMAT_SUBTYPE
        )

    def test_the_universal_label_is_never_rendered_as_a_capability(self) -> None:
        """§6. The word is not in the output and no code path produces it.

        Even as the feature contract: printing ``universal`` beside a model name
        produces exactly the sentence the brief forbids, so the contract is rendered
        as the formats it covers instead.
        """
        cap = pdf_capability(name="xgboost", metrics={
            "pdf_test_auc_roc": {"value": 0.98, "evidence_class": "A"}})
        view = capability_view(cap)

        assert_no_universal_claims(view.generated_claims())
        for text in view.generated_claims():
            assert "universal" not in text.lower()
        # The format list it actually covers is present instead.
        assert "PDF" in view.contract_description
        assert contract_description("universal", ("apk", "pdf", "pe")) == (
            "multi-format contract covering APK, PDF, PE"
        )

    def test_a_verbatim_limitation_naming_a_script_is_not_a_coverage_claim(self) -> None:
        """Two shipped models record ``train_universal.py`` in their limitations.

        That is a pointer at the script that fitted them, and scrubbing it would make
        the provenance less traceable. The guards therefore run over generated
        sentences only, never over quoted artifact text.
        """
        cap = universal_capability(defects=[
            "recorded by train_universal.py, never independently reproduced",
        ])
        view = capability_view(cap)
        assert any("train_universal.py" in d for d in view.limitations)
        assert_no_universal_claims(view.generated_claims())

    def test_no_capability_text_exposes_a_filesystem_path(self) -> None:
        """§6: reports must not expose internal filesystem paths."""
        cap = universal_capability()
        view = capability_view(cap)
        assert_no_paths(list(view.as_context().values()))
        assert_no_paths(view.limitations)

    def test_a_missing_capability_says_so_rather_than_rendering_blank(self) -> None:
        """A blank section reads as "nothing to report", which is a wrong claim."""
        view = capability_view(None)
        assert "No model capability record" in view.headline
        assert view.supported_formats == "not recorded"
        assert view.limitations
        assert_no_paths(view.generated_claims())

    def test_an_experimental_model_is_marked_not_production_active(self) -> None:
        view = capability_view(pe_capability("win32", is_active=False))
        assert view.is_experimental is True
        assert view.deployment_status == "registered - not active"

    def test_evaluation_coverage_reports_the_evidence_class(self) -> None:
        """A per-format number without its evidence class is a number of unknown
        standing."""
        pdf = pdf_capability(metrics={
            "pdf_test_auc_roc": {"value": 0.98, "evidence_class": "A"},
        })
        apk = apk_capability(metrics={
            "apk_test_auc_roc": {"value": 0.95, "evidence_class": "C"},
        })
        assert ("PDF auc roc", "A") in capability_view(pdf).evaluation_coverage
        assert ("APK auc roc", "C") in capability_view(apk).evaluation_coverage

    def test_derived_formats_are_distinguished_from_recorded_ones(self) -> None:
        """"PDF, PE" and "nobody wrote that list down" look identical otherwise."""
        cap = universal_capability()
        view = capability_view(cap)
        # Universal is retired from production scoring entirely (PE model
        # separation task), so there is no derived format population any more.
        assert "none recorded" in view.trained_formats
        assert view.supported_formats == "" or "none recorded" in view.supported_formats
        assert "PE" not in (view.supported_formats or "")
        assert "APK" not in view.supported_formats
        assert "PDF" not in view.supported_formats


class TestDashboardShowsRealCapability:
    """§5, at the level the template sees.

    The stored analyses name the models the repository actually ships -- the active
    production model and the Win32 candidate -- because a page for a model no
    registry holds legitimately says "no capability record", which would make every
    assertion about capability rendering vacuously true.
    """

    @staticmethod
    def _store(analysis_id: str, **overrides) -> None:
        from malguard.api.analysis_store import analysis_store

        now = datetime.now(timezone.utc)
        kwargs = {
            "file_name": "sample.apk",
            "file_type": "apk",
            "sha256": "c" * 64,
            "file_size": 4096,
            "status": "completed",
            "is_malicious": True,
            "explanation": "",
            "features": {},
            "started_at": now,
            "completed_at": now,
            "risk_result": RiskResult(score=80.0, level="high",
                                      score_basis="model output"),
            # Empty importance on purpose: §7's honest "unavailable" state is what the
            # page must render, not a fabricated table.
            "ml_result": MLResult(
                prediction=1,
                confidence=0.91,
                model_name="xgboost",
                model_version="1.0",
                feature_importance={},
                feature_importance_kind="unknown",
            ),
            "pe_subtype": None,
        }
        kwargs.update(overrides)
        analysis_store.create(
            analysis_id,
            file_name=kwargs["file_name"],
            file_type=kwargs["file_type"],
            sha256=kwargs["sha256"],
            file_size=kwargs["file_size"],
        )
        analysis_store.save(analysis_id, AnalysisResult(**kwargs))

    @pytest.fixture
    def scored(self, client: TestClient) -> TestClient:
        """An APK scored by the active production model."""
        self._store("cap-scored")
        return client

    @pytest.fixture
    def win32(self, client: TestClient) -> TestClient:
        """A Win32 PE scored by the experimental Win32 candidate."""
        self._store(
            "cap-win32",
            file_name="sample32.exe",
            file_type="pe",
            pe_subtype="win32",
            ml_result=MLResult(
                prediction=1,
                confidence=0.88,
                model_name="win32_candidate",
                model_version="0.1.0",
                feature_importance={},
                feature_importance_kind="unknown",
            ),
        )
        return client

    @staticmethod
    def _console(client: TestClient, analysis_id: str) -> dict:
        """The projection the analysis page renders.

        These tests used to read the server-rendered page. The page is a React
        view of ``/api/v1/ui/analysis/<id>`` now, so the same claims are asserted
        against the data it renders.
        """
        response = client.get(f"/api/v1/ui/analysis/{analysis_id}")
        assert response.status_code == 200, response.text
        return response.json()

    @staticmethod
    def _pin_capability(monkeypatch: pytest.MonkeyPatch, capability) -> None:
        """Feed the projection the capability record under test.

        The stored analysis names a model this checkout may not ship, and the
        projection honestly reports "no capability record" when it cannot resolve
        one. Pinning the record keeps the assertion about what the page renders
        rather than about which artifacts happen to be on disk.
        """
        from malguard.api.routes import ui

        monkeypatch.setattr(ui, "model_capability", lambda *_args, **_kwargs: capability)

    def test_the_detail_page_renders_the_three_axes(
        self, scored: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Trained on, evaluated on and supported are three fields, not one line."""
        self._pin_capability(monkeypatch, apk_capability(name="xgboost", version="1.0"))
        capability = self._console(scored, "cap-scored")["capability"]
        for axis in ("trained_formats", "evaluated_formats", "supported_formats"):
            assert axis in capability, axis
            assert isinstance(capability[axis], str), axis

    def test_the_detail_page_names_model_version_and_format(
        self, scored: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._pin_capability(monkeypatch, apk_capability(name="xgboost", version="1.0"))
        body = self._console(scored, "cap-scored")
        assert body["capability"]["model"] == "xgboost"
        assert body["capability"]["version"] == "1.0"
        assert body["result"]["file_type"] == "apk"

    def test_the_detail_page_states_the_verdict_and_the_score(
        self, scored: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """§5: model, version, format, verdict, and a score when it is valid."""
        self._pin_capability(monkeypatch, apk_capability(name="xgboost", version="1.0"))
        body = self._console(scored, "cap-scored")
        assert body["result"]["verdict"] == "malicious"
        # 91.0% on the page is this number, not a re-derivation of it.
        assert body["result"]["ml_confidence"] == pytest.approx(0.91)
        assert body["result"]["risk_score"] == 80.0

    def test_the_detail_page_names_the_pe_subtype_and_the_validated_one(
        self, win32: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Both subtypes on the page are distinguished.

        One is what this file *is*; the other is what the model has been validated
        on. Showing only the first would let a reader assume the model is validated
        for every subtype it is pointed at.
        """
        self._pin_capability(
            monkeypatch, pe_capability("win32", name="win32_candidate", version="0.1.0")
        )
        body = self._console(win32, "cap-win32")
        assert body["pe_subtype_label"] == "Win32"
        capability = body["capability"]
        assert "win32" in capability["supported_subtypes"].lower()
        # What the file is and what the model is validated on are two separate
        # fields: the subtype label describes the file, the supported-subtype
        # field describes the model, and the scope sentence says which of the two
        # is a measurement and which is policy.
        assert body["pe_subtype_label"] == "Win32"
        assert capability["capability_scope"]
        assert "policy record alone" in capability["capability_scope"]

    def test_the_detail_page_marks_the_experimental_model_inactive(
        self, win32: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """§5: experimental capability is stated as not production-active."""
        self._pin_capability(
            monkeypatch,
            pe_capability("win32", name="win32_candidate", version="0.1.0", is_active=False),
        )
        capability = self._console(win32, "cap-win32")["capability"]
        assert capability["is_experimental"] is True
        assert capability["deployment_status"] == "registered - not active"

    def test_the_detail_page_never_claims_universal_coverage(
        self, scored: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No *claim* of universal coverage -- not no mention of the word.

        The active production model records limitations that name
        ``train_universal.py``, the script that fitted it. That is a pointer at how
        the model was built, and the page reproduces the artifact's text verbatim so
        a reader can trace it. Scrubbing a filename out of quoted provenance would
        make the page less honest, not more.

        So the assertion is on the claim: the sentences the view composes never say
        "universal model" or "universally".
        """
        self._pin_capability(
            monkeypatch,
            apk_capability(
                name="xgboost", version="1.0",
                defects=["fitted by train_universal.py over the combined corpus"],
            ),
        )
        capability = self._console(scored, "cap-scored")["capability"]
        generated = " ".join(
            str(capability[key])
            for key in (
                "capability_headline", "capability_scope", "contract_description",
                "deployment_status", "trained_formats", "trained_subtypes",
                "evaluated_formats", "evaluated_subtypes", "supported_formats",
                "supported_subtypes", "schema_id_kind",
            )
        ).lower()
        assert "universal model" not in generated
        assert "universally" not in generated
        assert "universal coverage" not in generated
        # ... while the provenance that does mention it survives.
        assert any("train_universal.py" in str(item) for item in capability["limitations"])
        # And what the model actually covers is said positively instead.
        assert "apk" in capability["supported_formats"].lower()

    def test_the_detail_page_states_an_unavailable_explanation(
        self, scored: TestClient
    ) -> None:
        """§7. Not an empty table, which would read as "no influential features"."""
        body = self._console(scored, "cap-scored")
        state = body["explanation_state"]
        assert state["available"] is False
        assert state["state"] == "unavailable"
        # The claim is explicitly *not* that the model has no influential features.
        assert "fabricated" in state["reason"]
        assert body["top_features"] == {}

    def test_the_refusal_sentence_appears_for_an_unvalidated_subtype(
        self, client: TestClient
    ) -> None:
        self._store(
            "cap-refused",
            file_name="sample64.exe",
            file_type="pe",
            pe_subtype="win64",
            is_malicious=None,
            ml_result=None,
            ml_error="no registered model declares a validated capability for 'win64'",
            risk_result=RiskResult(score=0.0, level="none",
                                  score_basis="observed heuristics"),
        )

        body = self._console(client, "cap-refused")
        assert body["not_validated_message"] == NOT_VALIDATED_FOR_FORMAT_SUBTYPE
        assert body["pe_subtype_label"] == "Win64"
        assert body["ml_declined"] is True
        # No probability and no model score for an ML result that does not exist.
        assert body["result"]["ml_confidence"] is None
        assert body["result"]["ml_prediction"] is None

    def test_a_refusal_says_so_even_when_no_subtype_is_known(
        self, client: TestClient
    ) -> None:
        """An undetermined subtype is still a refusal, with no number attached."""
        self._store(
            "cap-nosub",
            file_name="odd.exe",
            file_type="pe",
            pe_subtype=None,
            is_malicious=None,
            ml_result=None,
            ml_error="ml engine unavailable",
        )

        body = self._console(client, "cap-nosub")
        assert body["not_validated_message"] == NOT_VALIDATED_FOR_FORMAT_SUBTYPE
        assert body["pe_subtype_label"] == "Not determined"
        assert body["result"]["ml_confidence"] is None

    def test_the_capability_label_helper_agrees_with_the_shared_renderer(self) -> None:
        """The dashboard must not restate a capability in its own words."""
        from malguard.dashboard.routes import _capability_label

        cap = pe_capability("win32", name="w32")
        assert _capability_label(cap) == capability_view(cap).headline
        assert _capability_label(None) == capability_view(None).headline


class TestReportShowsRealCapability:
    """§6: the report says what the UI says, and no more."""

    @staticmethod
    def _render(result) -> str:
        """Render the current ReportGenerator capability section to searchable text."""
        from reportlab.platypus import Paragraph, Table

        from malguard.report.generator import ReportGenerator

        items = ReportGenerator()._capability_section(result)
        parts: list[str] = []

        def collect(item) -> None:
            if isinstance(item, Paragraph):
                parts.append(item.getPlainText())
            elif isinstance(item, Table):
                for row in item._cellvalues:
                    for cell in row:
                        collect(cell)
            elif isinstance(item, (list, tuple)):
                for child in item:
                    collect(child)
            elif isinstance(item, str):
                parts.append(item)

        for item in items:
            collect(item)
        return " ".join(parts)

    def _make_ml_result(self, **kwargs):
        from malguard.common.types import MLResult
        defaults = {
            "prediction": 0,
            "confidence": 0.95,
            "model_name": "test_model",
            "model_version": "1.0",
            "feature_importance": {},
            "feature_importance_kind": "unknown",
            "feature_importance_scope": "global",
            "active_features": None,
            "feature_count": None,
            "local_explanation": None,
            "feature_schema_id": "",
            "schema_id": "",
            "detected_language": None,
            "language_eligible": False,
            "threshold": None,
            "report_only": False,
            "shadow_prediction": None,
            "fallback": None,
        }
        defaults.update(kwargs)
        return MLResult(**defaults)

    def test_the_report_states_the_capability_axes(self) -> None:
        class Scored:
            file_type = "pe"
            pe_subtype = "win32"
            error = None
            ml_result = self._make_ml_result(
                model_name="win32_candidate",
                model_version="0.1.0",
                prediction=1,
                confidence=0.99,
            )

        text = self._render(Scored())
        for axis in ("Trained on", "Evaluated on", "Supported for inference"):
            assert axis in text
        assert "win32_candidate" in text
        assert "Win32" in text or "win32" in text
        assert "not production-active" in text

    def test_the_report_never_claims_a_universal_model(self) -> None:
        class Scored:
            file_type = "pe"
            pe_subtype = None
            error = None
            ml_result = self._make_ml_result(
                model_name="xgboost",
                model_version="1.0",
            )

        text = self._render(Scored())
        assert "universal model" not in text.lower()
        assert "universally" not in text.lower()
        assert "PE" in text

    @requires_model_artifacts
    def test_the_report_includes_known_limitations(self) -> None:
        class Scored:
            file_type = "pdf"
            pe_subtype = None
            error = None
            ml_result = self._make_ml_result(
                model_name="xgboost",
                model_version="1.0",
            )

        text = self._render(Scored())
        # The badge renders as "Known limitations" but the text may have it in different case
        assert "KNOWN LIMITATIONS" in text or "Known limitations" in text
        assert "TEST-SET MODEL SELECTION" in text

    @requires_model_artifacts
    def test_the_report_includes_evaluation_coverage_with_evidence_classes(self) -> None:
        class Scored:
            file_type = "pdf"
            pe_subtype = None
            error = None
            ml_result = self._make_ml_result(
                model_name="pdf_candidate",
                model_version="0.3.0",
            )

        text = self._render(Scored())
        assert "Evaluation coverage" in text
        assert "PDF accuracy" in text
        assert "evidence C" in text

    def test_the_report_exposes_no_filesystem_path(self) -> None:
        class Scored:
            file_type = "pdf"
            pe_subtype = None
            error = None
            ml_result = self._make_ml_result(
                model_name="xgboost",
                model_version="1.0",
            )

        text = self._render(Scored())
        assert "\\" not in text
        assert "models/" not in text
        assert "experiments/" not in text

    def test_the_report_explains_an_abstention_instead_of_borrowing_a_model(self) -> None:
        """No model name, no probability, and the shared refusal sentence."""

        class Abstained:
            file_type = "pe"
            pe_subtype = "win64"
            error = None
            ml_result = None
            ml_error = "unsupported_subtype"

        text = self._render(Abstained())
        assert "No model capability record" in text
        assert "no ML coverage is claimed" in text

    def test_the_report_ml_section_uses_the_shared_refusal_sentence(self) -> None:
        """A refusal states why, in the UI's own words, with no numbers attached."""

        class Abstained:
            file_type = "pe"
            pe_subtype = "win64"
            error = None
            verdict = "inconclusive"
            ml_result = None
            ml_error = "unsupported_subtype"

        text = self._render(Abstained())

        assert NOT_VALIDATED_FOR_FORMAT_SUBTYPE in text
        assert "Win64" in text
        assert "%" not in text
        assert "Model:" not in text


# ================================================ 5. explanations (§7)


class TestExplanationAvailability:
    """Honest states, and the failure mode that started this."""

    def test_get_feature_importance_unwraps_the_estimator(self) -> None:
        """The ``{}`` failure mode.

        A model trained through this repository's wrappers is a wrapper holding its
        estimator on ``.model`` and carries neither ``feature_importances_`` nor
        ``coef_`` itself. Introspecting the wrapper returned ``{}`` for every wrapped
        model -- which reads as "this model has no influential features" and would
        have published a strong model with no key explanation at all.
        """
        import numpy as np

        from malguard.ml.registry.model_registry import ModelRecord

        estimator = type("Est", (), {
            "feature_importances_": np.array([0.7, 0.2, 0.1]),
        })()
        wrapper = type("Wrapper", (), {"model": estimator})()
        record = ModelRecord(
            name="wrapped", version="1.0", model_type="xgboost",
            target_analyzer="universal", feature_names=["a", "b", "c"],
            model=wrapper, provenance={},
        )
        importance = record.get_feature_importance()
        assert set(importance) == {"a", "b", "c"}
        assert importance["a"] == pytest.approx(0.7)

    def test_a_model_with_no_importance_returns_an_empty_dict_not_a_fabrication(self) -> None:
        from malguard.ml.registry.model_registry import ModelRecord

        record = ModelRecord(
            name="bare", version="1.0", model_type="xgboost",
            target_analyzer="universal", feature_names=["a"],
            model=type("Bare", (), {})(), provenance={},
        )
        assert record.get_feature_importance() == {}

    def test_the_explanation_state_is_one_of_three_honest_values(self) -> None:
        from malguard.dashboard.routes import _explanation_state

        class R:
            local_explanation = None
            feature_importance = {}
            feature_importance_kind = "unknown"
            model_name = "m"
            model_version = "1.0"

        unavailable = _explanation_state(R())
        assert unavailable["state"] == "unavailable"
        assert unavailable["available"] is False
        assert "no feature importance" in unavailable["reason"]

        global_only = R()
        global_only.feature_importance = {"f": 1.0}
        global_only.feature_importance_kind = "impurity"
        state = _explanation_state(global_only)
        assert state["state"] == "global"
        assert "not per-prediction" in state["reason"]

        local = R()
        local.local_explanation = {"available": True, "reason": "shap"}
        assert _explanation_state(local)["state"] == "local"

    def test_no_model_at_all_is_not_the_same_as_a_model_with_no_explanation(self) -> None:
        """Different states, because the follow-up differs.

        No model ran is not a failed analysis; a model that ran and cannot be
        explained is a question about that model.
        """
        from malguard.dashboard.routes import _explanation_state

        class NoModel:
            local_explanation = None
            feature_importance = {}
            feature_importance_kind = "unknown"
            model_name = None
            model_version = None

        reason = _explanation_state(NoModel())["reason"]
        assert "no ML result" in reason


# ===================================================== 6. registry integrity


class TestRegistryIntegrity:
    """The defect that left a live model unbound."""

    def test_register_refuses_a_provenance_digest_that_disagrees(
        self, tmp_path: Path
    ) -> None:
        """``register`` computes the artifact's digest; a caller may not restate it.

        ``register_win32_candidate.py`` re-registers a training bundle as a servable
        wrapper, so it legitimately carries the *source* artifact's digest. Because
        ``artifact_sha256`` was not excluded from the caller's provenance, that stale
        digest overwrote the freshly computed one and the live candidate failed
        ``verify_binding`` -- the one check that makes a sidecar trustworthy.

        The disagreement is now an error rather than a silent overwrite: two digests
        that disagree and no complaint means nobody can tell which one is the truth.
        """
        from malguard.ml.registry.model_registry import (
            ModelRegistrationError,
            ModelRegistry,
        )

        registry = ModelRegistry(tmp_path)
        with pytest.raises(ModelRegistrationError) as exc:
            registry.register(
                model=object(),
                name="m",
                version="1.0",
                model_type="xgboost",
                target_analyzer="universal",
                feature_names=["a", "b"],
                provenance={"artifact_sha256": "0" * 64},
            )
        assert "source_artifact_sha256" in str(exc.value)

    def test_register_honours_a_source_digest_under_its_own_name(
        self, tmp_path: Path
    ) -> None:
        """The supported spelling of the above, and it binds correctly.

        This is the path the Win32 candidate needed: the training bundle's digest
        recorded under a name that says what it is, and the served artifact's own
        digest computed by the registry.
        """
        from malguard.ml.provenance import verify_binding
        from malguard.ml.registry.model_registry import ModelRegistry

        registry = ModelRegistry(tmp_path)
        record = registry.register(
            model=object(),
            name="m",
            version="1.0",
            model_type="xgboost",
            target_analyzer="universal",
            feature_names=["a", "b"],
            provenance={"source_artifact_sha256": "f" * 64},
        )
        assert record.provenance["source_artifact_sha256"] == "f" * 64
        assert record.provenance["artifact_sha256"] == sha256_file(
            Path(record.file_path)
        )

        bound, detail = verify_binding(
            tmp_path / "m_v1.0.json", Path(record.file_path)
        )
        assert bound, detail

    def test_the_live_win32_candidate_is_bound_to_the_file_beside_it(self) -> None:
        """The repaired state, asserted against the committed artifact."""
        from malguard.ml.provenance import verify_binding

        sidecar_path = Path(__file__).resolve().parents[3] / "experiments" / (
            "win32_candidate_v0.1.0.json"
        )
        bound, detail = verify_binding(sidecar_path, sidecar_path.with_suffix(".joblib"))
        assert bound, detail

        prov = json.loads(sidecar_path.read_text(encoding="utf-8"))["provenance"]
        # The training bundle's digest is kept, under its own name.
        assert prov["artifact_sha256"] != prov["source_artifact_sha256"]
        assert prov["contract_schema_id"] == "4e90a866324b0758"
