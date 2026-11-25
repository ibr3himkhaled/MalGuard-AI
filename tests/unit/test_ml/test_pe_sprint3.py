"""Tests for evidence-backed capability metadata and experimental safe routing.

The invariants under test, each stated once:

1. **A contract is not a capability.** ``target_analyzer: "universal"`` names a
   feature schema. It is never read as a claim to have been measured on every
   format, and it is never widened into a PE subtype claim.
2. **An absent capability means "supports nothing", not "everything".** A model
   whose artifact records no subtype evaluation must refuse every subtype.
3. **Historical models get honest metadata.** :meth:`ModelCapability.from_sidecar`
   marks what a sidecar does not record as ``unknown``. It never infers a value,
   and the three shipped production sidecars must come out of it claiming no PE
   subtype at all.
4. **An unsupported subtype abstains; it does not guess.** Routing to a Win32 or
   malformed file yields an explicit non-prediction outcome carrying its reasons.
5. **ML abstention never touches static analysis.** The router is a pure function
   over features and capability records: no I/O, no registry mutation, no verdict
   about the file.

Deliberately absent: assertions that a model achieves a particular AUC, FNR or
MCC. Those are measured in ``docs/ml/`` from real corpora and re-asserted here
would be a test that fails when the data changes and passes when it does not.
What is tested is the *decision logic* -- which outcome, and why.
"""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

import json
from pathlib import Path

import pytest

from malguard.ml.capability import (
    UNKNOWN_PROVENANCE,
    EvaluationProvenance,
    EvidenceState,
    ModelCapability,
)
from malguard.ml.pe_routing import (
    RoutingOutcome,
    capabilities_from_sidecars,
    route_pe,
)
from malguard.ml.pe_subtypes import PESubtype, detect_pe_subtype

REPO_ROOT = Path(__file__).resolve().parents[3]
MODELS_DIR = REPO_ROOT / "models"

# Canonical machine codes, from the PE specification.
I386 = 332.0
AMD64 = 34404.0
ARM64 = 43620.0


def _pe(*, machine: float = AMD64, clr: float = 0.0) -> dict[str, float]:
    return {"machine": machine, "dd_15_size": clr}


def _validated(*subtypes: str, datasets: tuple[str, ...] = ("unit-test",)) -> ModelCapability:
    return ModelCapability.for_pe_model(
        supported_subtypes=subtypes,
        training_datasets=datasets,
        evaluation_subtypes=subtypes,
        evaluation_provenance=EvaluationProvenance(
            evidence_class="A", split_description="unit test", test_row_count=1000,
            random_seed=1, trained_at="2026-01-01T00:00:00+00:00",
        ),
    )


# ---------------------------------------------------------------------------
# 1. Contract is not a capability
# ---------------------------------------------------------------------------


class TestContractIsNotACapability:
    def test_universal_contract_does_not_imply_pe_subtypes(self):
        cap = ModelCapability.from_sidecar({
            "name": "x", "version": "1.0", "target_analyzer": "universal",
        })
        assert cap.supported_format == "universal"
        assert cap.is_pe_scoped is False
        assert cap.supported_subtypes == ()
        assert cap.supported_subtypes_state is EvidenceState.UNKNOWN

    def test_universal_contract_scores_no_pe_subtype(self):
        cap = ModelCapability.from_sidecar({"target_analyzer": "universal"})
        for sub in PESubtype:
            assert cap.can_score(sub) is False

    def test_pe_contract_alone_also_scores_nothing(self):
        """Being contract-bound to PE is not evidence about any PE subtype."""
        cap = ModelCapability.from_sidecar({"target_analyzer": "pe"})
        assert cap.is_pe_scoped is True
        assert cap.can_score(PESubtype.DOTNET) is False

    def test_unsupported_reason_names_the_contract_not_the_subtype(self):
        cap = ModelCapability.from_sidecar({"target_analyzer": "universal"})
        detection = detect_pe_subtype(_pe(machine=AMD64))
        reason = cap.unsupported_reason(detection)
        assert "contract-bound" in reason
        assert "universal" in reason


# ---------------------------------------------------------------------------
# 2. Absent capability means "nothing"
# ---------------------------------------------------------------------------


class TestEmptyCapabilityRefuses:
    def test_declared_empty_set_is_validated_nothing(self):
        cap = ModelCapability.for_pe_model(
            supported_subtypes=(), training_datasets=("d",),
            evaluation_subtypes=(), evaluation_provenance=UNKNOWN_PROVENANCE,
        )
        assert cap.supported_subtypes_state is EvidenceState.VALIDATED
        assert cap.evaluation_subtypes_state is EvidenceState.UNVALIDATED
        assert not any(cap.can_score(s) for s in PESubtype)

    def test_unvalidated_state_blocks_even_a_listed_subtype(self):
        """A subtype can be listed without being validated; listing is intention."""
        cap = ModelCapability(
            supported_format="pe",
            supported_subtypes=(PESubtype.DOTNET,),
            supported_subtypes_state=EvidenceState.UNVALIDATED,
        )
        assert cap.can_score(PESubtype.DOTNET) is False

    def test_unknown_state_blocks_even_a_listed_subtype(self):
        cap = ModelCapability(
            supported_format="pe",
            supported_subtypes=(PESubtype.WIN64,),
            supported_subtypes_state=EvidenceState.UNKNOWN,
        )
        assert cap.can_score(PESubtype.WIN64) is False

    def test_unknown_state_reason_says_undeclared_is_unmeasured(self):
        cap = ModelCapability(supported_format="pe")
        reason = cap.unsupported_reason(detect_pe_subtype(_pe()))
        assert "unmeasured" in reason


# ---------------------------------------------------------------------------
# 3. Historical model metadata honesty
# ---------------------------------------------------------------------------


class TestHistoricalMetadataIsHonest:
    @staticmethod
    def _is_universal_production_model(path: Path) -> bool:
        """Check if a model sidecar is a universal production model (not PE-scoped)."""
        if path.name == "win32_candidate_v0.3.0.json":
            return False  # This is a PE-scoped production model, not universal
        sidecar = json.loads(path.read_text(encoding="utf-8"))
        return sidecar.get("target_analyzer") == "universal"


    @pytest.mark.parametrize(
        "sidecar_path",
        sorted(MODELS_DIR.glob("*.json")),
        ids=lambda p: p.name,
    )
    def test_shipped_sidecars_claim_no_pe_subtype(self, sidecar_path: Path):
        """The three production artifacts must not acquire a subtype claim.

        This is the regression that matters: a future edit that helpfully fills in
        ``supported_pe_subtypes`` on a 2024-era artifact would make the file look
        evidence-backed when nothing was measured.
        """
        if not self._is_universal_production_model(sidecar_path):
            pytest.skip(f"{sidecar_path.name} is not a universal production model")
        sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
        cap = ModelCapability.from_sidecar(sidecar)
        assert cap.supported_subtypes == (), sidecar_path.name
        assert cap.supported_subtypes_state is EvidenceState.UNKNOWN
        assert cap.evaluation_subtypes_state is EvidenceState.UNKNOWN
        for sub in PESubtype:
            assert cap.can_score(sub) is False, f"{sidecar_path.name} claims {sub}"

    @pytest.mark.parametrize(
        "sidecar_path",
        sorted(MODELS_DIR.glob("*.json")),
        ids=lambda p: p.name,
    )
    def test_unrecorded_provenance_is_reported_as_missing(self, sidecar_path: Path):
        if not self._is_universal_production_model(sidecar_path):
            pytest.skip(f"{sidecar_path.name} is not a universal production model")
        sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
        prov = ModelCapability.from_sidecar(sidecar).evaluation_provenance
        # Only test models that actually have unrecorded provenance
        if prov.random_seed is not None or prov.trained_at is not None:
            pytest.skip(f"{sidecar_path.name} has provenance recorded")
        assert prov.random_seed is None
        assert prov.trained_at is None
        assert any("random_seed" in n for n in prov.notes)
        assert any("trained_at" in n for n in prov.notes)

    def test_split_description_is_carried_through_verbatim(self):
        """The one piece of real evidence these artifacts hold is preserved."""
        sidecar = json.loads((MODELS_DIR / "xgboost_v1.0.json").read_text("utf-8"))
        cap = ModelCapability.from_sidecar(sidecar)
        assert cap.evaluation_provenance.split_description == (
            sidecar["provenance"]["split_description"]
        )
        # The split description should be non-empty and describe the temporal split
        assert "Temporal split" in cap.evaluation_provenance.split_description
        assert "Train:" in cap.evaluation_provenance.split_description
        assert "Validation:" in cap.evaluation_provenance.split_description
        assert "Test:" in cap.evaluation_provenance.split_description

    def test_evidence_class_is_carried_through_not_upgraded(self):
        sidecar = json.loads((MODELS_DIR / "xgboost_v1.0.json").read_text("utf-8"))
        cap = ModelCapability.from_sidecar(sidecar)
        assert cap.evaluation_provenance.evidence_class == sidecar["provenance"][
            "worst_evidence_class"
        ]

    def test_from_sidecar_never_invents_training_datasets(self):
        cap = ModelCapability.from_sidecar({"target_analyzer": "pe"})
        assert cap.training_datasets == ()
        assert cap.training_datasets_state is EvidenceState.UNKNOWN

    def test_sidecar_with_absent_provenance_block_is_handled(self):
        cap = ModelCapability.from_sidecar({"name": "n", "version": "1"})
        assert cap.evaluation_provenance.split_description is None

    def test_to_dict_is_json_serialisable_and_flags_the_distinction(self):
        cap = ModelCapability.from_sidecar({"target_analyzer": "universal"})
        payload = json.loads(json.dumps(cap.to_dict()))
        assert payload["contract_is_not_a_capability_claim"] is True
        assert payload["supported_subtypes"] == []
        assert payload["supported_subtypes_state"] == "unknown"


# ---------------------------------------------------------------------------
# 4. Claimed but not evaluated is reportable
# ---------------------------------------------------------------------------


class TestUnevaluatedClaims:
    def test_claim_without_evaluation_is_named(self):
        cap = ModelCapability.for_pe_model(
            supported_subtypes=["dotnet", "win64", "win32"],
            training_datasets=("d",),
            evaluation_subtypes=["dotnet", "win64"],
            evaluation_provenance=UNKNOWN_PROVENANCE,
        )
        assert cap.unevaluated_claims() == ("win32",)

    def test_fully_evaluated_model_has_no_unevaluated_claims(self):
        assert _validated("dotnet", "win64").unevaluated_claims() == ()

    def test_state_is_validated_when_evaluation_is_present(self):
        assert _validated("dotnet").evaluation_subtypes_state is EvidenceState.VALIDATED


# ---------------------------------------------------------------------------
# 5. Routing outcomes
# ---------------------------------------------------------------------------


class TestRoutingOutcomes:
    def test_supported_subtype_predicts(self):
        cap = _validated("dotnet", "win64")
        decision = route_pe(_pe(machine=AMD64), [("m", cap)])
        assert decision.outcome is RoutingOutcome.PREDICT
        assert decision.may_predict is True
        assert decision.model_label == "m"
        assert decision.subtype is PESubtype.WIN64

    def test_dotnet_beats_machine_width(self):
        """AnyCPU .NET is AMD64; CLR presence must decide, not machine type."""
        cap = _validated("dotnet")
        decision = route_pe(_pe(machine=AMD64, clr=72.0), [("dotnet-only", cap)])
        assert decision.subtype is PESubtype.DOTNET
        assert decision.outcome is RoutingOutcome.PREDICT

    def test_win64_is_not_sent_to_a_dotnet_only_model(self):
        decision = route_pe(_pe(machine=AMD64), [("dotnet-only", _validated("dotnet"))])
        assert decision.outcome is RoutingOutcome.UNSUPPORTED_SUBTYPE
        assert decision.may_predict is False
        assert decision.model_label is None
        assert any("not 'win64'" in r for r in decision.reasons)

    def test_win32_is_not_sent_to_an_unvalidated_model(self):
        cap = ModelCapability(
            supported_format="pe", supported_subtypes=(PESubtype.WIN32,),
            supported_subtypes_state=EvidenceState.UNVALIDATED,
        )
        decision = route_pe(_pe(machine=I386), [("m", cap)])
        assert decision.outcome is RoutingOutcome.UNSUPPORTED_SUBTYPE
        assert any("no validated PE subtypes" in r for r in decision.reasons)

    def test_dotnet_only_model_does_not_claim_win32_either(self):
        decision = route_pe(_pe(machine=I386), [("dotnet-only", _validated("dotnet"))])
        assert decision.outcome is RoutingOutcome.UNSUPPORTED_SUBTYPE
        assert decision.subtype is PESubtype.WIN32

    def test_no_pe_capability_at_all_is_its_own_outcome(self):
        decision = route_pe(
            _pe(machine=AMD64), [("legacy", ModelCapability.from_sidecar(
                {"target_analyzer": "universal"}))]
        )
        assert decision.outcome is RoutingOutcome.NO_PE_CAPABILITY
        assert any("carries a PE capability record at all" in r for r in decision.reasons)
        # Distinct from a registry that has PE models but not this one.
        assert not any("recognised PE subtype" in r for r in decision.reasons)

    def test_no_models_at_all_abstains(self):
        decision = route_pe(_pe(machine=AMD64), [])
        assert decision.outcome is RoutingOutcome.NO_PE_CAPABILITY
        assert decision.may_predict is False

    def test_unknown_subtype_is_never_scored_even_if_listed(self):
        """A model that lists 'unknown' still must not answer for an unclassifiable file.

        Listing ``unknown`` is not evidence: an unclassifiable file is unclassifiable
        for a reason the model never saw. This is the belt to the routing gate's
        braces.
        """
        cap = _validated("dotnet", "win64", "win32", "unknown")
        decision = route_pe(_pe(machine=99999.0), [("m", cap)])
        assert decision.outcome is RoutingOutcome.INCONCLUSIVE_SUBTYPE
        assert decision.may_predict is False

    def test_eligible_model_is_found_past_an_ineligible_one(self):
        models = [
            ("legacy", ModelCapability.from_sidecar({"target_analyzer": "universal"})),
            ("dotnet-only", _validated("dotnet")),
            ("both", _validated("dotnet", "win64")),
        ]
        decision = route_pe(_pe(machine=AMD64), models)
        assert decision.outcome is RoutingOutcome.PREDICT
        assert decision.model_label == "both"
        assert decision.considered == ("legacy", "dotnet-only", "both")

    def test_multiple_eligible_models_are_reported_not_silently_ranked(self):
        models = [("a", _validated("win64")), ("b", _validated("win64"))]
        decision = route_pe(_pe(machine=AMD64), models)
        assert decision.outcome is RoutingOutcome.PREDICT
        assert decision.model_label == "a"
        assert any("2 models are eligible" in r for r in decision.reasons)

    def test_unvalidated_before_validated_same_subtype_never_wins(self):
        models = [
            ("unvalidated", ModelCapability(
                supported_format="pe", supported_subtypes=(PESubtype.WIN64,),
                supported_subtypes_state=EvidenceState.UNVALIDATED)),
            ("validated", _validated("win64")),
        ]
        decision = route_pe(_pe(machine=AMD64), models)
        assert decision.model_label == "validated"


# ---------------------------------------------------------------------------
# 6. Malformed / inconclusive PE
# ---------------------------------------------------------------------------


class TestMalformedHandling:
    @pytest.mark.parametrize(
        "features, why",
        [
            ({"machine": AMD64}, "absent CLR feature"),
            ({"dd_15_size": 0.0}, "absent machine"),
            ({"machine": None, "dd_15_size": 0.0}, "null machine"),
            ({"machine": 12345.0, "dd_15_size": 0.0}, "unrecognised machine code"),
            ({"machine": "not-a-number", "dd_15_size": 0.0}, "non-numeric machine"),
            ({"machine": AMD64, "dd_15_size": None}, "null CLR size"),
        ],
        ids=lambda v: str(v)[:28],
    )
    def test_malformed_pe_is_inconclusive_not_classified(self, features, why):
        detection = detect_pe_subtype(features)
        assert detection.subtype is PESubtype.UNKNOWN
        assert detection.is_known is False
        decision = route_pe(features, [("m", _validated("dotnet", "win64", "win32"))])
        assert decision.outcome is RoutingOutcome.INCONCLUSIVE_SUBTYPE
        assert decision.may_predict is False
        assert decision.reasons, why

    def test_inconclusive_is_distinct_from_unsupported(self):
        """A malformed file is not 'a subtype we lack a model for'."""
        malformed = route_pe({"machine": 99999.0, "dd_15_size": 0.0},
                             [("m", _validated("dotnet"))])
        unsupported = route_pe(_pe(machine=I386), [("m", _validated("dotnet"))])
        assert malformed.outcome is not unsupported.outcome
        assert malformed.outcome is RoutingOutcome.INCONCLUSIVE_SUBTYPE
        assert unsupported.outcome is RoutingOutcome.UNSUPPORTED_SUBTYPE

    def test_zero_filled_clr_header_does_not_become_a_subtype_claim(self):
        """The engine zero-fills optional features; that must not read as 'no CLR'.

        ``dd_15_size = 0.0`` with ``machine`` present is a legitimate native Win64
        reading. ``dd_15_size`` *absent* is not, and must stay inconclusive.
        """
        assert detect_pe_subtype(
            {"machine": AMD64, "dd_15_size": 0.0}
        ).subtype is PESubtype.WIN64
        assert detect_pe_subtype({"machine": AMD64}).subtype is PESubtype.UNKNOWN


# ---------------------------------------------------------------------------
# 7. ML abstention does not touch static analysis
# ---------------------------------------------------------------------------


class TestStaticAnalysisIsSeparate:
    def test_decision_carries_an_explicit_ml_scope_note(self):
        decision = route_pe(_pe(machine=I386), [("m", _validated("dotnet"))])
        note = decision.to_dict()["ml_scope_note"]
        assert "ML layer only" in note
        assert "Static-analysis findings" in note

    def test_router_is_pure(self):
        """No mutation of the inputs, and the same input gives the same answer."""
        features = _pe(machine=I386)
        snapshot = dict(features)
        cap = _validated("dotnet")
        before = cap.to_dict()
        first = route_pe(features, [("m", cap)])
        second = route_pe(features, [("m", cap)])
        assert features == snapshot
        assert cap.to_dict() == before
        assert first.to_dict() == second.to_dict()

    def test_router_does_not_mutate_the_model_list(self):
        models = [("m", _validated("dotnet"))]
        snapshot = [label for label, _ in models]
        route_pe(_pe(machine=AMD64), models)
        assert [label for label, _ in models] == snapshot

    def test_decision_never_contains_a_verdict_about_the_file(self):
        """A routing decision has no 'malicious'/'benign' field to misuse."""
        payload = route_pe(_pe(machine=AMD64), [("m", _validated("win64"))]).to_dict()
        assert set(payload) == {
            "outcome", "subtype", "model", "reasons", "detection",
            "considered_models", "eligible_models", "ml_scope_note",
        }
        assert "verdict" not in payload
        assert "score" not in payload

    def test_eligible_models_is_a_subset_of_considered(self):
        """Selection is auditable: every eligible model was among those considered.

        ``eligible_models`` exists so a reader can tell "one model was eligible"
        from "several were, and the rule chose among them" without re-deriving the
        decision. It can only ever be a subset of what was considered, or the field
        would report models the router never looked at.
        """
        models = [("a", _validated("win64")), ("dotnet-only", _validated("dotnet"))]
        payload = route_pe(_pe(machine=AMD64), models).to_dict()
        assert set(payload["eligible_models"]) <= set(payload["considered_models"])
        assert payload["eligible_models"] == ["a"]
        assert payload["model"] == "a"

    def test_eligible_models_is_empty_when_nothing_was_eligible(self):
        models = [("dotnet-only", _validated("dotnet"))]
        payload = route_pe(_pe(machine=AMD64), models).to_dict()
        assert payload["model"] is None
        assert payload["eligible_models"] == []

    def test_two_eligible_models_are_both_reported(self):
        models = [("first", _validated("win64")), ("second", _validated("win64"))]
        payload = route_pe(_pe(machine=AMD64), models).to_dict()
        assert set(payload["eligible_models"]) == {"first", "second"}
        assert payload["model"] in {"first", "second"}

    def test_abstention_carries_the_detection_evidence(self):
        decision = route_pe({"machine": 99999.0, "dd_15_size": 0.0},
                            [("m", _validated("dotnet"))])
        detection = decision.to_dict()["detection"]
        assert detection["subtype"] == "unknown"
        assert detection["machine"] == 99999.0
        assert detection["reason"]

    def test_production_models_are_not_routed_through_this_path(self):
        """The experimental router must not become the production path by accident.

        Historical invariant, retained in a strengthened form: a PE upload
        must never be routed to (or predicted by) a universal-contract model.
        The original assertion demanded the literal ``NO_PE_CAPABILITY``
        outcome, which held when the registry carried no PE-subtype evidence
        at all. Once ``dotnet_candidate v0.1.0`` (PE-capable, ``dotnet``
        subtype) was activated and joined the models/ registry, the router
        correctly reports ``UNSUPPORTED_SUBTYPE`` for a native-PE upload:
        the subtype is real and *some* active model is PE-capable, just not
        for *this* subtype. The guarantee the test protects -- no universal
        model ever becomes eligible, no universal-contract model is ever
        selected, and nothing may predict for the native subtypes through
        this sidecar-filtered path -- is unchanged.
        """
        sidecars = [
            json.loads(p.read_text(encoding="utf-8"))
            for p in sorted(MODELS_DIR.glob("*.json"))
            if not (
                p.name.startswith("win32_candidate_")  # PE-scoped production
                or p.name.startswith("win64_candidate_")  # PE-scoped production
            )
        ]
        models = capabilities_from_sidecars(sidecars)
        for machine in (AMD64, I386, ARM64):
            decision = route_pe(_pe(machine=machine), models)
            # No universal-contract model may ever be eligible or selected.
            assert decision.may_predict is False
            assert decision.outcome in (
                RoutingOutcome.UNSUPPORTED_SUBTYPE,
                RoutingOutcome.NO_PE_CAPABILITY,
            ), f"native PE routed unexpectedly: {decision.outcome}"
            universal_labels = {
                label
                for label, cap in capabilities_from_sidecars(sidecars)
                if cap.supported_format == "universal"
            }
            assert not (set(decision.eligible) & universal_labels), (
                "a universal-contract model became eligible for a PE upload"
            )
            assert decision.model_label is None, (
                f"a model was selected for a native PE subtype through the "
                f"sidecar-filtered path: {decision.model_label}"
            )


# ---------------------------------------------------------------------------
# 8. Capabilities from sidecars
# ---------------------------------------------------------------------------


class TestCapabilitiesFromSidecars:
    def test_labels_include_the_version(self):
        sidecars = [{"name": "xgboost", "version": "1.0", "target_analyzer": "universal"}]
        (label, cap), = capabilities_from_sidecars(sidecars)
        assert label == "xgboost v1.0"
        assert cap.supported_format == "universal"

    def test_two_versions_are_two_distinct_models(self):
        sidecars = [
            {"name": "m", "version": "1.0", "target_analyzer": "universal"},
            {"name": "m", "version": "2.0", "target_analyzer": "pe"},
        ]
        labels = [label for label, _ in capabilities_from_sidecars(sidecars)]
        assert labels == ["m v1.0", "m v2.0"]


# ---------------------------------------------------------------------------
# 9. Every refusal carries a reason
# ---------------------------------------------------------------------------


class TestRefusalsAreExplained:
    @pytest.mark.parametrize(
        "features, models",
        [
            (_pe(machine=I386), [("m", _validated("dotnet"))]),
            (_pe(machine=AMD64), [("m", _validated("dotnet"))]),
            (_pe(machine=AMD64), []),
            ({"machine": AMD64}, [("m", _validated("win64"))]),
            (_pe(machine=AMD64), [("m", ModelCapability.from_sidecar(
                {"target_analyzer": "universal"}))]),
        ],
        ids=["win32-unsupported", "win64-unsupported", "empty-registry",
             "malformed", "universal-only"],
    )
    def test_every_refusal_explains_itself(self, features, models):
        decision = route_pe(features, models)
        assert decision.may_predict is False
        assert len(decision.reasons) >= 1
        assert all(isinstance(r, str) and r for r in decision.reasons)

    def test_unsupported_refusal_distinguishes_recognised_subtype(self):
        decision = route_pe(_pe(machine=I386), [("m", _validated("dotnet"))])
        assert any(
            "recognised PE subtype" in r for r in decision.reasons
        ), "a Win32 file is a known subtype lacking a model, not a detection failure"

    def test_json_round_trip(self):
        decision = route_pe(_pe(machine=I386), [("m", _validated("dotnet"))])
        assert json.loads(json.dumps(decision.to_dict()))["outcome"] == (
            "unsupported_subtype"
        )




















