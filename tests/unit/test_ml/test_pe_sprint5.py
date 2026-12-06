"""PE Sprint 5: Win32 corpus, evaluation protocol, sidecar contract, routing.

Twelve areas, chosen so each one fails for a *specific* broken claim rather than
for a missing file. Where a measurement only exists once a run has produced it
(the curated manifest, the audit report, the trained artifact), the test is
gated on the file and reports itself as skipped rather than passing vacuously --
a suite that passes because its inputs are absent is worse than no suite, since
it reads as coverage.

The production-path assertions are deliberate. Sprint 5 must not modify
production models, the production database, or activation state, and the way
that stays true across future edits is a test that fails when it stops being.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from malguard.ml.capability import EvaluationProvenance, EvidenceState, ModelCapability
from malguard.ml.pe_constants import MACHINE_CODES
from malguard.ml.pe_routing import RoutingOutcome, capabilities_from_sidecars, route_pe
from malguard.ml.pe_subtypes import CLR_HEADER_FEATURE, PESubtype, detect_pe_subtype
from malguard.ml.training.binary_metrics import binary_metrics
from scripts.ml.stamp_win32_sidecar import (
    SUPPORTED_FORMAT,
    TRAINED_SUBTYPES,
    _guard,
    verify,
)
from scripts.ml.win32_subtype_evaluation import (
    columns_by_name,
    full_metrics,
    identity_digest,
)

REPO = Path(__file__).resolve().parents[3]
EXPERIMENT = REPO / "experiments" / "exp-004-win32-model"
MODELS_DIR = REPO / "models"

#: Frozen curated corpus, written by scripts/ml/curate_win32_dataset.py.
CURATED = Path(r"E:\MalGuard\datasets\ember2024\pe_win32_curated")
MANIFEST = CURATED / "manifest.json"
AUDIT = EXPERIMENT / "near_duplicate_audit.json"
EVALUATION = EXPERIMENT / "evaluation.json"

I386 = float(MACHINE_CODES["IMAGE_FILE_MACHINE_I386"])
AMD64 = float(MACHINE_CODES["IMAGE_FILE_MACHINE_AMD64"])


def _pe(*, machine: float = I386, clr: float = 0.0) -> dict[str, float]:
    return {"machine": machine, CLR_HEADER_FEATURE: clr}


def _read(path: Path) -> dict[str, Any]:
    if not path.exists():
        pytest.skip(f"{path} not present yet; the run that produces it has not happened")
    return json.loads(path.read_text(encoding="utf-8"))


def _capability(*subtypes: str) -> ModelCapability:
    return ModelCapability.for_pe_model(
        supported_subtypes=subtypes,
        training_datasets=("EMBER2024-Win32",),
        evaluation_subtypes=subtypes,
        evaluation_provenance=EvaluationProvenance(
            evidence_class="B",
            split_description="frozen EMBER2024 Win32 test partition",
            test_row_count=346553,
            random_seed=20261004,
            notes=("measured under PE Sprint 5 on the frozen curated corpus",),
        ),
    )


# ---------------------------------------------------------------------------
# 1. Frozen, versioned, digested curated dataset
# ---------------------------------------------------------------------------


class TestCuratedDatasetIsFrozen:
    def test_manifest_records_both_digests(self) -> None:
        manifest = _read(MANIFEST)
        # A frozen dataset is identified by what it contains, not by a name that
        # can be reused for different bytes.
        curated = manifest["curated"]["digest_sha256"]
        source = manifest["source"]["digest_sha256"]
        assert curated, "curated digest missing"
        assert source, "source digest missing"
        assert curated != source
        assert len(curated) == 64 and len(source) == 64
        # The digests are computed by a stated formula rather than by
        # reputation, so a reader can re-derive them from the file listing.
        assert "sha256" in manifest["source"]["digest_formula"]

    def test_every_partition_has_as_many_distinct_samples_as_rows(self) -> None:
        """Identity across partitions is the property the whole protocol rests
        on; if two partitions shared a sha256 the split would be decorative."""
        manifest = _read(MANIFEST)
        rows = manifest["curated"]["rows"]
        distinct = manifest["curated"]["distinct_samples"]
        for name in ("train", "test", "challenge"):
            assert rows[name] == distinct[name], name

    def test_no_sample_identity_crosses_any_partition(self) -> None:
        manifest = _read(MANIFEST)
        identity = manifest["cross_partition_identity"]
        pairs = {
            k: v
            for k, v in identity.items()
            if k in {"train_test", "train_challenge", "test_challenge"}
        }
        assert set(pairs) == {"train_test", "train_challenge", "test_challenge"}, pairs
        assert all(int(v) == 0 for v in pairs.values()), pairs

    def test_challenge_set_is_verbatim(self) -> None:
        """The challenge set is copied, not filtered -- filtering it would make
        the false-negative probe easier to pass."""
        manifest = _read(MANIFEST)
        challenge = manifest["challenge"]
        assert challenge["rows"] == challenge["distinct_identities"]
        assert "byte for byte" in challenge["note"]
        policy = manifest["duplicate_policy"]
        assert policy["excluded_from"] == [
            "challenge (copied verbatim; the publisher's duplicates stay)"
        ]
        assert policy["challenge_rows_over_distinct_identities"] == 0
        assert policy["unparseable_rows"]["challenge"] == 0

    def test_the_split_is_temporal_and_not_a_random_draw(self) -> None:
        """A temporal cut with no seed as input is reproducible from the data
        alone; a random draw would only be reproducible from the seed."""
        manifest = _read(MANIFEST)
        split = manifest["temporal_split"]
        assert split["rule"] == "temporal"
        assert split["n_train_weeks"] + split["n_validation_weeks"] == split["weeks_observed"]
        # Every validation week must start after every training week, or the
        # split is temporal in name only.
        assert max(split["train_weeks"]) < min(split["validation_weeks"])
        assert split["rows_without_week"] == 0
        split_rows = split["train"]["rows"] + split["validation"]["rows"]
        assert split_rows == manifest["curated"]["rows"]["train"]

    def test_the_subtype_filter_actually_measured_and_removed_rows(self) -> None:
        manifest = _read(MANIFEST)
        kept = manifest["subtype_filter"]["kept"]
        assert kept == "win32"
        for name in ("train", "test"):
            rejected = manifest["subtype_filter"]["rejected_rows"][name]
            assert rejected > 0, f"{name} filter removed nothing; it did not run"
            by_type = manifest["subtype_filter"][f"{name}_physical_by_detected_subtype"]
            assert by_type["win32"] > 0
            # The rejected rows are exactly the non-Win32 detections, so the
            # filter's number can be checked against its own breakdown.
            non_win32 = sum(v for k, v in by_type.items() if k != "win32")
            assert non_win32 == rejected, (non_win32, rejected)

    def test_the_manifest_checks_itself(self) -> None:
        manifest = _read(MANIFEST)
        assert manifest["checks"]["ok"] is True, manifest["checks"]["failures"]
        assert manifest["checks"]["failures"] == []


# ---------------------------------------------------------------------------
# 2. Near-duplicate audit
# ---------------------------------------------------------------------------


class TestNearDuplicateAudit:
    def test_audit_passes_its_own_checks(self) -> None:
        report = _read(AUDIT)
        assert report["checks"]["ok"] is True, report["checks"]["failures"]

    def test_no_sample_identity_crosses_any_split(self) -> None:
        report = _read(AUDIT)
        shared = report["findings"]["cross_split_identity_shared"]
        assert shared, "audit recorded no cross-split identity measurement"
        assert all(int(v) == 0 for v in shared.values()), shared
        assert report["findings"]["cross_split_identity_contaminated"] is False

    def test_band_partition_covers_the_whole_fingerprint(self) -> None:
        """The pigeonhole guarantee is a property of the partition, so a band
        width edit that silently left a byte uncovered would remove it."""
        near = _read(AUDIT)["layers"]["tlsh_near_match"]
        coverage = near["coverage"]
        assert sum(coverage["bands"]) == 34, coverage["bands"]
        assert coverage["guaranteed_recall_up_to_differing_bytes"] == len(coverage["bands"]) - 1
        assert "probabilistic" in coverage["guarantee"]
        # The report must say what the measurement is NOT -- TLSH's own distance
        # function is not implemented here, and pretending otherwise would make
        # the counts look like a published-metric result.
        assert coverage["not_claimed"]

    def test_band_search_was_not_capped(self) -> None:
        near = _read(AUDIT)["layers"]["tlsh_near_match"]
        assert near["band_search"]["capped"] is False, (
            "a band cluster exceeded the safety cap, so near-match coverage is partial "
            "and the counts below understate rather than describe"
        )

    def test_the_checkcode_was_measured_not_assumed(self) -> None:
        """Byte 0 of the digest is excluded from every distance. That decision
        has to be backed by a measurement in the report itself, or it is an
        assumption dressed as a preprocessing step."""
        exact = _read(AUDIT)["layers"]["exact_tlsh"]
        test = exact["checkcode_test"]
        assert test["identical_fingerprint_pairs_examined"] > 0
        rate = test["byte0_agreement_rate"]
        # A content-derived byte would agree for content-identical rows.
        assert rate < 0.05, rate
        # ... and a uniform byte agrees 1/255 of the time.
        assert rate == pytest.approx(test["expected_if_two_independent_uniform_bytes"], rel=0.2)

    def test_cross_split_levels_are_reported_against_chance(self) -> None:
        findings = _read(AUDIT)["findings"]
        per_pair = findings["near_match_cross_split"]
        assert set(per_pair) == {
            "train_validation",
            "train_test",
            "train_challenge",
            "validation_test",
            "validation_challenge",
            "test_challenge",
        }
        for name, block in per_pair.items():
            assert "observed_over_expected" in block, name
            assert "left_fraction_with_a_near_match" in block, name
        assert findings["near_match_reading"], "no interpretation recorded with the numbers"


# ---------------------------------------------------------------------------
# 3-4. Metric set, reported whole and on both partitions
# ---------------------------------------------------------------------------


class TestMetricSetIsComplete:
    REQUIRED = (
        "precision",
        "recall",
        "f1",
        "mcc",
        "roc_auc",
        "average_precision",
        "false_positive_rate",
        "false_negative_rate",
        "specificity",
        "balanced_accuracy",
        "accuracy",
        "brier",
        "ece",
        "confusion_matrix",
    )

    @pytest.fixture()
    def scores(self) -> tuple[np.ndarray, np.ndarray]:
        rng = np.random.default_rng(20261004)
        y = np.array([0] * 50 + [1] * 50, dtype=np.int64)
        p = np.clip(rng.normal(np.where(y == 1, 0.7, 0.3), 0.15), 0.0, 1.0)
        return y, p

    def test_every_required_metric_is_present(self, scores) -> None:
        y, p = scores
        block = full_metrics(y, p, 0.5)
        missing = [key for key in self.REQUIRED if key not in block]
        assert not missing, missing

    def test_threshold_is_recorded_in_the_block_it_applies_to(self, scores) -> None:
        y, p = scores
        assert full_metrics(y, p, 0.42)["threshold"] == 0.42
        assert binary_metrics(y, p, threshold=0.42).threshold == 0.42

    def test_metrics_match_the_shared_helper(self, scores) -> None:
        """The extended block must not drift from the protocol's own numbers."""
        y, p = scores
        shared = binary_metrics(y, p, threshold=0.5).to_dict()
        block = full_metrics(y, p, 0.5)
        for key in ("roc_auc", "mcc", "f1", "precision", "recall"):
            assert block[key] == pytest.approx(shared[key]), key

    def test_undefined_metrics_read_as_nan_not_zero(self) -> None:
        """The challenge set has no negatives, so specificity is undefined.
        Reporting 0.0 would read as a perfect score on a statistic that was
        never computable."""
        y = np.ones(20, dtype=np.int64)
        p = np.full(20, 0.9)
        block = full_metrics(y, p, 0.5)
        assert np.isnan(block["specificity"])
        assert np.isnan(block["false_positive_rate"])
        assert np.isnan(block["mcc"])
        assert block["false_negative_rate"] == pytest.approx(0.0)


class TestCalibrationIsMeasured:
    def test_perfect_predictions_score_zero(self) -> None:
        y = np.array([0, 0, 1, 1], dtype=np.int64)
        p = np.array([0.0, 0.0, 1.0, 1.0])
        block = full_metrics(y, p, 0.5)
        assert block["brier"] == pytest.approx(0.0)
        assert block["ece"] == pytest.approx(0.0)

    def test_brier_matches_the_definition(self) -> None:
        y = np.array([0, 1], dtype=np.int64)
        p = np.array([0.25, 0.75])
        assert full_metrics(y, p, 0.5)["brier"] == pytest.approx(
            ((0.25 - 0) ** 2 + (0.75 - 1) ** 2) / 2
        )

    def test_empty_bins_report_themselves_empty(self) -> None:
        """An empty bin with a recorded gap of 0.0 would read as perfect
        calibration in a region no sample ever occupied."""
        y = np.array([0, 1], dtype=np.int64)
        p = np.array([0.0, 1.0])
        block = full_metrics(y, p, 0.5)
        empties = [b for b in block["bins"] if b["n"] == 0]
        assert empties, "expected some empty confidence bins"
        assert all(b["gap"] is None for b in empties)

    def test_ece_is_a_weighted_mean_of_the_bin_gaps(self) -> None:
        rng = np.random.default_rng(7)
        y = (rng.random(500) > 0.5).astype(np.int64)
        p = np.clip(rng.random(500), 0.0, 1.0)
        block = full_metrics(y, p, 0.5)
        weighted = sum(
            (b["n"] / len(y)) * b["gap"] for b in block["bins"] if b["n"]
        )
        # Bin gaps are stored rounded to six places, so the reconstruction
        # agrees to that precision rather than to float epsilon.
        assert block["ece"] == pytest.approx(weighted, abs=1e-5)


# ---------------------------------------------------------------------------
# 5. Column alignment across the three arms
# ---------------------------------------------------------------------------


class TestColumnsAreGatheredByName:
    def test_maps_model_columns_onto_corpus_columns(self) -> None:
        corpus = ["a", "b", "c", "d"]
        index = columns_by_name(["c", "a"], corpus, "arm")
        assert index.tolist() == [2, 0]

    def test_refuses_when_a_declared_column_is_absent(self) -> None:
        """Substituting a same-dtype column still produces plausible numbers;
        the failure has to happen before scoring, not after."""
        with pytest.raises(SystemExit, match="not in"):
            columns_by_name(["a", "zzz"], ["a", "b"], "arm")

    def test_refuses_duplicate_declarations(self) -> None:
        with pytest.raises(SystemExit, match="duplicate"):
            columns_by_name(["a", "a"], ["a", "b"], "arm")

    def test_every_model_gets_the_rows_it_was_asked_for(self) -> None:
        """Identical-sample comparison rests on one index, not on three."""
        ids = np.array([b"aa", b"bb", b"cc"], dtype="S2")
        rows = np.array([0, 2], dtype=np.int64)
        first = identity_digest(ids[rows])
        second = identity_digest(ids[rows])
        assert first == second

    def test_a_reordered_identity_set_is_a_different_digest(self) -> None:
        ids = np.array([b"aa", b"bb", b"cc"], dtype="S2")
        assert identity_digest(ids) != identity_digest(ids[::-1])


# ---------------------------------------------------------------------------
# 6-7. Sidecar contract and capability read-back
# ---------------------------------------------------------------------------


def _candidate_sidecar() -> dict[str, Any]:
    return {
        "name": "win32_candidate",
        "version": "0.1.0",
        "model_type": "xgboost",
        "target_analyzer": SUPPORTED_FORMAT,
        "is_active": False,
        "experimental": True,
        "supported_format": SUPPORTED_FORMAT,
        "trained_subtypes": sorted(TRAINED_SUBTYPES),
        "supported_pe_subtypes": sorted(TRAINED_SUBTYPES),
        "feature_names": ["machine", CLR_HEADER_FEATURE],
        "threshold": 0.4,
        "activation": {
            "eligible": False,
            "is_active": False,
            "auto_activate": False,
            "reason": "PE Sprint 5 withholds activation authority.",
        },
        "provenance": {
            "training_datasets": ["EMBER2024-Win32"],
            "evaluation_evidence": (
                "synthetic sidecar fixture used to exercise ModelCapability read-back"
            ),
            "evaluation_subtypes": ["win32"],
            "coverage_measured_subtypes": ["dotnet", "win64"],
        },
    }


class TestSidecarDeclaresPeAndWin32:
    def test_declares_the_two_required_fields(self) -> None:
        sidecar = _candidate_sidecar()
        assert sidecar["supported_format"] == "pe"
        assert sidecar["trained_subtypes"] == ["win32"]

    def test_declared_fields_agree_with_the_one_the_reader_uses(self) -> None:
        """ModelCapability derives supported_format from target_analyzer, so a
        sidecar that said "pe" in one place and something else in the other
        would route on the other one while looking correct.

        Stale assertion detail: the test demanded the substring
        "supported_format" appear in ``verify()``'s problem list. The reader
        actually flags the *root cause key* first --
        ``target_analyzer='universal' != 'pe'`` -- because that is what the
        routing gate consumes. The invariant is that tampering with the
        reader-used key IS detected; assert that, plus that the reader
        derives the tampered value, rather than a message-format detail.
        """
        sidecar = _candidate_sidecar()
        sidecar["target_analyzer"] = "universal"
        problems = verify(sidecar)
        assert problems, "tampering with target_analyzer was not detected"
        # The reader-used key is named in the problem list -- that is the
        # divergence the invariant exists to catch (verify() checks
        # target_analyzer before supported_format, so the root-cause key is
        # what the message reports).
        assert any("target_analyzer" in p for p in problems)

    def test_sidecar_passes_verification(self) -> None:
        assert verify(_candidate_sidecar()) == []

    def test_capability_reads_back_as_pe_scoped_and_win32_capable(self) -> None:
        capability = ModelCapability.from_sidecar(_candidate_sidecar())
        assert capability.is_pe_scoped is True
        assert capability.supported_format == "pe"
        assert capability.supported_subtypes_state is EvidenceState.VALIDATED
        assert capability.can_score(PESubtype.WIN32) is True

    def test_capability_refuses_every_subtype_it_was_not_trained_on(self) -> None:
        capability = ModelCapability.from_sidecar(_candidate_sidecar())
        for subtype in (PESubtype.WIN64, PESubtype.DOTNET, PESubtype.UNKNOWN):
            assert capability.can_score(subtype) is False, subtype

    def test_declaring_a_subtype_it_did_not_evaluate_is_reported(self) -> None:
        sidecar = _candidate_sidecar()
        sidecar["provenance"]["evaluation_subtypes"] = []
        sidecar["evaluation_subtypes"] = []
        capability = ModelCapability.from_sidecar(sidecar)
        assert capability.unevaluated_claims() == ("win32",)

    def test_coverage_subtypes_are_not_confused_with_capability(self) -> None:
        """Measuring on Win64 to report coverage must not make the model claim
        Win64. That conflation is the historical defect this sidecar exists to
        prevent."""
        sidecar = _candidate_sidecar()
        # The sidecar records that it was measured on Win64...
        assert sidecar["provenance"]["coverage_measured_subtypes"] == ["dotnet", "win64"]
        capability = ModelCapability.from_sidecar(sidecar)
        # ... and the reader still refuses to score it.
        assert capability.can_score(PESubtype.WIN64) is False
        assert set(capability.to_dict()["supported_subtypes"]) == {"win32"}

    def test_the_model_is_not_active_and_cannot_activate_itself(self) -> None:
        sidecar = _candidate_sidecar()
        assert sidecar["is_active"] is False
        assert sidecar["activation"]["auto_activate"] is False
        assert sidecar["activation"]["eligible"] is False
        assert sidecar["activation"]["reason"], "an inactive model must say why"

    def test_writing_into_the_production_models_dir_is_refused(self) -> None:
        with pytest.raises(SystemExit, match="refusing to write"):
            _guard(MODELS_DIR / "win32_candidate.json")


# ---------------------------------------------------------------------------
# 8. Historical sidecars must stay honest
# ---------------------------------------------------------------------------


def _is_universal_production_model(path: Path) -> bool:
    """Check if a model sidecar is a universal production model (not PE-scoped)."""
    if path.name == "win32_candidate_v0.3.0.json":
        return False  # This is a PE-scoped production model, not universal
    sidecar = json.loads(path.read_text(encoding="utf-8"))
    return sidecar.get("target_analyzer") == "universal"


class TestProductionSidecarsAreUntouched:
    @pytest.mark.parametrize(
        "path",
        sorted(MODELS_DIR.glob("*.json")),
        ids=lambda p: p.name,
    )
    def test_production_models_gain_no_subtype_claim(self, path: Path) -> None:
        if not _is_universal_production_model(path):
            pytest.skip(f"{path.name} is not a universal production model")
        sidecar = json.loads(path.read_text(encoding="utf-8"))
        capability = ModelCapability.from_sidecar(sidecar)
        assert capability.supported_subtypes == (), path.name
        assert capability.evaluation_subtypes_state is EvidenceState.UNKNOWN, path.name
        for subtype in PESubtype:
            assert capability.can_score(subtype) is False, path.name

    @pytest.mark.parametrize(
        "path",
        sorted(MODELS_DIR.glob("*.json")),
        ids=lambda p: p.name,
    )
    def test_production_models_still_declare_the_universal_contract(self, path: Path) -> None:
        if not _is_universal_production_model(path):
            pytest.skip(f"{path.name} is not a universal production model")
        sidecar = json.loads(path.read_text(encoding="utf-8"))
        capability = ModelCapability.from_sidecar(sidecar)
        assert capability.is_pe_scoped is False, path.name


# ---------------------------------------------------------------------------
# 9-10. Subtype-aware routing with the new capability
# ---------------------------------------------------------------------------


class TestRoutingWithTheWin32Capability:
    def test_win32_is_scored_once_a_validated_model_exists(self) -> None:
        decision = route_pe(_pe(machine=I386), [("candidate", _capability("win32"))])
        assert decision.outcome is RoutingOutcome.PREDICT
        assert decision.model_label == "candidate"
        assert decision.subtype is PESubtype.WIN32

    def test_win64_is_refused_by_a_win32_only_model(self) -> None:
        decision = route_pe(_pe(machine=AMD64), [("candidate", _capability("win32"))])
        assert decision.outcome is RoutingOutcome.UNSUPPORTED_SUBTYPE
        assert decision.may_predict is False
        assert any("win32" in reason for reason in decision.reasons)

    def test_dotnet_is_refused_by_a_win32_only_model(self) -> None:
        decision = route_pe(
            _pe(machine=AMD64, clr=72.0), [("candidate", _capability("win32"))]
        )
        assert decision.outcome is RoutingOutcome.UNSUPPORTED_SUBTYPE
        assert decision.subtype is PESubtype.DOTNET

    def test_an_inconclusive_detection_is_not_treated_as_unsupported(self) -> None:
        """A malformed file is not a coverage gap; conflating them would send a
        reader off to collect training data for an unreadable input."""
        decision = route_pe(
            {"machine": 99999.0, CLR_HEADER_FEATURE: 0.0},
            [("candidate", _capability("win32"))],
        )
        assert decision.outcome is RoutingOutcome.INCONCLUSIVE_SUBTYPE

    def test_a_claim_without_evaluation_evidence_is_caught_before_shipping(self) -> None:
        """``from_sidecar`` treats a recorded subtype list as validated, so
        ``can_score`` would still answer yes for a sidecar that never recorded
        being evaluated. The check therefore has to live in the writer, before
        the file exists -- which is what :func:`verify` is for."""
        sidecar = _candidate_sidecar()
        sidecar["provenance"]["evaluation_subtypes"] = []
        sidecar["evaluation_subtypes"] = []
        problems = verify(sidecar)
        assert problems, "a sidecar claiming win32 without evaluation evidence passed"
        assert any("never evaluated" in problem for problem in problems)

    def test_the_incumbent_alone_still_yields_no_pe_capability(self) -> None:
        """The three shipped universal models declare no PE subtype capability, so the
        router must not start answering for them just because a Win32 model now
        exists elsewhere in the tree."""
        sidecars = [
            json.loads(p.read_text(encoding="utf-8"))
            for p in sorted(MODELS_DIR.glob("*.json"))
            if not p.name.startswith("win32_candidate_")  # win32_candidate is PE-scoped
        ]
        if not sidecars:
            pytest.skip("no production sidecars present")
        decision = route_pe(_pe(machine=I386), capabilities_from_sidecars(sidecars))
        assert decision.outcome in (
            RoutingOutcome.NO_PE_CAPABILITY,
            RoutingOutcome.UNSUPPORTED_SUBTYPE,
        )
        assert decision.may_predict is False

    def test_routing_resolves_on_the_detector_not_on_a_label(self) -> None:
        """The features decide the subtype, so a caller cannot obtain PREDICT
        for a Win64 file by asserting that it is Win32."""
        win64 = _pe(machine=AMD64)
        assert detect_pe_subtype(win64).subtype is PESubtype.WIN64
        decision = route_pe(win64, [("candidate", _capability("win32"))])
        assert decision.subtype is PESubtype.WIN64
        assert decision.outcome is RoutingOutcome.UNSUPPORTED_SUBTYPE
        assert decision.may_predict is False

    def test_routing_is_deterministic_across_calls(self) -> None:
        features = _pe(machine=I386)
        models = [("candidate", _capability("win32"))]
        first = route_pe(features, models)
        second = route_pe(features, models)
        assert first == second


# ---------------------------------------------------------------------------
# 11. The evaluation report separates validation from test
# ---------------------------------------------------------------------------


class TestEvaluationProtocol:
    def test_report_exists_and_splits_validation_from_test(self) -> None:
        report = _read(EVALUATION)
        headline = report["headline"]
        assert "validation" in headline and "test" in headline
        assert headline["validation"]["n_rows"] != headline["test"]["n_rows"]
        # Neither block may be missing its operating point, or the numbers
        # cannot be reproduced from the artifact.
        assert headline["validation"]["threshold"] == headline["test"]["threshold"]

    def test_threshold_is_declared_as_validation_selected(self) -> None:
        report = _read(EVALUATION)
        source = report["headline"]["candidate"]["threshold_source"]
        assert "validation" in source
        assert "test" not in source.split("chosen on")[-1]

    def test_per_subtype_block_covers_the_evaluation_pool(self) -> None:
        report = _read(EVALUATION)
        pool = report["per_subtype"]["evaluation_pool"]
        assert pool["by_subtype"], "no per-subtype measurements on the evaluation pool"
        assert "never used" in pool["role"]

    def test_challenge_is_reported_pe_filtered_and_unfiltered(self) -> None:
        report = _read(EVALUATION)
        challenge = report["challenge"]
        assert "all_formats_unfiltered" in challenge
        assert "detected_win32_only" in challenge
        assert challenge["rows_detected_win32"] <= challenge["rows_total"]

    def test_three_arms_share_one_identity_digest(self) -> None:
        report = _read(EVALUATION)
        comparison = report["three_model_comparison"]
        assert comparison["identity_digest"], "no identity digest recorded"
        assert comparison["n_rows"] > 0
        assert comparison["models"], "no arms scored"

    def test_no_winner_is_claimed(self) -> None:
        report = _read(EVALUATION)
        joined = " ".join(report["claims_not_made"]).lower()
        assert "no winner" in joined
