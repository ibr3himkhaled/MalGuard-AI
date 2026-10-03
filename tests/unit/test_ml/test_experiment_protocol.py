"""Tests for the experiment protocol itself (items 7, 8, 9, 10, 11, 12).

The pipeline's job is not only to produce a number but to make the number
*checkable*: which data, which split, which features, which threshold, and
whether anything was allowed near production. Each of those is a claim that can
be silently false while every metric still looks reasonable.

What is pinned here:

* **Dataset and split fingerprints** are functions of their inputs, not of a
  clock or a hash salt -- so a rerun can be proven to have used the same data.
* **Per-subtype test metrics** are reported, with both row and distinct-sample
  counts, and never collapsed into one aggregate.
* **Challenge metrics** are always reported, and the all-malicious degenerate
  metrics are labelled rather than emitted as ``0.0``.
* **Threshold selection** reads validation only.
* **Nothing is written to production** and nothing is activated.
* **Reproducibility**: the artifact file digest is unique by construction
  because it embeds a wall-clock timestamp, while the model digest is the one
  that is comparable across reruns. Both facts are pinned, because conflating
  them is how "the pipeline is not reproducible" gets concluded wrongly.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import numpy as np
import pytest

from malguard.ml.pe_schema import FEATURE_NAMES, PE_SCHEMA
from malguard.ml.training.binary_metrics import binary_metrics
from malguard.ml.training.experiment import (
    NONDETERMINISTIC_PAYLOAD_KEYS,
    ExperimentSpec,
    model_payload_digest,
    run_experiment,
)
from malguard.ml.training.preparation import discover_sources, prepare, subtype_from_name
from malguard.ml.training.selection import (
    SELECTION_PURPOSES,
    SplitBundle,
    TestPurpose,
    make_temporal_split,
)

from .test_pe_sprint2 import _write_week, corpus_dir  # noqa: F401


@pytest.fixture
def corpus_with_challenge(tmp_path: Path) -> Path:
    """A corpus that also has an all-malicious challenge set.

    The shared ``corpus_dir`` fixture has train and test files only, so every
    challenge code path in ``run_experiment`` is skipped and ``challenge_metrics``
    comes back ``None``. Testing the challenge metrics against a corpus with no
    challenge rows would assert nothing, so this fixture adds them.

    The challenge rows are all malicious, which is what the real EMBER2024
    challenge set is: a set of samples ~70 antivirus products already missed.
    That makes precision 1.0 by construction and ROC AUC undefined, and both
    facts need to be asserted rather than assumed.
    """
    raw = tmp_path / "raw"
    raw.mkdir()
    from datetime import date, timedelta

    start = date(2023, 9, 24)
    for split, count, offset in (("train", 10, 0), ("test", 3, 10 + 4)):
        begin = start + timedelta(days=7 * offset)
        for w in range(count):
            week_start = begin + timedelta(days=7 * w)
            week_end = week_start + timedelta(days=6)
            for token in ("Dot_Net", "Win64"):
                _write_week(
                    raw / f"{week_start}_{week_end}_{token}_{split}.jsonl",
                    token,
                    w,
                    40,
                )
    # Later than every train and test week, so it cannot leak into either.
    challenge_start = start + timedelta(days=7 * 18)
    challenge_end = challenge_start + timedelta(days=6)
    for token in ("Dot_Net", "Win64"):
        path = raw / f"{challenge_start}_{challenge_end}_challenge_malicious.jsonl"
        with path.open("w", encoding="utf-8") as fh:
            for i in range(20):
                fh.write(
                    json.dumps(
                        {
                            "label": 1,
                            "sha256": f"ch{token[:2].lower()}{i:060d}",
                            "file_type": "PE",
                            "general": {"size": 8192, "is_pe": 1},
                            "header": {
                                "coff": {
                                    "timestamp": 1_700_000_000,
                                    "machine": "IMAGE_FILE_MACHINE_AMD64",
                                    "number_of_sections": 2,
                                    "characteristics": ["EXECUTABLE_IMAGE"],
                                },
                                "optional": {
                                    "magic": 267,
                                    "subsystem": "IMAGE_SUBSYSTEM_WINDOWS_GUI",
                                    "size_of_headers": 512,
                                    "size_of_image": 65536,
                                },
                            },
                            "section": {
                                "entry": ".text",
                                "sections": [
                                    {
                                        "name": nm,
                                        "size": 2048 * (j + 1),
                                        "entropy": 7.4,
                                        "vsize": 4096 * (j + 1),
                                        "size_ratio": 0.5,
                                        "props": ["CNT_CODE", "MEM_EXECUTE"],
                                    }
                                    for j, nm in enumerate((".text", ".rsrc"))
                                ],
                            },
                            "datadirectories": [
                                {"has_relocs": 1, "has_dynamic_relocs": 0},
                                *[
                                    {
                                        "name": nm,
                                        "virtual_address": 0,
                                        "size": 0,
                                        "has_relocs": 0,
                                        "has_dynamic_relocs": 0,
                                    }
                                    for nm in (
                                        "EXPORT", "IMPORT", "RESOURCE",
                                        "EXCEPTION", "SECURITY", "BASERELOC",
                                        "DEBUG", "COPYRIGHT", "GLOBALPTR", "TLS",
                                        "LOAD_CONFIG", "BOUND_IMPORT", "IAT",
                                        "DELAY_IMPORT",
                                    )
                                ],
                                {
                                    "name": "COM_DESCRIPTOR",
                                    "virtual_address": 8200,
                                    "size": 72 if token == "Dot_Net" else 0,
                                    "has_relocs": 0,
                                    "has_dynamic_relocs": 0,
                                },
                                {
                                    "name": "RESERVED",
                                    "virtual_address": 0,
                                    "size": 0,
                                    "has_relocs": 0,
                                    "has_dynamic_relocs": 0,
                                },
                            ],
                        }
                    )
                    + "\n"
                )
    return raw


def _spec(
    tmp_path: Path,
    run_name: str = "t",
    *,
    seed: int = 11,
    output_root: Path | None = None,
) -> ExperimentSpec:
    return ExperimentSpec(
        run_name=run_name,
        dataset_name="synthetic",
        dataset_source="unit test",
        dataset_digest="0" * 64,
        dataset_file_count=1,
        schema_id=PE_SCHEMA.schema_id,
        schema_version=PE_SCHEMA.schema_version,
        output_root=output_root if output_root is not None else tmp_path / "out",
        seed=seed,
        candidates=[
            {
                "name": "lr",
                "model_type": "logistic_regression",
                "params": {"max_iter": 30},
                "seed": seed,
            }
        ],
        split_strategy="temporal",
        bootstrap_iterations=50,
    )


def _bundle(train, validation, test, challenge) -> SplitBundle:
    return SplitBundle(
        train=train,
        validation=validation,
        test=test,
        challenge=challenge,
        description="unit-test split",
        extra={"strategy": "temporal"},
    )


def _corpus(tmp_path: Path, corpus_dir: Path):
    return prepare(discover_sources(corpus_dir), tmp_path / "pe")


def _run(corpus, tmp_path: Path, run_name: str = "t"):
    return run_experiment(
        corpus,
        np.arange(len(corpus), dtype=np.int64),
        corpus.audit,
        _spec(tmp_path, run_name),
    )


def _digest(corpus) -> str:
    """Digest of the prepared corpus's *content*, not of its cache files.

    Taken over the arrays in memory rather than over the ``.f64`` bytes so it
    also catches a memmap that reports the right shape over the wrong data.
    """
    h = hashlib.sha256()
    for arr in (
        np.asarray(corpus.X[:200]),
        corpus.y,
        corpus.identities,
        corpus.week_ids,
        corpus.subtypes,
        corpus.split_codes,
    ):
        h.update(np.ascontiguousarray(arr).tobytes())
    return h.hexdigest()


# ---------------------------------------------------------------------------
# 10. Dataset and split fingerprints
# ---------------------------------------------------------------------------


class TestFingerprints:
    def test_the_split_fingerprint_is_a_pure_function_of_its_inputs(self):
        """No clock, no salt, no RNG: the same split must fingerprint the same.

        This is what lets a reader verify a rerun used the same split from the
        recorded fingerprint alone, without having to trust that the run was
        actually repeated.
        """
        weeks = np.concatenate([np.full(30, w) for w in range(1, 9)])
        rows = np.arange(weeks.size, dtype=np.int64)
        train, validation, _ = make_temporal_split(
            rows, weeks, validation_fraction=0.25
        )
        a = _bundle(train, validation, rows[:5], rows[5:7])
        b = _bundle(train, validation, rows[:5], rows[5:7])
        assert a.fingerprint() == b.fingerprint()

    def test_a_different_cut_produces_a_different_fingerprint(self):
        """Otherwise the fingerprint records nothing."""
        weeks = np.concatenate([np.full(30, w) for w in range(1, 9)])
        rows = np.arange(weeks.size, dtype=np.int64)
        quarter, _, _ = make_temporal_split(rows, weeks, validation_fraction=0.25)
        half, _, _ = make_temporal_split(rows, weeks, validation_fraction=0.5)
        a = _bundle(quarter, rows[:5], rows[:5], rows[5:7])
        b = _bundle(half, rows[:5], rows[:5], rows[5:7])
        assert a.fingerprint() != b.fingerprint()

    def test_the_strategy_is_part_of_the_fingerprint(self):
        """Two strategies over the same rows are different splits.

        Recorded via ``SplitBundle.extra`` so a random run and a temporal run over
        identical data cannot share a fingerprint and be mistaken for each other
        when re-scoring an artifact.
        """
        rows = np.arange(40, dtype=np.int64)
        a = _bundle(rows[:20], rows[20:30], rows[30:38], rows[38:])
        b = SplitBundle(
            train=rows[:20],
            validation=rows[20:30],
            test=rows[30:38],
            challenge=rows[38:],
            description="unit-test split",
            extra={"strategy": "random", "seed": 1},
        )
        assert a.fingerprint() != b.fingerprint()
        assert a.to_dict()["derivation"] != b.to_dict()["derivation"]

    def test_the_dataset_digest_is_recomputed_from_the_source_files(self, corpus_dir):
        """The digest must come from the bytes on disk, not from a stored value.

        A digest recorded once and reused would still "match" after a file
        changed, which defeats its entire purpose.
        """
        first = {s.name: s.sha256 for s in discover_sources(corpus_dir)}
        again = {s.name: s.sha256 for s in discover_sources(corpus_dir)}
        assert first and first == again
        assert all(len(v) == 64 for v in first.values())

    def test_a_changed_file_changes_the_cache_key(self, corpus_dir, tmp_path):
        """Same file names, different bytes -> a different prepared corpus."""
        sources = discover_sources(corpus_dir)
        before = prepare(sources, tmp_path / "a")
        target = next(corpus_dir.glob("*_train.jsonl"))
        target.write_text(
            target.read_text(encoding="utf-8").replace('"label": 0', '"label": 1', 1),
            encoding="utf-8",
        )
        after = discover_sources(corpus_dir)
        assert {s.sha256 for s in after} != {s.sha256 for s in sources}
        assert prepare(after, tmp_path / "a").cache_key != before.cache_key


# ---------------------------------------------------------------------------
# 7. Per-subtype metrics
# ---------------------------------------------------------------------------


class TestPerSubtypeReporting:
    def test_test_metrics_are_sliced_by_subtype_with_both_row_counts(
        self, corpus_dir, tmp_path
    ):
        """Rows alone are not enough: duplicates inflate the denominator.

        The M12.1 corpus had a duplicate multiplicity of 2 for half its rows, so
        a row count and a distinct-sample count differ by 2x. Reporting only rows
        would let a reader overstate the evidence by exactly the factor that
        duplication introduces.
        """
        result = _run(_corpus(tmp_path, corpus_dir), tmp_path)
        by_subtype = result.test_metrics["by_subtype"]
        assert set(by_subtype) >= {"dotnet", "win64"}
        for entry in by_subtype.values():
            assert entry["n_rows"] > 0
            assert entry["n_distinct_samples"] > 0
            assert entry["n_distinct_samples"] <= entry["n_rows"]
            assert "roc_auc" in entry
        assert by_subtype["dotnet"]["n_rows"] > 0
        assert by_subtype["win64"]["n_rows"] > 0

    def test_the_subtype_counts_reconcile_with_the_test_split_total(
        self, corpus_dir, tmp_path
    ):
        """The slices must partition the test split, or one is being hidden.

        A subtype table that does not sum to the split it slices is the signature
        of a filter that silently dropped rows -- which is how a Win32 or ELF
        subset could go unreported while the aggregate looked complete.
        """
        result = _run(_corpus(tmp_path, corpus_dir), tmp_path)
        by_subtype = result.test_metrics["by_subtype"]
        counted = sum(e["n_rows"] for e in by_subtype.values())
        assert counted == result.test_metrics["n_rows"], (
            f"per-subtype rows sum to {counted} but the test split has "
            f"{result.test_metrics['n_rows']}"
        )

    def test_every_row_carries_a_subtype(self, corpus_dir, tmp_path):
        """``unknown`` is a bucket that must be reported, never dropped.

        A row the pipeline cannot classify is exactly the row a reader needs to
        see: it is the population a routing gate would have to refuse.
        """
        corpus = _corpus(tmp_path, corpus_dir)
        counts = corpus.subtype_counts()
        assert set(counts) == {"dotnet", "win64"}
        assert sum(counts.values()) == len(corpus)
        assert subtype_from_name("20240101_challenge_malicious.jsonl") == "unknown"

    def test_a_challenge_file_name_is_not_mistaken_for_a_subtype_token(self):
        """``Win641`` must not match the ``win64`` token.

        Substring matching on the filename is how a file called ``Win641.jsonl``
        gets filed as Win64, which would then be trained and evaluated as a
        subtype it was never drawn from.
        """
        assert subtype_from_name("20240101_Win64_train.jsonl") == "win64"
        assert subtype_from_name("20240101_Win641_train.jsonl") == "unknown"

    def test_the_subtype_slices_are_reported_for_the_challenge_set_too(
        self, corpus_with_challenge, tmp_path
    ):
        """Challenge rows are sliced, and the slice is honestly empty.

        An aggregate FNR over a challenge set mixes sub-corpora with different
        compositions, so the slice is computed and reported. But EMBER2024
        challenge files are named ``*_challenge_malicious.jsonl`` with **no**
        subtype token, and the preparation-time taxonomy reads subtype from the
        filename. So every challenge row lands in ``unknown``.

        That is recorded here rather than worked around. Slicing these rows
        properly would mean classifying each one from its features with
        ``detect_pe_subtype`` -- the same CLR-first detector routing uses -- which
        is a different and better source of truth than a filename, but it is not
        what the preparation pass does today. Stating the gap is more useful than
        quietly reporting one bucket as though it were a classification.
        """
        result = _run(_corpus(tmp_path, corpus_with_challenge), tmp_path)
        cm = result.challenge_metrics
        assert "by_subtype" in cm, (
            "the challenge block must still be sliced; the taxonomy being coarse "
            "is a reason to report that, not a reason not to report at all"
        )
        assert set(cm["by_subtype"]) == {"unknown"}
        assert sum(e["n_rows"] for e in cm["by_subtype"].values()) == cm["n_rows"]
        assert "subtype_note" in cm
        assert subtype_from_name("20240101_challenge_malicious.jsonl") == "unknown"


# ---------------------------------------------------------------------------
# 9. Challenge metrics and the all-malicious degenerate case
# ---------------------------------------------------------------------------


class TestChallengeMetrics:
    def test_fnr_is_always_present_and_tracked(
        self, corpus_with_challenge, tmp_path
    ):
        """Challenge FNR is the metric the brief singles out.

        It is the one number that says how many known-malicious challenge samples
        the model would have let through, and it is the number an operator acts
        on. It must never be absent.
        """
        result = _run(_corpus(tmp_path, corpus_with_challenge), tmp_path)
        assert result.challenge_metrics is not None
        for name in ("false_negative_rate", "recall", "n_rows"):
            assert name in result.challenge_metrics

    def test_the_all_malicious_degeneracy_is_labelled_not_reported_as_zero(self):
        """A challenge set with no benign rows has undefined FPR and AUC.

        Reporting 0.0 would read as "perfect" and could be mistaken for a real
        measurement. Reporting ``nan`` is correct, and saying so in words is what
        stops a reader from reading the number at all.
        """
        y = np.ones(50, dtype=np.int64)
        scores = np.linspace(0.1, 0.9, 50)
        metrics = binary_metrics(y, scores, threshold=0.5).to_dict()
        assert metrics["tn"] == 0
        assert metrics["fp"] == 0
        assert np.isnan(metrics["roc_auc"]), (
            "a single-class evaluation has no ROC AUC; emitting a number here "
            "would be a fabrication"
        )
        assert np.isnan(metrics["false_positive_rate"])
        assert metrics["precision"] == 1.0  # true by construction, not a result
        assert 0.0 <= metrics["false_negative_rate"] <= 1.0

    def test_the_real_challenge_report_carries_that_caveat(
        self, corpus_with_challenge, tmp_path
    ):
        """The caveat has to reach the reader, not just the metric function.

        The EMBER2024 challenge set is all-malicious, so every figure in it needs
        the qualifier; this asserts the qualifier is in the recorded output, and
        that the aggregate and the per-subtype views agree about how many rows
        there are.
        """
        result = _run(_corpus(tmp_path, corpus_with_challenge), tmp_path)
        cm = result.challenge_metrics
        assert cm["n_positive"] == cm["n_rows"], "fixture challenge set is all-malicious"
        assert "interpretation" in cm
        assert "false_negative_rate" in cm["interpretation"].lower()
        assert sum(e["n_rows"] for e in cm["by_subtype"].values()) == cm["n_rows"]


# ---------------------------------------------------------------------------
# Threshold selection must not read the test split
# ---------------------------------------------------------------------------


class TestThresholdDiscipline:
    def test_the_threshold_is_chosen_on_validation_alone(self, corpus_dir, tmp_path):
        """Youden's J on validation; the test split is scored once, afterwards.

        If the threshold were tuned on test, the reported test metrics would be
        optimistically biased by exactly the amount of tuning, and the bias would
        be invisible -- which is the specific failure this protocol exists to
        prevent.
        """
        result = _run(_corpus(tmp_path, corpus_dir), tmp_path)
        assert result.threshold.objective == "youden_j"
        assert result.threshold.selected_on == "validation"
        prov = result.provenance["threshold"]
        assert prov["selected_on"] == "validation"
        assert prov["value"] == result.threshold.value

    def test_the_test_split_is_never_used_for_any_decision(
        self, corpus_with_challenge, tmp_path
    ):
        """A test-set decision aborts the run rather than reporting a bias.

        ``guarded_rows`` writes to the ledger on every split access, and
        ``assert_test_untouched`` refuses a run where test was touched outside the
        two permitted post-hoc reporting reads. So a test-tuned threshold or a
        test-informed early stop cannot produce a quietly optimistic number -- it
        produces no number.
        """
        result = _run(_corpus(tmp_path, corpus_with_challenge), tmp_path)
        ledger = result.split.ledger
        accesses = ledger.test_accesses
        lawful = {p.value for p in TestPurpose}
        illegal = [
            e
            for e in accesses
            if e.get("purpose") not in lawful
            or e.get("decision") in SELECTION_PURPOSES
        ]
        assert not illegal, illegal
        assert len(accesses) <= 2, (
            "test split was read more than twice; repeated reads are how a "
            f"held-out set stops being held out: {accesses}"
        )
        assert result.provenance["split"]["fingerprint"] == result.split.fingerprint()

    def test_the_threshold_is_inside_the_unit_interval(self, corpus_dir, tmp_path):
        """A threshold at 0.0 or 1.0 is a degenerate predictor wearing a number."""
        result = _run(_corpus(tmp_path, corpus_dir), tmp_path)
        assert 0.0 < result.threshold.value < 1.0
        assert result.threshold.candidates_considered >= 2


# ---------------------------------------------------------------------------
# 11. Production safety
# ---------------------------------------------------------------------------


class TestProductionSafety:
    def test_output_never_lands_under_the_production_directory(self, tmp_path):
        """The guard is a refusal, not a warning.

        A warning would be satisfiable by anyone in a hurry, and the cost of the
        mistake -- an experiment silently becoming the live model -- is the whole
        reason this project keeps a production directory.
        """
        from malguard.ml.training_entrypoint import (
            UnsafeOutputPathError,
            resolve_output_dir,
        )

        production = (tmp_path / "models" / "production").resolve()
        production.mkdir(parents=True)
        with pytest.raises(UnsafeOutputPathError):
            resolve_output_dir(
                production_dir=production, run_name="t", output_root=production
            )

    def test_a_sibling_of_the_production_directory_is_allowed(self, tmp_path):
        """The guard is scoped to the production directory itself, on purpose.

        ``models/experiments/x`` is not ``models/production/x``, and refusing
        every subdirectory of ``models/`` would make the guard so broad that
        people would reach for ``allow_production`` and defeat it. Worth pinning
        so a future "be safer" change is a deliberate decision rather than an
        accident that quietly breaks every caller.
        """
        from malguard.ml.training_entrypoint import resolve_output_dir

        production = (tmp_path / "models" / "production").resolve()
        production.mkdir(parents=True)
        resolved = resolve_output_dir(
            production_dir=production,
            run_name="exp-1",
            output_root=tmp_path / "models" / "experiments",
        )
        assert resolved == (tmp_path / "models" / "experiments" / "exp-1").resolve()

    def test_the_override_is_explicit_and_loudly_named(self, tmp_path):
        """The escape hatch exists, but its parameter says what it does."""
        from malguard.ml.training_entrypoint import resolve_output_dir

        production = (tmp_path / "models" / "production").resolve()
        production.mkdir(parents=True)
        assert (
            resolve_output_dir(
                production_dir=production,
                run_name="t",
                allow_production=True,
                output_root=production,
            )
            == production / "t"
        )

    def test_an_unsafe_run_name_is_refused(self, tmp_path):
        """A run name is used as a path component, so it must not carry separators."""
        from malguard.ml.training_entrypoint import resolve_output_dir

        production = (tmp_path / "models").resolve()
        production.mkdir(parents=True)
        for bad in ("../escape", "a/b", "a\\b", "", "x:y"):
            with pytest.raises(ValueError):
                resolve_output_dir(
                    production_dir=production, run_name=bad, output_root=tmp_path / "out"
                )

    def test_no_activation_marker_is_written(self, corpus_dir, tmp_path):
        """Registration is a separate, explicit step.

        ``run_experiment`` may write an artifact and a provenance sidecar. It may
        not write anything that makes the model live.
        """
        result = _run(_corpus(tmp_path, corpus_dir), tmp_path)
        written = {p.name.lower() for p in result.output_dir.rglob("*")}
        assert not any("active" in n for n in written), written
        assert result.provenance["artifact"]["activated"] is False
        assert result.provenance["artifact"]["production_model_dir_written"] is False

    def test_provenance_records_the_exact_training_inputs(self, corpus_dir, tmp_path):
        """A run that cannot be audited is worse than no run."""
        result = _run(_corpus(tmp_path, corpus_dir), tmp_path, "t")
        prov = result.provenance
        assert prov["feature_schema"]["id"] == PE_SCHEMA.schema_id
        assert prov["feature_schema"]["version"] == PE_SCHEMA.schema_version
        assert prov["random_seed"] == _spec(tmp_path).seed
        assert prov["dataset"]["digest"] == "0" * 64
        assert prov["split"]["fingerprint"] == result.split.fingerprint()
        assert prov["artifact"]["sha256"] == result.artifact_sha256
        assert prov["artifact"]["model_sha256"] == result.artifact_model_sha256
        assert prov["model_selection"]["winner"]
        assert prov["threshold"]["selected_on"] == "validation"

    def test_the_artifact_hash_is_the_hash_of_the_written_bytes(
        self, corpus_dir, tmp_path
    ):
        """The recorded digest must describe the file, not a pre-write buffer.

        A digest computed before ``joblib.dump`` would not match the artifact
        anyone else has, and the provenance would be decorative.
        """
        result = _run(_corpus(tmp_path, corpus_dir), tmp_path)
        artifact = result.artifact_path
        assert artifact is not None and artifact.exists()
        assert hashlib.sha256(artifact.read_bytes()).hexdigest() == (
            result.artifact_sha256
        )

    def test_the_environment_is_recorded(self, corpus_dir, tmp_path):
        """A metric without its library versions cannot be compared to another."""
        result = _run(_corpus(tmp_path, corpus_dir), tmp_path)
        env = result.provenance["environment"]
        for package in ("numpy", "scikit-learn", "xgboost", "lightgbm"):
            assert env["packages"][package]
        assert env["python"]


# ---------------------------------------------------------------------------
# 12. Cache correctness
# ---------------------------------------------------------------------------


class TestCacheCorrectness:
    def test_a_cache_hit_returns_the_same_matrix_content(self, corpus_dir, tmp_path):
        """The second call must not re-extract and must not differ.

        A cache that silently re-derived its contents would make the "same
        corpus" claim in a rerun unfalsifiable.
        """
        cache = tmp_path / "pe"
        first = prepare(discover_sources(corpus_dir), cache)
        second = prepare(discover_sources(corpus_dir), cache)
        assert second.cache_key == first.cache_key
        assert _digest(second) == _digest(first)

    def test_the_matrix_file_is_written_once_and_reused(self, corpus_dir, tmp_path):
        cache = tmp_path / "pe"
        first = prepare(discover_sources(corpus_dir), cache)
        x_path = cache / f"X-{first.cache_key}.f64"
        assert x_path.exists()
        stamp = x_path.stat().st_mtime_ns
        size = x_path.stat().st_size
        prepare(discover_sources(corpus_dir), cache)
        assert x_path.stat().st_mtime_ns == stamp
        assert x_path.stat().st_size == size

    def test_rebuild_forces_a_fresh_write_with_the_same_values(
        self, corpus_dir, tmp_path
    ):
        """A rebuild must reproduce the values, not merely the shape.

        This is the cache-level statement of the determinism claim: if a rebuild
        at the same schema id produced different numbers, then "deterministic"
        would mean only "deterministic once written", and every cached corpus
        would be untrustworthy. Written to a *fresh* directory because the first
        corpus still holds its matrix memory-mapped, and Windows will not let a
        second writer overwrite a mapped file -- a constraint of the platform,
        not of the pipeline.
        """
        sources = discover_sources(corpus_dir)
        first = prepare(sources, tmp_path / "pe-a")
        again = prepare(sources, tmp_path / "pe-b", rebuild=True)
        assert again.cache_key == first.cache_key
        assert _digest(again) == _digest(first)

    def test_a_stale_cache_rebuilds_rather_than_failing(self, corpus_dir, tmp_path):
        """The rebuild path must not hold a read mapping on the file it rewrites.

        Regression test. Validation used to memory-map ``X`` and then fall
        through to reopen the same file for writing, which Windows refuses -- so
        the stale-cache branch raised ``OSError`` instead of rebuilding, and the
        ``-> rebuilding from source`` message it logged was a lie. Triggered here
        by changing ``max_rows_per_source``, the realistic way a cache goes stale.
        """
        cache = tmp_path / "pe"
        sources = discover_sources(corpus_dir)
        limited = prepare(sources, cache, max_rows_per_source=20)
        wider = prepare(sources, cache, max_rows_per_source=40)
        assert limited.cache_key != wider.cache_key
        assert wider.X.shape[0] > limited.X.shape[0]

    def test_a_cache_meta_mismatch_forces_a_rebuild(self, corpus_dir, tmp_path):
        """The recorded metadata is checked, not assumed.

        A cache written by a different extractor but left under the same key
        would silently feed the wrong columns to a model. The sidecar records
        schema id, schema version and column order precisely so that a mismatch
        is a rebuild rather than a wrong answer.

        The cache is copied before being corrupted because ``prepare`` returns a
        corpus whose matrix is still memory-mapped, and Windows will not let a
        second writer open that file for writing. Copying sidesteps the platform
        constraint without weakening what is asserted: the rebuild is triggered by
        the metadata, and it reproduces the same values.
        """
        import gc
        import shutil

        cache = tmp_path / "pe"
        sources = discover_sources(corpus_dir)
        first = prepare(sources, cache)
        reference = _digest(first)
        meta_name = next(cache.glob(f"meta-{first.cache_key}.json")).name
        assert (
            json.loads((cache / meta_name).read_text(encoding="utf-8"))["schema_id"]
            == PE_SCHEMA.schema_id
        )
        assert first.feature_names == list(FEATURE_NAMES)

        copy_dir = tmp_path / "pe-copy"
        shutil.copytree(cache, copy_dir)
        meta_path = copy_dir / meta_name
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["schema_id"] = "0" * 16
        meta_path.write_text(json.dumps(meta), encoding="utf-8")

        del first
        gc.collect()
        rebuilt = prepare(sources, copy_dir)
        assert _digest(rebuilt) == reference
        assert (
            json.loads(meta_path.read_text(encoding="utf-8"))["schema_id"]
            == PE_SCHEMA.schema_id
        )


# ---------------------------------------------------------------------------
# 8. Reproducibility: what is reproducible and what is not
# ---------------------------------------------------------------------------


class TestModelDigestIsReproducible:
    def test_the_file_digest_is_not_reproducible_because_it_holds_a_clock(self):
        """The non-reproducibility is in the envelope, not in the training.

        Stated as a fact rather than a failure: ``trained_at`` is a wall-clock
        string in the payload, so two runs a second apart produce different file
        bytes. Nothing about the model differs. Concluding "the pipeline is not
        reproducible" from the file digest alone would be wrong.
        """
        assert "trained_at" in NONDETERMINISTIC_PAYLOAD_KEYS

    def test_the_model_digest_ignores_the_clock_and_notices_everything_else(self):
        payload = {
            "estimator": [1, 2, 3],
            "seed": 5,
            "schema_id": "x",
            "trained_at": "2026-01-01T00:00:00+00:00",
        }
        later = {**payload, "trained_at": "2026-10-03T12:34:56+00:00"}
        assert model_payload_digest(payload) == model_payload_digest(later)
        for changed in (
            {"seed": 6},
            {"schema_id": "y"},
            {"estimator": [1, 2, 4]},
            {"run_name": "other"},
        ):
            assert model_payload_digest(payload) != model_payload_digest(
                {**payload, **changed}
            ), changed

    def test_the_model_digest_is_key_order_independent(self):
        """Dict ordering is not a difference in meaning.

        Otherwise the digest would encode an accident of how the payload happened
        to be built and would report spurious differences between two runs that
        produced the same model.
        """
        a = {"estimator": 1, "seed": 2, "threshold": 0.5}
        b = {"threshold": 0.5, "seed": 2, "estimator": 1}
        assert model_payload_digest(a) == model_payload_digest(b)

    def test_two_identical_runs_agree_on_fingerprints_and_model_digest(
        self, corpus_dir, tmp_path
    ):
        """The guaranteed floor: same data, same split, same vectors, same model.

        This is the claim that can be made without qualification, and it is the
        one a reader needs in order to trust any downstream comparison -- a model
        that cannot be reproduced cannot be audited, re-trained, or defended.

        Wider than the fingerprint question: the whole pipeline is re-run, so
        this also covers split construction, candidate ordering and threshold
        selection, not just the fingerprint functions.

        ``run_name`` is held identical across the two runs and only the output
        root differs, because ``run_name`` is part of the payload digest on
        purpose: it identifies *which experiment* produced the model. Varying it
        would make the digests differ by construction and prove nothing.
        """
        corpus = _corpus(tmp_path, corpus_dir)
        rows = np.arange(len(corpus), dtype=np.int64)
        a = run_experiment(
            corpus,
            rows,
            corpus.audit,
            _spec(tmp_path, "t", output_root=tmp_path / "out-a"),
        )
        b = run_experiment(
            corpus,
            rows,
            corpus.audit,
            _spec(tmp_path, "t", output_root=tmp_path / "out-b"),
        )
        assert a.artifact_path != b.artifact_path
        assert a.split.fingerprint() == b.split.fingerprint()
        assert a.provenance["dataset"]["digest"] == b.provenance["dataset"]["digest"]
        assert a.provenance["feature_schema"]["id"] == (
            b.provenance["feature_schema"]["id"]
        )
        assert a.winner.name == b.winner.name
        assert a.threshold.value == b.threshold.value
        assert a.artifact_model_sha256 == b.artifact_model_sha256, (
            "the model digest is the reproducible one; if it differs, training "
            "genuinely differed and every comparison built on these runs is "
            "comparing two different models"
        )
        # And the file digest must NOT match -- otherwise the two digests would
        # be redundant and the provenance would be describing a distinction
        # that no longer exists. See the sibling test that pins that.
        assert a.artifact_sha256 != b.artifact_sha256

    def test_two_identical_runs_still_differ_in_file_digest(self):
        """The non-reproducible claim is pinned too, so it cannot be forgotten.

        If this ever stops being true -- because ``trained_at`` was removed --
        then the two digests become redundant and
        :data:`NONDETERMINISTIC_PAYLOAD_KEYS` should shrink. A test that only
        asserted reproducibility would miss that change and leave the provenance
        describing a distinction that no longer exists.
        """
        payload = {"estimator": 1, "trained_at": "2026-01-01T00:00:00+00:00"}
        later = {**payload, "trained_at": "2026-01-01T00:00:01+00:00"}
        assert json.dumps(payload) != json.dumps(later)
        assert model_payload_digest(payload) == model_payload_digest(later)

    def test_a_different_seed_does_not_move_a_temporal_split(self):
        """Temporal splits are seed-free by design.

        A temporal split that moved with the seed would mean the seed was
        reaching code it should not, and the fingerprint would no longer be a
        sufficient record of the split.
        """
        weeks = np.concatenate([np.full(40, w) for w in range(1, 9)])
        rows = np.arange(weeks.size, dtype=np.int64)
        _, _, report = make_temporal_split(rows, weeks, validation_fraction=0.25)
        assert "seed" not in json.dumps(report)
        assert report["strategy"] == "temporal"
        assert report["cut_week"] > report["last_train_week"]