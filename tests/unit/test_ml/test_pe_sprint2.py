"""Tests for the PE Sprint 2 additions (items 4, 5, 7).

Three areas, kept in one file because they share the synthetic corpus builders:

* **Temporal splitting** -- a validation set that is strictly later than every
  training week, and the fingerprint/ordering checks that make "temporal" a
  checkable claim rather than a word in a description string.
* **Extractor selection** -- ``prepare(schema_id=...)`` choosing the extractor,
  and the ablation refusing to run its floor arm without one.
* **Ablation geometry** -- the arms being the column sets they claim to be, and
  the row-alignment check catching a floor corpus that does not match.

Everything here is synthetic on purpose. The corpus-sized claims -- duplicate
multiplicity, label distribution, temporal coverage -- are measured over the real
1.93M-row corpus by the training run and recorded in ``docs/ml/``; a unit test
that re-derives them from fixtures would be asserting that a fixture is a corpus.
"""

from __future__ import annotations

import datetime
import json
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from malguard.ml.pe_schema import FEATURE_NAMES, PE_SCHEMA
from malguard.ml.training.ablation import (
    ABLATION_ARMS,
    AblationArm,
    arm_feature_names,
    assert_floor_rows_aligned,
    run_ablation,
)
from malguard.ml.training.preparation import (
    EXTRACTORS,
    PreparedCorpus,
    PreparationAudit,
    discover_sources,
    prepare,
    subtype_from_name,
)
from malguard.ml.training.selection import (
    assert_temporal_ordering,
    make_temporal_split,
    make_validation_split,
)
from malguard.ml.universal_schema import FEATURE_NAMES as V100_FEATURE_NAMES
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA

# ---------------------------------------------------------------------------
# Synthetic corpus
# ---------------------------------------------------------------------------


def _week(name: str) -> int:
    return datetime.date.fromisoformat(name.split("_", 1)[0]).toordinal()


def _write_corpus(
    root: Path,
    *,
    weeks: int = 12,
    rows_per_week: int = 40,
    test_weeks: int = 3,
) -> list[Path]:
    """A corpus of ``weeks`` train weeks plus ``test_weeks`` later test weeks.

    Both sub-corpora are written for every week, so the per-subtype slicing tests
    have something to slice. Test weeks come strictly after the train weeks, which
    is the temporal structure the corpus actually has and which a temporal split
    depends on.
    """
    written = []
    for split, count, offset in (
        ("train", weeks, 0),
        ("test", test_weeks, weeks + 4),
    ):
        start = datetime.date(2023, 9, 24) + datetime.timedelta(days=7 * offset)
        for w in range(count):
            week_start = start + datetime.timedelta(days=7 * w)
            week_end = week_start + datetime.timedelta(days=6)
            for token in ("Dot_Net", "Win64"):
                path = root / f"{week_start}_{week_end}_{token}_{split}.jsonl"
                written.extend(_write_week(path, token, w, rows_per_week))
    return written


def _write_week(path: Path, token: str, w: int, rows: int) -> list[Path]:
    """One week of one sub-corpus, one JSONL row per sample."""
    with path.open("w", encoding="utf-8") as fh:
        for i in range(rows):
            fh.write(
                json.dumps(
                    {
                        "label": i % 2,
                        # Unique per (week, sub-corpus, row) so the synthetic
                        # corpus has no duplicates and the de-duplication count is
                        # a number these tests can state outright.
                        "sha256": f"{w:02d}{token[:2].lower()}{i:060d}",
                        "file_type": "PE",
                        "general": {"size": 4096 * (i + 1), "is_pe": 1},
                        "header": {
                            "coff": {
                                "timestamp": 1_700_000_000 + w * 604_800,
                                "machine": "IMAGE_FILE_MACHINE_AMD64",
                                "number_of_sections": 3,
                                "characteristics": ["EXECUTABLE_IMAGE"],
                            },
                            "optional": {
                                "magic": 267,
                                "subsystem": "IMAGE_SUBSYSTEM_WINDOWS_CUI",
                                "size_of_headers": 512,
                                "size_of_image": 40960,
                            },
                        },
                        "section": {
                            "entry": ".text",
                            "sections": [
                                {
                                    "name": nm,
                                    "size": 4096 * (j + 1),
                                    "entropy": 5.0 + 0.1 * j,
                                    "vsize": 5120 * (j + 1),
                                    "size_ratio": 0.8,
                                    "props": ["CNT_CODE", "MEM_READ"],
                                }
                                for j, nm in enumerate(
                                    [".text", ".rdata", ".rsrc"]
                                )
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
    return [path]


@pytest.fixture
def corpus_dir(tmp_path: Path) -> Path:
    raw = tmp_path / "raw"
    raw.mkdir()
    _write_corpus(raw)
    return raw


# ---------------------------------------------------------------------------
# 1. Extractor selection (the trap the ablation exists to avoid)
# ---------------------------------------------------------------------------


class TestExtractorSelection:
    def test_both_contracts_are_registered_with_their_real_widths(self):
        """A registry entry that lied about its width would size the cache wrongly."""
        assert set(EXTRACTORS) == {PE_SCHEMA.schema_id, UNIVERSAL_SCHEMA.schema_id}
        assert len(EXTRACTORS[PE_SCHEMA.schema_id]["feature_names"]) == 373
        assert len(EXTRACTORS[UNIVERSAL_SCHEMA.schema_id]["feature_names"]) == 231

    def test_the_two_extractors_disagree_on_the_repaired_columns(self, corpus_dir, tmp_path):
        """Guards the reason a second corpus is needed at all.

        If the two extractions ever agreed on all 231 names, the floor arm would
        be redundant and -- worse -- a caller passing the PE matrix for the floor
        would be harmless. This test is what makes that state loud.
        """
        sources = discover_sources(corpus_dir, splits=["train"])
        pe = prepare(sources, tmp_path / "pe", schema_id=PE_SCHEMA.schema_id)
        floor = prepare(
            sources, tmp_path / "floor", schema_id=UNIVERSAL_SCHEMA.schema_id
        )
        assert pe.X.shape[1] == 373
        assert floor.X.shape[1] == 231

        disagreements = set()
        for i in range(min(50, len(pe))):
            for name in V100_FEATURE_NAMES:
                a = float(pe.X[i, pe.feature_names.index(name)])
                b = float(floor.X[i, floor.feature_names.index(name)])
                if a != b:
                    disagreements.add(name)
        assert {"timestamp", "machine", "subsystem"} <= disagreements

    def test_the_two_extractions_get_separate_cache_entries(self, corpus_dir, tmp_path):
        """Same sources, same rows -- different files.

        Without the extractor in the cache key, whichever matrix was built first
        would satisfy the other's cache hit and the floor arm would be measured
        against PE-extracted values with no error raised anywhere.
        """
        sources = discover_sources(corpus_dir, splits=["train"])
        shared = tmp_path / "shared"
        first = prepare(sources, shared, schema_id=PE_SCHEMA.schema_id)
        second = prepare(sources, shared, schema_id=UNIVERSAL_SCHEMA.schema_id)
        assert first.cache_key != second.cache_key
        assert first.X.shape[1] == 373
        assert second.X.shape[1] == 231
        # And re-requesting either one must hit its own cache, not the other's.
        again = prepare(sources, shared, schema_id=UNIVERSAL_SCHEMA.schema_id)
        assert again.cache_key == second.cache_key
        assert again.X.shape[1] == 231

    def test_an_unknown_contract_id_is_refused(self, corpus_dir, tmp_path):
        sources = discover_sources(corpus_dir, splits=["train"])
        with pytest.raises(ValueError, match="unknown schema_id"):
            prepare(sources, tmp_path / "x", schema_id="not-a-contract")

    def test_the_corpus_records_which_extraction_made_it(self, corpus_dir, tmp_path):
        """A corpus must be able to answer "what am I?" from its own attributes."""
        sources = discover_sources(corpus_dir, splits=["train"])
        pe = prepare(sources, tmp_path / "pe", schema_id=PE_SCHEMA.schema_id)
        assert pe.schema_id == PE_SCHEMA.schema_id
        assert pe.feature_names == list(FEATURE_NAMES)
        floor = prepare(
            sources, tmp_path / "floor", schema_id=UNIVERSAL_SCHEMA.schema_id
        )
        assert floor.schema_id == UNIVERSAL_SCHEMA.schema_id
        assert floor.feature_names == list(V100_FEATURE_NAMES)


# ---------------------------------------------------------------------------
# 2. Temporal split
# ---------------------------------------------------------------------------


class TestTemporalSplit:
    def _weeks(self, counts: list[int]) -> np.ndarray:
        return np.concatenate(
            [np.full(c, w, dtype=np.int64) for w, c in enumerate(counts, start=1)]
        )

    def test_validation_is_strictly_later_than_training(self):
        weeks = self._weeks([100, 100, 50, 50, 30, 30, 20, 20])
        rows = np.arange(weeks.size, dtype=np.int64)
        train, validation, report = make_temporal_split(
            rows, weeks, validation_fraction=0.25
        )
        assert_temporal_ordering(train, validation, weeks)
        assert int(weeks[train].max()) < int(weeks[validation].min())
        assert report["strategy"] == "temporal"
        assert report["cut_week"] == int(weeks[validation].min())

    def test_no_row_appears_in_both_sides(self):
        weeks = self._weeks([10, 20, 30, 40, 50])
        rows = np.arange(weeks.size, dtype=np.int64)
        train, validation, _ = make_temporal_split(
            rows, weeks, validation_fraction=0.4
        )
        assert not set(train.tolist()) & set(validation.tolist())
        assert sorted(train.tolist() + validation.tolist()) == rows.tolist()

    def test_a_whole_week_is_never_split_across_the_boundary(self):
        """The reason the cut is at week granularity.

        Two samples submitted in the same week share scanning infrastructure and
        often a packer. Splitting inside a week would reintroduce the leakage
        the temporal design exists to prevent.
        """
        weeks = self._weeks([7, 7, 7, 7])
        rows = np.arange(weeks.size, dtype=np.int64)
        train, validation, _ = make_temporal_split(
            rows, weeks, validation_fraction=0.5
        )
        train_weeks = set(weeks[train].tolist())
        validation_weeks = set(weeks[validation].tolist())
        assert not train_weeks & validation_weeks

    def test_the_split_is_a_pure_function_of_the_weeks(self):
        """No RNG is involved, so running it twice cannot differ.

        This is what lets the result be reproduced from the run's own provenance
        without also reproducing a seed.
        """
        weeks = self._weeks([30, 40, 50, 60, 70, 80])
        rows = np.arange(weeks.size, dtype=np.int64)
        a_train, a_val, a_rep = make_temporal_split(rows, weeks, validation_fraction=0.34)
        b_train, b_val, b_rep = make_temporal_split(rows, weeks, validation_fraction=0.34)
        assert np.array_equal(a_train, b_train)
        assert np.array_equal(a_val, b_val)
        assert a_rep == b_rep

    def test_it_still_carries_a_seed_and_a_random_split_still_works(self):
        """The random carve-out survives for reproducing exp-001.

        Both strategies must exist: the temporal one is right for new runs, the
        random one is the only way to re-derive the committed baseline.
        """
        weeks = self._weeks([50] * 8)
        rows = np.arange(weeks.size, dtype=np.int64)
        y = np.arange(weeks.size) % 2
        t_train, t_val, t_rep = make_temporal_split(rows, weeks, validation_fraction=0.25)
        r_train, r_val = make_validation_split(rows, y, fraction=0.25, seed=1)
        assert t_rep["strategy"] == "temporal"
        # A random carve-out spreads both sides across every week; a temporal one
        # cannot. That difference is the whole reason the strategy is recorded.
        assert len(set(weeks[r_train].tolist())) == 8
        assert len(set(weeks[r_val].tolist())) == 8

    def test_realised_fraction_is_reported_not_assumed(self):
        """``validation_fraction`` is a fraction of weeks, not of rows.

        Weeks are not equally populated, so asking for 25% of weeks can give 10%
        of rows. Reporting the realised figure is what stops a reader assuming
        the split was the size they asked for.
        """
        weeks = self._weeks([1000, 1000, 1000, 1000, 1, 1])
        rows = np.arange(weeks.size, dtype=np.int64)
        _, validation, report = make_temporal_split(
            rows, weeks, validation_fraction=0.34
        )
        assert report["requested_validation_week_fraction"] == pytest.approx(0.34)
        assert report["realised_validation_row_fraction"] < 0.01
        assert report["rows_validation"] == 2

    def test_rows_with_no_week_go_to_train_and_are_counted(self):
        """Absence of a week label must not silently become validation.

        Validation is what model selection is optimised against, so it should be
        the cleanest subset available. Rows whose week is unknown go to training
        and the count is reported.
        """
        weeks = np.array([1, 2, 3, 4, -1, -1], dtype=np.int64)
        rows = np.arange(weeks.size, dtype=np.int64)
        train, validation, report = make_temporal_split(
            rows, weeks, validation_fraction=0.5
        )
        assert -1 not in weeks[validation].tolist()
        assert report["rows_without_week"] == 2
        assert len(train) + len(validation) == weeks.size

    def test_no_week_label_at_all_is_refused_not_downgraded(self):
        weeks = np.full(6, -1, dtype=np.int64)
        rows = np.arange(weeks.size, dtype=np.int64)
        with pytest.raises(ValueError, match="no row in the train partition"):
            make_temporal_split(rows, weeks, validation_fraction=0.5)

    def test_a_fraction_that_starves_training_is_refused(self):
        weeks = self._weeks([10, 10, 10])
        rows = np.arange(weeks.size, dtype=np.int64)
        with pytest.raises(ValueError, match="0 for train"):
            make_temporal_split(rows, weeks, validation_fraction=0.99)

    @pytest.mark.parametrize("fraction", [0.0, 1.0, -0.1, 1.5])
    def test_out_of_range_fractions_are_refused(self, fraction: float):
        weeks = self._weeks([10, 10, 10])
        rows = np.arange(weeks.size, dtype=np.int64)
        with pytest.raises(ValueError, match="must be in"):
            make_temporal_split(rows, weeks, validation_fraction=fraction)

    def test_ordering_check_catches_a_mixture_that_disjointness_would_not(self):
        """Two disjoint row sets can still be temporally mixed.

        Nothing else in the pipeline reports that: the metrics would simply be
        better than they should be, which is the failure mode a temporal split
        is supposed to make visible.
        """
        weeks = np.array([1, 2, 3, 4], dtype=np.int64)
        with pytest.raises(ValueError, match="temporal ordering violated"):
            assert_temporal_ordering(np.array([0, 2]), np.array([1, 3]), weeks)


# ---------------------------------------------------------------------------
# 3. Ablation geometry
# ---------------------------------------------------------------------------


class TestAblationGeometry:
    def test_the_control_arm_is_the_pe_contract_prefix(self):
        """Not merely the same *set* -- the same order.

        Column order is part of the contract, and taking the prefix is what makes
        the control arm's indices a prefix of the extended arm's, which is what
        makes the comparison paired rather than merely similarly sized.
        """
        control = arm_feature_names("control")
        assert control == list(FEATURE_NAMES[: len(V100_FEATURE_NAMES)])
        assert control == list(V100_FEATURE_NAMES)
        assert arm_feature_names("extended") == list(FEATURE_NAMES)

    def test_the_three_arms_have_the_widths_the_study_claims(self):
        widths = {arm.key: len(arm_feature_names(arm.key)) for arm in ABLATION_ARMS}
        assert widths == {"v1_0_0": 231, "control": 231, "extended": 373}

    def test_exactly_142_features_are_new(self):
        control = set(arm_feature_names("control"))
        extended = set(arm_feature_names("extended"))
        assert len(extended - control) == 142
        assert not control - extended

    def test_only_the_floor_arm_is_not_pe_extracted(self):
        """Ablating over one extractor would be the whole confound again."""
        by_key = {arm.key: arm.pe_extractor for arm in ABLATION_ARMS}
        assert by_key == {"v1_0_0": False, "control": True, "extended": True}

    def test_an_unknown_arm_is_refused(self):
        with pytest.raises(ValueError, match="unknown ablation arm"):
            arm_feature_names("nonsense")

    def test_it_refuses_to_run_a_floor_arm_without_a_floor_corpus(self, corpus_dir, tmp_path):
        """The guard against the bug this design was rewritten for.

        Before the extractor became selectable, all three arms gathered columns
        from one PE-extracted matrix, so the floor arm was a byte-identical copy
        of the control: same metrics to ten decimal places, no error anywhere.
        """
        from malguard.ml.training.experiment import ExperimentSpec

        sources = discover_sources(corpus_dir)
        corpus = prepare(sources, tmp_path / "pe", schema_id=PE_SCHEMA.schema_id)
        spec = ExperimentSpec(
            run_name="t",
            dataset_name="t",
            dataset_source="t",
            dataset_digest="0" * 64,
            dataset_file_count=len(sources),
            schema_id=PE_SCHEMA.schema_id,
            schema_version=PE_SCHEMA.schema_version,
            output_root=tmp_path / "out",
            seed=1,
            candidates=[],
        )
        with pytest.raises(ValueError, match="no floor_corpus was supplied"):
            run_ablation(
                corpus,
                np.arange(len(corpus), dtype=np.int64),
                PreparationAudit(),
                spec,
            )

    def test_floor_arms_need_no_floor_corpus(self, corpus_dir, tmp_path):
        """Dropping the floor arm must make the requirement disappear.

        Otherwise the guard would be an obstacle to running a cheaper ablation
        and would get worked around, which is the outcome it was written to
        prevent.
        """
        from malguard.ml.training.experiment import ExperimentSpec

        sources = discover_sources(corpus_dir)
        corpus = prepare(sources, tmp_path / "pe", schema_id=PE_SCHEMA.schema_id)
        spec = ExperimentSpec(
            run_name="t",
            dataset_name="t",
            dataset_source="t",
            dataset_digest="0" * 64,
            dataset_file_count=len(sources),
            schema_id=PE_SCHEMA.schema_id,
            schema_version=PE_SCHEMA.schema_version,
            output_root=tmp_path / "out",
            seed=1,
            candidates=[
                {"name": "lr", "model_type": "logistic_regression",
                 "params": {"max_iter": 20}, "seed": 1}
            ],
        )
        comparison = run_ablation(
            corpus,
            np.arange(len(corpus), dtype=np.int64),
            PreparationAudit(),
            spec,
            arms=[arm for arm in ABLATION_ARMS if arm.key == "extended"],
        )
        assert [r.arm.key for r in comparison.runs] == ["extended"]
        assert comparison.runs[0].source_contract_id == PE_SCHEMA.schema_id


# ---------------------------------------------------------------------------
# 4. Row alignment between the two extractions
# ---------------------------------------------------------------------------


class TestFloorRowAlignment:
    def _prepared(self, corpus_dir: Path, tmp_path: Path, name: str):
        sources = discover_sources(corpus_dir, splits=["train"])
        return prepare(sources, tmp_path / name, schema_id=PE_SCHEMA.schema_id)

    def test_matching_corpora_pass(self, corpus_dir, tmp_path):
        pe = self._prepared(corpus_dir, tmp_path, "pe")
        floor = self._prepared(corpus_dir, tmp_path, "floor")
        rows = np.arange(len(pe), dtype=np.int64)
        assert_floor_rows_aligned(pe, rows, floor, rows.copy())

    def test_a_row_count_mismatch_is_caught(self, corpus_dir, tmp_path):
        """An extraction that lost rows must not be silently accepted.

        Built by hand rather than by preparing two different source sets: the
        point is that the *check* fires on the length, before it trusts anything
        else about the second corpus.
        """
        pe = self._prepared(corpus_dir, tmp_path, "pe")
        short = PreparedCorpus(
            X=pe.X[:10],
            y=pe.y[:10],
            identities=pe.identities[:10],
            split_codes=pe.split_codes[:10],
            audit=PreparationAudit(),
            cache_key="handmade",
            feature_names=pe.feature_names,
        )
        with pytest.raises(ValueError, match="different row counts"):
            assert_floor_rows_aligned(
                pe, np.arange(len(pe), dtype=np.int64), short,
                np.arange(10, dtype=np.int64),
            )

    def test_a_different_kept_set_is_caught(self, corpus_dir, tmp_path):
        """De-duplication is shared, so differing survivors means different inputs."""
        pe = self._prepared(corpus_dir, tmp_path, "pe")
        floor = self._prepared(corpus_dir, tmp_path, "floor")
        full = np.arange(len(pe), dtype=np.int64)
        with pytest.raises(ValueError, match="surviving row indices differ"):
            assert_floor_rows_aligned(pe, full, floor, full[1:])

    def test_a_shuffled_identity_table_is_caught(self, corpus_dir, tmp_path):
        """The silent failure: same rows, different files.

        If the two matrices disagreed about which physical row was row 4,127, the
        floor arm's AUC would be over a different sample than the control's and
        the delta would read as a finding.
        """
        pe = self._prepared(corpus_dir, tmp_path, "pe")
        floor = self._prepared(corpus_dir, tmp_path, "floor")
        full = np.arange(len(pe), dtype=np.int64)
        floor.identities = floor.identities.copy()
        floor.identities[[0, 1]] = floor.identities[[1, 0]]
        with pytest.raises(ValueError, match="row identity mismatch"):
            assert_floor_rows_aligned(pe, full, floor, full.copy())

    def test_a_disagreeing_label_is_caught(self, corpus_dir, tmp_path):
        pe = self._prepared(corpus_dir, tmp_path, "pe")
        floor = self._prepared(corpus_dir, tmp_path, "floor")
        full = np.arange(len(pe), dtype=np.int64)
        floor.y = floor.y.copy()
        floor.y[5] = 1 - floor.y[5]
        with pytest.raises(ValueError, match="label mismatch"):
            assert_floor_rows_aligned(pe, full, floor, full.copy())


# ---------------------------------------------------------------------------
# 5. Subtype bookkeeping carried per row
# ---------------------------------------------------------------------------


class TestSubtypeBookkeeping:
    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("20240101_Dot_Net_train.jsonl", "dotnet"),
            ("20240101_Win64_train.jsonl", "win64"),
            ("20240101_Win32_test.jsonl", "win32"),
            ("20240101_ELF_test.jsonl", "elf"),
            # The generic challenge file names no sub-corpus. It spans subtypes,
            # so recording "unknown" is correct and guessing ".NET" from having
            # been fetched alongside it would not be.
            ("20240101_20240107_challenge_malicious.jsonl", "unknown"),
            ("20240101_Dot_Net_challenge_malicious.jsonl", "dotnet"),
            # No date prefix is still a match: what identifies a sub-corpus is the
            # token, not the surrounding naming convention.
            ("Win64_train.jsonl", "win64"),
            ("Dot_Net_test.jsonl", "dotnet"),
        ],
    )
    def test_filenames_map_to_their_sub_corpus(self, name: str, expected: str):
        assert subtype_from_name(name) == expected

    @pytest.mark.parametrize(
        "name",
        [
            "20240101_Win641_train.jsonl",
            "20240101_Win64x_train.jsonl",
            "20240101_Dot_Network_train.jsonl",
            "random.jsonl",
            "20240101_Win3_train.jsonl",
        ],
    )
    def test_near_misses_are_not_matched(self, name: str):
        """The token is matched on ``_<token>_``, not as a bare substring.

        A bare ``in`` would file ``Win641_train.jsonl`` as Win64 and
        ``Dot_Network`` as .NET, which would quietly corrupt every per-subtype
        count downstream and every per-subtype metric with it.
        """
        assert subtype_from_name(name) == "unknown"

    def test_the_corpus_carries_a_subtype_per_row(self, corpus_dir, tmp_path):
        sources = discover_sources(corpus_dir, splits=["train"])
        corpus = prepare(sources, tmp_path / "pe", schema_id=PE_SCHEMA.schema_id)
        counts = corpus.subtype_counts()
        assert set(counts) == {"dotnet", "win64"}
        assert counts["dotnet"] == counts["win64"]
        assert all(v > 0 for v in counts.values())

    def test_slicing_by_subtype_respects_the_given_rows(self, corpus_dir, tmp_path):
        """Slicing inside one split, so the caller cannot intersect wrongly."""
        sources = discover_sources(corpus_dir, splits=["train"])
        corpus = prepare(sources, tmp_path / "pe", schema_id=PE_SCHEMA.schema_id)
        first_half = np.arange(len(corpus) // 2, dtype=np.int64)
        sub = corpus.rows_for_subtype(first_half, "dotnet")
        assert sub.size > 0
        assert sub.size < first_half.size, (
            "expected roughly half the rows to be .NET; a full match means the "
            "subtype filter did nothing"
        )
        assert ((sub >= 0) & (sub < first_half.size)).all()
        assert set(corpus.subtypes[sub].tolist()) == {b"dotnet"}

    def test_mismatched_sidecar_lengths_are_refused_at_construction(self):
        """A length mismatch would index the wrong row's week or subtype."""
        with pytest.raises(ValueError, match="one entry per row"):
            PreparedCorpus(
                np.zeros((4, 3)), np.zeros(4, np.int8), np.zeros(4, "S64"),
                np.zeros(4, np.int8), PreparationAudit(), cache_key="k",
                week_ids=np.zeros(3, np.int32),
            )
