"""Focused tests for ``scripts.ml.win64_data_quality_analysis``.

Every test runs on a handful of synthetic rows. The analysis script reads a
9.2 GB feature matrix and ~35 GB of raw source; nothing in this file does, and
the fixtures are chosen so each expected answer can be written down by hand.

The bugs these guard against are the quiet kind this kind of analysis produces:
a conflict counted over five examples instead of every identity, a region
boundary that excludes rows sitting exactly on the cut, a coverage figure
reported over fields rather than rows, and a decision rule that reads
"INCONCLUSIVE" as permission.
"""

from __future__ import annotations

import numpy as np
import pytest

from scripts.ml.win64_data_quality_analysis import (
    _gaps,
    _reason,
    conflicting_identity_set,
    decide,
    detection_summary,
    identity_block,
    identity_multiplicities,
    invalid_digests,
    join_by_sha,
    label_conflicts,
    manifest_digest,
    multiplicity_histogram,
    proportion,
    region_mask,
    row_accounting,
    scan_line,
    subtype_stored_vs_detected,
    training_sample_for_density,
    unseen_values,
    value_coverage,
    wilson,
)


def _ids(*digests: str) -> np.ndarray:
    return np.array(list(digests), dtype="S64")


A64 = "a" * 64
B64 = "b" * 64
C64 = "c" * 64


# --------------------------------------------------------------------------- #
# 1. duplicate counting
# --------------------------------------------------------------------------- #
def test_multiplicity_counts_each_row_by_its_own_identity():
    ids = _ids(A64, B64, A64, C64, B64, A64)
    mult = identity_multiplicities(ids)
    # A appears 3x, B 2x, C 1x -- reported in row order, not sorted order.
    assert mult.tolist() == [3, 2, 3, 1, 2, 3]


def test_multiplicity_histogram_groups_identities_not_rows():
    ids = _ids(A64, B64, A64, C64, B64, A64)
    hist = multiplicity_histogram(ids)
    # Three identities: A recurs 3x, B 2x, C 1x. Counting rows instead would
    # give {1: 1, 2: 2, 3: 3}, which also sums to six and looks just as tidy --
    # so the function takes identities and the block cross-checks both totals.
    assert hist == {1: 1, 2: 1, 3: 1}


def test_multiplicity_histogram_reconciles_rows_and_identities():
    block = identity_block(_ids(A64, A64, A64, B64, C64), np.array([1] * 5),
                           np.array([1] * 5))
    assert block["multiplicity_histogram"] == {"1": 2, "3": 1}
    assert block["multiplicity_histogram_reconciles"] is True
    # A per-row array fed to the same function would fail the identity total.
    per_row = identity_multiplicities(_ids(A64, A64, A64, B64, C64))
    assert sum(multiplicity_histogram(per_row).values()) != block["distinct_identities"]


def test_identity_block_separates_physical_from_distinct():
    ids = _ids(A64, A64, B64, C64)
    block = identity_block(ids, np.array([1, 1, 1, 0]), np.array([7, 7, 8, 9]))
    assert block["rows"] == 4
    assert block["distinct_identities"] == 3
    assert block["duplicate_rows"] == 1
    assert block["exact_duplicate_rate"] == pytest.approx(0.25)
    assert block["largest_duplicate_group"] == 2


def test_identity_block_reports_missing_week_metadata():
    block = identity_block(_ids(A64, B64), np.array([0, 1]), np.array([0, 12]))
    assert block["missing_week_metadata"] == 1
    assert block["missing_labels"] == 0
    assert block["temporal"]["week_id_min"] == 0


def test_identity_block_flags_labels_outside_zero_and_one():
    block = identity_block(_ids(A64, B64), np.array([1, 7]), np.array([1, 1]))
    assert block["missing_labels"] == 1
    assert block["class_balance"] == {"1": 1, "7": 1}


def test_empty_population_is_zero_not_a_crash():
    block = identity_block(np.zeros(0, dtype="S64"), np.zeros(0), np.zeros(0))
    assert block["rows"] == 0
    assert block["exact_duplicate_rate"] == 0.0
    assert block["multiplicity_histogram"] == {}


# --------------------------------------------------------------------------- #
# 2. label conflict detection
# --------------------------------------------------------------------------- #
def test_label_conflict_needs_every_identity_not_five_examples():
    # Two conflicting identities. A report that kept only the printed examples
    # would answer "zero conflicts" for anything past the fifth identity, which
    # is exactly the failure this function exists to prevent.
    ids = _ids(A64, A64, B64, B64, C64, C64, D64 := ("d" * 64), D64)
    labels = np.array([1, 1, 0, 1, 1, 0, 1, 0])
    out = label_conflicts(ids, labels)
    assert out["distinct_identities"] == 4
    assert out["conflicting_identities"] == 3  # B, C, D
    assert out["rows_in_conflict"] == 6


def test_label_conflicts_are_ignored_when_identity_appears_once():
    ids = _ids(A64, B64, C64)
    labels = np.array([0, 1, 1])
    out = label_conflicts(ids, labels)
    assert out["conflicting_identities"] == 0
    assert out["rows_in_conflict"] == 0
    assert out["examples"] == []


def test_same_label_across_repeats_is_not_a_conflict():
    out = label_conflicts(_ids(A64, A64, A64), np.array([1, 1, 1]))
    assert out["conflicting_identities"] == 0


def test_conflicting_identity_set_matches_the_count_exactly():
    ids = _ids(A64, A64, B64, B64, C64)
    labels = np.array([0, 1, 1, 1, 0])
    counted = label_conflicts(ids, labels)["conflicting_identities"]
    listed = conflicting_identity_set(ids, labels)
    assert listed.size == counted
    assert set(listed.tolist()) == {A64.encode()}


def test_conflicting_identity_set_is_empty_when_nothing_disagrees():
    ids = _ids(A64, A64, B64)
    assert conflicting_identity_set(ids, np.array([1, 1, 0])).size == 0


# --------------------------------------------------------------------------- #
# 3. digest validity
# --------------------------------------------------------------------------- #
def test_a_well_formed_digest_passes_and_a_short_one_does_not():
    ok = invalid_digests(_ids(A64, B64))
    assert ok["count"] == 0
    assert ok["distinct_checked"] == 2


def test_uppercase_and_non_hex_are_rejected():
    # EMBER identities are lowercase hex; anything else is a malformed record.
    bad = np.array(["A" * 64, "g" * 64, A64], dtype="S64")
    out = invalid_digests(bad)
    assert out["count"] == 2
    assert out["examples"][0] == "A" * 64


def test_wrong_length_is_rejected_because_it_is_nul_padded():
    # Stored in a fixed-width column, a short digest is NUL-padded, and NUL is
    # not in the hex table -- so length is checked by the same pass.
    out = invalid_digests(np.array(["abc", A64], dtype="S64"))
    assert out["count"] == 1
    assert out["examples"] == ["abc"]


# --------------------------------------------------------------------------- #
# 4. coverage calculations
# --------------------------------------------------------------------------- #
def test_unseen_values_returns_only_what_training_never_had():
    train = np.array([512, 34404, 512])
    other = np.array([512, 43620, 43620, 34404])
    assert unseen_values(train, other).tolist() == [43620]


def test_coverage_is_measured_per_row_not_per_field():
    train_cols = {"machine": np.array([512, 34404]), "num_sections": np.array([1, 5])}
    other_cols = {"machine": np.array([512, 43620, 43620]),
                  "num_sections": np.array([5, 1, 1])}
    out = value_coverage(train_cols, other_cols)
    # One field has an unseen value, but it only touches two of three rows; the
    # other field is fully covered, so its values being different is not a gap.
    assert out["fields_checked"] == 2
    assert out["fields_with_unseen_values"] == 1
    assert out["rows_with_any_unseen_value"] == 2
    assert out["rows_covered"] == pytest.approx(1 / 3)
    assert out["worst_fields"][0]["field"] == "machine"
    assert out["worst_fields"][0]["unseen_values"] == [43620]
    assert out["worst_fields"][0]["rows_affected"] == 2


def test_full_coverage_reports_no_unseen_fields():
    cols = {"machine": np.array([512, 34404])}
    out = value_coverage(cols, {"machine": np.array([512, 512, 34404])})
    assert out["fields_with_unseen_values"] == 0
    assert out["rows_with_any_unseen_value"] == 0
    assert out["rows_covered"] == 1.0


def test_coverage_skips_fields_the_other_side_does_not_carry():
    out = value_coverage({"machine": np.array([1]), "absent": np.array([2])},
                         {"machine": np.array([1])})
    assert out["fields_checked"] == 1


# --------------------------------------------------------------------------- #
# 5. difficult-region membership
# --------------------------------------------------------------------------- #
def test_region_membership_includes_the_cut_itself():
    share = np.array([0.0, 0.10, 0.20, 0.21, 0.90])
    mask = region_mask(share, 0.20)
    # Boundary is inclusive: a row exactly on the cut is in the region. An
    # exclusive comparison would quietly move the region's edge and change every
    # prevalence reported against Sprint 8's definition.
    assert mask.tolist() == [True, True, True, False, False]


def test_region_mask_stays_aligned_to_the_rows_it_was_asked_about():
    challenge_share = np.array([0.05, 0.80, 0.10])
    missed = np.array([True, False, True])
    in_region = region_mask(challenge_share, 0.20)
    # Slicing membership with the failure mask must give the failures' rate, not
    # the whole set's -- the two differ here (2/2 vs 2/3).
    assert in_region[missed].mean() == 1.0
    assert in_region.mean() == pytest.approx(2 / 3)


# --------------------------------------------------------------------------- #
# 6. aggregate statistics
# --------------------------------------------------------------------------- #
def test_wilson_interval_stays_inside_zero_and_one():
    lo, hi = wilson(0, 100)
    assert 0.0 <= lo < 1e-9
    assert 0.0 < hi < 0.05
    lo, hi = wilson(100, 100)
    # Clamped to the unit interval; exact equality to 1.0 is a floating-point
    # accident of the midpoint arithmetic, not part of the contract.
    assert 0.0 <= lo <= hi <= 1.0
    assert 0.95 < lo < 1.0


def test_wilson_interval_centres_on_a_fair_split():
    lo, hi = wilson(50, 100)
    assert lo < 0.5 < hi
    assert pytest.approx(lo, abs=0.01) == 0.404
    assert pytest.approx(hi, abs=0.01) == 0.596


def test_proportion_carries_count_n_and_interval_together():
    out = proportion(284, 814)
    assert out["count"] == 284
    assert out["n"] == 814
    assert out["proportion"] == pytest.approx(0.348894, abs=1e-6)
    assert out["wilson95"][0] < out["proportion"] < out["wilson95"][1]


def test_proportion_over_an_empty_population_is_none_not_zero():
    out = proportion(0, 0)
    assert out["proportion"] is None
    # Reported as a fully uninformative interval, and as a JSON-safe list --
    # "we have no data" must not print as 0.0, which reads as "none observed".
    assert list(out["wilson95"]) == [0.0, 1.0]


def test_detection_summary_excludes_rows_with_no_ratio():
    # A zero denominator means "field absent", not "zero engines detected";
    # counting it as 0.0 would drag the whole distribution toward zero.
    out = detection_summary(
        detected=np.array([26, 0, 70]),
        scanned=np.array([77, 0, 77]),
        labels=np.array([1, 1, 1]),
    )
    assert out["rows"] == 3
    assert out["with_detection_ratio"] == 2
    assert out["without_detection_ratio"] == 1
    assert out["engines_scanned_median"] == 77.0


def test_detection_summary_finds_labels_that_the_engines_do_not_support():
    out = detection_summary(
        detected=np.array([1, 70, 0, 40]),
        scanned=np.array([77, 77, 77, 77]),
        labels=np.array([1, 1, 0, 0]),
    )
    assert out["label_by_detection_cross_tab"]["label_1_but_under_10pct"] == 1
    assert out["label_by_detection_cross_tab"]["label_0_but_at_least_50pct"] == 1
    assert out["weak_label_fraction_lt_10pct"]["count"] == 2
    assert out["strong_label_fraction_ge_50pct"]["count"] == 2


# --------------------------------------------------------------------------- #
# 7. source scanning
# --------------------------------------------------------------------------- #
def _row(digest: str = A64, label: int = 1, ratio: str = "26/77",
         family: bytes = b"null", file_type: bytes = b"Win64") -> bytes:
    """A raw EMBER source row, with the field order the scanner relies on."""
    return (
        b'{"md5": "x", "sha1": "y", "sha256": "' + digest.encode() +
        b'", "tlsh": "T1", "first_submission_date": 1696089632, '
        b'"last_analysis_date": 1720371306, "detection_ratio": "' +
        ratio.encode() + b'", "label": ' + str(label).encode() +
        b', "file_type": "' + file_type + b'", "family": ' + family +
        b', "histogram": [1, 2, 3]}'
    )


def test_scan_line_reads_the_provenance_fields():
    out = scan_line(_row())
    assert out is not None
    assert out["sha256"] == A64.encode()
    assert out["label"] == 1
    assert out["det"] == 26
    assert out["scan"] == 77
    assert out["file_type"] == "Win64"
    assert out["family"] == "null"
    assert out["first"] == 1696089632
    assert "_fallback" not in out


def test_scan_line_falls_back_rather_than_dropping_a_parseable_row():
    # Family absent: the combined pattern misses, the tolerant pass does not.
    # A scanner that simply skipped it would report a corpus with fewer rows and
    # look identical to one that read all of them.
    line = _row().replace(b', "family": null', b'')
    out = scan_line(line)
    assert out is not None
    assert out["_fallback"] is True
    assert out["sha256"] == A64.encode()
    assert out["label"] == 1


def test_scan_line_refuses_a_row_with_no_identity_or_label():
    assert scan_line(b'{"foo": 1}') is None
    assert scan_line(b'{"sha256": "not-a-digest", "label": 1}') is None


# --------------------------------------------------------------------------- #
# 8. joining source provenance to corpus rows
# --------------------------------------------------------------------------- #
def test_join_finds_present_identities_and_marks_absent_ones():
    src = _ids(A64, B64, C64)
    want = _ids(B64, A64, "e" * 64)
    idx, found = join_by_sha(src, want)
    assert found.tolist() == [True, True, False]
    assert idx[0] == 1 and idx[1] == 0
    assert idx[2] == -1


def test_join_returns_to_the_first_row_when_an_identity_is_repeated():
    src = _ids(A64, B64, A64)
    idx, found = join_by_sha(src, _ids(A64))
    assert found.all()
    assert idx[0] == 0  # first occurrence, not the second


def test_join_handles_empty_either_side():
    assert join_by_sha(np.zeros(0, dtype="S64"), _ids(A64))[1].tolist() == [False]
    assert join_by_sha(_ids(A64), np.zeros(0, dtype="S64"))[1].size == 0


# --------------------------------------------------------------------------- #
# 9. manifest identity
# --------------------------------------------------------------------------- #
def test_manifest_digest_is_stable_and_order_independent():
    files = [
        {"name": "b.jsonl", "sha256": "bb", "bytes": 2, "week_id": 7},
        {"name": "a.jsonl", "sha256": "aa", "bytes": 1, "week_id": 6},
    ]
    reordered = list(reversed(files))
    assert manifest_digest(files) == manifest_digest(reordered)
    assert manifest_digest(files) != manifest_digest([dict(files[0], sha256="cc")])


# --------------------------------------------------------------------------- #
# 10. decision logic
# --------------------------------------------------------------------------- #
def _ans(q1="NO", q2="NO", q3="NO", q4="NO", q5="YES"):
    return {"Q1": q1, "Q2": q2, "Q3": q3, "Q4": q4, "Q5": q5}


def test_a_label_problem_blocks_every_data_dependent_action():
    # Even with a proven coverage gap, unreliable labels outrank it: curating
    # against labels that cannot be checked would make the data worse.
    out = decide(_ans(q1="YES", q2="YES", q4="YES"))
    assert out["action"] == "KEEP_WIN64_EXPERIMENTAL"


def test_a_coverage_gap_selects_curation():
    assert decide(_ans(q1="YES"))["action"] == "CURATE_EXPAND_WIN64_DATA"
    assert decide(_ans(q4="YES"))["action"] == "CURATE_EXPAND_WIN64_DATA"


def test_a_temporal_gap_selects_curation():
    assert decide(_ans(q3="YES"))["action"] == "CURATE_EXPAND_WIN64_DATA"


def test_curationoutranks_retraining_when_both_are_available():
    out = decide(_ans(q1="YES", q5="YES"))
    assert out["action"] == "CURATE_EXPAND_WIN64_DATA"


def test_retraining_needs_every_answer_clean():
    assert decide(_ans())["action"] == "RETRAIN_WIN64"


def test_an_inconclusive_answer_is_not_permission_to_retrain():
    # The single most important line in the rule: "we do not know" must not be
    # read as "therefore fine".
    for gap in ("Q1", "Q3", "Q4"):
        answers = _ans()
        answers[gap] = "INCONCLUSIVE"
        assert decide(answers)["action"] == "KEEP_WIN64_EXPERIMENTAL"


def test_retraining_needs_the_data_to_be_able_to_carry_an_experiment():
    assert decide(_ans(q5="NO"))["action"] == "KEEP_WIN64_EXPERIMENTAL"


def test_feature_evidence_outranks_retraining():
    assert decide(_ans(), feature_evidence=True)["action"] == "ADD_WIN64_FEATURES"
    # ...but only once the data questions are clean.
    assert decide(_ans(q4="YES"),
                  feature_evidence=True)["action"] == "CURATE_EXPAND_WIN64_DATA"


def test_decision_is_case_insensitive():
    assert decide({"q1": "yes"})["action"] == "CURATE_EXPAND_WIN64_DATA"


def test_every_decision_carries_a_reason():
    for answers in (_ans(), _ans(q2="YES"), _ans(q4="YES"), _ans(q3="YES"),
                    _ans(q1="INCONCLUSIVE")):
        out = decide(answers)
        assert out["action"] in {
            "KEEP_WIN64_EXPERIMENTAL", "CURATE_EXPAND_WIN64_DATA",
            "RETRAIN_WIN64", "ADD_WIN64_FEATURES",
        }
        assert out["because"].strip()


# --------------------------------------------------------------------------- #
# 11. training rows measured against the k-NN reference
# --------------------------------------------------------------------------- #
def test_the_density_sample_excludes_reference_rows_by_construction():
    # Regression for the failure this actually produced: NumPy draws
    # choice(n, k, replace=False) as the first k of one seeded permutation, so
    # with the same seed the training draw came back a strict subset of the
    # reference draw. Filtering the reference out afterwards then emptied the
    # sample, and Phase 4 emitted a density block with no distances in it --
    # a KeyError reported in Phase 7, several phases away from the cause.
    train = np.arange(1_000)
    ref_rng = np.random.default_rng(20261005)
    reference = np.sort(train[ref_rng.choice(1_000, 300, replace=False)])

    out = training_sample_for_density(
        train, reference, 100, np.random.default_rng(20261005)
    )

    assert out.size == 100
    assert np.intersect1d(out, reference).size == 0
    assert np.isin(out, train).all()


def test_the_density_sample_is_small_when_most_rows_are_in_the_reference():
    train = np.arange(50)
    reference = train[::2]  # 25 in, 25 out
    out = training_sample_for_density(train, reference, 100,
                                      np.random.default_rng(1))
    assert out.size == 25
    assert np.intersect1d(out, reference).size == 0


def test_the_density_sample_is_deterministic_for_a_given_seed():
    train = np.arange(500)
    reference = np.arange(0, 500, 5)
    a = training_sample_for_density(train, reference, 40, np.random.default_rng(7))
    b = training_sample_for_density(train, reference, 40, np.random.default_rng(7))
    assert np.array_equal(a, b)


# --------------------------------------------------------------------------- #
# 12. temporal gap accounting and verdict reasons
# --------------------------------------------------------------------------- #
def test_week_gaps_are_counted_in_weeks_and_not_in_days():
    # week_id is a date at week granularity, so consecutive ids are seven units
    # apart. Filling the range one unit at a time reported every intervening
    # *day* as a gap -- 301 of them for a 44-week range that has none at all,
    # which would read as a broken calendar rather than a clean result.
    assert _gaps(np.arange(738_787, 739_095, 7)) == []


def test_a_genuinely_missing_week_is_still_reported():
    weeks = np.setdiff1d(np.arange(738_787, 739_095, 7), [738_829])
    assert _gaps(weeks) == [738_829]


def test_unit_spaced_ids_still_report_true_gaps():
    assert _gaps(np.array([1, 2, 3, 5, 6])) == [4]
    assert _gaps(np.array([1, 2, 3, 4, 5])) == []


def test_a_verdict_that_fires_names_the_trigger_that_fired():
    out = _reason("YES", {"region_value_coverage_below_99pct": True, "other": False}, "clean")
    assert out.startswith("fired: ")
    assert "region_value_coverage_below_99pct" in out
    assert "other" not in out


def test_a_clean_verdict_states_what_was_checked_not_merely_that_nothing_fired():
    out = _reason("NO", {"a": False, "b": False}, "both checks clean")
    assert out == "both checks clean"


def test_an_inconclusive_verdict_separates_the_open_checks_from_the_closed_ones():
    out = _reason("INCONCLUSIVE", {"settled": True, "open": False}, "clean")
    assert "settled" in out
    assert "unsettled" in out
    assert "open" in out


# --------------------------------------------------------------------------- #
# 13. where the physical rows actually go, and stored-versus-detected subtype
# --------------------------------------------------------------------------- #
def test_physical_rows_are_attributed_to_deduplication_and_to_the_split_separately():
    # The first run of this analysis reported one number for both causes: it
    # subtracted the training pool from the physical count and named the whole
    # difference "removed by deduplication" -- which credits duplicate handling
    # with the 79,590 Win64 rows the temporal validation split had taken.
    out = row_accounting(1_026_214, 513_107, 433_517)
    assert out["rows_removed_by_deduplication"] == 513_107
    assert out["rows_held_out_as_validation_by_the_temporal_split"] == 79_590
    assert out["rows_in_the_training_pool"] == 433_517
    assert out["reconciles"] is True


def test_the_two_removals_are_reported_as_different_numbers():
    out = row_accounting(100, 40, 30)
    assert out["rows_removed_by_deduplication"] == 60
    assert out["rows_held_out_as_validation_by_the_temporal_split"] == 10
    assert (out["rows_removed_by_deduplication"]
            + out["rows_held_out_as_validation_by_the_temporal_split"]
            + out["rows_in_the_training_pool"]) == 100


def test_stored_and_detected_disagreement_is_counted_in_both_directions():
    stored = np.array([b"win64", b"win64", b"dotnet", b"dotnet"])
    detected = np.array([b"win64", b"dotnet", b"dotnet", b"win64"])
    out = subtype_stored_vs_detected(stored, detected)
    assert out["rows_checked"] == 4
    assert out["disagreeing_rows"] == 2
    assert out["crosstab"]["win64->dotnet"] == 1
    assert out["crosstab"]["dotnet->win64"] == 1
    assert out["stored_values"] == {"win64": 2, "dotnet": 2}
    assert out["detected_values"] == {"win64": 2, "dotnet": 2}


def test_agreement_inside_a_detector_selected_population_is_not_the_whole_picture():
    # A population is selected *by* detection, so "no disagreement inside it"
    # cannot see the rows the stored column claims for it and the detector
    # excluded. The corpus-wide count is what makes that visible.
    stored = np.array([b"win64", b"win64", b"win64"])
    detected = np.array([b"win64", b"dotnet", b"win32"])
    out = subtype_stored_vs_detected(stored, detected)
    assert out["disagreeing_rows"] == 2
    assert out["disagreeing_row_share"] == pytest.approx(2 / 3)
