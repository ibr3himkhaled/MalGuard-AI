"""Focused offline tests for the Win32 data-expansion pipeline helpers.

Only pure helpers are exercised here: dedup, split assignment, stride
sampling, header screening, config selection, the candidate justification
rule, the stop-condition ladder, and the single-pass guard. No network, no
model training, no artifact writes. The full pipeline is exercised by the
``--smoke`` and full runs recorded in ``experiments/win32_data_expansion*.json``.
"""

from __future__ import annotations

import numpy as np
import pytest

from scripts.ml.expand_win32_data import (
    EXP004_ANCHORS,
    assign_ember_split,
    decide_stop_condition,
    dedup_first_occurrence,
    download_candidate,
    justify_candidate,
    screen_pe_header,
    select_config,
    split_fingerprint,
    stride_sample,
)
from scripts.ml.rebaseline_universal import SplitAccessCounter


def _mk_pe_header(machine: int) -> bytes:
    """Build a valid MZ + PE header prefix with the given machine code."""
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    np.frombuffer(buf, dtype="<u4")[0x3C // 4] = 0x80  # e_lfanew = 128
    buf[0x80:0x84] = b"PE\x00\x00"
    np.frombuffer(buf, dtype="<u2")[(0x80 + 4) // 2] = machine
    return bytes(buf)


def test_dedup_first_occurrence_keeps_first_duplicate() -> None:
    """First occurrence within an id group is retained, later copies dropped."""
    ids = np.array([b"b", b"a", b"b", b"c"], dtype="S64")
    y = np.array([1, 0, 1, 0])
    r = dedup_first_occurrence(ids, y)
    assert list(r["retained_idx"]) == [0, 1, 3]
    assert r["distinct_samples"] == 3
    assert r["duplicated_rows_removed"] == 1
    assert r["label_conflict_groups"] == 0
    assert r["multiplicity_histogram"] == {"1": 2, "2": 1}


def test_dedup_excludes_conflicting_whole_group() -> None:
    """A label conflict excludes every row of the identity group, not one side."""
    ids = np.array([b"x", b"x", b"y"], dtype="S64")
    y = np.array([0, 1, 0])
    r = dedup_first_occurrence(ids, y)
    assert list(r["retained_idx"]) == [2]
    assert r["label_conflict_groups"] == 1
    assert r["label_conflict_rows"] == 2
    assert r["duplicated_rows_removed"] == 0


def test_dedup_accounting_invariant() -> None:
    """physical_rows == retained + duplicates + conflict rows always."""
    ids = np.array([b"a", b"a", b"b", b"b", b"b", b"c"], dtype="S64")
    y = np.array([1, 1, 0, 1, 1, 0])
    r = dedup_first_occurrence(ids, y)
    kept = len(r["retained_idx"])
    assert r["physical_rows"] == kept + r["duplicated_rows_removed"] + r["label_conflict_rows"]
    assert r["label_conflict_groups"] == 1  # b group is conflicted


def test_dedup_requires_equal_lengths() -> None:
    with pytest.raises(ValueError):
        dedup_first_occurrence(np.array([b"a"]), np.array([0, 1]))


def test_split_fingerprint_is_order_independent_and_label_sensitive() -> None:
    ids1 = np.array([b"x", b"y"])
    ids2 = np.array([b"y", b"x"])
    same = split_fingerprint(ids1, np.array([0, 1]))
    reordered = split_fingerprint(ids2, np.array([1, 0]))
    assert same == reordered
    assert len(same) == 64
    flipped = split_fingerprint(ids1, np.array([1, 0]))
    assert flipped != same


def test_assign_ember_split_boundaries() -> None:
    """Every cache row is assigned to exactly one named split and nothing leaks."""
    assert assign_ember_split(739088, 0) == "train"
    assert assign_ember_split(739089, 0) == "unassigned"  # gap week
    assert assign_ember_split(739095, 0) == "validation"
    assert assign_ember_split(739144, 0) == "validation"
    assert assign_ember_split(739145, 0) == "unassigned"
    assert assign_ember_split(739151, 1) == "test_early"
    assert assign_ember_split(739186, 1) == "test_early"
    assert assign_ember_split(739193, 1) == "test_late"
    assert assign_ember_split(739228, 1) == "test_late"
    assert assign_ember_split(739229, 1) == "unassigned"
    # challenge rows are split-coded 2 regardless of week.
    assert assign_ember_split(738787, 2) == "challenge_probe"
    assert assign_ember_split(740000, 2) == "challenge_probe"


def test_stride_sample_is_deterministic() -> None:
    seq = list(range(10))
    assert stride_sample(seq, 3) == [0, 3, 6, 9]
    assert stride_sample(seq, 4) == [0, 4, 8]
    assert stride_sample(seq, 4, offset=1) == [1, 5, 9]
    assert stride_sample(seq, 1) == seq
    assert stride_sample([], 4) == []


def test_screen_pe_header_classifies_prefixes() -> None:
    assert screen_pe_header(_mk_pe_header(0x014C)) == ("pe", 0x014C)  # I386
    assert screen_pe_header(_mk_pe_header(0x8664)) == ("pe", 0x8664)
    # Not MZ at all.
    assert screen_pe_header(b"nope" * 20) == ("not_pe", None)
    # MZ but short of the 64-byte minimum.
    assert screen_pe_header(b"MZ" + bytes(10)) == ("not_pe", None)
    # e_lfanew points beyond the prefix we streamed -> unscreenable.
    buf = bytearray(200)
    buf[0:2] = b"MZ"
    np.frombuffer(buf, dtype="<u4")[0x3C // 4] = 0x400
    assert screen_pe_header(bytes(buf)) == ("header_beyond_prefix", None)
    # e_lfanew points at something that is not PE\0\0.
    buf = bytearray(300)
    buf[0:2] = b"MZ"
    np.frombuffer(buf, dtype="<u4")[0x3C // 4] = 0x80
    buf[0x80:0x84] = b"ZZXX"
    assert screen_pe_header(bytes(buf)) == ("not_pe", None)


def test_download_candidate_filters_on_screen_row() -> None:
    # I386 (machine 0x014C = 332, the Win32 code) is a downloadable candidate.
    assert download_candidate({"category": "pe", "machine": 0x014C}) is True
    # AMD64 is not a Win32 machine.
    assert download_candidate({"category": "pe", "machine": 0x8664}) is False
    assert download_candidate({"category": "header_beyond_prefix", "machine": None}) is True
    assert download_candidate({"category": "not_pe", "machine": None}) is False
    assert download_candidate({"category": "screen_error", "machine": None}) is False


def test_select_config_picks_highest_mcc_and_breaks_ties_to_earlier() -> None:
    recs = [
        {"validation_mcc": 0.90},
        {"validation_mcc": 0.95},
        {"validation_mcc": 0.93},
    ]
    assert select_config(recs) == 1
    tied = [{"validation_mcc": 0.95}, {"validation_mcc": 0.95}]
    assert select_config(tied) == 0
    with pytest.raises(ValueError):
        select_config([])


def test_justify_candidate_rule() -> None:
    ok, reasons = justify_candidate(True, 0.6, 0.5675, 0.96, 0.9656)
    assert ok and reasons == []
    # Challenge recall must strictly improve.
    ok, reasons = justify_candidate(True, 0.5, 0.5675, 0.96, 0.9656)
    assert not ok and any("does not exceed" in r for r in reasons)
    # Test MCC may fall by at most 0.02.
    ok, reasons = justify_candidate(True, 0.6, 0.5675, 0.90, 0.9656)
    assert not ok and any("below old" in r for r in reasons)
    # Integrity gates everything else.
    ok, reasons = justify_candidate(False, 0.6, 0.5675, 0.96, 0.9656)
    assert not ok and any("integrity" in r for r in reasons)
    # Exactly the boundary is allowed.
    ok, _ = justify_candidate(True, 0.5675, 0.5675, 0.9456, 0.9656)
    assert not ok  # recall 0.5675 does not strictly exceed 0.5675
    ok, _ = justify_candidate(True, 0.6, 0.5675, 0.9456, 0.9656)
    assert ok  # mcc == old - 0.02 passes


def test_decide_stop_condition_ladder() -> None:
    assert decide_stop_condition(True, None, None, True, 10, False) == "SMOKE_RUN"
    assert (
        decide_stop_condition(False, "boom", None, True, 10, False)
        == "WIN32_EXPANSION_BLOCKED"
    )
    assert (
        decide_stop_condition(False, None, "boom", True, 10, False)
        == "WIN32_TRAINING_BLOCKED"
    )
    # Fail-closed: bad integrity or empty dike pool both block expansion.
    assert (
        decide_stop_condition(False, None, None, False, 10, False)
        == "WIN32_EXPANSION_BLOCKED"
    )
    assert (
        decide_stop_condition(False, None, None, True, 0, False)
        == "WIN32_EXPANSION_BLOCKED"
    )
    assert (
        decide_stop_condition(False, None, None, True, 10, True)
        == "WIN32_CANDIDATE_V02_CREATED"
    )
    assert (
        decide_stop_condition(False, None, None, True, 10, False)
        == "WIN32_DATA_EXPANDED"
    )


def test_split_access_counter_enforces_single_pass() -> None:
    counter = SplitAccessCounter()
    counter.enter("test_early")
    assert counter.count("test_early") == 1
    with pytest.raises(RuntimeError):
        counter.enter("test_early")  # second pass over the same split
    # A different split is still allowed.
    counter.enter("test_late")
    assert counter.count("test_late") == 1


def test_metadata_anchors_are_recorded_commit_values() -> None:
    """The exp-004 anchors pinned in the script match the known sidecar values."""
    assert EXP004_ANCHORS == {
        "distinct_samples": 1_862_117,
        "train_rows_win32": 1_276_916,
        "validation_rows_win32": 232_333,
        "test_rows_win32": 346_553,
        "challenge_rows_win32": 3_212,
    }
