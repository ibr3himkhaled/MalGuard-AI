"""Focused offline tests for the .NET data-expansion pipeline helpers.

Only pure helpers and local-file invariants are exercised: dedup, split
assignment, fingerprint determinism, CLR header screening, download rules,
config selection, the candidate justification rule, the stop-condition
ladder, and recorded anchors / feature-schema identity. No network, no model
training, no artifact writes. The full pipeline is exercised by the
``--smoke`` and full runs recorded in
``experiments/dotnet_data_expansion*.json``.
"""

from __future__ import annotations

from tests.conftest import requires_model_artifacts

import json
import struct

import numpy as np

from scripts.ml.expand_dotnet_data import (
    EXP006_ANCHORS,
    ROOT,
    assign_ember_split,
    decide_stop_condition,
    dedup_first_occurrence,
    download_candidate,
    fingerprint_recipes,
    justify_candidate,
    screen_pe_clr,
    select_config,
    split_fingerprint,
)

EVAL006 = ROOT / "experiments" / "exp-006-dotnet-model" / "evaluation.json"
V010_JSON = ROOT / "experiments" / "dotnet_candidate_v0.1.0.json"
CACHE_META = (ROOT / "experiments" / "exp-002-pe-dotnet-win64" / "cache"
              / "meta-e412ee4ac6809f43.json")


def _mk_pe_header(machine: int, clr_size: int, pe32_plus: bool = False) -> bytes:
    """Build a valid MZ + PE header prefix carrying a COM descriptor size."""
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, e_lfanew + 4, machine)          # COFF machine
    opt = e_lfanew + 4 + 20
    struct.pack_into("<H", buf, opt, 0x20B if pe32_plus else 0x10B)
    dd = opt + (112 if pe32_plus else 96)
    struct.pack_into("<I", buf, dd + 14 * 8, 0x2000)            # COM descriptor RVA
    struct.pack_into("<I", buf, dd + 14 * 8 + 4, clr_size)      # COM descriptor size
    return bytes(buf)


def test_dedup_first_occurrence_and_conflict_exclusion() -> None:
    ids = np.array([b"a", b"b", b"a", b"c", b"b"], dtype="S64")
    y = np.array([0, 1, 0, 0, 1], dtype=np.int64)
    out = dedup_first_occurrence(ids, y)
    # duplicate group "b" has consistent labels -> first occurrence kept
    assert list(out["retained_idx"]) == [0, 1, 3]
    assert out["physical_rows"] == 5
    assert out["distinct_samples"] == 3
    assert out["duplicate_groups"] == 2
    assert out["label_conflict_groups"] == 0
    assert out["multiplicity_histogram"] == {"1": 1, "2": 2}

    y_conflict = np.array([0, 1, 0, 0, 0], dtype=np.int64)  # "b" disagrees
    out2 = dedup_first_occurrence(ids, y_conflict)
    assert out2["label_conflict_groups"] == 1
    assert out2["label_conflict_rows"] == 2
    # conflicting identity group excluded entirely; "a" and "c" survive
    assert list(out2["retained_idx"]) == [0, 3]


def test_fingerprints_deterministic_order_independent_and_hex() -> None:
    ids = np.array([b"x", b"y", b"z"], dtype="S64")
    labels = np.array([0, 1, 0])
    base = split_fingerprint(ids, labels)
    perm = np.array([2, 0, 1])
    assert split_fingerprint(ids[perm], labels[perm]) == base
    assert len(base) == 64
    assert split_fingerprint(ids, 1 - labels) != base

    recipes = fingerprint_recipes(ids, labels)
    assert recipes == fingerprint_recipes(ids[perm], labels[perm])
    assert all(len(v) in (32, 64) for v in recipes.values())
    assert all(all(c in "0123456789abcdef" for c in v) for v in recipes.values())


def test_assign_ember_split_boundaries() -> None:
    assert assign_ember_split(739088, 0) == "train"        # inclusive train max
    assert assign_ember_split(739089, 0) == "unassigned"   # first gap week
    assert assign_ember_split(739095, 0) == "validation"
    assert assign_ember_split(739144, 0) == "validation"
    assert assign_ember_split(739151, 0) == "test_early"
    assert assign_ember_split(739186, 0) == "test_early"
    assert assign_ember_split(739193, 0) == "test_late"
    assert assign_ember_split(739228, 0) == "test_late"
    assert assign_ember_split(738787, 2) == "challenge_probe"  # token wins


def test_screen_pe_clr_detects_clr_presence() -> None:
    clr32 = _mk_pe_header(0x14C, clr_size=0x48)
    no_clr32 = _mk_pe_header(0x14C, clr_size=0)
    clr64 = _mk_pe_header(0x8664, clr_size=0x48, pe32_plus=True)

    category, machine, has_clr = screen_pe_clr(clr32)
    assert (category, machine, has_clr) == ("pe", 0x14C, True)

    category, machine, has_clr = screen_pe_clr(no_clr32)
    assert (category, machine, has_clr) == ("pe", 0x14C, False)

    category, machine, has_clr = screen_pe_clr(clr64)
    assert (category, machine, has_clr) == ("pe", 0x8664, True)

    assert screen_pe_clr(b"\x00\x01ELF" + b"\x00" * 64)[0] == "not_pe"
    # e_lfanew points past the prefix -> undecidable from the header alone
    beyond = bytearray(_mk_pe_header(0x14C, 0x48))
    struct.pack_into("<I", beyond, 0x3C, 0x2000)
    assert screen_pe_clr(bytes(beyond[:64]))[0] == "header_beyond_prefix"


def test_download_candidate_rules() -> None:
    assert download_candidate({"category": "pe", "has_clr": True}) is True
    assert download_candidate({"category": "pe", "has_clr": False}) is False
    assert download_candidate({"category": "pe", "has_clr": None}) is False
    assert download_candidate(
        {"category": "header_beyond_prefix", "has_clr": None}
    ) is True
    assert download_candidate({"category": "not_pe", "has_clr": None}) is False
    assert download_candidate({"category": "screen_error", "has_clr": None}) is False


def test_production_subtype_detection_clr_before_machine() -> None:
    """The phase-1 .NET definition must be the production contract itself:
    a present CLR Runtime Header decides ``dotnet`` regardless of machine."""
    from malguard.ml.pe_subtypes import detect_pe_subtype

    def det(machine: float, clr: float) -> str:
        return detect_pe_subtype({"machine": machine, "dd_15_size": clr}).subtype.value

    assert det(332.0, 72.0) == "dotnet"      # I386 + CLR
    assert det(34404.0, 72.0) == "dotnet"    # AMD64 + CLR (AnyCPU x64)
    assert det(43620.0, 72.0) == "dotnet"    # ARM64 + CLR
    assert det(332.0, 0.0) == "win32"        # no CLR -> machine decides
    assert det(34404.0, 0.0) == "win64"
    assert det(0.0, 0.0) == "unknown"
    assert det(332.0, -1.0) == "win32"       # malformed size never fires dotnet


def test_select_config_picks_highest_validation_mcc() -> None:
    records = [
        {"label": "a", "validation_mcc": 0.90},
        {"label": "b", "validation_mcc": 0.95},
        {"label": "c", "validation_mcc": 0.91},
    ]
    assert select_config(records) == 1
    ties = [{"label": "a", "validation_mcc": 0.9}, {"label": "b", "validation_mcc": 0.9}]
    assert select_config(ties) == 0  # tie -> earlier config


def _holdout(mcc: float, fnr: float, fpr: float) -> dict:
    return {"metrics": {"mcc": mcc, "false_negative_rate": fnr,
                        "false_positive_rate": fpr}}


def test_justify_candidate_rule() -> None:
    base = dict(
        integrity_ok=True,
        holdout_rows=68,
        holdout_positives=8,
        new_challenge_recall=0.87,
        old_challenge_recall=0.8598574821852731,
        new_test_mcc=0.9530,
        old_test_mcc=0.9526108740185537,
        new_holdout=_holdout(0.70, 0.10, 0.05),
        old_holdout=_holdout(0.72, 0.12, 0.06),
    )
    ok, reasons = justify_candidate(**base)
    assert ok, reasons
    assert reasons == []

    # integrity failure always blocks
    ok, reasons = justify_candidate(**{**base, "integrity_ok": False})
    assert not ok and any("integrity" in r for r in reasons)

    # thin holdout blocks
    ok, reasons = justify_candidate(**{**base, "holdout_rows": 10})
    assert not ok and any("holdout" in r for r in reasons)
    ok, reasons = justify_candidate(**{**base, "holdout_positives": 2})
    assert not ok and any("positives" in r for r in reasons)

    # in-distribution regression beyond tolerance blocks
    ok, reasons = justify_candidate(**{**base, "new_test_mcc": 0.90})
    assert not ok and any("pooled test MCC" in r for r in reasons)

    # challenge regression blocks
    ok, reasons = justify_candidate(**{**base, "new_challenge_recall": 0.80})
    assert not ok and any("challenge recall" in r for r in reasons)

    # holdout non-inferiority: worse FNR blocks, tolerances hold
    ok, reasons = justify_candidate(
        **{**base, "new_holdout": _holdout(0.70, 0.20, 0.06)}
    )
    assert not ok and any("FNR" in r for r in reasons)
    ok, reasons = justify_candidate(
        **{**base, "new_holdout": _holdout(0.70, 0.10, 0.079)}
    )
    assert ok, reasons
    # missing metrics fail closed
    ok, reasons = justify_candidate(**{**base, "new_holdout": None})
    assert not ok and any("unavailable" in r for r in reasons)


def test_decide_stop_condition_ladder() -> None:
    assert decide_stop_condition(True, None, None, True, 100, False) == "SMOKE_RUN"
    assert decide_stop_condition(False, "boom", None, True, 100, False) == \
        "DOTNET_DATA_EXPANSION_BLOCKED"
    assert decide_stop_condition(False, None, "boom", True, 100, False) == \
        "DOTNET_TRAINING_BLOCKED"
    assert decide_stop_condition(False, None, None, False, 100, False) == \
        "DOTNET_DATA_EXPANSION_BLOCKED"
    assert decide_stop_condition(False, None, None, True, 0, False) == \
        "DOTNET_DATA_EXPANSION_BLOCKED"
    assert decide_stop_condition(False, None, None, True, 100, True) == \
        "DOTNET_CANDIDATE_V02_CREATED"
    assert decide_stop_condition(False, None, None, True, 100, False) == \
        "DOTNET_TRAINING_BLOCKED"


@requires_model_artifacts
def test_recorded_anchors_and_schema_identity() -> None:
    """Anchors must equal exp-006's record; schema must stay v0.1.0's."""
    ev = json.loads(EVAL006.read_text(encoding="utf-8"))
    own = ev["population"]["own_subtype_counts"]
    assert own["train"] == EXP006_ANCHORS["train_rows_dotnet"]
    assert own["validation"] == EXP006_ANCHORS["validation_rows_dotnet"]
    assert own["test"] == EXP006_ANCHORS["test_rows_dotnet"]
    assert own["challenge"] == EXP006_ANCHORS["challenge_rows_dotnet"]
    assert ev["run"]["dedup"]["distinct_samples"] == EXP006_ANCHORS["distinct_samples"]

    sidecar = json.loads(V010_JSON.read_text(encoding="utf-8"))
    # recorded old challenge recall used by the justification rule
    recall = sidecar["metrics"]["challenge"]["recall"]
    assert abs(recall - 0.8598574821852731) < 1e-15
    # schema must not be revised: cache meta == registered v0.1.0 features
    meta = json.loads(CACHE_META.read_text(encoding="utf-8"))
    assert meta["schema_id"] == "4e90a866324b0758"
    assert meta["n_features"] == 373
    assert meta["feature_names"] == sidecar["feature_names"]
