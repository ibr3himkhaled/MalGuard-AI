"""M12 unit tests: rebaseline protocol - dedup, temporal split, isolation.

Miniature fixtures only; nothing here reads the multi-GB corpus.  The test
that asserts on the shipped production bytes carries the same
``requires_models`` guard as the rest of the deployment tests; the
report-agreement test asserts on committed deliverables.
"""

from __future__ import annotations

import hashlib
import inspect
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from scripts.ml import rebaseline_universal as rb
from tests.conftest import requires_models  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]


def _ident(tag: str) -> str:
    return hashlib.sha256(tag.encode()).hexdigest()


def _submit(ledger: rb.DedupLedger, ident: str, label: object, **kwargs: object) -> str:
    split = kwargs.pop("split", "train")
    fmt = kwargs.pop("fmt", "APK")
    file_type = kwargs.pop("file_type", "APK")
    action, _revocation = ledger.submit(
        ident=ident,
        label=label,
        split=split,
        expected_fmt=fmt,
        file_type=file_type,
    )
    return action


def _consume(rows: list[dict]) -> tuple[dict, list[str], dict]:
    """Feed rows through the ledger exactly the way load_corpus does."""
    ledger = rb.DedupLedger()
    slot = 0
    for row in rows:
        action = _submit(ledger, row["ident"], row["label"], split=row.get("split", "train"))
        if action == "build":
            ledger.commit(row["ident"], slot)
            slot += 1
    summary = {
        "raw": ledger.raw_count,
        "dedup": ledger.deduplicated_count,
        "dup": ledger.duplicate_rows,
        "excluded": ledger.excluded_count,
        "breakdown": dict(ledger.excluded),
    }
    retained = sorted(i for i, e in ledger.seen.items() if e.slot is not None)
    return summary, retained, ledger.integrity()


def _make_weekly_corpus(root: Path, *, train_weeks: int, test_weeks: int) -> None:
    raw = root / "apk" / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    start = datetime(2023, 9, 24, tzinfo=timezone.utc)
    for index in range(train_weeks + test_weeks):
        kind = "train" if index < train_weeks else "test"
        week = start + timedelta(days=7 * index)
        nxt = week + timedelta(days=6)
        name = f"{week:%Y-%m-%d}_{nxt:%Y-%m-%d}_APK_{kind}.jsonl"
        (raw / name).write_text("", encoding="utf-8")


# --------------------------------------------------------------------------
# Phase 2: global SHA-256 deduplication
# --------------------------------------------------------------------------


def test_global_dedup_is_deterministic_and_order_insensitive() -> None:
    ids = [_ident(f"sample-{i}") for i in range(4)]
    rows = [
        {"ident": ids[0], "label": 0, "split": "train"},
        {"ident": ids[1], "label": 1, "split": "train"},
        {"ident": ids[0], "label": 0, "split": "validation"},
        {"ident": ids[2], "label": 1, "split": "train"},
        {"ident": ids[3], "label": 0, "split": "test"},
        {"ident": ids[1], "label": 1, "split": "external_holdout"},
    ]
    expected = {"raw": 6, "dedup": 4, "dup": 2, "excluded": 0, "breakdown": {}}
    first = _consume(rows)
    second = _consume(list(reversed(rows)))
    assert first[0] == expected
    assert second[0] == expected
    assert first[1] == second[1] == sorted(ids)
    assert first[2]["holds"] is True
    assert second[2]["holds"] is True


def test_label_conflict_is_excluded_counted_and_revoked() -> None:
    ledger = rb.DedupLedger()
    ident = _ident("conflict")
    assert _submit(ledger, ident, 0, split="train") == "build"
    ledger.commit(ident, 7)
    assert _submit(ledger, ident, 1, split="test") == "excluded"
    assert ledger.label_conflict_samples == 1
    assert ledger.deduplicated_count == 0
    assert ledger.excluded["label_conflict_row"] == 2
    integrity = ledger.integrity()
    assert integrity["holds"] is True
    assert integrity["raw_count"] == 2
    assert integrity["excluded_count"] == 2


def test_invalid_rows_are_excluded_with_reasons() -> None:
    ledger = rb.DedupLedger()
    assert _submit(ledger, _ident("a"), None) == "excluded"
    assert _submit(ledger, _ident("b"), 2) == "excluded"
    assert _submit(ledger, "not-a-hash", 0) == "excluded"
    assert _submit(ledger, _ident("c"), 1, file_type="PDF") == "excluded"
    assert dict(ledger.excluded) == {
        "missing_or_invalid_label": 2,
        "missing_sha256_identity": 1,
        "format_mismatch": 1,
    }
    assert ledger.deduplicated_count == 0
    assert ledger.integrity()["holds"] is True


# --------------------------------------------------------------------------
# Phase 4: deterministic temporal split
# --------------------------------------------------------------------------


def test_split_fingerprint_is_order_insensitive_and_membership_sensitive() -> None:
    entries = [
        ("train", _ident("t1"), 0, "APK", "2024-01-07"),
        ("train", _ident("t2"), 1, "PDF", "2024-01-14"),
        ("validation", _ident("v1"), 0, "APK", "2024-08-11"),
        ("test", _ident("s1"), 1, "Win64", "2024-09-22"),
        ("external_holdout", _ident("e1"), 0, "Dot_Net", "2024-11-03"),
    ]
    first = rb.split_fingerprint(entries)
    second = rb.split_fingerprint(list(reversed(entries)))
    assert first == second
    for split in (*rb.SPLITS, "combined"):
        assert len(first[split]) == 64

    moved = list(entries)
    split, ident, label, fmt, week = moved[1]
    moved[1] = ("validation", ident, label, fmt, week)
    third = rb.split_fingerprint(moved)
    assert third["combined"] != first["combined"]
    assert third["train"] != first["train"]
    assert third["validation"] != first["validation"]
    assert third["test"] == first["test"]
    assert third["external_holdout"] == first["external_holdout"]


def test_temporal_split_boundaries_and_week_plan(tmp_path: Path) -> None:
    assert rb.assign_split("train", rb.TRAIN_LAST_WEEK) == "train"
    assert rb.assign_split("train", rb.TRAIN_LAST_WEEK + 1) == "validation"
    assert rb.assign_split("test", rb.TEST_LAST_WEEK) == "test"
    assert rb.assign_split("test", rb.TEST_LAST_WEEK + 1) == "external_holdout"
    with pytest.raises(ValueError):
        rb.assign_split("bogus", 1)

    _make_weekly_corpus(tmp_path, train_weeks=52, test_weeks=12)
    plans = rb.plan_files(tmp_path, formats=("APK",))
    assert len(plans) == 64
    assert sum(p.split == "train" for p in plans) == 46
    assert sum(p.split == "validation" for p in plans) == 6
    assert sum(p.split == "test" for p in plans) == 6
    assert sum(p.split == "external_holdout" for p in plans) == 6

    weeks_by_split: dict[str, list[str]] = {}
    for plan in plans:
        weeks_by_split.setdefault(plan.split, []).append(plan.week_start)
    for previous, current in zip(rb.SPLITS, rb.SPLITS[1:]):
        assert max(weeks_by_split[previous]) < min(weeks_by_split[current])
    assert rb.external_status(plans) == rb.EXTERNAL_STATUS_AVAILABLE


# --------------------------------------------------------------------------
# Phases 5-7: validation-only selection, threshold, single test access
# --------------------------------------------------------------------------


def test_selection_ranks_by_validation_mcc_and_rejects_heldout_keys() -> None:
    records = [
        {"name": "mcc_winner", "val_mcc": 0.90, "val_auc": 0.55},
        {"name": "auc_star", "val_mcc": 0.80, "val_auc": 0.99},
    ]
    assert rb.select_config(records)["name"] == "mcc_winner"
    tied = [{"name": "first", "val_mcc": 0.80}, {"name": "second", "val_mcc": 0.80}]
    assert rb.select_config(tied)["name"] == "first"
    with pytest.raises(ValueError, match="validation-only"):
        rb.select_config([{"name": "leak", "val_mcc": 0.9, "test_mcc": 0.99}])
    with pytest.raises(ValueError, match="validation-only"):
        rb.select_config([{"name": "leak", "val_mcc": 0.9, "external_auc": 0.99}])
    with pytest.raises(ValueError):
        rb.select_config([])


def test_threshold_is_validation_argmax_mcc_with_deterministic_tiebreak() -> None:
    # Every threshold in (0.4, 0.6] scores MCC 1.0; closest to 0.5 must win.
    threshold, mcc = rb.choose_threshold([0, 1], [0.4, 0.6])
    assert (threshold, mcc) == (0.5, 1.0)
    assert set(inspect.signature(rb.choose_threshold).parameters) == {
        "y_true",
        "proba",
        "grid",
    }

    import numpy as np

    rng = np.random.default_rng(0)
    y_true = rng.integers(0, 2, 200).tolist()
    proba = rng.random(200).tolist()
    got_threshold, got_mcc = rb.choose_threshold(y_true, proba)
    best: tuple[tuple[float, float], float] | None = None
    for candidate in rb.THRESHOLD_GRID:
        pred = [1 if value >= candidate else 0 for value in proba]
        tp = sum(1 for t, q in zip(y_true, pred) if t == 1 and q == 1)
        fp = sum(1 for t, q in zip(y_true, pred) if t == 0 and q == 1)
        tn = sum(1 for t, q in zip(y_true, pred) if t == 0 and q == 0)
        fn = sum(1 for t, q in zip(y_true, pred) if t == 1 and q == 0)
        denominator = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
        value = 0.0 if denominator == 0 else (tp * tn - fp * fn) / denominator**0.5
        key = (value, -abs(candidate - 0.5))
        if best is None or key > best[0]:
            best = (key, candidate)
    assert best is not None
    assert got_threshold == best[1]
    assert got_mcc == pytest.approx(best[0][0])
    assert rb.choose_threshold(y_true, proba) == (got_threshold, got_mcc)


def test_single_pass_guard_blocks_second_scoring() -> None:
    counter = rb.SplitAccessCounter()
    counter.enter("test")
    assert counter.count("test") == 1
    with pytest.raises(RuntimeError, match="already scored"):
        counter.enter("test")
    assert counter.count("test") == 1
    assert counter.count("external_holdout") == 0
    counter.enter("external_holdout")
    assert counter.count("external_holdout") == 1


def test_metrics_are_reproducible_and_undefined_is_null() -> None:
    y_true = [0, 0, 1, 1, 0, 1]
    proba = [0.1, 0.4, 0.35, 0.8, 0.55, 0.9]
    first = rb.metrics_report(y_true, proba, 0.5)
    second = rb.metrics_report(y_true, proba, 0.5)
    assert first == second
    json.dumps(first)
    assert first["confusion_matrix"]["true_positive"] == 2
    assert first["confusion_matrix"]["false_positive"] == 1
    assert first["confusion_matrix"]["false_negative"] == 1
    assert first["confusion_matrix"]["true_negative"] == 2

    degenerate = rb.metrics_report([1, 1, 1], [0.2, 0.3, 0.4], 0.5)
    assert degenerate["metrics"]["auc_roc"] is None
    assert degenerate["metrics"]["mcc"] is None
    assert degenerate["undefined_metrics"]["auc_roc"]
    assert degenerate["confusion_matrix"]["false_negative"] == 3
    json.dumps(degenerate)


# --------------------------------------------------------------------------
# External holdout + production safety
# --------------------------------------------------------------------------


def test_external_holdout_status_is_never_fabricated(tmp_path: Path) -> None:
    assert (
        rb.external_status(rb.plan_files(tmp_path / "missing"))
        == rb.EXTERNAL_STATUS_MISSING
    )
    _make_weekly_corpus(tmp_path, train_weeks=52, test_weeks=6)
    plans = rb.plan_files(tmp_path, formats=("APK",))
    assert plans
    assert rb.external_status(plans) == rb.EXTERNAL_STATUS_MISSING
    _make_weekly_corpus(tmp_path, train_weeks=52, test_weeks=7)
    plans = rb.plan_files(tmp_path, formats=("APK",))
    assert rb.external_status(plans) == rb.EXTERNAL_STATUS_AVAILABLE


@requires_models
def test_production_artifact_bytes_are_untouched() -> None:
    joblib_path = REPO_ROOT / "models" / "xgboost_v1.0.joblib"
    sidecar_path = REPO_ROOT / "models" / "xgboost_v1.0.json"
    before = rb._sha256_file(joblib_path)
    sidecar_before = rb._sha256_file(sidecar_path)
    sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
    # The universal model is retired from production (PE model separation
    # task): the sidecar is deactivated, its artifact bytes are untouched,
    # and the pre-retirement sidecar is backed up under
    # experiments/pe_separation_2026-11-13/universal_retirement/backup/.
    assert sidecar["is_active"] is False
    assert sidecar.get("retirement", {}).get("pe_production_retired") is True
    assert before == sidecar["provenance"]["artifact_sha256"]
    # The read pattern the rebaseline uses (hash -> parse -> hash) is read-only.
    assert rb._sha256_file(joblib_path) == before
    assert rb._sha256_file(sidecar_path) == sidecar_before


def test_report_and_artifact_agree() -> None:
    artifact_path = REPO_ROOT / "experiments" / "universal_model_rebaseline.json"
    report_path = REPO_ROOT / "docs" / "ml" / "UNIVERSAL_MODEL_REBASELINE_REPORT.md"
    assert artifact_path.is_file(), "experiments/universal_model_rebaseline.json missing"
    assert report_path.is_file(), "docs/ml/UNIVERSAL_MODEL_REBASELINE_REPORT.md missing"
    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    report = report_path.read_text(encoding="utf-8")

    decision = artifact["production_decision"]["decision"]
    assert decision in rb.DECISIONS
    assert decision in report
    ledger = artifact["dataset"]["ledger"]
    assert ledger["integrity"]["holds"] is True
    assert str(ledger["raw_count"]) in report
    assert str(ledger["deduplicated_count"]) in report
    assert artifact["split"]["fingerprints"]["combined"] in report
    assert artifact["active_model"]["artifact_sha256"] in report
    assert artifact["protocol"]["git_commit"] in report
    for split, count in artifact["split"]["counts"].items():
        assert str(count) in report, f"{split} count {count} missing from report"
    assert artifact["heldout_test"]["test_access_count"] == 1
    assert artifact["external_holdout"]["external_access_count"] in (0, 1)
    assert artifact["active_model"]["production_artifact_unchanged"] is True
    if artifact["external_holdout"]["status"] == rb.EXTERNAL_STATUS_MISSING:
        assert rb.EXTERNAL_STATUS_MISSING in report
