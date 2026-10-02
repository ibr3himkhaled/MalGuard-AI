"""Build the M9.1 historical-metrics overlay from the protected sidecars.

The pooled six-format metrics in ``models/*.json`` were recorded by
``train_universal.py`` over a 1,212,000-row test split and have never been
independently reproduced. M9.1 must not delete them -- they are the record of
what was actually shipped, and silently dropping them would be its own kind of
dishonesty -- but it must also not let them keep being presented as if they
were verified.

So they are copied **verbatim** into a separate overlay, next to:

* the SHA-256 of the sidecar each value came from, so the copy is checkable
  against the original;
* the reason each value cannot be verified here (four of six formats are not
  on this machine at all);
* the confirmed distinct-sample counts for the two formats that *are* present,
  and an explicit ``null`` for the four that are not, rather than an
  extrapolation.

The sidecars are read-only inputs. This script writes exactly one file and never
touches ``models/``.

Run::

    python scripts/audit/build_historical_metrics_overlay.py
    python scripts/audit/build_historical_metrics_overlay.py --check
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:  # pragma: no cover
    sys.path.insert(0, str(REPO_ROOT))

MODEL_DIR = REPO_ROOT / "models"
OUT_PATH = REPO_ROOT / "docs" / "audit" / "evidence" / "m9_1" / "historical_metrics.json"

SIDECARS = ("xgboost", "lightgbm", "random_forest")

#: Metric keys the historical training script recorded from the pooled split.
#: ``inference_speed_ms_per_sample`` is included deliberately even though M9
#: found it mislabelled: it is preserved with its own defect note, not dropped.
POOLED_METRIC_KEYS = (
    "test_accuracy",
    "test_auc_roc",
    "test_f1",
    "test_precision",
    "test_recall",
    "test_mcc",
    "inference_speed_ms_per_sample",
    "test_tp",
    "test_fp",
    "test_tn",
    "test_fn",
)

#: What the local corpus can and cannot say about the pooled row count.
#: Only apk and pdf exist under ``datasets/ember2024``; ``pe/raw`` is empty and
#: win32/win64/dotnet are absent entirely.
CARDINALITY_EVIDENCE = {
    "apk": {
        "pooled_row_share_verifiable": True,
        "physical_rows": 96000,
        "distinct_samples": 48000,
        "multiplicity": 2.0,
        "evidence": "docs/audit/evidence/m9_1/cardinality_verification.json",
    },
    "pdf": {
        "pooled_row_share_verifiable": True,
        "physical_rows": 24000,
        "distinct_samples": 12000,
        "multiplicity": 2.0,
        "evidence": "docs/audit/evidence/m9_1/cardinality_verification.json",
    },
    "pe": {
        "pooled_row_share_verifiable": False,
        "physical_rows": None,
        "distinct_samples": None,
        "multiplicity": None,
        "evidence": None,
        "reason": "datasets/ember2024/pe/raw is empty; no labelled PE data on this machine",
    },
}
for _absent in ("win32", "win64", "dotnet"):
    CARDINALITY_EVIDENCE[_absent] = {
        "pooled_row_share_verifiable": False,
        "physical_rows": None,
        "distinct_samples": None,
        "multiplicity": None,
        "evidence": None,
        "reason": f"{_absent} corpus is not present on this machine",
    }

UNVERIFIABLE_REASON = (
    "Recorded by train_universal.py over a pooled 6-format test split and never "
    "independently reproduced. The in-repo harness covers apk and pdf only, so the "
    "other four formats and the pooled total cannot be recomputed here."
)

DUPLICATION_NOTE = (
    "Every row of the local apk and pdf corpora appears exactly twice, so the "
    "effective sample size for those two formats is half the row count and any "
    "confidence interval or power calculation based on rows overstates precision "
    "2x. It is NOT established that the other four formats share this duplication: "
    "their data is absent. The pooled distinct-sample count is therefore unknown, "
    "not 606000."
)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build() -> dict[str, Any]:
    models: dict[str, Any] = {}
    for name in SIDECARS:
        path = MODEL_DIR / f"{name}_v1.0.json"
        raw = path.read_text(encoding="utf-8")
        meta = json.loads(raw)
        metrics = meta.get("metrics", {})

        preserved: dict[str, Any] = {}
        for key in POOLED_METRIC_KEYS:
            if key not in metrics:
                continue
            preserved[key] = {
                # Verbatim. Not rounded, not reformatted.
                "value": metrics[key],
                "original_scope": meta.get("provenance", {}).get("split_description"),
                "recorded_evidence_class": (
                    meta.get("provenance", {}).get("metrics", {}).get(key, {}).get(
                        "evidence_class"
                    )
                ),
                "verified": False,
                "withheld_from_display": True,
                "unverifiable_reason": UNVERIFIABLE_REASON,
                "cardinality_caveat": DUPLICATION_NOTE,
            }

        # The confusion matrix is the only internal consistency check available
        # on the pooled figures, since the split itself cannot be rebuilt. It
        # does sum to the claimed 1,212,000, which is worth recording as the one
        # thing that does check out -- and it is not evidence of correctness.
        tp, fp = metrics.get("test_tp"), metrics.get("test_fp")
        tn, fn = metrics.get("test_tn"), metrics.get("test_fn")
        total = None
        if all(isinstance(v, (int, float)) for v in (tp, fp, tn, fn)):
            total = int(tp) + int(fp) + int(tn) + int(fn)

        models[name] = {
            "sidecar_path": str(path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "sidecar_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            "artifact_sha256": meta.get("provenance", {}).get("artifact_sha256"),
            "is_active": meta.get("is_active"),
            "n_features": len(meta.get("feature_names", [])),
            "pooled_confusion_total": total,
            "pooled_claimed_rows": 1212000,
            "confusion_total_matches_claim": total == 1212000,
            "pooled_distinct_samples": None,
            "preserved_metrics": preserved,
        }

    return {
        "schema": "malguard.historical_metrics_overlay/1",
        "generated_by": "scripts/audit/build_historical_metrics_overlay.py",
        "note": (
            "Historical record only. These values are preserved verbatim from the "
            "protected sidecars so the original results are not lost, and are kept "
            "out of every display because they cannot be verified on this machine. "
            "The sidecars themselves are unchanged; this file is additive."
        ),
        "source_sidecars_readonly": True,
        "sidecars_mutated": False,
        "api_raw_compatibility": (
            "models/*.json keep their original shape. Consumers that read the raw "
            "sidecar still see the pooled values; the display layer withholds them "
            "via malguard.ml.metric_display."
        ),
        "pooled_scope": {
            "claimed_rows": 1212000,
            "distinct_samples": None,
            "distinct_samples_reason": (
                "Unknown. apk and pdf are confirmed duplicated 2x; the other four "
                "formats are absent and their multiplicity is not established, so "
                "the pooled distinct count cannot be derived."
            ),
            "formats": sorted(CARDINALITY_EVIDENCE),
            "formats_present_locally": ["apk", "pdf"],
            "formats_absent_locally": ["dotnet", "pe", "win32", "win64"],
            "cardinality_evidence": CARDINALITY_EVIDENCE,
        },
        "defects_carried_forward": [
            "TEST-SET MODEL SELECTION: the winner was chosen by max(auc_roc) on the "
            "test split itself, so the published test_auc_roc is the maximum of "
            "three optimistic estimates and is biased upward.",
            "MISLABELLED: inference_speed_ms_per_sample is batch throughput over "
            "two full passes (predict then predict_proba) divided by the row "
            "count, not a per-sample latency.",
        ],
        "models": models,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--check",
        action="store_true",
        help="Verify the committed overlay matches the sidecars; write nothing.",
    )
    args = ap.parse_args(argv)

    doc = build()

    if args.check:
        if not OUT_PATH.exists():
            print(f"FAIL: {OUT_PATH} does not exist", file=sys.stderr)
            return 1
        existing = json.loads(OUT_PATH.read_text(encoding="utf-8"))
        if existing != doc:
            print(
                f"FAIL: {OUT_PATH.name} is out of date with the sidecars. "
                "Re-run without --check.",
                file=sys.stderr,
            )
            return 1
        print(f"OK: {OUT_PATH.name} matches the sidecars ({len(doc['models'])} models)")
        return 0

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {OUT_PATH.relative_to(REPO_ROOT)}")
    for name, m in doc["models"].items():
        print(
            f"  {name}: {len(m['preserved_metrics'])} pooled metrics preserved, "
            f"withheld={all(v['withheld_from_display'] for v in m['preserved_metrics'].values())}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
