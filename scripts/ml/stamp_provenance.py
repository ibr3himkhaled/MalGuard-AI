"""Stamp metric provenance into ``models/*.json`` sidecars.

Usage:
    python -m scripts.ml.stamp_provenance          # write provenance blocks
    python -m scripts.ml.stamp_provenance --dry-run # show the plan, write nothing

To re-check artifact binding without writing anything, use
``malguard.ml.provenance.verify_binding(sidecar_path, artifact_path)`` or the
admin-only endpoint ``GET /api/v1/models/provenance/verify``. There is no
``scripts.ml.verify_provenance`` module; stamping is the only writer.

Design constraints (M8):

* **Recorded metric values are never modified.** This only *adds* a
  ``provenance`` block. If a number is wrong, the fix is re-measuring it, not
  editing the sidecar.
* Every class assignment is justified in ``PROVENANCE_PLAN`` below and echoed
  into the sidecar, so a reviewer can audit the decision rather than trust it.
* The artifact SHA-256 is computed here, at the moment of stamping, which is
  what makes the later binding check meaningful.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.provenance import (  # noqa: E402
    MetricClass,
    MetricProvenance,
    ProvenanceRecord,
    sha256_file,
    verify_binding,
)
from malguard.ml.universal_schema import FEATURE_NAMES, SCHEMA_VERSION  # noqa: E402

MODELS_DIR = REPO_ROOT / "models"

EVIDENCE_M3 = "docs/audit/evidence/m3/heldout_split_metrics.json"
EVIDENCE_MANIFEST = "docs/audit/evidence/m3/MANIFEST.md"
HARNESS = "scripts/evaluation/eval_heldout_split.py"

#: Values reproduced on 2026-09-27 by ``scripts/evaluation/eval_heldout_split.py``.
#: Bit-identical to the original M3 run; see docs/audit/evidence/m3/MANIFEST.md.
#:
#: M9.1: the key used to be ``n``, which is a *row* count. Every row of the
#: EMBER2024 corpus appears exactly twice, so calling it ``n`` made a row count
#: read as a sample count and overstated the effective size 2x. It is now
#: ``rows``, with ``distinct_samples`` alongside it, and the scope strings state
#: both. The metric *values* are unchanged.
REPRODUCED: dict[str, dict[str, float]] = {
    "pdf": {
        "rows": 24000,
        "distinct_samples": 12000,
        "multiplicity": 2.0,
        "accuracy": 0.9423333333333334,
        "auc_roc": 0.9801176388888889,
        "mcc": 0.8868629431063326,
    },
    "apk": {
        "rows": 96000,
        "distinct_samples": 48000,
        "multiplicity": 2.0,
        "accuracy": 0.8788125,
        "auc_roc": 0.9532965442708333,
        "mcc": 0.7579709196157741,
    },
}

POOLED_SCOPE = (
    "pooled 6-format test split (1,212,000 rows; distinct-sample count unknown) "
    "- NOT a per-format figure"
)

LEAKAGE_DEFECT = (
    "TEST-SET MODEL SELECTION: the winning model was chosen by max(auc_roc) on the "
    "test set itself (train_universal.py). The published test_auc_roc is therefore "
    "the maximum of three optimistic estimates and is biased upward. A nested or "
    "separate selection split is required to state it honestly."
)

SPEED_DEFECT = (
    "MISLABELLED: inference_speed_ms_per_sample is not a per-sample latency. "
    "train_universal.py times TWO full passes over the entire test set "
    "(model.predict then model.predict_proba) and divides by the row count, so it "
    "is batch throughput amortised over 1.2M rows and includes the probability "
    "pass. Latency is a distribution, not one number; report p50/p95 on a "
    "single-sample call instead."
)


def _xgb_metrics() -> list[MetricProvenance]:
    """Per-format figures actually reproduced, keyed per (format, metric).

    These are *additional* entries, not replacements. The sidecar's pooled
    ``test_accuracy`` stays exactly as recorded (class C); the reproduced
    ``pdf_test_accuracy`` etc. are new, honestly-scoped numbers. That split is
    the whole point: one pooled 6-format average is not a per-format accuracy,
    and now the sidecar says so in data rather than only in prose.
    """
    m: list[MetricProvenance] = []
    for fmt, r in REPRODUCED.items():
        for key, metric in (
            ("accuracy", f"{fmt}_test_accuracy"),
            ("auc_roc", f"{fmt}_test_auc_roc"),
            ("mcc", f"{fmt}_test_mcc"),
        ):
            m.append(
                MetricProvenance(
                    metric=metric,
                    value=r[key],
                    evidence_class=MetricClass.A,
                    scope=(
                        f"EMBER2024 {fmt.upper()} held-out test split "
                        f"({r['rows']:,} rows = {r['distinct_samples']:,} distinct "
                        f"samples, multiplicity {r['multiplicity']:g})"
                    ),
                    evidence=EVIDENCE_M3,
                    note=(
                        f"reproduced in-repo by {HARNESS}; flattener parity asserted "
                        "against train_universal.py and InferenceService matched bulk "
                        "prediction; artifact digest recorded in the evidence file"
                    ),
                )
            )
    return m


def _recorded(key: str, value: float | int, is_xgb: bool) -> MetricProvenance:
    if key == "inference_speed_ms_per_sample":
        return MetricProvenance(
            metric=key,
            value=value,
            evidence_class=MetricClass.D,
            scope="batch throughput, mislabelled as per-sample latency",
            evidence=None,
            note=SPEED_DEFECT,
        )
    return MetricProvenance(
        metric=key,
        value=value,
        evidence_class=MetricClass.C,
        scope=POOLED_SCOPE,
        evidence=None,
        note=(
            "recorded by train_universal.py, never independently reproduced; the "
            "reproduction harness covers pdf and apk only, so the remaining four "
            "formats and the pooled total remain unverified"
            + (
                ". Do not display this as a per-format accuracy."
                if key == "test_accuracy"
                else ""
            )
        ),
    )


def build_record(sidecar_path: Path) -> ProvenanceRecord:
    data = json.loads(sidecar_path.read_text(encoding="utf-8"))
    name = data.get("name", "")
    version = str(data.get("version", ""))
    metrics_block = data.get("metrics") or {}

    artifact = sidecar_path.with_suffix(".joblib")
    artifact_sha = sha256_file(artifact) if artifact.exists() else None
    schema_sha = __import__("hashlib").sha256(
        "\n".join(FEATURE_NAMES).encode("utf-8")
    ).hexdigest()

    schema_id = __import__("hashlib").sha256(
        "\n".join(FEATURE_NAMES).encode("utf-8")
    ).hexdigest()[:16]

    is_xgb = name == "xgboost"

    # Recorded values are preserved verbatim and classified; reproduced per-format
    # figures are appended alongside them.
    metrics: list[MetricProvenance] = [
        _recorded(key, value, is_xgb) for key, value in metrics_block.items()
    ]
    if is_xgb:
        metrics.extend(_xgb_metrics())

    defects = [LEAKAGE_DEFECT, SPEED_DEFECT]
    to_reach_a = [
        "re-run the harness on a split whose definition is recorded in-repo, with a "
        "nested selection split so the winner is not chosen on the test set",
        "re-measure latency as a distribution (p50/p95) on a single-sample call, and "
        "label the throughput figure as throughput",
    ]
    if not is_xgb:
        to_reach_a.insert(
            0,
            f"extend {HARNESS} to score {name}_v{version}; the harness currently "
            "covers xgboost only",
        )
        defects[0] = (
            f"{LEAKAGE_DEFECT} Additionally, no per-format evaluation of "
            f"{name}_v{version} exists at all."
        )

    return ProvenanceRecord(
        name=name,
        version=version,
        model_type=data.get("model_type", ""),
        target_analyzer=data.get("target_analyzer", ""),
        artifact_sha256=artifact_sha,
        artifact_filename=artifact.name if artifact.exists() else None,
        schema_id=schema_id,
        n_features=len(FEATURE_NAMES),
        feature_schema_sha256=schema_sha,
        trained_at=None,
        random_seed=None,
        split_description=(
            "pooled 6-format test split, 1,212,000 rows; per-format reproduction "
            "covers pdf and apk only"
        ),
        test_row_count=(
            int(sum(r["rows"] for r in REPRODUCED.values())) if is_xgb else None
        ),
        metrics=metrics,
        defects=defects,
        to_reach_a=to_reach_a,
        notes=[
            f"universal feature contract {SCHEMA_VERSION}, {len(FEATURE_NAMES)} keys",
            "recorded metric values are preserved verbatim; only provenance is added",
            "M9.1: reproduced per-format test splits are 120,000 rows = 60,000 "
            "distinct samples (multiplicity 2.0); row counts are not sample counts",
        ],
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--models-dir", type=Path, default=MODELS_DIR)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    sidecars = sorted(p for p in args.models_dir.glob("*.json"))
    if not sidecars:
        print(f"no sidecars in {args.models_dir}")
        return 1

    written = 0
    for p in sidecars:
        rec = build_record(p)
        counts = rec.class_counts()
        print(f"{rec.name}_v{rec.version}")
        print(f"  worst class: {rec.worst_class().value}   counts: {counts}")
        print(f"  artifact:   {(rec.artifact_sha256 or 'MISSING')[:16]}")
        print(f"  schema_id:  {rec.schema_id}")
        for m in rec.metrics:
            print(f"    [{m.evidence_class.value}] {m.metric:<32} {m.scope[:58]}")
        for d in rec.defects:
            print(f"  DEFECT: {d[:96]}")

        if args.dry_run:
            print("  (dry run: not written)")
            continue

        data = json.loads(p.read_text(encoding="utf-8"))
        data["provenance"] = rec.to_sidecar()["provenance"]
        p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print(f"  wrote {p.name}")
        written += 1

    print()
    print("verifying artifact binding after stamping:")
    failures = 0
    for p in sidecars:
        artifact = p.with_suffix(".joblib")
        if not artifact.exists():
            print(f"  {p.name}: no artifact present, skipped")
            continue
        ok, detail = verify_binding(p, artifact)
        if not ok:
            failures += 1
        print(f"  {p.name}: {'OK  ' if ok else 'FAIL'} {detail}")

    if failures:
        # A sidecar that does not bind to its artifact is worse than no binding:
        # it invites a reader to trust a number that describes a different file.
        print(f"\n{failures} artifact(s) failed binding verification")
        return 1
    if not args.dry_run and not written:
        print("\nnothing was written")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
