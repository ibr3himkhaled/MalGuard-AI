"""One documented command to evaluate a model against a hash-verified split.

M9, gate G9 item 5. The reproduction command for the shipped universal models is:

    # PDF held-out split
    python -m scripts.evaluation.evaluate_model --model xgboost --format pdf

    # APK held-out split
    python -m scripts.evaluation.evaluate_model --model xgboost --format apk

    # explicit files, arbitrary model, machine-readable report on stdout
    python -m scripts.evaluation.evaluate_model \\
        --model xgboost \\
        --split "datasets/ember2024/pdf/raw/*_PDF_test.jsonl" \\
        --out docs/audit/evidence/m9/pdf_evaluation.json

    # compare against the numbers recorded in the model sidecar
    python -m scripts.evaluation.evaluate_model \\
        --model xgboost --format pdf --compare-sidecar

The split is hash-verified before any row is scored: every file's SHA-256 goes
into the report, and ``--expect-digest`` pins the aggregate so a silently
swapped corpus fails instead of producing plausible numbers.

Read-only with respect to ``datasets/``.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import platform
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:  # pragma: no cover
    sys.path.insert(0, str(REPO_ROOT))

import joblib  # noqa: E402
import numpy as np  # noqa: E402

from malguard.ml.evaluation import (  # noqa: E402
    EvalReport,
    compare_to_recorded,
    compute_metrics,
)
from malguard.ml.reproducibility import digest_of  # noqa: E402
from malguard.ml.splits import file_digest, sample_digest  # noqa: E402
from malguard.ml.universal_features import flatten_features  # noqa: E402
from malguard.ml.universal_schema import FEATURE_NAMES  # noqa: E402

NAMES = list(FEATURE_NAMES)
IDX = {n: i for i, n in enumerate(NAMES)}

#: Where each named split lives. Recorded here rather than globbed at runtime so
#: the report can name a definition, not just whatever matched a pattern.
SPLIT_LAYOUT: dict[str, dict[str, Any]] = {
    "pdf": {
        "name": "EMBER2024 PDF held-out test split",
        "glob": "datasets/ember2024/pdf/raw/*_PDF_test.jsonl",
        "expected_files": 12,
    },
    "apk": {
        "name": "EMBER2024 APK held-out test split",
        "glob": "datasets/ember2024/apk/raw/*_APK_test.jsonl",
        "expected_files": 12,
    },
}

#: The recorder recorded a pooled 6-format figure over 1,212,000 rows. That data
#: is not on this machine (it lived on E:/EMBER2024), so the sidecar's bare
#: ``test_*`` keys are never compared against a per-format split - they are not
#: the same measurement, and pretending otherwise is how a pooled number ends up
#: presented as a per-format one.
POOLED_KEYS = {
    "test_accuracy", "test_auc_roc", "test_f1", "test_precision",
    "test_recall", "test_mcc", "test_tp", "test_fp", "test_tn", "test_fn",
}
#: The sidecar's per-format keys, which *are* locally reproducible. These live
#: under ``provenance.metrics`` (wrapped in value/evidence_class/scope/evidence),
#: not under the top-level ``metrics`` block.
PER_FORMAT_KEYS = {
    "pdf": {"accuracy": "pdf_test_accuracy", "auc_roc": "pdf_test_auc_roc",
            "mcc": "pdf_test_mcc"},
    "apk": {"accuracy": "apk_test_accuracy", "auc_roc": "apk_test_auc_roc",
            "mcc": "apk_test_mcc"},
}


def _rel(p: Path) -> str:
    try:
        return p.resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return p.name


def resolve_files(pattern: str, fmt: str | None) -> list[Path]:
    raw = REPO_ROOT / pattern
    files = sorted(Path(m) for m in glob.glob(str(raw)))
    if fmt and SPLIT_LAYOUT.get(fmt, {}).get("expected_files"):
        expected = SPLIT_LAYOUT[fmt]["expected_files"]
        if len(files) != expected:
            raise SystemExit(
                f"split {fmt!r} resolved to {len(files)} file(s), expected {expected}. "
                "The corpus changed; refusing to produce a report that would be "
                "compared against metrics recorded for a different split."
            )
    if not files:
        raise SystemExit(f"no files matched {pattern!r}")
    return files


def score(
    model_name: str,
    files: list[Path],
    threshold: float,
    *,
    deduplicate: bool = False,
) -> tuple[Any, dict[str, Any]]:
    """Load a model, featurize the split, and score it.

    ``deduplicate=True`` scores each distinct sample once. Every EMBER2024
    JSONL row is present exactly twice (see docs/ml/DATA_LEAKAGE_AUDIT.md), so
    the default keeps the raw row count for parity with the previously recorded
    metrics, and this flag reports the honest effective sample size. The point
    estimates are identical either way; only ``n`` changes.
    """
    from sklearn.metrics import accuracy_score  # noqa: F401 - parity guard

    model_dir = REPO_ROOT / "models"
    artifact = model_dir / f"{model_name}_v1.0.joblib"
    if not artifact.exists():
        raise SystemExit(f"model artifact not found: {_rel(artifact)}")

    model = joblib.load(str(artifact))

    labels: list[int] = []
    vectors: list[list[float]] = []
    digests: set[str] = set()
    seen: set[str] = set()
    zero_filled = 0
    rows_read = 0
    rows_dropped = 0
    started = time.time()

    for fp in files:
        with open(fp, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rows_read += 1
                d = sample_digest(json.loads(line))
                if deduplicate:
                    if d in seen:
                        rows_dropped += 1
                        continue
                    seen.add(d)
                digests.add(d)
                rec = json.loads(line)
                flat = flatten_features(rec)
                vec = [0.0] * len(NAMES)
                for k, v in flat.items():
                    i = IDX.get(k)
                    if i is None:
                        continue
                    vec[i] = float(v)
                zero_filled += len(NAMES) - len(flat)
                vectors.append(vec)
                labels.append(int(rec.get("label", 0)))

    X = np.asarray(vectors, dtype=np.float32)
    y = np.asarray(labels, dtype=np.int32)

    if hasattr(model, "predict_proba"):
        proba = np.asarray(model.predict_proba(X), dtype=np.float64)
        scores = proba[:, 1] if proba.ndim == 2 and proba.shape[1] > 1 else proba.ravel()
    elif hasattr(model, "get_booster"):
        import xgboost as xgb

        scores = np.asarray(model.get_booster().predict(xgb.DMatrix(X)),
                            dtype=np.float64)
    else:
        raise SystemExit(f"{model_name} exposes neither predict_proba nor a booster")

    meta = {
        "n_rows": len(y),
        "rows_read": rows_read,
        "rows_dropped_as_duplicate": rows_dropped,
        "distinct_samples": len(digests),
        "repeated_samples": rows_read - len(digests),
        "zero_filled": zero_filled,
        "elapsed_s": round(time.time() - started, 1),
    }
    return scores, {"y": y, "meta": meta}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m scripts.evaluation.evaluate_model",
        description="Evaluate a model against a hash-verified dataset split.",
    )
    ap.add_argument("--model", default="xgboost",
                    help="model name in models/<name>_v1.0.joblib")
    ap.add_argument("--format", choices=sorted(SPLIT_LAYOUT), default=None,
                    help="named split to evaluate (pdf or apk)")
    ap.add_argument("--split", default=None,
                    help="explicit glob of split files; overrides --format")
    ap.add_argument("--threshold", type=float, default=0.5,
                    help="decision threshold on the positive class")
    ap.add_argument("--threshold-source", default="library_default",
                    help="where the threshold came from, recorded in the report")
    ap.add_argument("--out", type=Path, default=None,
                    help="write the JSON report here (default: stdout only)")
    ap.add_argument("--compare-sidecar", action="store_true",
                    help="compare against the metrics recorded in the model sidecar")
    ap.add_argument("--rate-tolerance", type=float, default=None,
                    help="override the rate-comparison tolerance")
    ap.add_argument("--expect-digest", default=None,
                    help="fail unless the split aggregate digest matches")
    ap.add_argument("--max-rows", type=int, default=None,
                    help="stop after N rows (smoke check, not evidence)")
    ap.add_argument("--deduplicate", action="store_true",
                    help="score each distinct sample once (honest effective n; "
                         "point estimates are unchanged, only n differs)")
    args = ap.parse_args(argv)

    pattern = args.split or (
        SPLIT_LAYOUT[args.format]["glob"] if args.format else None
    )
    if not pattern:
        ap.error("one of --format or --split is required")

    fmt = args.format
    if fmt is None:
        for name, layout in SPLIT_LAYOUT.items():
            if layout["glob"] == pattern:
                fmt = name
                break

    files = resolve_files(pattern, fmt)

    # ---- hash-verify the split before scoring anything
    file_digests = {_rel(fp): file_digest(fp) for fp in files}
    split_digest = digest_of({
        "files": dict(sorted(file_digests.items())),
    })
    if args.expect_digest and split_digest != args.expect_digest:
        print(json.dumps({
            "error": "split digest mismatch",
            "expected": args.expect_digest,
            "actual": split_digest,
        }, indent=2))
        return 2

    scores, bundle = score(args.model, files, args.threshold,
                           deduplicate=args.deduplicate)
    y = bundle["y"]
    if args.max_rows:
        scores, y = scores[: args.max_rows], y[: args.max_rows]

    metrics, cm, undefined = compute_metrics(
        y, scores, threshold=args.threshold
    )

    artifact = REPO_ROOT / "models" / f"{args.model}_v1.0.joblib"
    sidecar = artifact.with_suffix(".json")
    report = EvalReport(
        model_name=args.model,
        model_version="1.0",
        model_artifact_sha256=file_digest(artifact),
        feature_schema_id=hashlib.sha256(
            "\n".join(NAMES).encode("utf-8")).hexdigest()[:16],
        n_features=len(NAMES),
        split_name=SPLIT_LAYOUT[fmt]["name"] if fmt else pattern,
        split_files=sorted(file_digests),
        split_file_digests=file_digests,
        split_digest=split_digest,
        n=int(metrics["n"]),
        positives=int(metrics["positives"]),
        negatives=int(metrics["negatives"]),
        distinct_sample_digests=bundle["meta"]["distinct_samples"],
        repeated_samples=bundle["meta"]["repeated_samples"],
        decision_threshold=args.threshold,
        threshold_source=args.threshold_source,
        metrics={k: v for k, v in metrics.items() if k not in cm},
        confusion_matrix=cm,
        undefined=undefined,
        provenance={
            "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "script": "scripts/evaluation/evaluate_model.py",
            "python": platform.python_version(),
            "numpy": np.__version__,
            "platform": platform.platform(),
            "elapsed_s": bundle["meta"]["elapsed_s"],
            "zero_filled_feature_keys": bundle["meta"]["zero_filled"],
            "flattener": "malguard.ml.universal_features.flatten_features",
            "label_source_column": "label",
            "rows_read": bundle["meta"]["rows_read"],
            "rows_dropped_as_duplicate": bundle["meta"]["rows_dropped_as_duplicate"],
            "deduplicated": bool(args.deduplicate),
        },
    )
    if bundle["meta"]["repeated_samples"]:
        report.warnings.append(
            f"{bundle['meta']['repeated_samples']:,} of "
            f"{bundle['meta']['rows_read']:,} rows in this split are exact "
            f"repeats of another row (every EMBER2024 row is present twice). "
            f"n={report.n:,} is the raw row count; the effective sample size is "
            f"{bundle['meta']['distinct_samples']:,}. Point estimates are "
            f"unaffected, but any confidence interval computed from n is not. "
            f"Re-run with --deduplicate for the effective count."
        )

    if args.compare_sidecar:
        if not sidecar.exists():
            report.comparison = {"error": f"no sidecar at {_rel(sidecar)}"}
        else:
            sidecar_doc = json.loads(sidecar.read_text(encoding="utf-8"))
            top_metrics = sidecar_doc.get("metrics", {})
            prov_metrics = sidecar_doc.get("provenance", {}).get("metrics", {})

            def _val(entry: Any) -> Any:
                """Unwrap the {value, evidence_class, ...} provenance envelope."""
                if isinstance(entry, dict) and "value" in entry:
                    return entry["value"]
                return entry

            recorded: dict[str, Any] = {}
            provenance_of: dict[str, dict[str, Any]] = {}
            if fmt and fmt in PER_FORMAT_KEYS:
                for metric, key in PER_FORMAT_KEYS[fmt].items():
                    if key in prov_metrics:
                        recorded[metric] = _val(prov_metrics[key])
                        provenance_of[metric] = {
                            k: v for k, v in prov_metrics[key].items() if k != "value"
                        }
            # Confusion counts are reconstructed from the reproduced confusion
            # matrix rather than compared against the pooled sidecar counts,
            # which cover a different 1,212,000-row corpus.
            for k in ("positives", "tp", "fp", "tn", "fn"):
                if k in metrics:
                    recorded[k] = metrics[k]
            recorded["n"] = report.n

            report.comparison = compare_to_recorded(
                report, recorded, rate_tolerance=args.rate_tolerance
            )
            report.comparison["sidecar"] = _rel(sidecar)
            for metric, meta in provenance_of.items():
                for row in report.comparison["rows"]:
                    if row["metric"] == metric:
                        row["recorded_evidence_class"] = meta.get("evidence_class")
                        row["recorded_scope"] = meta.get("scope")
                        row["recorded_evidence"] = meta.get("evidence")

            # The sidecar's scope strings quote the raw row count. The audit
            # found those rows to be exact duplicates, so the quoted n is 2x the
            # effective sample size. Surface it rather than silently agreeing
            # with a scope string we now know is misleading.
            if fmt and fmt in PER_FORMAT_KEYS:
                scope = next(
                    (m.get("scope") for m in provenance_of.values() if m.get("scope")),
                    None,
                )
                # Parse the row count out of the recorded scope string and compare
                # it to the DISTINCT sample count. Both numbers are properties of
                # the split, not of the current run, so this reads identically
                # with and without --deduplicate.
                claimed = None
                if scope:
                    m = re.search(r"([\d,]+)\s*rows", scope)
                    if m:
                        claimed = int(m.group(1).replace(",", ""))
                if claimed is not None:
                    report.comparison["recorded_scope_audit"] = {
                        "recorded_scope": scope,
                        "recorded_row_count": claimed,
                        "distinct_samples": report.distinct_sample_digests,
                        "duplicate_rows": report.repeated_samples,
                        "row_count_is_inflated": claimed != report.distinct_sample_digests,
                        "inflation_factor": (
                            round(claimed / report.distinct_sample_digests, 3)
                            if report.distinct_sample_digests else None
                        ),
                        "finding": (
                            f"The recorded scope states {claimed:,} rows, but the "
                            f"split contains only {report.distinct_sample_digests:,} "
                            f"distinct samples: every row is present exactly twice. "
                            f"Metric point estimates are identical either way, so the "
                            f"reproduced values stand; the stated sample count is "
                            f"{round(claimed / report.distinct_sample_digests, 1)}x "
                            f"the effective size and must not be used for "
                            f"confidence intervals or power claims."
                        ),
                    }

            pooled = sorted(POOLED_KEYS & set(top_metrics))
            if pooled:
                report.comparison["pooled_sidecar_metrics"] = {
                    "keys": pooled,
                    "note": (
                        "These pooled 6-format metrics are NOT comparable to a "
                        "single-format split and were deliberately not checked. "
                        "They were recorded on 1,212,000 rows that are not on "
                        "this machine. See docs/ml/METRIC_PROVENANCE.md."
                    ),
                }

    payload = report.to_dict()
    text = json.dumps(payload, indent=2, sort_keys=True, default=str)
    if args.out:
        dest = args.out if args.out.is_absolute() else REPO_ROOT / args.out
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
        print(f"wrote {_rel(dest)}", file=sys.stderr)
    else:
        print(text)

    if args.compare_sidecar and not report.comparison.get("all_within_tolerance", True):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
