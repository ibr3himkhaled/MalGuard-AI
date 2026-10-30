"""Evidence-grade training run for one PE subtype candidate (M49).

This is a thin, auditable wrapper around the existing M12.1 protocol
(:func:`malguard.ml.training.experiment.run_experiment`). It does not change the
training algorithm, the split rule, the candidate grid or the threshold
objective. What it adds is the provenance chain the earlier runs did not write:

1. a **frozen split manifest** (``split_manifest.json``) written *before* the
   models are fitted, binding every split to a digest over its (identity, label)
   pairs;
2. a **training record** (``training_record.json``) with the source commit, the
   manifest digest, the feature-contract digest, the exact configuration and
   seeds, the resolved dependency versions, the hardware, the timestamps and the
   artifact digests;
3. a **post-hoc binding check** that recomputes the split digests from the
   corpus the run actually used and refuses to call the run reproducible if they
   differ from the frozen manifest.

Order matters and is enforced: the manifest is derived from the corpus and the
temporal split rule, then frozen; ``run_experiment`` recomputes the same split
from the same arrays and is checked against it afterwards. A mismatch is
reported as a failure, not silently accepted.

Reuse for Win64 and DotNet
--------------------------
The script is corpus-agnostic: ``--raw-dir`` selects the JSONL corpus and
``--subtype`` narrows rows by the production detector when the corpus mixes
subtypes. The remaining prerequisite for those subtypes is a curated corpus
whose source digests are recorded (see ``docs/ml/TRAINING_PIPELINE.md``); the
code path is the same.

Safety
------
The run never writes into ``models/`` (``resolve_output_dir`` refuses it), never
activates anything, and never touches an existing artifact: output goes to
``<output-root>/<run-name>/`` and an existing directory is only reused when its
frozen manifest digest matches.
"""

from __future__ import annotations

import argparse
import importlib.metadata as metadata
import json
import os
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.pe_schema import FEATURE_NAMES, PE_SCHEMA, describe  # noqa: E402
from malguard.ml.provenance import jsonable, sha256_file  # noqa: E402
from malguard.ml.split_manifest import (  # noqa: E402
    build_manifest,
    compare_manifests,
    load_manifest,
    save_manifest,
)
from malguard.ml.training.experiment import (  # noqa: E402
    DEFAULT_CANDIDATES,
    ExperimentSpec,
    run_experiment,
    wrote_production_model_dir,
)
from malguard.ml.training.preparation import (  # noqa: E402
    deduplicate,
    discover_sources,
    prepare,
)
from malguard.ml.training.selection import (  # noqa: E402
    make_temporal_split,
    make_validation_split,
)
from scripts.ml.train_pe_experiment import dataset_digest  # noqa: E402

DATASET_SOURCE = "https://huggingface.co/datasets/joyce8/EMBER2024"

#: Packages whose version can change a prediction. Recorded by resolved version,
#: not by the specifier in the lock file.
TRACKED_PACKAGES = (
    "numpy",
    "scikit-learn",
    "xgboost",
    "lightgbm",
    "joblib",
    "thrember",
    "scipy",
)


def _git(*args: str) -> str:
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:  # pragma: no cover - git not installed
        return ""
    return completed.stdout.strip() if completed.returncode == 0 else ""


def environment_record() -> dict[str, Any]:
    packages: dict[str, str] = {}
    for name in TRACKED_PACKAGES:
        try:
            packages[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            packages[name] = "not-installed"
    lock = REPO_ROOT / "requirements.lock.txt"
    return {
        "python": sys.version.split()[0],
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
        "packages": packages,
        "requirements_lock_sha256": sha256_file(lock) if lock.exists() else None,
        "deterministic_settings": {
            "model_random_state": "explicit --seed passed to every estimator",
            "n_jobs": "estimator defaults (-1); see known_nondeterminism",
            "xgboost_tree_method": "default (hist on this platform)",
        },
        "known_nondeterminism": (
            "XGBoost and LightGBM fit with n_jobs=-1; floating-point summation "
            "order across threads is not guaranteed, so artifact bytes and the "
            "last digits of probabilities may differ between machines. "
            "Predictions and thresholded metrics are expected to agree within "
            "the tolerance recorded by the reproduction check."
        ),
    }


def _source_records(sources: Sequence[Any]) -> list[dict[str, Any]]:
    return [
        {
            "name": s.name,
            "split": s.split,
            "subtype": s.subtype,
            "week_id": s.week_id,
            "sha256": s.sha256,
            "bytes": s.path.stat().st_size,
        }
        for s in sources
    ]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.training.train_corpus_candidate",
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--run-name", required=True)
    parser.add_argument("--raw-dir", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, default=REPO_ROOT / "experiments")
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help=(
            "Where to keep the prepared matrix (default: <output-root>/<run-name>/cache). "
            "The matrix is several GB; point this at a disk with room."
        ),
    )
    parser.add_argument("--schema-id", required=True, choices=[PE_SCHEMA.schema_id])
    parser.add_argument("--dataset-name", required=True)
    parser.add_argument("--dataset-version", default=PE_SCHEMA.schema_version)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    parser.add_argument(
        "--split-strategy", choices=("temporal", "random"), default="temporal"
    )
    parser.add_argument(
        "--subtype",
        choices=("win32", "win64", "dotnet", "elf"),
        default=None,
        help=(
            "Narrow rows to those the production detector calls this subtype. "
            "Only needed when the corpus mixes subtypes; a single-subtype corpus "
            "does not need it and passing it records the filter either way."
        ),
    )
    parser.add_argument(
        "--max-rows-per-source",
        type=int,
        default=None,
        help="Cap rows per source file. Recorded; makes the run a smoke run.",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="Reduced grid and capped rows. Metrics are a pipeline check, not a result.",
    )
    parser.add_argument("--quiet", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:  # noqa: C901 - linear script
    args = build_parser().parse_args(argv)
    started = time.time()
    started_utc = datetime.now(timezone.utc).isoformat()

    def log(message: str) -> None:
        if not args.quiet:
            print(message, flush=True)

    log(f"feature contract: {describe()}")

    sources = discover_sources(args.raw_dir)
    if not sources:
        print(f"no JSONL sources under {args.raw_dir}", file=sys.stderr)
        return 2
    log(
        f"dataset: {args.dataset_name} | {len(sources)} source files | "
        f"sub-corpora {sorted({s.subtype for s in sources})}"
    )

    out_dir = args.output_root / args.run_name
    cache_dir = args.cache_dir if args.cache_dir is not None else out_dir / "cache"
    manifest_path = out_dir / "split_manifest.json"
    record_path = out_dir / "training_record.json"

    limit = 200 if args.smoke else args.max_rows_per_source
    log("preparing corpus (streaming, vectorising, auditing)...")
    corpus = prepare(
        sources,
        cache_dir,
        max_rows_per_source=limit,
        schema_id=args.schema_id,
        progress=(lambda name, rows: log(f"  {rows:>9,} rows  {name}"))
        if not args.quiet
        else None,
    )
    log(f"prepared {len(corpus):,} rows x {corpus.X.shape[1]} features")

    kept, audit = deduplicate(corpus)
    log(
        f"kept {kept.size:,} of {len(corpus):,} rows | duplicate groups "
        f"{audit.duplicate_groups:,} | label conflicts {audit.label_conflict_groups:,}"
    )

    exclusions: dict[str, int] = {}
    if args.subtype is not None:
        from scripts.ml.subtype_inventory import detect_subtypes

        detected = detect_subtypes(corpus.X, list(corpus.feature_names), kept)
        wanted = args.subtype.encode("ascii")
        mask = detected == wanted
        exclusions = {
            "rows_before_subtype_filter": int(kept.size),
            "rows_after_subtype_filter": int(mask.sum()),
            "rows_excluded": int((~mask).sum()),
            "subtype_filter": args.subtype,
            "detection": "production detect_pe_subtype over extracted metadata",
        }
        kept = kept[mask]
        if kept.size == 0:
            print(f"no rows detect as {args.subtype}", file=sys.stderr)
            return 2
        log(f"subtype filter {args.subtype}: {kept.size:,} rows retained {exclusions}")

    y_all = corpus.y.astype(np.int64)
    split_codes = corpus.split_codes[kept]
    train_source = kept[split_codes == 0]
    test_source = kept[split_codes == 1]
    challenge_source = kept[split_codes == 2]
    if train_source.size == 0 or test_source.size == 0:
        print("train or test partition is empty after filtering", file=sys.stderr)
        return 2

    if args.split_strategy == "temporal":
        train_fit, validation, split_report = make_temporal_split(
            train_source,
            corpus.week_ids,
            validation_fraction=args.validation_fraction,
        )
    else:
        train_fit, validation = make_validation_split(
            train_source,
            y_all,
            fraction=args.validation_fraction,
            seed=args.seed,
        )
        split_report = {
            "strategy": "random",
            "seed": args.seed,
            "requested_validation_fraction": args.validation_fraction,
            "rows_train": int(train_fit.size),
            "rows_validation": int(validation.size),
        }

    split_rows = {
        "train": np.asarray(train_fit, dtype=np.int64),
        "validation": np.asarray(validation, dtype=np.int64),
        "test": np.asarray(test_source, dtype=np.int64),
        "challenge": np.asarray(challenge_source, dtype=np.int64),
    }
    log(
        "split: "
        + ", ".join(f"{name}={rows.size:,}" for name, rows in split_rows.items())
    )

    # Same function exp-004 used, so a faithful re-run over the same source
    # bytes reproduces the recorded digest exactly instead of a look-alike.
    digest = dataset_digest(sources)

    manifest = build_manifest(
        identities=corpus.identities,
        labels=corpus.y,
        weeks=corpus.week_ids,
        subtypes=corpus.subtypes,
        split_rows=split_rows,
        dataset_name=args.dataset_name,
        dataset_version=args.dataset_version,
        dataset_digest=digest,
        dataset_file_count=len(sources),
        source_files=_source_records(sources),
        feature_schema_id=PE_SCHEMA.schema_id,
        feature_schema_version=PE_SCHEMA.schema_version,
        feature_names=list(FEATURE_NAMES),
        split_algorithm=split_report,
        salt="malguard_split_v1" if args.split_strategy == "random" else "",
        exclusions=exclusions,
        created_by="scripts/training/train_corpus_candidate.py",
    )

    # ---- freeze the manifest, then train ----------------------------------
    if manifest_path.exists():
        previous = load_manifest(manifest_path)
        if previous.canonical_digest != manifest.canonical_digest:
            print(
                f"{manifest_path} already exists with a different canonical digest "
                f"({previous.canonical_digest[:16]}... != {manifest.canonical_digest[:16]}...). "
                "Refusing to overwrite a frozen manifest: choose a new --run-name.",
                file=sys.stderr,
            )
            return 3
        log("frozen manifest already present and identical; reusing it")
    else:
        save_manifest(manifest, manifest_path)
    log(f"split manifest: {manifest_path} | sha256:{manifest.canonical_digest}")
    log(
        "split digests: "
        + ", ".join(
            f"{name}=members:{s.members_digest[:16]}..." for name, s in manifest.splits.items()
        )
    )

    candidates = DEFAULT_CANDIDATES
    if args.smoke:
        from malguard.ml.training.experiment import SMOKE_CANDIDATES

        candidates = SMOKE_CANDIDATES

    spec = ExperimentSpec(
        run_name=args.run_name,
        dataset_name=args.dataset_name,
        dataset_source=DATASET_SOURCE,
        dataset_digest=digest,
        dataset_file_count=len(sources),
        schema_id=args.schema_id,
        schema_version=PE_SCHEMA.schema_version,
        output_root=args.output_root,
        seed=args.seed,
        validation_fraction=args.validation_fraction,
        candidates=candidates,
        split_strategy=args.split_strategy,
        notes=(
            "M49 evidence-grade run: frozen split manifest written before fitting; "
            "candidate grid, split rule and threshold objective are the M12.1 "
            "defaults recorded for win32_candidate_v0.2.0. Not activated."
        ),
    )

    log("running training protocol...")
    result = run_experiment(
        corpus,
        kept,
        audit,
        spec,
        artifact_name=f"{args.run_name}.joblib",
        progress=log,
    )
    completed_utc = datetime.now(timezone.utc).isoformat()

    # ---- bind the run back to the frozen manifest -------------------------
    observed = build_manifest(
        identities=corpus.identities,
        labels=corpus.y,
        weeks=corpus.week_ids,
        subtypes=corpus.subtypes,
        split_rows={
            "train": np.asarray(result.split.train),
            "validation": np.asarray(result.split.validation),
            "test": np.asarray(result.split.test),
            "challenge": np.asarray(result.split.challenge),
        },
        dataset_name=args.dataset_name,
        dataset_version=args.dataset_version,
        dataset_digest=digest,
        dataset_file_count=len(sources),
        source_files=_source_records(sources),
        feature_schema_id=PE_SCHEMA.schema_id,
        feature_schema_version=PE_SCHEMA.schema_version,
        feature_names=list(FEATURE_NAMES),
        split_algorithm=split_report,
        salt=manifest.salt,
        exclusions=exclusions,
        created_by="scripts/training/train_corpus_candidate.py",
    )
    binding = compare_manifests(manifest, observed)
    binding["verified"] = bool(binding["match"])

    test_accesses = [e for e in result.split.ledger.entries if e.get("split") == "test"]
    record = {
        "run_name": args.run_name,
        "milestone": "M49",
        "started_utc": started_utc,
        "completed_utc": completed_utc,
        "elapsed_seconds": round(time.time() - started, 3),
        "source_commit": _git("rev-parse", "HEAD"),
        "source_dirty": bool(_git("status", "--porcelain")),
        "command": ["python", "-m", "scripts.training.train_corpus_candidate", *sys.argv[1:]],
        "dataset": {
            "name": args.dataset_name,
            "version": args.dataset_version,
            "source": DATASET_SOURCE,
            "digest": digest,
            "digest_kind": "sha256 over sorted [name, sha256] source JSONL pairs",
            "file_count": len(sources),
            "rows_prepared": int(len(corpus)),
            "cache_key": corpus.cache_key,
            "cache_dir": str(cache_dir),
            "exclusions": exclusions,
        },
        "feature_contract": {
            "schema_id": PE_SCHEMA.schema_id,
            "schema_version": PE_SCHEMA.schema_version,
            "n_features": len(FEATURE_NAMES),
            "feature_names_digest": manifest.feature_names_digest,
        },
        "manifest": {
            "path": str(manifest_path),
            "canonical_digest": manifest.canonical_digest,
            "split_algorithm": split_report,
            "splits": {
                name: {
                    "rows": s.rows,
                    "distinct_identities": s.distinct_identities,
                    "label_counts": s.label_counts,
                    "members_digest": s.members_digest,
                    "identity_digest": s.identity_digest,
                    "week_min": s.week_min,
                    "week_max": s.week_max,
                }
                for name, s in manifest.splits.items()
            },
            "cross_split_overlap": manifest.cross_split_overlap,
            "duplicate_accounting": manifest.duplicate_accounting,
            "binding": binding,
        },
        "training": {
            "seed": args.seed,
            "validation_fraction": args.validation_fraction,
            "split_strategy": args.split_strategy,
            "objective": spec.objective,
            "candidate_grid": [dict(c) for c in candidates],
            "winner": {
                "name": result.winner.name,
                "model_type": result.winner.model_type,
                "params": result.winner.params,
            },
            "threshold": {
                "value": result.threshold.value,
                "objective": result.threshold.objective,
                "selected_on": result.threshold.selected_on,
                "candidates_considered": result.threshold.candidates_considered,
            },
            "test_set_accesses": test_accesses,
            "test_set_access_count": len(test_accesses),
        },
        "trained_subtypes": [args.subtype] if args.subtype else [],
        "supported_pe_subtypes": [args.subtype] if args.subtype else [],
        "evaluation": {
            "validation": result.validation_metrics,
            "test": result.test_metrics,
            "challenge": result.challenge_metrics,
        },
        "artifact": {
            "path": str(result.artifact_path),
            "sha256": result.artifact_sha256,
            "model_sha256": result.artifact_model_sha256,
            "production_dir_written": wrote_production_model_dir(result.artifact_path),
            "activated": False,
        },
        "environment": environment_record(),
    }
    record_path.write_text(
        json.dumps(jsonable(record), indent=2) + "\n", encoding="utf-8"
    )

    log("")
    log(f"split sizes        : {result.split.sizes()}")
    log(f"winner             : {result.winner.name} ({result.winner.model_type})")
    log(
        f"threshold          : {result.threshold.value:.6f} "
        f"({result.threshold.objective}, selected on {result.threshold.selected_on})"
    )
    for name, metrics in (
        ("validation", result.validation_metrics),
        ("test", result.test_metrics),
        ("challenge", result.challenge_metrics),
    ):
        if not metrics:
            continue
        log(
            f"{name:<11}: n={metrics['n_rows']:>7,} AUC={metrics['roc_auc']:.5f} "
            f"MCC={metrics['mcc']:.5f} FPR={metrics['false_positive_rate']:.5f} "
            f"FNR={metrics['false_negative_rate']:.5f}"
        )
    log(f"manifest binding   : {'VERIFIED' if binding['verified'] else 'FAILED'}")
    log(f"artifact           : {result.artifact_path}")
    log(f"artifact sha256    : {result.artifact_sha256}")
    log(f"training record    : {record_path}")
    return 0 if binding["verified"] else 4


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
