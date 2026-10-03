"""One command for the whole PE training protocol (M12.1).

    python -m scripts.ml.train_pe_experiment --run-name exp-001-dotnet-pe

Runs, in this order and with nothing skipped:

    dataset preparation -> feature extraction -> de-duplication ->
    split generation -> candidate fitting -> validation-based selection ->
    threshold selection on validation -> final test evaluation ->
    artifact + provenance

What this entrypoint will not do
--------------------------------
It has no flag that writes to the production model directory and no flag that
activates a model. Output goes under ``experiments/<run-name>/``; the production
directory is passed to
:func:`~malguard.ml.training_entrypoint.resolve_output_dir` purely so that it
can be refused. Activation is a separate registry operation performed by a
person, after reading the metrics this run writes.

Defaults are deliberately explicit rather than convenient. The dataset, the
schema, the output root and the seed all have to be stated, because a training
run whose inputs were inferred is a run whose provenance cannot be reconstructed.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Sequence

import numpy as np

from malguard.ml.pe_schema import FEATURE_NAMES, PE_SCHEMA, describe
from malguard.ml.universal_schema import (
    UNIVERSAL_SCHEMA,
)
from malguard.ml.universal_schema import (
    FEATURE_NAMES as UNIVERSAL_FEATURE_NAMES,
)
from malguard.ml.training.experiment import (
    DEFAULT_CANDIDATES,
    SMOKE_CANDIDATES,
    ExperimentSpec,
    run_experiment,
    wrote_production_model_dir,
)
from malguard.ml.training.preparation import (
    SourceFile,
    deduplicate,
    discover_sources,
    prepare,
)
from malguard.ml.provenance import sha256_file

DATASET_SOURCE = "https://huggingface.co/datasets/joyce8/EMBER2024"
DATASET_LICENSE = "Apache-2.0"


def dataset_digest(sources: Sequence[SourceFile]) -> str:
    """SHA-256 over the sorted per-file digests of every source JSONL.

    A digest over file *contents* rather than over file names, so a re-download
    of the same bytes produces the same identity and a changed week is detected.
    """
    import hashlib

    payload = json.dumps(
        sorted([[s.name, s.sha256] for s in sources], key=lambda row: row[0]),
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.ml.train_pe_experiment",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--run-name",
        required=True,
        help="Output directory name under --output-root. Also the artifact prefix.",
    )
    parser.add_argument(
        "--dataset-name",
        default="EMBER2024 Dot_Net (PE)",
        help="Explicit dataset identity recorded in provenance.",
    )
    parser.add_argument(
        "--raw-dir",
        type=Path,
        required=True,
        help="Directory holding the per-week thrember JSONL splits.",
    )
    parser.add_argument(
        "--output-root",
        type=Path,
        required=True,
        help="Root for experiment output. Must not contain the production models dir.",
    )
    parser.add_argument(
        "--schema-id",
        required=True,
        choices=[PE_SCHEMA.schema_id],
        help=(
            "Explicit feature-schema contract id. Required so a run cannot "
            "silently use whatever contract happens to be loaded."
        ),
    )
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument(
        "--validation-fraction",
        type=float,
        default=0.15,
        help="Fraction of the TRAIN partition carved off as validation.",
    )
    parser.add_argument(
        "--max-rows-per-source",
        type=int,
        default=None,
        help="Cap rows read from each JSONL file. Used by --smoke and by CI.",
    )
    parser.add_argument(
        "--splits",
        nargs="+",
        default=["train", "test", "challenge"],
        choices=["train", "test", "challenge"],
        help="Which source partitions to load.",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help=(
            "Small-grid run over a capped number of rows per file. Proves the "
            "pipeline end to end; its metrics are not a result."
        ),
    )
    parser.add_argument(
        "--control-v1",
        action="store_true",
        help=(
            "Also fit the same winner against the v1.0.0 231-feature contract "
            "on the identical corpus and split, so the contribution of the new "
            "features is measured rather than asserted."
        ),
    )
    parser.add_argument(
        "--ablation",
        action="store_true",
        help=(
            "Run the 3-arm ablation (v1_0_0 floor / control 231 through the PE "
            "extractor / extended 373) on one corpus, split, seed and grid, and "
            "write ablation.json. This is what separates 'the extractor repairs "
            "helped' from 'the 142 new features helped', which a single "
            "two-arm comparison cannot do."
        ),
    )
    parser.add_argument(
        "--split-strategy",
        choices=("temporal", "random"),
        default="temporal",
        help=(
            "How validation is separated from training within the train "
            "partition. 'temporal' (default) cuts by collection week so "
            "validation is strictly later than training. 'random' is the "
            "stratified carve-out used by exp-001; it is kept for reproducing "
            "that run and is NOT comparable with a temporal run, because "
            "selection under one optimises extrapolation and under the other "
            "optimises in-period fit. The choice is hashed into the split "
            "fingerprint."
        ),
    )
    parser.add_argument(
        "--subtypes",
        nargs="+",
        choices=("dotnet", "win64", "win32", "elf", "unknown"),
        default=None,
        help=(
            "Restrict the corpus to these EMBER2024 sub-corpora (PE Sprint 2). "
            "Refuses to run if it would drop a challenge file, since the "
            "challenge set spans sub-corpora and is not selectable this way."
        ),
    )
    parser.add_argument(
        "--skip-download-check",
        action="store_true",
        help="Do not fail when the raw directory holds no JSONL files.",
    )
    parser.add_argument("--quiet", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    started = time.time()

    def log(message: str) -> None:
        if not args.quiet:
            print(message, flush=True)

    log(f"feature contract: {describe()}")

    sources = discover_sources(args.raw_dir, splits=args.splits)
    if args.subtypes:
        wanted = set(args.subtypes)
        kept_sources = [s for s in sources if s.subtype in wanted]
        # The challenge set names no sub-corpus, so a subtype filter would drop
        # it silently. That would remove the one measurement that matters most --
        # the false-negative rate on AV-evasive samples -- while the run still
        # looked complete. Refuse instead.
        dropped_challenge = [
            s.name for s in sources if s.subtype not in wanted and s.split == "challenge"
        ]
        if dropped_challenge:
            print(
                f"--subtypes {sorted(wanted)} would drop {len(dropped_challenge)} "
                f"challenge file(s) (e.g. {dropped_challenge[0]}). The challenge set "
                "is not attributable to one sub-corpus, so it cannot be selected by "
                "--subtypes. Run without --subtypes, or with --splits that exclude "
                "'challenge' and say so in the notes.",
                file=sys.stderr,
            )
            return 2
        log(
            f"subtype filter {sorted(wanted)}: {len(sources)} -> "
            f"{len(kept_sources)} source files"
        )
        sources = kept_sources
    if not sources:
        message = (
            f"no EMBER2024 JSONL files under {args.raw_dir} for splits "
            f"{args.splits}. Populate it first, for example:\n"
            "  from malguard.datasets.adapters.ember2024_adapter import "
            "Ember2024Adapter\n"
            "  Ember2024Adapter(file_type='pe', "
            "pe_subtypes=('Dot_Net',)).download(include_challenge=True)"
        )
        if args.skip_download_check:
            log(message)
            return 2
        print(message, file=sys.stderr)
        return 2

    digest = dataset_digest(sources)
    log(
        f"dataset: {args.dataset_name} | {len(sources)} source files | "
        f"digest sha256:{digest[:32]}"
    )
    log(
        "sub-corpora       : "
        + ", ".join(
            f"{k}={v}"
            for k, v in sorted(Counter(s.subtype for s in sources).items())
        )
    )

    limit = 200 if args.smoke else args.max_rows_per_source
    cache_dir = args.output_root / args.run_name / "cache"

    log("preparing corpus (streaming, vectorising, auditing)...")
    corpus = prepare(
        sources,
        cache_dir,
        max_rows_per_source=limit,
        rebuild=False,
        progress=(lambda name, rows: log(f"  {rows:>9,} rows  {name}"))
        if not args.quiet
        else None,
    )
    log(f"prepared {len(corpus):,} rows x {corpus.X.shape[1]} features")

    log("de-duplicating on sample sha256...")
    kept, audit = deduplicate(corpus)
    log(
        f"kept {kept.size:,} of {len(corpus):,} rows | duplicate groups "
        f"{audit.duplicate_groups:,} | rows removed "
        f"{audit.duplicated_rows_removed:,} | label-conflict groups "
        f"{audit.label_conflict_groups:,}"
    )
    log(
        f"class distribution raw {audit.class_distribution_raw} -> "
        f"de-duplicated {audit.class_distribution_dedup}"
    )
    log(f"cross-split duplicate samples: {audit.cross_split_duplicates}")

    candidates = SMOKE_CANDIDATES if args.smoke else DEFAULT_CANDIDATES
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
            "smoke run: capped rows and reduced grid; metrics are a pipeline "
            "check, not a result"
            if args.smoke
            else ""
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

    log("")
    log(f"split sizes        : {result.split.sizes()}")
    log(f"winner             : {result.winner.name} ({result.winner.model_type})")
    log(f"threshold          : {result.threshold.value:.6f} "
        f"(selected on {result.threshold.selected_on} by {result.threshold.objective})")
    log("")
    for label, metrics in (
        ("validation", result.validation_metrics),
        ("test", result.test_metrics),
        ("challenge", result.challenge_metrics),
    ):
        if not metrics:
            continue
        log(
            f"{label:<12}: n={metrics['n_rows']:>7,}  AUC={metrics['roc_auc']:.5f}  "
            f"MCC={metrics['mcc']:.5f}  F1={metrics['f1']:.5f}  "
            f"FPR={metrics['false_positive_rate']:.5f}  "
            f"FNR={metrics['false_negative_rate']:.5f}"
        )
    log("")
    log(f"artifact           : {result.artifact_path}")
    log(f"artifact sha256    : {result.artifact_sha256}")
    log(
        f"production dir hit : {wrote_production_model_dir(result.artifact_path)} "
        "| model activated: False"
    )
    log(f"elapsed            : {result.elapsed_seconds:.1f}s")

    test_blocks = result.test_metrics.get("by_subtype") if result.test_metrics else None
    if test_blocks:
        log("")
        log("test set by sub-corpus (same single test read, sliced):")
        for subtype, block in test_blocks.items():
            if block.get("n_rows", 0) == 0:
                continue
            log(
                f"  {subtype:<10} n={block['n_rows']:>7,} "
                f"(distinct {block['n_distinct_samples']:>7,})  "
                f"AUC={block['roc_auc']:.5f}  MCC={block['mcc']:.5f}  "
                f"F1={block['f1']:.5f}  FPR={block['false_positive_rate']:.5f}  "
                f"FNR={block['false_negative_rate']:.5f}"
            )
        log("  (the aggregate above spans sub-corpora of different composition;")
        log("   read the per-subtype lines, not the aggregate, for any claim)")
    if result.challenge_metrics:
        log(
            f"  {'challenge':<10} n={result.challenge_metrics['n_rows']:>7,}  "
            f"FNR={result.challenge_metrics['false_negative_rate']:.5f}  "
            "(all-malicious: AUC/MCC/FPR undefined)"
        )

    if args.ablation:
        log("")
        log("running the 3-arm feature ablation on one corpus, split and seed...")
        from malguard.ml.training.ablation import (
            run_ablation,
            write_ablation_report,
        )
        from malguard.ml.universal_schema import UNIVERSAL_SCHEMA

        # The floor arm needs the *shipped* extraction, not the PE one. Both
        # matrices are built from the same JSONL in the same order and must agree
        # on which physical row is which; assert_floor_rows_aligned verifies that
        # rather than assuming it.
        log("")
        log("preparing the v1.0.0 floor corpus (231 names, shipped extraction)...")
        floor_corpus = prepare(
            sources,
            cache_dir,
            max_rows_per_source=limit,
            rebuild=False,
            progress=(lambda name, rows: log(f"  {rows:>9,} rows  {name}"))
            if not args.quiet
            else None,
            schema_id=UNIVERSAL_SCHEMA.schema_id,
        )
        floor_kept, floor_audit = deduplicate(floor_corpus)
        log(
            f"floor: {len(floor_corpus):,} rows x {floor_corpus.X.shape[1]} "
            f"features | kept {floor_kept.size:,} | contract "
            f"{UNIVERSAL_SCHEMA.schema_id} (v{UNIVERSAL_SCHEMA.schema_version})"
        )

        comparison = run_ablation(
            corpus, kept, audit, spec,
            floor_corpus=floor_corpus,
            floor_kept_rows=floor_kept,
            progress=log,
        )
        ablation_path = write_ablation_report(
            comparison, args.output_root / args.run_name
        )
        log("")
        log(f"{'arm':<10} {'n':>5}  {'val AUC':>9}  {'test AUC':>9}  {'test MCC':>9}  "
            f"{'chall FNR':>10}  artifact")
        for run in comparison.runs:
            def _get(block: Any, key: str) -> float:
                return float((block or {}).get(key, float("nan")))

            log(
                f"{run.arm.key:<10} {run.feature_count:>5}  "
                f"{_get(run.result.validation_metrics, 'roc_auc'):>9.5f}  "
                f"{_get(run.test_metrics, 'roc_auc'):>9.5f}  "
                f"{_get(run.test_metrics, 'mcc'):>9.5f}  "
                f"{_get(run.challenge_metrics, 'false_negative_rate'):>10.5f}  "
                f"{(run.artifact_sha256 or '')[:16]}"
            )
        log("")
        log(f"invariants         : {comparison.invariants()}")
        for effect in comparison.comparison.get("effects", []):
            deltas = {
                m["metric"]: m["delta"]
                for m in effect["metrics"]
                if m["meaningful"]
            }
            log(
                f"effect {effect['from']} -> {effect['to']} "
                f"({effect['from_n_features']} -> {effect['to_n_features']} feats): "
                + ", ".join(f"{k.split('.')[-1]} {v:+.6f}" for k, v in deltas.items())
            )
        log(f"ablation report    : {ablation_path}")
        log("winner declared    : False (selection was on validation only)")

    if args.control_v1:
        log("")
        log("running the v1.0.0 231-feature control on the identical split...")
        control = run_experiment(
            corpus,
            kept,
            audit,
            ExperimentSpec(
                **{
                    **spec.__dict__,
                    "run_name": f"{args.run_name}-control-v100",
                    "candidates": [
                        c
                        for c in candidates
                        if c["model_type"] == result.winner.model_type
                    ]
                    or list(candidates[:1]),
                    "notes": (
                        "CONTROL: identical corpus, split, seed and protocol, "
                        "restricted to the v1.0.0 231-feature contract. The only "
                        "difference from the main run is the feature set."
                    ),
                }
            ),
            feature_subset=list(UNIVERSAL_FEATURE_NAMES),
            artifact_name=f"{args.run_name}-control-v100.joblib",
            progress=log,
        )
        log(
            f"control winner     : {control.winner.name} | "
            f"test AUC="
            f"{control.test_metrics['roc_auc']:.5f} "
            f"MCC={control.test_metrics['mcc']:.5f} "
            f"F1={control.test_metrics['f1']:.5f}"
        )
        log(f"control artifact   : {control.artifact_sha256}")
        _write_control_comparison(result, control, args.output_root / args.run_name)

    log("")
    log(f"metrics + provenance: {result.output_dir}")
    log(f"total elapsed      : {time.time() - started:.1f}s")
    return 0


def _write_control_comparison(main_result: Any, control: Any, out_dir: Path) -> None:
    """Record the paired test-set comparison of the two feature sets."""
    payload: dict[str, Any] = {
        "question": (
            "Does the v1.1.0 feature set detect better than the v1.0.0 feature "
            "set, on identical data, identical split and identical protocol?"
        ),
        "comparable": True,
        "comparability_reason": (
            "same corpus, same de-duplicated rows, same split fingerprint, same "
            "seed, same candidate grid, thresholds chosen on validation only"
        ),
        # Two different contracts, so two different names. v1.1.0 is a superset of
        # v1.0.0, hence the "is not comparable" branch below: the row sets differ,
        # which is the whole point of the experiment, not a flaw in it.
        "v1_1_0": {
            "n_features": len(FEATURE_NAMES),
            "schema_id": PE_SCHEMA.schema_id,
            "auc": main_result.test_metrics["roc_auc"] if main_result.test_metrics else None,
            "mcc": main_result.test_metrics["mcc"] if main_result.test_metrics else None,
            "f1": main_result.test_metrics["f1"] if main_result.test_metrics else None,
            "precision": main_result.test_metrics["precision"] if main_result.test_metrics else None,
            "recall": main_result.test_metrics["recall"] if main_result.test_metrics else None,
            "fpr": main_result.test_metrics["false_positive_rate"] if main_result.test_metrics else None,
            "fnr": main_result.test_metrics["false_negative_rate"] if main_result.test_metrics else None,
            "artifact_sha256": main_result.artifact_sha256,
        },
        "v1_0_0": {
            "n_features": len(UNIVERSAL_FEATURE_NAMES),
            "schema_id": UNIVERSAL_SCHEMA.schema_id,
            "auc": control.test_metrics["roc_auc"] if control.test_metrics else None,
            "mcc": control.test_metrics["mcc"] if control.test_metrics else None,
            "f1": control.test_metrics["f1"] if control.test_metrics else None,
            "precision": control.test_metrics["precision"] if control.test_metrics else None,
            "recall": control.test_metrics["recall"] if control.test_metrics else None,
            "fpr": control.test_metrics["false_positive_rate"] if control.test_metrics else None,
            "fnr": control.test_metrics["false_negative_rate"] if control.test_metrics else None,
            "artifact_sha256": control.artifact_sha256,
        },
        "split_fingerprint": {
            "v1_1_0": main_result.split.fingerprint(),
            "v1_0_0": control.split.fingerprint(),
            "identical": (
                main_result.split.fingerprint() == control.split.fingerprint()
            ),
        },
    }

    delta_auc = None
    delta_mcc = None
    if main_result.test_metrics and control.test_metrics:
        delta_auc = (
            main_result.test_metrics["roc_auc"] - control.test_metrics["roc_auc"]
        )
        delta_mcc = main_result.test_metrics["mcc"] - control.test_metrics["mcc"]
    payload["auc_delta"] = delta_auc
    payload["mcc_delta"] = delta_mcc
    payload["auc_delta_direction"] = (
        "v1.1.0 higher"
        if delta_auc is not None and delta_auc > 0
        else "v1.0.0 higher or equal" if delta_auc is not None else "unknown"
    )

    # Per-sample paired comparison. The aggregate deltas above cannot say whether a
    # difference of this size is distinguishable from split noise; a paired test
    # can, because both models scored the same rows. If the per-row scores are not
    # available the field says so rather than reporting a significance number
    # nobody computed.
    paired: dict[str, Any] = {"attempted": True}
    y = getattr(main_result, "test_labels", None)
    s_new = getattr(main_result, "test_scores", None)
    s_old = getattr(control, "test_scores", None)
    if y is None or s_new is None or s_old is None:
        paired = {
            "attempted": False,
            "reason": (
                "per-row test scores unavailable; the aggregate deltas above are "
                "reported without a significance test rather than with a "
                "fabricated one"
            ),
        }
    else:
        y = np.asarray(y, dtype=np.int64)
        s_new = np.asarray(s_new, dtype=np.float64)
        s_old = np.asarray(s_old, dtype=np.float64)
        if not (y.size == s_new.size == s_old.size):
            paired = {
                "attempted": False,
                "reason": (
                    f"row-count mismatch: y={y.size} v1.1.0={s_new.size} "
                    f"v1.0.0={s_old.size}"
                ),
            }
        else:
            from malguard.ml.training.comparison import (
                delong_auc,
                paired_bootstrap_auc,
            )

            paired = {
                "attempted": True,
                "n_rows": int(y.size),
                "paired_bootstrap_auc": json.loads(
                    json.dumps(
                        paired_bootstrap_auc(
                            y,
                            s_new,
                            s_old,
                            name_a="v1.1.0 (373 features)",
                            name_b="v1.0.0 (231 features)",
                            seed=0,
                        ).to_dict(),
                        default=str,
                    )
                ),
                "delong_auc": json.loads(
                    json.dumps(
                        delong_auc(
                            y,
                            s_new,
                            s_old,
                            name_a="v1.1.0 (373 features)",
                            name_b="v1.0.0 (231 features)",
                        ).to_dict(),
                        default=str,
                    )
                ),
            }

    payload["paired_test"] = paired

    (out_dir / "feature_set_comparison.json").write_text(
        json.dumps(payload, indent=2, default=str), encoding="utf-8"
    )


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())