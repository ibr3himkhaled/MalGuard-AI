"""Train one experimental PE model for exactly one subtype, from the frozen cache.

    python -m scripts.ml.train_subtype_candidate \
        --cache experiments/exp-002-pe-dotnet-win64/cache \
        --subtype win64 --run-name exp-005-win64-model

Why this is not ``train_pe_experiment``
---------------------------------------
That entrypoint is the right tool for a corpus that is *about* a subtype, where
``--subtypes`` selects which source files to read. This one starts from a cache
that already holds both Win64 and .NET rows interleaved, and has to answer a
question file selection cannot: **which rows are actually of the subtype I am
training on?** The filename token answers it wrongly.

The corpus cache records ``Win64_train.jsonl`` with 14,640 rows whose *extracted
PE metadata* says ``dotnet`` (CLR runtime header present, ``dd_15_size > 0``),
plus 150 more that are unclassifiable. Training on the filename would put 2.3% of
.NET inside the Win64 training set and the model's "Win64" capability claim would
describe a corpus it never saw. So the split key here is the production
detector's answer, computed per row from the same two features the inference-time
gate reads, and the disagreement is reported rather than quietly resolved.

Order of operations, and why it is this order
---------------------------------------------
1. **De-duplicate globally.** Identity is a property of the bytes, not of the
   subtype, so the surviving representative row must not depend on which subtype
   happens to be under training. ``deduplicate`` keeps the first occurrence in
   file order, which makes that choice reproducible.
2. **Then filter by detected subtype.** Filtering first would silently drop a
   sample whose surviving representative happened to be mislabelled, even though a
   correctly-labelled copy of the same sha256 existed elsewhere in the corpus.
   The number of such rows is measured and reported by ``--subtype-contamination``
   output rather than guessed at.

Everything downstream -- the temporal split, validation-only selection, the
threshold, the untouched test set, the challenge probe -- is the unchanged
M12.1 protocol, reached by calling :func:`run_experiment` with a narrowed
``kept_rows``. This script adds the subtype decision and nothing else, so the two
runs stay comparable.

What it refuses to do
---------------------
It never activates anything and never writes to the production models directory
(``run_experiment`` routes output through ``resolve_output_dir``, which refuses
that path). It also refuses to run on a cache whose schema cannot carry a machine
width, because width-based subtype detection on the v1.0.0 contract classifies
every native image as ``unknown`` -- a total and confidently wrong answer.
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
import time
from pathlib import Path
from typing import Any, Sequence

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.pe_schema import PE_SCHEMA, describe  # noqa: E402
from malguard.ml.training.experiment import (  # noqa: E402
    DEFAULT_CANDIDATES,
    ExperimentSpec,
    run_experiment,
    wrote_production_model_dir,
)
from malguard.ml.training.preparation import (  # noqa: E402
    PreparationAudit,
    PreparedCorpus,
    deduplicate,
    discover_sources,
)
from scripts.ml.score_incumbent import _load_corpus_cache  # noqa: E402
from scripts.ml.subtype_inventory import detect_subtypes  # noqa: E402
from scripts.ml.train_pe_experiment import DATASET_SOURCE, dataset_digest  # noqa: E402

#: EMBER2024 filename token for each subtype this script will train on. Used only
#: to decide which source *files* contribute the dataset digest -- never to decide
#: which rows are in the training set, which is the whole point of the script.
SOURCE_TOKENS = {"win64": "win64", "dotnet": "dotnet"}

#: Corpus schema whose ``machine`` column is the canonical PE constant. Under the
#: v1.0.0 contract it is an opaque ``stable_string_key`` with no machine width in
#: it, so a width test on it is not degraded, it is wrong.
REQUIRED_SCHEMA_PREFIX = "1.2"


def build_corpus_view(
    cache: Path, cache_key: str, detected: np.ndarray
) -> PreparedCorpus:
    """The cached corpus, re-described by detected subtype instead of filename.

    ``X`` stays the ``memmap`` :func:`_load_corpus_cache` opened, so this costs no
    copy of the 5.5 GiB matrix; only the small per-row columns are touched. The
    ``subtypes`` column is replaced because it is the *filename* token, and every
    per-subtype number this run reports must come from the detector.
    """
    loaded = _load_corpus_cache(cache, cache_key)
    meta = loaded["meta"]
    version = str(meta.get("schema_version") or "")
    if not version.startswith(REQUIRED_SCHEMA_PREFIX):
        raise SystemExit(
            f"cache key {cache_key} is schema {version!r}, not "
            f"{REQUIRED_SCHEMA_PREFIX}.x. Under the v1.0.0 contract 'machine' is "
            "an opaque stable_string_key with no machine width in it, so deriving "
            "the subtype from it would classify every native image as 'unknown' -- "
            "a total and confidently wrong answer. Point --cache-key at the "
            "373-column schema-1.2.0 PE corpus."
        )
    return PreparedCorpus(
        X=loaded["X"],
        y=loaded["y"],
        identities=loaded["ids"],
        split_codes=loaded["codes"],
        audit=PreparationAudit.from_dict(meta.get("audit") or {}),
        cache_key=cache_key,
        week_ids=loaded["weeks"],
        subtypes=detected,
        feature_names=list(loaded["feature_names"]),
        schema_id=str(meta.get("schema_id") or PE_SCHEMA.schema_id),
    )


def contamination(
    corpus: PreparedCorpus, kept_all: np.ndarray, target: str
) -> dict[str, Any]:
    """Rows dropped from this run because their detected subtype is not ``target``.

    Counted over the whole surviving set, so the figure describes the corpus and
    not just this run's inputs.
    """
    label = target.encode("ascii")
    inside = kept_all[corpus.subtypes[kept_all] == label]
    outside = kept_all[corpus.subtypes[kept_all] != label]
    return {
        "kept_rows_total": int(kept_all.size),
        "kept_rows_matching_detected_subtype": int(inside.size),
        "kept_rows_excluded": int(outside.size),
        "excluded_share": round(float(outside.size) / max(int(kept_all.size), 1), 6),
        "excluded_detected_subtypes": {
            s.decode("ascii"): int(c)
            for s, c in sorted(
                collections.Counter(corpus.subtypes[outside].tolist()).items()
            )
        },
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.ml.train_subtype_candidate",
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument(
        "--cache-key",
        default="e412ee4ac6809f43",
        help="the 373-column schema-1.2.0 PE corpus (not optional: see module docstring)",
    )
    parser.add_argument(
        "--subtype", required=True, choices=sorted(SOURCE_TOKENS),
        help="the single subtype this model is trained and claimed for",
    )
    parser.add_argument(
        "--source-root",
        type=Path,
        default=REPO_ROOT / "datasets" / "ember2024" / "pe" / "raw",
        help="directory holding the EMBER2024 per-week JSONL, for the dataset digest",
    )
    parser.add_argument("--run-name", required=True)
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--schema-id", required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    parser.add_argument(
        "--split-strategy", choices=("temporal", "random"), default="temporal"
    )
    parser.add_argument(
        "--min-distinct-training-samples",
        type=int,
        default=1000,
        help="refuse to train a model whose subtype cannot be claimed on this evidence",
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

    # --- the corpus, and the subtype decision --------------------------------
    loaded = _load_corpus_cache(args.cache, args.cache_key)
    names = list(loaded["feature_names"])
    n_rows = int(loaded["y"].size)
    log(f"cache {args.cache_key}: {n_rows:,} physical rows x {len(names)} features")
    log("deriving subtype per row from extracted PE metadata...")
    detected = detect_subtypes(loaded["X"], names, np.arange(n_rows))
    corpus = build_corpus_view(args.cache, args.cache_key, detected)

    log("de-duplicating on sample sha256 (global, subtype-independent)...")
    kept_all, audit = deduplicate(corpus)
    log(
        f"kept {kept_all.size:,} of {n_rows:,} rows | duplicate groups "
        f"{audit.duplicate_groups:,} | label-conflict groups "
        f"{audit.label_conflict_groups:,}"
    )

    # Reported over the whole surviving set, so the exclusions are a statement
    # about the corpus rather than about this run's inputs.
    drop = contamination(corpus, kept_all, args.subtype)

    label = args.subtype.encode("ascii")
    kept = kept_all[detected[kept_all] == label]
    if kept.size == 0:
        raise SystemExit(
            f"no de-duplicated row is detected as {args.subtype!r}; refusing to "
            "train a model for a subtype this corpus does not contain"
        )
    log(f"subtype filter (detected {args.subtype}): {kept.size:,} rows enter the run")
    log(
        f"excluded {drop['kept_rows_excluded']:,} surviving rows "
        f"({drop['excluded_share']:.2%}) detected as other subtypes: "
        f"{drop['excluded_detected_subtypes']}"
    )

    train_rows = kept[corpus.split_codes[kept] == 0]
    distinct_train = int(np.unique(corpus.identities[train_rows]).size)
    log(f"distinct training samples available: {distinct_train:,}")
    if distinct_train < args.min_distinct_training_samples:
        raise SystemExit(
            f"{args.subtype} has {distinct_train:,} distinct training samples, "
            f"below the {args.min_distinct_training_samples:,} required to claim "
            "it. The model would be reporting extrapolation, not capability."
        )

    # --- dataset identity ----------------------------------------------------
    token = SOURCE_TOKENS[args.subtype]
    sources = [s for s in discover_sources(args.source_root) if s.subtype == token]
    if not sources:
        raise SystemExit(
            f"no source files with the {token!r} token under {args.source_root}; "
            "cannot record a dataset digest for a corpus that is not there"
        )
    digest = dataset_digest(sources)
    log(f"dataset: EMBER2024 PE {token} | {len(sources)} source files | sha256:{digest[:32]}")

    spec = ExperimentSpec(
        run_name=args.run_name,
        dataset_name=f"EMBER2024 PE {token} (detected {args.subtype} only)",
        dataset_source=DATASET_SOURCE,
        dataset_digest=digest,
        dataset_file_count=len(sources),
        schema_id=args.schema_id,
        schema_version=PE_SCHEMA.schema_version,
        output_root=args.output_root,
        seed=args.seed,
        validation_fraction=args.validation_fraction,
        candidates=DEFAULT_CANDIDATES,
        split_strategy=args.split_strategy,
        notes=(
            f"trained on rows whose PE metadata detects as {args.subtype}; the "
            f"filename token selected which source files were read, never which "
            f"rows were trained on"
        ),
    )

    log("running the training protocol...")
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
    for label_name, metrics in (
        ("validation", result.validation_metrics),
        ("test", result.test_metrics),
        ("challenge", result.challenge_metrics),
    ):
        if not metrics:
            continue
        log(
            f"{label_name:<12}: n={metrics['n_rows']:>7,}  AUC={metrics['roc_auc']:.5f}  "
            f"MCC={metrics['mcc']:.5f}  F1={metrics['f1']:.5f}  "
            f"FPR={metrics['false_positive_rate']:.5f}  "
            f"FNR={metrics['false_negative_rate']:.5f}"
        )
    log("")
    log(f"artifact           : {result.artifact_path}")
    log(f"artifact sha256    : {result.artifact_sha256}")
    log(f"production dir hit : {wrote_production_model_dir(result.artifact_path)} "
        "| model activated: False")
    log(f"elapsed            : {result.elapsed_seconds:.1f}s")

    # --- the subtype decision, written where a reader will find it -----------
    out_dir = args.output_root / args.run_name
    out_dir.mkdir(parents=True, exist_ok=True)
    record = {
        "run_name": args.run_name,
        "subtype": args.subtype,
        "subtype_source": (
            "extracted PE metadata via production detect_pe_subtype, applied to "
            "every row of the cache; the EMBER2024 filename token selected source "
            "files only"
        ),
        "schema_id": args.schema_id,
        "schema_version": PE_SCHEMA.schema_version,
        "seed": args.seed,
        "dataset_name": spec.dataset_name,
        "dataset_digest": digest,
        "dataset_source_files": [s.name for s in sources],
        "cache_key": args.cache_key,
        "physical_rows_in_cache": n_rows,
        "rows_kept_after_dedup": int(kept.size),
        "distinct_training_samples": distinct_train,
        "min_distinct_training_samples": args.min_distinct_training_samples,
        "subtype_exclusions": drop,
        "split": result.split.sizes(),
        "split_fingerprint": result.split.fingerprint(),
        "winner": {
            "name": result.winner.name,
            "model_type": result.winner.model_type,
            "params": result.winner.params,
        },
        "threshold": {
            "value": result.threshold.value,
            "objective": result.threshold.objective,
            "selected_on": result.threshold.selected_on,
        },
        "artifact_sha256": result.artifact_sha256,
        "activated": False,
        "elapsed_seconds": result.elapsed_seconds,
    }
    record_path = out_dir / f"{args.run_name}.subtype_run.json"
    record_path.write_text(json.dumps(record, indent=2, default=str), encoding="utf-8")
    log(f"subtype run record : {record_path}")
    log(f"total elapsed      : {time.time() - started:.1f}s")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
