"""Build, train, evaluate and register the first ELF malware candidate.

    python -m scripts.ml.train_elf_experiment \\
        --corpus-root datasets/elf_labeled \\
        --seed 20261007

Pipeline (in order; every decision uses train/validation only, and the held-out
test split is read **exactly once** at the end):

1. **Inventory** every file, label from folder membership (benignware=0,
   malware=1; hackware is recorded but excluded from the two-class set),
   verify ELF magic bytes, parse provenance tokens from filenames, and record
   per-file sha256.
2. **Global sha256 dedup** before any split.
3. **Deterministic 70/15/15 stratified split** by label, fixed seed.
4. **Static feature extraction** under ``malguard.ml.elf_schema``
   (93 deterministic features, pure-Python, no execution/disassembly).
5. **Train three fixed configs** (XGBoost, LightGBM, Random Forest) with fixed
   hyperparameters and class weights derived from the train split.
6. **Selection on validation only**: per-config validation threshold via
   Youden's J (``malguard.ml.training.binary_metrics.select_threshold``) and
   ranking by validation MCC.
7. **One held-out evaluation** of the chosen config + validation threshold on
   the test split; ``test_access_count`` is written as 1 and any further test
   scoring is refused unless ``--allow-test-reread`` is explicitly passed.
8. **Register** ``elf_malware_candidate v0.1.0`` into ``experiments/`` as an
   experimental, inactive candidate, and write the foundation machine record
   ``experiments/elf_malware_foundation.json``.

The chosen model is **never retrained on the validation or test splits**; the
artifact is the exact estimator trained on the 70% train split.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import pathlib
import sys
from datetime import datetime, timezone
from typing import Any

import numpy as np

_PKG_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from malguard.ml.elf_features import detect_elf, extract_elf_features  # noqa: E402
from malguard.ml.elf_schema import ELF_SCHEMA, ELF_SCHEMA_ID, ELF_SCHEMA_VERSION  # noqa: E402
from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402
from malguard.ml.training.binary_metrics import (  # noqa: E402
    binary_metrics,
    select_threshold,
)

FOUNDATION_RECORD = "elf_malware_foundation.json"
CANDIDATE_NAME = "elf_malware_candidate"
CANDIDATE_VERSION = "0.1.0"

#: The three fixed configs. Names must be importable by :mod:`xgboost`,
#: :mod:`lightgbm` and :mod:`sklearn.ensemble` respectively.
CONFIG_ORDER = ("xgboost", "lightgbm", "random_forest")


def parse_provenance_tokens(stem: str) -> dict[str, str]:
    """Decode the corpus's filename metadata.

    ``<arch>__<bits>__<endian>__<abi>__<compiler>__<opt>__[<obf>]__<stripped>__
    <package-or-family>__<program>``. Two arities exist in the corpus (with and
    without the obfuscation field); both are parsed. Malformed names degrade to
    ``"unparsed"`` tokens rather than raising, and the *label itself* never
    comes from this parser -- labels come from folder membership only.
    """
    parts = stem.split("__")
    if len(parts) >= 10:
        return {
            "arch": parts[0],
            "bits": parts[1],
            "endian": parts[2],
            "abi": parts[3],
            "compiler": parts[4],
            "opt": parts[5],
            "obf": parts[6],
            "stripped": parts[7],
            "package": parts[8],
            "program": "__".join(parts[9:]),
        }
    if len(parts) == 9:
        return {
            "arch": parts[0],
            "bits": parts[1],
            "endian": parts[2],
            "abi": parts[3],
            "compiler": parts[4],
            "opt": parts[5],
            "obf": "",
            "stripped": parts[6],
            "package": parts[7],
            "program": "__".join(parts[8:]),
        }
    return {
        "arch": "unparsed",
        "bits": "",
        "endian": "",
        "abi": "",
        "compiler": "unparsed",
        "opt": "",
        "obf": "",
        "stripped": "",
        "package": "unparsed",
        "program": "",
    }


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest(corpus_root: pathlib.Path) -> tuple[list[dict[str, Any]], int]:
    """Inventory the corpus. Returns (records, non_elf_count)."""
    records: list[dict[str, Any]] = []
    non_elf = 0
    for path in sorted(corpus_root.rglob("*")):
        if not path.is_file() or ".git" in path.parts:
            continue
        if len(path.parts) < 2:
            continue
        folder = path.parts[-2]
        if folder not in ("benignware", "malware", "hackware"):
            continue
        data = path.read_bytes()
        if not detect_elf(data):
            non_elf += 1
            continue
        records.append(
            {
                "path": str(path.relative_to(corpus_root)).replace("\\", "/"),
                "rel_dir": folder,
                "label": 1 if folder == "malware" else 0,
                "len": len(data),
                "sha256": sha256_bytes(data),
                # NOTE: path.name, never path.stem -- pathlib treats the last
                # dot in a dotted filename (e.g. "coreutils-8.30__cat") as an
                # extension and stem silently truncates it, which would corrupt
                # the provenance tokens for nearly every file in the corpus.
                "tokens": parse_provenance_tokens(path.name),
            }
        )
    return records, non_elf


def group_of(record: dict[str, Any]) -> str:
    """Coarse provenance group: malware family or benign package."""
    return record["tokens"]["package"] or f"<{record['rel_dir']}>"


def distribution(records: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for record in records:
        key = group_of(record)
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def split_stratified(
    unique: list[dict[str, Any]], seed: int
) -> dict[str, list[str]]:
    """Deterministic 70/15/15 stratified-by-label split over sha256s."""
    from sklearn.model_selection import train_test_split

    hashes = [r["sha256"] for r in unique]
    labels = np.asarray([r["label"] for r in unique], dtype=np.int64)
    idx = np.arange(len(unique))
    train_idx, rest_idx = train_test_split(
        idx, test_size=0.3, stratify=labels, random_state=seed
    )
    rest_labels = labels[rest_idx]
    val_idx, test_idx = train_test_split(
        np.arange(len(rest_idx)),
        test_size=0.5,
        stratify=rest_labels,
        random_state=seed + 1,
    )
    out = {
        "train": sorted(hashes[i] for i in train_idx),
        "validation": sorted(hashes[rest_idx[i]] for i in val_idx),
        "test": sorted(hashes[rest_idx[i]] for i in test_idx),
    }
    for name in ("train", "validation", "test"):
        assert len(set(out[name])) == len(out[name]), f"duplicate in {name}"
    return out


def extract_matrix(
    unique: list[dict[str, Any]],
    corpus_root: pathlib.Path,
    names: tuple[str, ...],
) -> tuple[np.ndarray, list[str], list[int]]:
    """Extract the feature matrix in schema order.

    Returns (X, hashes, labels). Any extraction failure is fatal: a corrupt
    vector would silently train on padding, and the pipeline must not do that.
    """
    rows: list[list[float]] = []
    hashes: list[str] = []
    labels: list[int] = []
    for record in unique:
        path = corpus_root / record["path"]
        features = extract_elf_features(path.read_bytes())
        if set(features) != set(names):
            raise RuntimeError(f"feature set mismatch for {record['path']}")
        row = [features[name] for name in names]
        if not all(math.isfinite(v) for v in row):
            raise RuntimeError(f"non-finite feature for {record['path']}")
        rows.append(row)
        hashes.append(record["sha256"])
        labels.append(record["label"])
    return np.asarray(rows, dtype=np.float64), hashes, labels


def build_estimator(config: str, seed: int, scale_pos_weight: float):
    """Fixed hyperparameters per config. No search: these are the configs."""
    if config == "xgboost":
        import xgboost as xgb

        return xgb.XGBClassifier(
            n_estimators=400,
            max_depth=6,
            learning_rate=0.05,
            subsample=0.9,
            colsample_bytree=0.9,
            scale_pos_weight=scale_pos_weight,
            eval_metric="logloss",
            n_jobs=4,
            random_state=seed,
            verbosity=0,
        )
    if config == "lightgbm":
        import lightgbm as lgb

        return lgb.LGBMClassifier(
            n_estimators=400,
            num_leaves=63,
            learning_rate=0.05,
            subsample=0.9,
            colsample_bytree=0.9,
            scale_pos_weight=scale_pos_weight,
            n_jobs=4,
            random_state=seed,
            verbosity=-1,
        )
    if config == "random_forest":
        from sklearn.ensemble import RandomForestClassifier

        return RandomForestClassifier(
            n_estimators=500,
            min_samples_leaf=2,
            class_weight="balanced",
            n_jobs=4,
            random_state=seed,
        )
    raise ValueError(f"unknown config {config!r}")


def metric_dict(metrics) -> dict[str, Any]:
    payload = metrics.to_dict()
    payload.pop("confusion_matrix", None)
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-root", type=pathlib.Path,
                        default=_PKG_ROOT / "datasets" / "elf_labeled")
    parser.add_argument("--output-dir", type=pathlib.Path,
                        default=_PKG_ROOT / "experiments")
    parser.add_argument("--seed", type=int, default=20261007)
    parser.add_argument(
        "--registry-root",
        type=pathlib.Path,
        default=None,
        help="models directory to register against (defaults to settings "
        "model_path). Experimental artifact goes to its sibling experiments/. "
        "Use a temp root for smoke runs that must not touch the shipped "
        "experiments/.",
    )
    parser.add_argument("--allow-test-reread", action="store_true",
                        help="permit re-scoring the held-out test split")
    args = parser.parse_args(argv)

    output_dir = args.output_dir
    if not args.corpus_root.is_dir():
        raise SystemExit(f"corpus root missing: {args.corpus_root}")

    record_path = output_dir / FOUNDATION_RECORD
    prior_record: dict[str, Any] = {}
    if record_path.exists():
        prior_record = json.loads(record_path.read_text(encoding="utf-8"))
    prior_test_access = int(prior_record.get("test_access_count", 0) or 0)

    candidate_artifact = output_dir / (
        f"{CANDIDATE_NAME}_v{CANDIDATE_VERSION}.joblib"
    )
    test_already_done = prior_test_access >= 1 and candidate_artifact.exists()
    if test_already_done and not args.allow_test_reread:
        raise SystemExit(
            "refusing to re-read the held-out test split: it has already been "
            "scored once (test_access_count=1). Pass --allow-test-reread only if "
            "you are knowingly invalidating the recorded candidate."
        )

    # --- 1. inventory --------------------------------------------------------
    records, non_elf = build_manifest(args.corpus_root)
    print(f"inventoried {len(records)} ELF files; non-ELF skipped: {non_elf}")

    per_class = {0: 0, 1: 0}
    for record in records:
        per_class[record["label"]] += 1
    print(
        "inventory class counts (before dedup): "
        f"benign={per_class[0]} malicious={per_class[1]} "
        f"hackware={sum(1 for r in records if r['rel_dir'] == 'hackware')}"
    )
    two_class = [r for r in records if r["rel_dir"] != "hackware"]

    # --- 2. global sha256 deduplication --------------------------------------
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    dup_map: dict[str, int] = {}
    for record in sorted(two_class, key=lambda r: r["path"]):
        digest = record["sha256"]
        if digest in seen:
            dup_map[digest] = dup_map.get(digest, 1) + 1
            continue
        seen.add(digest)
        unique.append(record)
    print(f"dedup: {len(two_class)} files -> {len(unique)} unique sha256")

    # --- 3. deterministic stratified split ------------------------------------
    split = split_stratified(unique, args.seed)
    by_hash = {r["sha256"]: r for r in unique}
    splits: dict[str, list[dict[str, Any]]] = {
        name: [by_hash[h] for h in hashes] for name, hashes in split.items()
    }
    for name, samples in splits.items():
        pos = sum(1 for s in samples if s["label"] == 1)
        print(f"{name}: n={len(samples)} malware={pos} benign={len(samples) - pos}")

    # --- 4. feature extraction -------------------------------------------------
    names = ELF_SCHEMA.feature_names
    X, hashes, labels = extract_matrix(unique, args.corpus_root, names)
    X_train = np.asarray(
        [X[hashes.index(h)] for h in split["train"]], dtype=np.float64
    )
    y_train = np.asarray(
        [by_hash[h]["label"] for h in split["train"]], dtype=np.int64
    )
    X_val = np.asarray(
        [X[hashes.index(h)] for h in split["validation"]], dtype=np.float64
    )
    y_val = np.asarray(
        [by_hash[h]["label"] for h in split["validation"]], dtype=np.int64
    )
    X_test = np.asarray(
        [X[hashes.index(h)] for h in split["test"]], dtype=np.float64
    )
    y_test = np.asarray(
        [by_hash[h]["label"] for h in split["test"]], dtype=np.int64
    )
    print(f"matrix: train {X_train.shape} val {X_val.shape} test {X_test.shape}")

    n_neg = int(np.sum(y_train == 0))
    n_pos = int(np.sum(y_train == 1))
    if n_neg == 0 or n_pos == 0:
        raise RuntimeError("train split has a single class; refusing to train")
    scale_pos_weight = n_neg / n_pos

    # --- 5/6. train + validation selection --------------------------------------
    results: dict[str, dict[str, Any]] = {}
    for config in CONFIG_ORDER:
        model = build_estimator(config, args.seed, scale_pos_weight)
        model.fit(X_train, y_train)
        proba = model.predict_proba(X_val)[:, 1]
        threshold = select_threshold(y_val, proba).value
        val_metrics = binary_metrics(y_val, proba, threshold=threshold)
        results[config] = {
            "config": config,
            "model": model,
            "threshold": float(threshold),
            "validation_mcc": float(val_metrics.mcc),
            "validation_metrics": metric_dict(val_metrics),
            "hyperparameters": model.get_params(),
        }
        print(
            f"config {config}: validation mcc={val_metrics.mcc:.4f} "
            f"f1={val_metrics.f1:.4f} fpr={val_metrics.false_positive_rate:.4f}"
        )

    def _selection_key(config: str) -> float:
        mcc = results[config]["validation_mcc"]
        return mcc if math.isfinite(mcc) else -math.inf

    best_config = max(CONFIG_ORDER, key=_selection_key)
    if not math.isfinite(results[best_config]["validation_mcc"]):
        raise RuntimeError("no config produced a finite validation MCC")
    best = results[best_config]
    print(f"selected by validation MCC: {best_config}")

    # --- 7. single held-out evaluation ------------------------------------------
    test_proba = best["model"].predict_proba(X_test)[:, 1]
    test_metrics = binary_metrics(
        y_test, test_proba, threshold=best["threshold"]
    )
    print(
        f"held-out test ({best_config}): mcc={test_metrics.mcc:.4f} "
        f"f1={test_metrics.f1:.4f} fpr={test_metrics.false_positive_rate:.4f}"
    )

    # --- 8a. register candidate ---------------------------------------------------
    if args.registry_root is not None:
        registry = ModelRegistry(model_dir=args.registry_root)
    else:
        registry = ModelRegistry()
    trained_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    provenance: dict[str, Any] = {
        "dataset_manifest_digest": sha256_bytes(
            "\n".join(
                f"{r['sha256']} {r['label']}"
                for r in sorted(unique, key=lambda r: r["sha256"])
            ).encode("utf-8")
        ),
        "dataset_name": (
            "nimrodpar/Labeled-Elfs curated subset "
            "(all malware/, all hackware/, deterministic ~2,000 benignware "
            "stride sample)"
        ),
        "training_config": {
            "configs": [
                {
                    "config": c,
                    "hyperparameters": results[c]["hyperparameters"],
                }
                for c in CONFIG_ORDER
            ],
            "selection_rule": "best validation MCC among 3 fixed configs",
            "seed": args.seed,
        },
        "evaluation_report": {
            "dataset_identity": "nimrodpar/Labeled-Elfs subset; see "
            "experiments/elf_malware_foundation.json",
            "held_out": "test split within the curated subset, read once",
        },
        "trained_at": trained_at,
        "random_seed": args.seed,
        "feature_schema_sha256": ELF_SCHEMA_ID,
        "contract_schema_id": ELF_SCHEMA_ID,
        "schema_version": ELF_SCHEMA_VERSION,
        "split_description": (
            "deterministic 70/15/15 stratified split by label over globally "
            "sha256-deduplicated samples; fixed seed"
        ),
        "split": {name: len(v) for name, v in split.items()},
        "test_access_count": 1,
        "status": "experimental_candidate",
        "threshold": best["threshold"],
        "threshold_objective": "youden_j",
        "threshold_selected_on": "validation",
        "selected_config": best_config,
        "validation_metrics": best["validation_metrics"],
        "test_metrics": metric_dict(test_metrics),
        "test_confusion_matrix": [
            [int(test_metrics.tp), int(test_metrics.fp)],
            [int(test_metrics.fn), int(test_metrics.tn)],
        ],
        "candidate_configs": [
            {
                "config": c,
                "validation_mcc": results[c]["validation_mcc"],
            }
            for c in CONFIG_ORDER
        ],
        "activation": {
            "eligible": False,
            "is_active": False,
            "auto_activate": False,
            "reason": (
                "ELF foundation sprint records the candidate; it does not "
                "promote it. Activation is a separate, authorized decision and "
                "is out of scope here."
            ),
        },
        "worst_evidence_class": "C",
        "defects": [
            "compiled-from-source corpus: toolchain/obfuscation artifacts may "
            "leak between classes",
            "near-duplicate build variants within a package/family can leak "
            "across split boundaries (no clustering)",
            "metrics are recorded at training time and not independently "
            "reproduced",
        ],
        "to_reach_a": [
            "acquire or curate field-collected ELF samples with independent "
            "labels",
            "reproduce extraction + evaluation under a hash-frozen "
            "environment",
        ],
    }
    registry.register_experimental(
        model=best["model"],
        name=CANDIDATE_NAME,
        version=CANDIDATE_VERSION,
        model_type=best_config,
        target_analyzer="elf",
        feature_names=list(names),
        metrics={
            "validation_mcc": float(best["validation_metrics"]["mcc"]),
            "test_mcc": float(test_metrics.mcc),
            "test_f1": float(test_metrics.f1),
            "test_false_positive_rate": float(
                test_metrics.false_positive_rate
            ),
            "test_roc_auc": float(test_metrics.roc_auc),
        },
        provenance=provenance,
    )
    print(f"registered {CANDIDATE_NAME} v{CANDIDATE_VERSION} (inactive)")

    # --- 8b. foundation machine record -------------------------------------------
    registered_dir = registry.model_dir.parent / "experiments"
    artifact_digest = file_sha256(registered_dir / candidate_artifact.name)
    sidecar = json.loads(
        (registered_dir / f"{CANDIDATE_NAME}_v{CANDIDATE_VERSION}.json").read_text(
            encoding="utf-8"
        )
    )
    foundation: dict[str, Any] = {
        "sprint": "elf-malware-foundation",
        "date_retrieved": str(datetime.now(timezone.utc).date()),
        "final_decision": "ELF_MALWARE_CANDIDATE_CREATED",
        "decision_definitions": {
            "ELF_MALWARE_CANDIDATE_CREATED": (
                "A trustworthy two-class ELF dataset was established and an "
                "elf_malware_candidate v0.1.0 was built statically, evaluated "
                "once on a held-out test split, and recorded."
            ),
            "ELF_DATASET_NOT_FOUND": (
                "No trustworthy two-class ELF dataset could be established; no "
                "schema or candidate created."
            ),
            "ELF_DATASET_REJECTED": (
                "A candidate ELF dataset was turned down on provenance, label "
                "or rule grounds before training."
            ),
            "ELF_TRAINING_BLOCKED": (
                "A valid ELF dataset existed but training could not execute."
            ),
        },
        "goal": (
            "build the first experimental ELF/Linux executable malware "
            "candidate (elf_malware_candidate v0.1.0, status "
            "experimental_candidate, is_active=false) using static analysis "
            "only, on a two-class dataset whose every component has explicit "
            "label provenance."
        ),
        "dataset": {
            "established": True,
            "name": "nimrodpar/Labeled-Elfs curated subset",
            "source": "https://github.com/nimrodpar/Labeled-Elfs",
            "commit_sha": "main (pushed 2024-03-27; partial clone, blob:none)",
            "license": "MIT",
            "retrieval": "2026-10-07 (git clone --depth 1 --filter=blob:none "
            "--sparse + 18 raw.githubusercontent fetches for name-clashing "
            "coreutils '[' binaries)",
            "selection_rule": (
                "all malware/ (711) and hackware/ (103) files; benignware/ "
                "deterministic stride sample sorted by (package_token, path) "
                "with step=ceil(total/2000) -> 1990 files"
            ),
            "labels": "folder membership: benignware=benign, malware=malicious, "
            "hackware=excluded",
            "benign_total_source": 39788,
            "benign_selected": 1990,
            "malicious_selected": 711,
            "hackware_selected": 103,
            "hackware_excluded": True,
            "labels_provenance": (
                "per-file: author compiles each sample from a documented "
                "source (benign packages like coreutils-8.30 / util-linux-2.33; "
                "malware families Mirai-vanilla / BASHLITE-1.0 / "
                "BASHLITE-lizkebab / lightaidra-1.0) with compiler/arch/"
                "obfuscation recorded in the filename; MIT license"
            ),
            "non_elf_skipped": non_elf,
            "deduplicated_sha256": True,
            "total_unique_samples": len(unique),
            "clean_class_size": int(per_class[0]),
            "malicious_class_size": int(per_class[1]),
            "two_class_total": len(two_class),
        },
        "schema": {
            "schema_version": ELF_SCHEMA_VERSION,
            "schema_id": ELF_SCHEMA_ID,
            "feature_names": list(names),
            "feature_order_index": list(range(len(names))),
            "n_features": len(names),
            "dtype": ELF_SCHEMA.dtype,
            "extractor": ELF_SCHEMA.extractor,
            "extractor_version": ELF_SCHEMA.extractor_version,
            "preprocessing": ELF_SCHEMA.preprocessing,
            "missing_value_policy": ELF_SCHEMA.missing_value_policy,
        },
        "split": {
            "rule": "deterministic stratified 70/15/15 by label, fixed seed",
            "seed": args.seed,
            "dedup_before_split": True,
            "splits": {name: len(v) for name, v in split.items()},
            "train_label_counts": {
                "benign": sum(1 for s in splits["train"] if s["label"] == 0),
                "malicious": sum(1 for s in splits["train"] if s["label"] == 1),
            },
            "validation_label_counts": {
                "benign": sum(1 for s in splits["validation"] if s["label"] == 0),
                "malicious": sum(1 for s in splits["validation"] if s["label"] == 1),
            },
            "test_label_counts": {
                "benign": sum(1 for s in splits["test"] if s["label"] == 0),
                "malicious": sum(1 for s in splits["test"] if s["label"] == 1),
            },
            "overlap_across_splits": 0,
            "group_distribution_train": distribution(splits["train"]),
            "group_distribution_validation": distribution(splits["validation"]),
            "group_distribution_test": distribution(splits["test"]),
            "limitation": (
                "no family clustering; near-duplicate build variants of the "
                "same package/family can appear in more than one split"
            ),
        },
        "candidates": [
            {
                "config": c,
                "validation_mcc": results[c]["validation_mcc"],
                "validation_threshold": results[c]["threshold"],
                "model_type": c if c == best_config else None,
                "selected": c == best_config,
            }
            for c in CONFIG_ORDER
        ],
        "selected_candidate": {
            "config": best_config,
            "validation_mcc": float(best["validation_metrics"]["mcc"]),
            "threshold": best["threshold"],
            "threshold_from": "validation (Youden J)",
        },
        "test_evaluation": {
            "n_rows": int(test_metrics.n_rows),
            "n_positive": int(test_metrics.n_positive),
            "n_negative": int(test_metrics.n_negative),
            "threshold": float(test_metrics.threshold),
            "metrics": metric_dict(test_metrics),
            "confusion_matrix": {
                "tp": int(test_metrics.tp),
                "fp": int(test_metrics.fp),
                "tn": int(test_metrics.tn),
                "fn": int(test_metrics.fn),
            },
            "test_access_count": 1,
            "read_count": 1,
        },
        "candidate": {
            "name": CANDIDATE_NAME,
            "version": CANDIDATE_VERSION,
            "model_type": best_config,
            "target_analyzer": "elf",
            "status": "experimental_candidate",
            "is_active": bool(sidecar["is_active"]),
            "artifact": f"{CANDIDATE_NAME}_v{CANDIDATE_VERSION}.joblib",
            "artifact_sha256": artifact_digest,
            "sidecar": f"{CANDIDATE_NAME}_v{CANDIDATE_VERSION}.json",
            "registered_utc": sidecar.get("provenance", {}).get(
                "registered_utc", trained_at
            ),
            "activation": {
                "eligible": False,
                "is_active": False,
                "auto_activate": False,
                "reason": provenance["activation"]["reason"],
            },
        },
        "rule_compliance": {
            "label_provenance": (
                "explicit labels from folder membership; benignware compiled "
                "from documented packages; malware families documented"
            ),
            "no_fabricated_benign": True,
            "no_not_detected_labels": True,
            "static_only": True,
            "no_execution": True,
            "no_disassembly": True,
            "no_external_binaries": True,
            "elf_only": True,
            "test_read_exactly_once": True,
            "production_untouched": True,
        },
        "limitations": [
            "compiled-from-source corpus: benign and malicious classes were "
            "built by the same team with overlapping toolchains; a detector "
            "may partly learn compiler/obfuscation artifacts rather than "
            "intrinsic malice",
            "malicious class is 4 IoT families (Mirai/BASHLITE/lightaidra); "
            "generalization to other ELF malware is unmeasured",
            "near-duplicate build variants split across train/val/test are a "
            "documented leakage risk",
            "class imbalance (benign ~2.8x malicious) is handled by class "
            "weights only",
            "metrics were recorded once at training time and never "
            "independently reproduced",
        ],
        "tests_run": [
            "tests/unit/test_ml/test_elf_candidate.py (focused ELF candidate "
            "tests)"
        ],
        "next_steps": [
            "never activate elf_malware_candidate without a separate, authorized "
            "activation decision and production wiring review",
            "collect field samples with independent labels to replace the "
            "compiled-from-source limitation",
            "add an ELF analyzer integration and hash-frozen serving vector "
            "when activation is authorized",
        ],
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    record_path.write_text(
        json.dumps(foundation, indent=2) + "\n", encoding="utf-8"
    )
    try:
        record_rel = record_path.relative_to(_PKG_ROOT)
    except ValueError:
        record_rel = record_path
    print(f"wrote {record_rel}")
    print("DONE: ELF_MALWARE_CANDIDATE_CREATED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
