"""
MalGuard — Train 3 Universal Models on Full EMBER2024
All 6 file types: Win32, Win64, .NET, APK, PDF, ELF
Run: python train_universal.py

!! LEGACY SCRIPT — UNSAFE FOR NEW TRAINING !!

M9.1 hardens this file, but it cannot make it a good training pipeline. Read
``docs/ml/TRAINING_ENTRYPOINT_SAFETY.md`` first, and prefer
``scripts/ml/train_universal_safe.py``.

What M9.1 changed here, and why:

* the feature schema is now the versioned contract
  (``malguard.ml.universal_schema``) instead of ``sorted(flatten_features(
  json.loads(open(train_files[0]).readline())))``. The old inference was correct
  only because ``train_files[0]`` happened to be a PE record with all 231
  contract keys; with only APK and PDF on disk that record yields 193, so this
  script used to build a model the serving path cannot load. Pass
  ``--legacy-infer-schema`` to restore the old behaviour, which exists only so
  the historical run can be explained, not so it can be repeated.
* ``E:/EMBER2024`` is no longer hardcoded; it is ``--data-dir`` /
  ``MALGUARD_DATA_DIR``, defaulting to the in-repo corpus.
* output no longer hardcodes ``D:/MalGuard/models``. A run writes to
  ``--output-root`` (``MALGUARD_TRAINING_OUTPUT``), defaulting to
  ``experiments/``. Pointing it at the production model directory requires
  ``--allow-production-write``, and an existing registered model is still never
  overwritten.
* the dataset is deduplicated on sample identity before splitting, and the
  distinct count is reported, because every row of the EMBER2024 corpus appears
  exactly twice (M9-LEAK-001). This changes the trained model relative to the
  original run by design.

Still wrong here, and deliberately not "fixed" in passing:

* the winner is chosen by ``max(results, key=auc_roc)`` over **test**-split
  scores and then activated. The published ``test_auc_roc`` is therefore the max
  of three optimistic estimates (M9-LEAK-002). Fixing it means not selecting on
  the test split, which changes what the pipeline *is*.
* sidecars are hand-built with no provenance and a fixed ``v1.0``, and
  ``joblib.dump`` writes them directly, bypassing ``ModelRegistry.register()``.
  The M9 registry guards do not reach this path.
* ``evaluate()`` times a ``predict`` and a ``predict_proba`` pass and divides by
  the row count, so ``inference_speed_ms_per_sample`` is batch throughput.
"""
import argparse
import gc
import json
import os
import sys
import time
import warnings
from pathlib import Path

import joblib  # noqa: E402
import lightgbm as lgb  # noqa: E402
import matplotlib  # noqa: E402
import numpy as np  # noqa: E402
import seaborn as sns  # noqa: E402
import xgboost as xgb  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    accuracy_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import train_test_split  # noqa: E402

sys.stdout.reconfigure(line_buffering=True)
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:  # pragma: no cover
    sys.path.insert(0, str(PROJECT_ROOT))

from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402
from malguard.ml.splits import sample_digest  # noqa: E402
from malguard.ml.training_entrypoint import (  # noqa: E402
    TrainingSchemaError,
    UnsafeOutputPathError,
    build_feature_row,
    resolve_contract,
    resolve_output_dir,
)

warnings.filterwarnings("ignore")

sns.set_theme(style="darkgrid")

# --- M9.1: no hardcoded input path. Overridable, with an in-repo default. ---
DATA_DIR = Path(os.environ.get("MALGUARD_DATA_DIR", PROJECT_ROOT / "datasets" / "ember2024"))
FILE_TYPES = ["Win32", "Win64", "Dot_Net", "APK", "PDF", "ELF"]

#: Production model directory, used to detect a write into it and never to infer
#: a location from. It is not an output target.
PRODUCTION_MODEL_DIR = PROJECT_ROOT / "models"


def _parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="LEGACY universal training script. See the module docstring.",
    )
    p.add_argument("--data-dir", type=Path, default=DATA_DIR)
    p.add_argument(
        "--output-root", type=Path, default=None,
        help="Where run output goes. Defaults to <project>/experiments.",
    )
    p.add_argument("--run-name", default="legacy-universal")
    p.add_argument(
        "--allow-production-write", action="store_true",
        help="Permit output into the production model directory. Refused by default.",
    )
    p.add_argument(
        "--legacy-infer-schema", action="store_true",
        help=(
            "UNSAFE: infer the feature schema from train_files[0] as the original "
            "script did. Kept only for explaining the historical run."
        ),
    )
    p.add_argument(
        "--contract-version", default=None,
        help="Refuse to run unless the implemented contract matches this version.",
    )
    p.add_argument(
        "--dry-run", action="store_true",
        help=(
            "Load, deduplicate and split, print what would be trained on, then exit "
            "before fitting anything. No model, sidecar, plot or registry write."
        ),
    )
    p.add_argument(
        "--keep-duplicate-rows", action="store_true",
        help=(
            "UNSAFE: train on physical rows, repeating a sample twice. This is "
            "the original behaviour; it inflates the effective sample size 2x. "
            "Kept only to reproduce the historical run."
        ),
    )
    return p.parse_args(argv)


# M9.1: the local safe_float/flatten_features pair that used to live here was
# value-identical to malguard.ml.universal_features.flatten_features
# (verified key-for-key and value-for-value). It is deleted so there is one
# flattener, not two that can drift apart.


_ARGS = _parse_args()
DATA_DIR = _ARGS.data_dir

#: M9.1. The schema is the versioned contract, not an inference. A candidate is
#: validated against it and refused on mismatch; `--legacy-infer-schema` opts
#: back into the old behaviour explicitly.
try:
    _CONTRACT = resolve_contract(_ARGS.contract_version)
except TrainingSchemaError as exc:
    raise SystemExit(f"REFUSED: {exc}")

#: M9.1. Never inside the production model directory unless explicitly allowed.
try:
    _OUTPUT_DIR = resolve_output_dir(
        production_dir=PRODUCTION_MODEL_DIR,
        run_name=_ARGS.run_name,
        allow_production=_ARGS.allow_production_write,
        output_root=_ARGS.output_root,
    )
except UnsafeOutputPathError as exc:
    raise SystemExit(f"REFUSED: {exc}")

print("=" * 78)
print("LEGACY training script. Schema and output location are M9.1-hardened.")
print(f"  data dir   : {DATA_DIR}")
print(f"  output dir : {_OUTPUT_DIR}")
print(f"  production : {PRODUCTION_MODEL_DIR} (write refused unless --allow-production-write)")
print(f"  contract   : {_CONTRACT.version}  schema_id={_CONTRACT.schema_id}")
print("=" * 78)


# --- M9.1: single source of truth for the feature space. -------------------
# These two names used to be *defined* in this file, and were then copied into
# malguard/ml/universal_features.py. That duplication is a drift risk: the two
# copies could disagree and nothing would notice until a model scored badly on
# real input. M9.1 deletes the copies and keeps the definitions in
# malguard/ml/universal_features.py, so there is exactly one implementation.
#
# The wrappers remain because tests/conftest.py AST-extracts `safe_float` and
# `flatten_features` from *this* file and treats them as the reference the
# shipped extractor is compared against. Delegating keeps that parity contract
# intact while leaving a single implementation to be wrong about. The imports
# are function-local so the AST extraction in that fixture, which execs these
# bodies with only numpy bound, keeps working.


def safe_float(value, default=0.0):
    """Coerce a raw extractor value to float. See universal_features.safe_float."""
    from malguard.ml.universal_features import safe_float as _safe_float

    return _safe_float(value, default)


def flatten_features(raw):
    """Flatten raw thrember features. See universal_features.flatten_features."""
    from malguard.ml.universal_features import flatten_features as _flatten_features

    return _flatten_features(raw)


def get_file_list(split):
    """M9.1: recursive.

    The original glob was flat -- ``DATA_DIR/*_{ft}_{split}.jsonl`` -- which
    matches nothing against the on-disk layout ``<format>/raw/<date>_<FMT>_<split>.jsonl``.
    Verified on the local corpus: flat 52-file glob returns 0 matches, recursive
    returns 52. The flat layout was presumably correct on the original E: drive.
    """
    files = []
    for ft in FILE_TYPES:
        pattern = f"*_{ft}_{split}.jsonl"
        files.extend(sorted(str(p) for p in DATA_DIR.rglob(pattern)))
    return files


train_files = get_file_list("train")
test_files = get_file_list("test")
print(f"Train files: {len(train_files)}")
print(f"Test files: {len(test_files)}")

if not train_files:
    raise SystemExit(
        f"REFUSED: no training JSONL found under {DATA_DIR} for "
        f"{FILE_TYPES}. The original script assumed E:/EMBER2024, which is not "
        "present on this machine. Point --data-dir at the corpus."
    )

def count_rows(files):
    total = 0
    for fp in files:
        with open(fp, encoding="utf-8") as f:
            for _ in f:
                total += 1
    return total


print("Phase 1: Resolving the feature schema...")
t0 = time.time()
if _ARGS.legacy_infer_schema:
    print("  !! --legacy-infer-schema: inferring from train_files[0], UNSAFE !!")
    print("     This is the original behaviour. It yields 193 features when the")
    print("     first record is APK or PDF, and the result cannot be served.")
    with open(train_files[0], encoding="utf-8") as f:
        first_sample = json.loads(f.readline())
    feature_names = sorted(flatten_features(first_sample).keys())
else:
    feature_names = list(_CONTRACT.feature_names)
N_FEATURES = len(feature_names)
print(f"  Features per sample: {N_FEATURES}")

print("Counting training rows...")
n_train = count_rows(train_files)
print(f"  Total training rows: {n_train:,}")

# M9.1. Preallocate for the worst case (no repeats found) and trim afterwards.
# Every row of the EMBER2024 corpus appears exactly twice (M9-LEAK-001), so the
# untrimmed arrays would be exactly 2x too large and every count derived from
# their shape inflated.
X_train_full = np.zeros((n_train, N_FEATURES), dtype=np.float32)
y_train_full = np.zeros(n_train, dtype=np.int8)

#: M9.1. Label-independent sample identity, so a repeat is recognised as the
#: same sample rather than as a second observation. A repeat carrying a
#: different label is a *conflict*; it is still not two samples.
_train_seen: set[str] = set()
_train_dupes = 0

print("Phase 2: Loading training data (streaming)...")
row_idx = 0
for i, fp in enumerate(train_files):
    ft = Path(fp).stem.split("_")[1]
    count = 0
    dupes_here = 0
    _current_path = Path(fp)
    row_in_file = 0
    with open(fp, encoding="utf-8") as f:
        for line in f:
            row_in_file += 1
            sample = json.loads(line)
            if not _ARGS.keep_duplicate_rows:
                dig = sample_digest(sample)
                if dig in _train_seen:
                    _train_dupes += 1
                    dupes_here += 1
                    continue
                _train_seen.add(dig)
            try:
                X_train_full[row_idx] = build_feature_row(sample, _CONTRACT)
            except TrainingSchemaError as exc:
                raise SystemExit(
                    f"REFUSED at {_current_path}:{row_in_file}: {exc}"
                ) from exc
            y_train_full[row_idx] = sample.get("label", 0)
            row_idx += 1
            count += 1
    gc.collect()
    extra = f", {dupes_here:,} dupes dropped" if dupes_here else ""
    print(f"  [{i+1}/{len(train_files)}] {ft}: {count:,}{extra} (total: {row_idx:,})")

if not _ARGS.keep_duplicate_rows and row_idx < n_train:
    print(f"\n  M9.1: dropped {_train_dupes:,} repeated training row(s); "
          f"{n_train:,} rows are {row_idx:,} distinct samples.")
    X_train_full = X_train_full[:row_idx]
    y_train_full = y_train_full[:row_idx]

print(f"\nFeatures: {N_FEATURES}")
print(f"X_train: {X_train_full.shape} ({X_train_full.nbytes / 1e6:.0f} MB)")
print(f"Y distribution: {np.bincount(y_train_full.astype(int))}")
print(f"Effective training samples: {len(y_train_full):,}")
print(f"Elapsed: {time.time()-t0:.0f}s")


print("Phase 2b: Loading test data (streaming)...")
t0 = time.time()
n_test = count_rows(test_files)
print(f"  Total test rows: {n_test:,}")

X_test_full = np.zeros((n_test, N_FEATURES), dtype=np.float32)
y_test_full = np.zeros(n_test, dtype=np.int8)

_test_seen: set[str] = set()
_test_dupes = 0
row_idx = 0
for i, fp in enumerate(test_files):
    ft = Path(fp).stem.split("_")[1]
    count = 0
    dupes_here = 0
    _current_path = Path(fp)
    row_in_file = 0
    with open(fp, encoding="utf-8") as f:
        for line in f:
            row_in_file += 1
            sample = json.loads(line)
            if not _ARGS.keep_duplicate_rows:
                dig = sample_digest(sample)
                if dig in _test_seen:
                    _test_dupes += 1
                    dupes_here += 1
                    continue
                _test_seen.add(dig)
            try:
                X_test_full[row_idx] = build_feature_row(sample, _CONTRACT)
            except TrainingSchemaError as exc:
                raise SystemExit(
                    f"REFUSED at {_current_path}:{row_in_file}: {exc}"
                ) from exc
            y_test_full[row_idx] = sample.get("label", 0)
            row_idx += 1
            count += 1
    gc.collect()
    extra = f", {dupes_here:,} dupes dropped" if dupes_here else ""
    print(f"  [{i+1}/{len(test_files)}] {ft}: {count:,}{extra} (total: {row_idx:,})")

if not _ARGS.keep_duplicate_rows and row_idx < n_test:
    print(f"\n  M9.1: dropped {_test_dupes:,} repeated test row(s); "
          f"{n_test:,} rows are {row_idx:,} distinct samples.")
    X_test_full = X_test_full[:row_idx]
    y_test_full = y_test_full[:row_idx]

# M9.1. A duplicate that survived across the train/test boundary would be
# evaluation leakage, so the two identity sets are compared rather than trusted.
_overlap = _train_seen & _test_seen if not _ARGS.keep_duplicate_rows else set()
if _overlap:
    raise SystemExit(
        f"REFUSED: {len(_overlap):,} sample(s) appear in BOTH the training and "
        "test splits. Scoring on data the model trained on is not an evaluation. "
        "Re-split on sample identity before training."
    )
if not _ARGS.keep_duplicate_rows:
    print(f"  train/test sample overlap: {len(_overlap)} -> clean")

print(f"\nX_test: {X_test_full.shape} ({X_test_full.nbytes / 1e6:.0f} MB)")
print(f"Y distribution: {np.bincount(y_test_full.astype(int))}")
print(f"Effective test samples: {len(y_test_full):,}")
print(f"Elapsed: {time.time()-t0:.0f}s")


#: M9.1. Distinct counts, captured before the split frees the full arrays.
_n_train_distinct = len(y_train_full)
_n_test_distinct = len(y_test_full)

X_train, X_val, y_train, y_val = train_test_split(
    X_train_full, y_train_full, test_size=0.1, random_state=42, stratify=y_train_full
)
del X_train_full, y_train_full
gc.collect()
print(f"Train: {len(X_train):,} ({X_train.nbytes/1e6:.0f} MB), "
      f"Val: {len(X_val):,} ({X_val.nbytes/1e6:.0f} MB), "
      f"Test: {len(X_test_full):,} ({X_test_full.nbytes/1e6:.0f} MB)")


if _ARGS.dry_run:
    print("\n" + "=" * 70)
    print("DRY RUN: stopping before training. Nothing was fitted or written.")
    print("=" * 70)
    print(f"  contract        : {_CONTRACT.version}  schema_id={_CONTRACT.schema_id}")
    print(f"  features        : {N_FEATURES}")
    print(f"  train rows      : {n_train:,}"
          f"{'' if _ARGS.keep_duplicate_rows else f' -> {_n_train_distinct:,} distinct'}")
    print(f"  test rows       : {n_test:,}"
          f"{'' if _ARGS.keep_duplicate_rows else f' -> {_n_test_distinct:,} distinct'}")
    print(f"  fit / val / test: {len(X_train):,} / {len(X_val):,} / {len(X_test_full):,}")
    print(f"  output dir      : {_OUTPUT_DIR} (not written in a dry run)")
    raise SystemExit(0)


print("Training XGBoost...")
t0 = time.time()
xgb_model = xgb.XGBClassifier(
    n_estimators=300, max_depth=8, learning_rate=0.1,
    subsample=0.8, colsample_bytree=0.8, eval_metric="auc",
    early_stopping_rounds=30, random_state=42, n_jobs=-1, tree_method="hist",
)
xgb_model.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=50)
print(f"XGBoost trained in {time.time()-t0:.0f}s")


print("Training LightGBM...")
t0 = time.time()
lgb_model = lgb.LGBMClassifier(
    n_estimators=300, max_depth=8, learning_rate=0.1,
    subsample=0.8, colsample_bytree=0.8, random_state=42,
    n_jobs=-1, verbose=-1,
)
lgb_model.fit(X_train, y_train, eval_set=[(X_val, y_val)],
              callbacks=[lgb.early_stopping(30), lgb.log_evaluation(50)])
print(f"LightGBM trained in {time.time()-t0:.0f}s")


print("Training Random Forest...")
t0 = time.time()
rf_model = RandomForestClassifier(
    n_estimators=300, max_depth=20, min_samples_split=5,
    min_samples_leaf=2, random_state=42, n_jobs=-1,
)
rf_model.fit(X_train, y_train)
print(f"Random Forest trained in {time.time()-t0:.0f}s")


def evaluate(name, model):
    t0 = time.time()
    y_pred = model.predict(X_test_full)
    y_proba = model.predict_proba(X_test_full)
    speed = (time.time() - t0) / len(X_test_full) * 1000
    acc = accuracy_score(y_test_full, y_pred)
    auc_val = roc_auc_score(y_test_full, y_proba[:, 1] if y_proba.ndim > 1 else y_proba)
    f1 = f1_score(y_test_full, y_pred)
    prec = precision_score(y_test_full, y_pred)
    rec = recall_score(y_test_full, y_pred)
    mcc = matthews_corrcoef(y_test_full, y_pred)
    cm = confusion_matrix(y_test_full, y_pred)
    tn, fp, fn, tp = cm.ravel()
    fpr_val = fp / (fp + tn) if (fp + tn) > 0 else 0
    fpr_curve, tpr_curve, _ = roc_curve(y_test_full, y_proba[:, 1] if y_proba.ndim > 1 else y_proba)
    return {
        "name": name, "accuracy": acc, "auc_roc": auc_val, "f1": f1,
        "precision": prec, "recall": rec, "mcc": mcc, "fpr": fpr_val,
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
        "speed_ms": speed, "fpr_curve": fpr_curve, "tpr_curve": tpr_curve, "model": model,
    }


results = [
    evaluate("XGBoost", xgb_model),
    evaluate("LightGBM", lgb_model),
    evaluate("RandomForest", rf_model),
]

print("=" * 70)
print(f"{'Model':<15} {'Accuracy':>10} {'AUC-ROC':>10} {'F1':>10} {'MCC':>10} {'Speed':>12}")
print("-" * 70)
for r in results:
    print(
        f"{r['name']:<15} {r['accuracy']:>10.4f} {r['auc_roc']:>10.4f} "
        f"{r['f1']:>10.4f} {r['mcc']:>10.4f} {r['speed_ms']:>10.4f}ms"
    )
print("=" * 70)
best = max(results, key=lambda r: r["auc_roc"])
print(f"\nBEST MODEL: {best['name']} (AUC-ROC: {best['auc_roc']:.4f})")


fig, axes = plt.subplots(1, 3, figsize=(18, 5))

names = [r["name"] for r in results]
metrics = ["accuracy", "auc_roc", "f1", "mcc"]
x = np.arange(len(metrics))
width = 0.25
colors = ["#3498db", "#2ecc71", "#e74c3c"]
for i, r in enumerate(results):
    vals = [r[m] for m in metrics]
    axes[0].bar(x + i * width, vals, width, label=r["name"], color=colors[i])
axes[0].set_xticks(x + width)
axes[0].set_xticklabels(["Accuracy", "AUC-ROC", "F1", "MCC"])
axes[0].set_ylim(0.9, 1.02)
axes[0].set_title("Model Comparison")
axes[0].legend()

for i, r in enumerate(results):
    axes[1].plot(r["fpr_curve"], r["tpr_curve"], color=colors[i], lw=2,
                 label=f"{r['name']} (AUC={r['auc_roc']:.4f})")
axes[1].plot([0, 1], [0, 1], "k--", alpha=0.3)
axes[1].set_title("ROC Curves")
axes[1].set_xlabel("False Positive Rate")
axes[1].set_ylabel("True Positive Rate")
axes[1].legend()

cm = confusion_matrix(y_test_full, best["model"].predict(X_test_full))
sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", ax=axes[2],
            xticklabels=["Benign", "Malicious"], yticklabels=["Benign", "Malicious"])
axes[2].set_title(f"Best: {best['name']}")
axes[2].set_ylabel("True")
axes[2].set_xlabel("Predicted")

plt.tight_layout()
plt.savefig(_OUTPUT_DIR / "training_results.png", dpi=150, bbox_inches="tight")
print(f"Saved: {_OUTPUT_DIR / 'training_results.png'}")


fig, axes = plt.subplots(1, 3, figsize=(20, 8))
for i, r in enumerate(results):
    model = r["model"]
    if hasattr(model, "feature_importances_"):
        importances = model.feature_importances_
    else:
        continue
    top_k = 20
    top_idx = np.argsort(importances)[-top_k:][::-1]
    top_names = [feature_names[j] if j < len(feature_names) else f"f{j}" for j in top_idx]
    top_vals = [importances[j] for j in top_idx]
    axes[i].barh(range(len(top_names)), top_vals, color=colors[i])
    axes[i].set_yticks(range(len(top_names)))
    axes[i].set_yticklabels(top_names, fontsize=8)
    axes[i].invert_yaxis()
    axes[i].set_title(f"{r['name']} - Top 20 Features")
plt.tight_layout()
plt.savefig(_OUTPUT_DIR / "feature_importance.png", dpi=150, bbox_inches="tight")
print(f"Saved: {_OUTPUT_DIR / 'feature_importance.png'}")


registry = ModelRegistry()
# M9.1: not `Path("D:/MalGuard/models")`. Resolved by resolve_output_dir(), which
# refuses the production directory unless --allow-production-write was passed.
model_dir = _OUTPUT_DIR
model_dir.mkdir(parents=True, exist_ok=True)
print(f"Writing artifacts to: {model_dir}")

model_map = {
    "XGBoost": ("xgboost", xgb_model),
    "LightGBM": ("lightgbm", lgb_model),
    "RandomForest": ("random_forest", rf_model),
}

for r in results:
    name, model = model_map[r["name"]]
    target_bin = model_dir / f"{name}_v1.0.joblib"
    target_meta = model_dir / f"{name}_v1.0.json"
    # M9.1: never silently replace a registered model. A promotion is an
    # explicit, separate act; a training run that overwrites is the exact
    # failure M9's registry guards exist to prevent.
    if target_bin.exists() or target_meta.exists():
        raise SystemExit(
            f"REFUSED: {target_bin.name} / {target_meta.name} already exist in "
            f"{model_dir}. Refusing to overwrite a registered model. Choose a new "
            "run with --run-name, or promote deliberately by hand."
        )
    joblib.dump(model, target_bin)
    meta = {
        "name": name, "version": "1.0", "model_type": name,
        "target_analyzer": "universal",
        "feature_names": feature_names,
        "metrics": {
            "test_accuracy": r["accuracy"], "test_auc_roc": r["auc_roc"],
            "test_f1": r["f1"], "test_precision": r["precision"],
            "test_recall": r["recall"], "test_mcc": r["mcc"],
            "inference_speed_ms_per_sample": r["speed_ms"],
            "test_tp": r["tp"], "test_fp": r["fp"], "test_tn": r["tn"], "test_fn": r["fn"],
        },
        "is_active": False,
    }
    target_meta.write_text(json.dumps(meta, indent=2))
    print(f"Registered: {name} v1.0 -> {target_bin.name}")

best_name, _ = model_map[best["name"]]
# M9.1: activation is a production act on the served registry. Only do it when
# this run was explicitly allowed to write to the production directory, and say
# plainly that the winner was selected on the test split.
if _ARGS.allow_production_write:
    registry.activate(best_name, "1.0", "universal")
    print(f"\nACTIVATED: {best_name}")
    print(
        "  WARNING: the winner was chosen by max(test AUC). The published "
        "test_auc_roc is the maximum of three optimistic estimates (M9-LEAK-002)."
    )
else:
    print(f"\nNOT ACTIVATED: {best_name} is a candidate only.")
    print(
        f"  Artifacts are in {model_dir}, not the production directory. "
        "Promotion is a separate, deliberate step. Note also that the winner was "
        "selected by max(test AUC) (M9-LEAK-002)."
    )

for m in registry.list_models("universal"):
    status = "ACTIVE" if m["is_active"] else ""
    acc = m.get("metrics", {}).get("test_accuracy", 0)
    auc_val = m.get("metrics", {}).get("test_auc_roc", 0)
    print(f"  {m['name']:15s} v{m['version']}  Acc={acc:.4f}  AUC={auc_val:.4f}  {status}")

print("\nTraining complete!")
