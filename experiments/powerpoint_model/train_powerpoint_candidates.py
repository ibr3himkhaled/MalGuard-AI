"""Train the dedicated PowerPoint malware detection candidates.

Two specialist models, one per PowerPoint format branch:

* ``ppt_candidate_v0.1.0``  -- legacy OLE ``.ppt`` (45-feature PPT schema)
* ``pptx_candidate_v0.1.0`` -- OOXML ``.pptx``/.pptm (54-feature PPTX schema)

Corpus: the consolidated multi-source corpus built by
``experiments/powerpoint_model/consolidate_corpus.py`` (MalwareBazaar
malicious + DikeDataset + LC Labs dot-gov benign + Zenodo10K benign).

Conventions follow scripts/ml/train_document_malware_candidate.py: an AST
static-only gate on the extractor before any corpus byte is read, fixed
candidate configurations (no search), validation-only selection, a
validation-selected threshold, exactly one test-split read, and sidecar +
provenance records. Activation stays OFF in this script; the production
sidecars are written by the integration step after validation passes.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import platform
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

import joblib
import numpy as np
from numpy.typing import NDArray

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.powerpoint_features import (  # noqa: E402
    extract_ppt_features,
    extract_pptx_features,
)
from malguard.ml.powerpoint_schema import (  # noqa: E402
    PPTX_SCHEMA,
    PPTX_SCHEMA_ID,
    PPTX_SCHEMA_VERSION,
    PPT_SCHEMA,
    PPT_SCHEMA_ID,
    PPT_SCHEMA_VERSION,
)
from malguard.ml.provenance import sha256_file  # noqa: E402
from malguard.ml.training.binary_metrics import (  # noqa: E402
    binary_metrics,
    select_threshold,
)
from malguard.ml.training.experiment import (  # noqa: E402
    _feature_importance,
    model_payload_digest,
    wrote_production_model_dir,
)

SEED = 20261116
SPLIT_FRACTIONS = {"train": 0.70, "validation": 0.15, "test": 0.15}
RUN_NAME = "powerpoint-model"
CAPABILITY = "powerpoint_malware_detection"
SELECTION_METRIC = "validation MCC"
THRESHOLD_OBJECTIVE = "validation MCC"
PREDICTION_RULE = "malicious if predicted probability >= threshold"
LABEL_MAPPING = {"benign": 0, "malicious": 1}
CLASS_NAMES = ("benign", "malicious")

DEFAULT_CORPUS = Path(r"E:\MalGuard-Data\powerpoint\manifests\consolidated_corpus.jsonl")
DEFAULT_OUTPUT = REPO_ROOT / "experiments" / "powerpoint_model"
DEFAULT_RECORD = DEFAULT_OUTPUT / "powerpoint_training_record.json"

#: FP-rate budget on the benign holdout, per the mission brief.
MAX_BENIGN_FPR = 0.02

FORBIDDEN_MODULES = frozenset(
    {"subprocess", "os", "pty", "ctypes", "importlib", "shutil", "webbrowser", "runpy"}
)
FORBIDDEN_CALLS = frozenset({"eval", "exec", "compile", "__import__", "breakpoint"})

CANDIDATES: tuple[dict[str, Any], ...] = (
    {
        "name": "xgboost_binary",
        "model_type": "xgboost",
        "role": "baseline",
        "rationale": (
            "conventional gradient boosting on the static PowerPoint security "
            "vector; the honest starting point every later configuration is "
            "compared against"
        ),
        "params": {
            "n_estimators": 300,
            "max_depth": 6,
            "learning_rate": 0.10,
            "min_child_weight": 2,
            "subsample": 0.9,
            "colsample_bytree": 0.9,
            "reg_lambda": 1.0,
            "tree_method": "hist",
        },
        "early_stopping_rounds": 50,
    },
    {
        "name": "lightgbm_binary",
        "model_type": "lightgbm",
        "role": "candidate",
        "rationale": (
            "leaf-wise growth from a different implementation, so a result "
            "shared with the XGBoost candidate is a property of the features "
            "and the data rather than of one library"
        ),
        "params": {
            "n_estimators": 300,
            "num_leaves": 31,
            "learning_rate": 0.10,
            "min_child_samples": 10,
            "subsample": 0.9,
            "colsample_bytree": 0.9,
            "reg_lambda": 1.0,
        },
        "early_stopping_rounds": 50,
    },
    {
        "name": "random_forest_binary",
        "model_type": "random_forest",
        "role": "candidate",
        "rationale": (
            "bagged trees, no boosting path at all; the cross-check that "
            "classifies by structure without any gradient descent"
        ),
        "params": {
            "n_estimators": 200,
            "max_depth": 14,
            "min_samples_leaf": 2,
            "max_features": "sqrt",
        },
        "early_stopping_rounds": None,
    },
)


def log(message: str) -> None:
    print(message, flush=True)


def software_versions() -> dict[str, str]:
    from importlib.metadata import PackageNotFoundError, version

    out = {"python": platform.python_version()}
    for package in ("numpy", "scikit-learn", "xgboost", "lightgbm", "joblib"):
        try:
            out[package] = version(package)
        except PackageNotFoundError:
            out[package] = "not installed"
    return out


# --------------------------------------------------------------------------
# Stage 0 -- prove the extractors are static before using them on the corpus
# --------------------------------------------------------------------------


def assert_static_extractors() -> dict[str, Any]:
    scanned: dict[str, dict[str, Any]] = {}
    for module_name, path in (
        ("malguard/ml/powerpoint_features.py",
         REPO_ROOT / "malguard" / "ml" / "powerpoint_features.py"),
        ("malguard/ml/powerpoint_schema.py",
         REPO_ROOT / "malguard" / "ml" / "powerpoint_schema.py"),
    ):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported: set[str] = set()
        called: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imported.add(node.module.split(".")[0])
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in FORBIDDEN_CALLS:
                    called.append(func.id)
                elif (
                    isinstance(func, ast.Attribute)
                    and isinstance(func.value, ast.Name)
                    and func.value.id in FORBIDDEN_MODULES
                ):
                    called.append(f"{func.value.id}.{func.attr}")
        bad = sorted(imported & FORBIDDEN_MODULES)
        if bad or called:
            raise SystemExit(
                f"extractor {path} is not static-only: imports={bad} calls={called}"
            )
        scanned[module_name] = {
            "imports_checked": sorted(imported),
            "forbidden_modules_found": bad,
            "forbidden_calls_found": called,
            "static_only": True,
        }
    return {"modules": scanned, "static_only": True}


def synthetic_fixtures() -> dict[str, bytes]:
    import io
    import zipfile

    def zip_bytes(entries: Sequence[tuple[str, bytes]]) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, content in entries:
                zf.writestr(name, content)
        return buffer.getvalue()

    benign_pptx = zip_bytes([
        ("[Content_Types].xml",
         b'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org'
         b'/package/2006/content-types"><Override PartName="/ppt/presentation.xml"'
         b' ContentType="application/vnd.openxmlformats-officedocument.'
         b'presentationml.presentation.main+xml"/></Types>'),
        ("ppt/presentation.xml", b"<x/>"),
        ("ppt/slides/slide1.xml", b"<x/>"),
        ("_rels/.rels", b""),
    ])
    malicious_pptx = zip_bytes([
        ("[Content_Types].xml",
         b'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org'
         b'/package/2006/content-types"><Default Extension="bin" ContentType='
         b'"application/vnd.ms-office.activeX"/><Override PartName="/ppt/presentation.xml"'
         b' ContentType="application/vnd.openxmlformats-officedocument.'
         b'presentationml.presentation.main+xml"/></Types>'),
        ("ppt/presentation.xml", b"<x/>"),
        ("ppt/slides/slide1.xml", b"<x/>"),
        ("ppt/vbaProject.bin", b"\x00\x01\x02" * 64),
        ("ppt/embeddings/oleObject1.bin", b"MZ\x00\x01" * 16),
        ("ppt/slides/_rels/slide1.xml.rels",
         b'<R Target="http://evil.example/x" TargetMode="External"/>'),
        ("_rels/.rels", b""),
    ])
    return {
        "benign_pptx.pptx": benign_pptx,
        "malicious_pptx.pptx": malicious_pptx,
        "minimal_ole.ppt": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 600,
        "empty.bin": b"",
        "garbage.bin": b"\x00\x01\x02\xff\xfe binary garbage",
    }


def self_check() -> dict[str, Any]:
    fixtures = synthetic_fixtures()
    checked: list[dict[str, Any]] = []
    for name, raw in fixtures.items():
        branch = "pptx" if "pptx" in name else "ppt"
        first = extract_pptx_features(raw) if branch == "pptx" else extract_ppt_features(raw)
        second = extract_pptx_features(raw) if branch == "pptx" else extract_ppt_features(raw)
        if first != second:
            raise SystemExit(f"extractor is non-deterministic on {name!r}")
        expected = set(PPTX_SCHEMA.feature_names if branch == "pptx" else PPT_SCHEMA.feature_names)
        if set(first) != expected:
            raise SystemExit(
                f"extractor keys for {name!r} are not the contract: "
                f"{sorted(set(first) ^ expected)}"
            )
        non_finite = [k for k, v in first.items()
                      if v != v or abs(v) == float("inf")]
        if non_finite:
            raise SystemExit(f"non-finite features on {name!r}: {non_finite}")
        checked.append({
            "fixture": name,
            "branch": branch,
            "bytes": len(raw),
            "deterministic": True,
            "finite": True,
        })
    static = assert_static_extractors()
    return {
        "fixtures": checked,
        "ppt_feature_count": len(PPT_SCHEMA.feature_names),
        "pptx_feature_count": len(PPTX_SCHEMA.feature_names),
        "ppt_schema_id": PPT_SCHEMA_ID,
        "pptx_schema_id": PPTX_SCHEMA_ID,
        "deterministic": True,
        "all_finite": True,
        "no_execution": static,
        "passed": True,
    }


# --------------------------------------------------------------------------
# Stage 1 -- corpus load + feature extraction (cached per branch)
# --------------------------------------------------------------------------


def load_corpus(corpus_path: Path) -> list[dict[str, Any]]:
    rows = []
    for line in corpus_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    if not rows:
        raise SystemExit(f"corpus is empty: {corpus_path}")
    return rows


def build_cache(
    rows: Sequence[Mapping[str, Any]],
    branch: str,
    cache_dir: Path,
    *,
    force: bool = False,
) -> tuple[NDArray[np.float64], list[dict[str, Any]], dict[str, Any]]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    matrix_path = cache_dir / f"features_{branch}.npy"
    rows_path = cache_dir / f"rows_{branch}.json"
    manifest_path = cache_dir / f"manifest_{branch}.json"

    schema = PPTX_SCHEMA if branch == "pptx" else PPT_SCHEMA
    extractor_name = (
        "malguard.ml.powerpoint_features.extract_pptx_features"
        if branch == "pptx"
        else "malguard.ml.powerpoint_features.extract_ppt_features"
    )
    expected = {
        "schema_id": schema.schema_id,
        "schema_version": schema.schema_version,
        "n_features": len(schema.feature_names),
        "extractor": extractor_name,
    }
    if not force and all(p.exists() for p in (matrix_path, rows_path, manifest_path)):
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if all(manifest.get(k) == v for k, v in expected.items()):
            matrix = np.load(matrix_path)
            cached_rows = json.loads(rows_path.read_text(encoding="utf-8"))
            log(f"   cache hit ({matrix.shape[0]:,} rows)")
            return matrix, cached_rows, manifest

    extract = extract_pptx_features if branch == "pptx" else extract_ppt_features
    materials: list[dict[str, float]] = []
    out_rows: list[dict[str, Any]] = []
    member_errors: list[str] = []
    for row in rows:
        path = Path(row["path"])
        try:
            raw = path.read_bytes()
        except OSError as exc:
            member_errors.append(f"{row['sha256'][:16]}: {exc.__class__.__name__}")
            continue
        try:
            feats = extract(raw)
        except Exception as exc:  # noqa: BLE001 - a broken sample is reported, not fatal
            member_errors.append(f"{row['sha256'][:16]}: {exc.__class__.__name__}: {exc}")
            continue
        out_rows.append({
            "sha256": row["sha256"],
            "label": 0 if row["label"] == "benign" else 1,
            "class_name": row["label"],
            "source": row["source"],
            "branch": branch,
            "bytes": len(raw),
            "label_confidence": row.get("label_confidence"),
        })
        materials.append(feats)

    if not out_rows:
        raise SystemExit(f"no extractable samples for branch {branch}")

    matrix = np.asarray(
        [[m[name] for name in schema.feature_names] for m in materials],
        dtype=np.float64,
    )
    dataset_digest = hashlib.sha256(
        "\n".join(sorted(f"{r['class_name']}:{r['sha256']}" for r in out_rows)).encode("utf-8")
    ).hexdigest()
    manifest = {
        **expected,
        "dataset_digest": dataset_digest,
        "rows": len(out_rows),
        "per_class": dict(Counter(r["class_name"] for r in out_rows)),
        "member_errors": member_errors,
        "member_error_count": len(member_errors),
        "read_mode": "in-memory bytes only; nothing opened, rendered or executed",
    }
    np.save(matrix_path, matrix)
    rows_path.write_text(json.dumps(out_rows), encoding="utf-8")
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    log(f"   cache written: {matrix.shape[0]:,} x {matrix.shape[1]}")
    return matrix, out_rows, manifest


# --------------------------------------------------------------------------
# Stage 2/3 -- split
# --------------------------------------------------------------------------


def deduplicate(rows: Sequence[Mapping[str, Any]]) -> tuple[NDArray[np.int64], dict[str, Any]]:
    by_hash: dict[str, list[int]] = {}
    for index, row in enumerate(rows):
        by_hash.setdefault(str(row["sha256"]), []).append(index)
    conflicts: list[int] = []
    duplicates_removed = 0
    kept: list[int] = []
    for indexes in by_hash.values():
        classes = {int(rows[i]["label"]) for i in indexes}
        if len(classes) > 1:
            conflicts.extend(indexes)
            continue
        kept.append(indexes[0])
        duplicates_removed += len(indexes) - 1
    kept_sorted = np.asarray(sorted(set(kept)), dtype=np.int64)
    accounting = {
        "rows_before_deduplication": len(rows),
        "distinct_sha256": len(by_hash),
        "duplicates_removed": duplicates_removed,
        "label_conflict_rows_excluded": len(conflicts),
        "rows_after_deduplication": int(kept_sorted.size),
        "identity": "SHA-256 of raw file bytes",
        "policy": (
            "deduplicated before splitting; hashes with conflicting labels "
            "excluded entirely, never relabelled"
        ),
        "source_dataset_modified": False,
    }
    return kept_sorted, accounting


def make_stratified_split(
    strat_key: NDArray[np.int64],
    *,
    seed: int,
    fractions: Mapping[str, float],
) -> tuple[NDArray[np.int64], NDArray[np.int64], NDArray[np.int64], dict[str, Any]]:
    """Deterministic stratified split.

    Stratification key is ``label*100 + source_group`` where source_group is a
    stable code per (label, source) pair, so every source contributes to each
    split in proportion and cross-source generalization is measured honestly.
    """
    rng = np.random.default_rng(seed)
    train_parts: list[NDArray[np.int64]] = []
    validation_parts: list[NDArray[np.int64]] = []
    test_parts: list[NDArray[np.int64]] = []
    per_key: dict[str, dict[str, int]] = {}
    for key in np.unique(strat_key):
        pool = np.flatnonzero(strat_key == key)
        pool = pool[rng.permutation(pool.size)]
        n_train = int(round(pool.size * fractions["train"]))
        n_validation = int(round(pool.size * fractions["validation"]))
        train_parts.append(pool[:n_train])
        validation_parts.append(pool[n_train:n_train + n_validation])
        test_parts.append(pool[n_train + n_validation:])
        per_key[str(int(key))] = {
            "train": int(n_train),
            "validation": int(n_validation),
            "test": int(pool.size - n_train - n_validation),
        }
    train = np.sort(np.concatenate(train_parts)).astype(np.int64)
    validation = np.sort(np.concatenate(validation_parts)).astype(np.int64)
    test = np.sort(np.concatenate(test_parts)).astype(np.int64)
    report = {
        "strategy": "stratified_random_after_deduplication",
        "seed": seed,
        "fractions": dict(fractions),
        "stratified_by": "malicious/benign label and collection source",
        "rows_per_stratum": per_key,
        "rows_total": int(train.size + validation.size + test.size),
    }
    return train, validation, test, report


# --------------------------------------------------------------------------
# Stage 4 -- fit and select on validation only
# --------------------------------------------------------------------------


def balanced_sample_weights(y: NDArray[np.int64]) -> NDArray[np.float64]:
    counts = np.bincount(y.astype(np.int64))
    n = float(y.size)
    weights = np.asarray(
        [n / (2.0 * counts[c]) if counts[c] > 0 else 0.0 for c in (0, 1)],
        dtype=np.float64,
    )
    return np.asarray([weights[int(v)] for v in y], dtype=np.float64)


def build_binary_model(model_type: str, params: Mapping[str, Any], seed: int) -> Any:
    if model_type == "xgboost":
        from xgboost import XGBClassifier

        return XGBClassifier(
            **{
                "random_state": seed,
                "n_jobs": -1,
                "eval_metric": "logloss",
                "verbosity": 0,
                "objective": "binary:logistic",
                **dict(params),
            }
        )
    if model_type == "lightgbm":
        from lightgbm import LGBMClassifier

        return LGBMClassifier(
            **{
                "random_state": seed,
                "n_jobs": -1,
                "verbose": -1,
                **dict(params),
            }
        )
    if model_type == "random_forest":
        from sklearn.ensemble import RandomForestClassifier

        return RandomForestClassifier(**{"random_state": seed, "n_jobs": -1, **dict(params)})
    raise ValueError(f"unknown model_type {model_type!r}")


def fit_candidate(spec, X_train, y_train, sample_weight, X_validation, y_validation, *, seed):
    model_type = str(spec["model_type"])
    params = dict(spec["params"])
    rounds = spec.get("early_stopping_rounds")
    fit_kwargs: dict[str, Any] = {}
    if rounds:
        if model_type == "xgboost":
            params["early_stopping_rounds"] = int(rounds)
            fit_kwargs = {
                "eval_set": [(X_validation, y_validation)],
                "sample_weight_eval_set": [balanced_sample_weights(y_validation)],
                "verbose": False,
            }
        elif model_type == "lightgbm":
            from lightgbm import early_stopping

            fit_kwargs = {
                "eval_X": X_validation,
                "eval_y": y_validation,
                "callbacks": [early_stopping(int(rounds), verbose=False)],
            }
    model = build_binary_model(model_type, params, seed)
    started = time.time()
    model.fit(X_train, y_train, sample_weight=sample_weight, **fit_kwargs)
    elapsed = time.time() - started
    best_iteration = getattr(model, "best_iteration", None) or getattr(model, "n_estimators", None)
    return model, params, elapsed, int(best_iteration or 0)


def _probabilities(model: Any, X: NDArray[np.float64]) -> NDArray[np.float64]:
    return np.asarray(model.predict_proba(X)[:, 1], dtype=np.float64)


def per_source_metrics(y_test, proba_test, rows, kept, bundle_test, threshold):
    out = {}
    y_arr = np.asarray(y_test, dtype=np.int64)
    for source in sorted({rows[int(i)]["source"] for i in bundle_test}):
        idx = np.flatnonzero(np.asarray(
            [rows[int(i)]["source"] == source for i in bundle_test], dtype=np.int64))
        sub = binary_metrics(y_arr[idx], proba_test[idx], threshold=threshold).to_dict()
        sub["sample_count"] = sub.pop("n_rows")
        sub["malicious_count"] = sub.pop("n_positive")
        sub["benign_count"] = sub.pop("n_negative")
        out[source] = sub
    return out


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------


def train_branch(branch: str, rows: list[dict[str, Any]], cache_dir: Path,
                 output_dir: Path) -> dict[str, Any]:
    schema = PPTX_SCHEMA if branch == "pptx" else PPT_SCHEMA
    schema_id = PPTX_SCHEMA_ID if branch == "pptx" else PPT_SCHEMA_ID
    schema_version = PPTX_SCHEMA_VERSION if branch == "pptx" else PPT_SCHEMA_VERSION
    candidate_name = f"{branch}_candidate"
    candidate_version = "0.6.0" if branch == "pptx" else "0.1.0"

    log(f"== [{branch}] stage 1: static feature extraction")
    matrix, all_rows, cache_manifest = build_cache(rows, branch, cache_dir,
                                                   force=_FORCE_REBUILD)

    kept, accounting = deduplicate(all_rows)
    y_full = np.asarray([int(all_rows[i]["label"]) for i in kept], dtype=np.int64)
    benign = int(np.sum(y_full == 0))
    malicious = int(np.sum(y_full == 1))
    log(f"   {accounting['rows_before_deduplication']} -> {kept.size} rows "
        f"(benign={benign}, malicious={malicious})")

    sources = sorted({all_rows[i]["source"] for i in kept})
    source_code = {s: i for i, s in enumerate(sources)}
    strat_key = np.asarray(
        [y_full[k] * 100 + source_code[all_rows[i]["source"]] for k, i in enumerate(kept)],
        dtype=np.int64,
    )
    train_idx, val_idx, test_idx, split_report = make_stratified_split(
        strat_key, seed=SEED, fractions=SPLIT_FRACTIONS
    )
    X = matrix[kept]
    y = y_full
    X_train, X_val, X_test = X[train_idx], X[val_idx], X[test_idx]
    y_train, y_val, y_test = y[train_idx], y[val_idx], y[test_idx]
    sample_weight = balanced_sample_weights(y_train)
    log(f"   split: train={train_idx.size} validation={val_idx.size} test={test_idx.size}")

    log(f"== [{branch}] stage 2: fit fixed candidates (validation-only selection)")
    results, fitted = [], {}
    for spec in CANDIDATES:
        name = spec["name"]
        model, params, elapsed, best_iter = fit_candidate(
            spec, X_train, y_train, sample_weight, X_val, y_val, seed=SEED)
        proba = _probabilities(model, X_val)
        m = binary_metrics(y_val, proba, threshold=0.5)
        results.append({
            "name": name,
            "model_type": spec["model_type"],
            "role": spec["role"],
            "params": params,
            "best_iteration": best_iter,
            "train_seconds": round(elapsed, 3),
            "validation_metrics_at_0_5": m.to_dict(),
            "feature_importance": _feature_importance(model, list(schema.feature_names)),
        })
        fitted[name] = model
        log(f"   {name}: val MCC {m.mcc:.4f} F1 {m.f1:.4f} AUC {m.roc_auc:.4f} ({elapsed:.1f}s)")

    ranked = sorted(results, key=lambda c: (
        c["validation_metrics_at_0_5"]["mcc"],
        c["validation_metrics_at_0_5"]["f1"],
        c["validation_metrics_at_0_5"]["roc_auc"],
    ), reverse=True)
    winner = ranked[0]
    model = fitted[winner["name"]]
    log(f"   selected: {winner['name']}")

    proba_val = _probabilities(model, X_val)
    # Threshold policy: maximize validation MCC (same policy the exp-011
    # document-malware candidate used), read from validation data only.
    threshold = select_threshold(
        y_val, proba_val,
        objective=lambda t: binary_metrics(y_val, proba_val, threshold=t).mcc,
        name=THRESHOLD_OBJECTIVE,
    )
    check_metrics = binary_metrics(y_val, proba_val, threshold=threshold.value)
    log(f"   threshold: {threshold.value:.6f} (val MCC {check_metrics.mcc:.4f}, "
        f"val FPR {check_metrics.false_positive_rate:.4f}, "
        f"val recall {check_metrics.recall:.4f})")

    validation_metrics = binary_metrics(y_val, proba_val, threshold=threshold.value).to_dict()
    log(f"== [{branch}] stage 3: single held-out test read")
    proba_test = _probabilities(model, X_test)
    test_metrics = binary_metrics(y_test, proba_test, threshold=threshold.value).to_dict()
    test_metrics["sample_count"] = test_metrics.pop("n_rows")
    test_metrics["malicious_count"] = test_metrics.pop("n_positive")
    test_metrics["benign_count"] = test_metrics.pop("n_negative")
    log(f"   test MCC {test_metrics['mcc']:.4f} FPR {test_metrics['false_positive_rate']:.4f} "
        f"recall {test_metrics['recall']:.4f}")

    src_metrics = per_source_metrics(y_test, proba_test, all_rows, kept, test_idx, threshold.value)
    test_metrics["by_source"] = src_metrics

    fpr = float(test_metrics["false_positive_rate"])
    fp_pass = fpr <= MAX_BENIGN_FPR
    if not fp_pass:
        log(f"   WARNING: benign holdout FPR {fpr:.4f} exceeds {MAX_BENIGN_FPR:.2%} budget")

    trained_at = datetime.now(timezone.utc).isoformat()
    provenance_block = {
        "experiment_id": f"powerpoint-{branch}-v{candidate_version}",
        "run_name": RUN_NAME,
        "branch": branch,
        "dataset_identity": cache_manifest.get("dataset_digest", ""),
        "dataset_digest": cache_manifest["dataset_digest"],
        "dataset_digest_kind": "sha256 over sorted 'class:content-sha256' lines",
        "corpus": str(DEFAULT_CORPUS),
        "sources": sources,
        "per_class": {"benign": benign, "malicious": malicious},
        "schema_id": schema_id,
        "schema_version": schema_version,
        "n_features": len(schema.feature_names),
        "split_strategy": "stratified_random_after_deduplication",
        "random_seed": SEED,
        "label_mapping": dict(LABEL_MAPPING),
        "selection_metric": SELECTION_METRIC,
        "threshold_objective": THRESHOLD_OBJECTIVE,
        "row_accounting": dict(accounting),
        "trained_at": trained_at,
        "activated": False,
        "held_out_test_read_count": 1,
        "test_used_for_selection": False,
        "software": software_versions(),
    }

    payload = {
        "estimator": model,
        "class_names": list(CLASS_NAMES),
        "label_mapping": dict(LABEL_MAPPING),
        "branch": branch,
        "feature_names": list(schema.feature_names),
        "schema_id": schema_id,
        "schema_version": schema_version,
        "model_type": winner["model_type"],
        "params": winner["params"],
        "seed": SEED,
        "dataset_digest": cache_manifest["dataset_digest"],
        "threshold": threshold.value,
        "threshold_objective": threshold.objective,
        "validation_metrics": validation_metrics,
        "test_metrics": test_metrics,
        "trained_at": trained_at,
        "activated": False,
        "provenance": provenance_block,
    }
    artifact_path = output_dir / f"{candidate_name}_v{candidate_version}.joblib"
    artifact_model_sha = model_payload_digest(payload)
    joblib.dump(payload, artifact_path)
    artifact_sha = sha256_file(artifact_path)

    sidecar = {
        "name": candidate_name,
        "version": candidate_version,
        "capability": CAPABILITY,
        "model_type": winner["model_type"],
        "branch": branch,
        "feature_schema": f"powerpoint_{branch}_{schema_id}",
        "feature_schema_id": schema_id,
        "n_features": len(schema.feature_names),
        "feature_names": list(schema.feature_names),
        "label_mapping": dict(LABEL_MAPPING),
        "class_names": list(CLASS_NAMES),
        "threshold": threshold.value,
        "threshold_objective": threshold.objective,
        "is_active": False,
        "experimental": True,
        "status": "experimental_candidate",
        "validation_metrics": validation_metrics,
        "test_metrics": test_metrics,
        "provenance": provenance_block,
        "activation": {
            "eligible": fp_pass,
            "is_active": False,
            "auto_activate": False,
            "reason": (
                "Candidate produced by the PowerPoint model development sprint. "
                "Activation happens through the production integration step "
                "after validation, compatibility registration and regression "
                "checks pass."
            ),
        },
    }
    sidecar_path = output_dir / f"{candidate_name}.sidecar.json"
    sidecar_path.write_text(json.dumps(sidecar, indent=2) + "\n", encoding="utf-8")

    # round-trip smoke check
    reloaded = joblib.load(artifact_path)
    assert reloaded["schema_id"] == schema_id
    again = np.asarray(reloaded["estimator"].predict_proba(X_test)[:, 1])
    identical = bool(np.allclose(again, proba_test))
    smoke = {
        "artifact": str(artifact_path),
        "artifact_sha256": artifact_sha,
        "artifact_model_sha256": artifact_model_sha,
        "schema_id_match": True,
        "predictions_identical": identical,
        "benign_holdout_fpr": fpr,
        "fpr_budget_pass": fp_pass,
    }

    return {
        "branch": branch,
        "candidate": candidate_name,
        "version": candidate_version,
        "artifact": str(artifact_path),
        "sidecar": str(sidecar_path),
        "per_class": {"benign": benign, "malicious": malicious},
        "deduplication": accounting,
        "split": split_report,
        "candidates": results,
        "selected": winner["name"],
        "threshold": threshold.value,
        "validation_metrics": validation_metrics,
        "test_metrics": test_metrics,
        "smoke_test": smoke,
        "provenance": provenance_block,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python experiments/powerpoint_model/train_powerpoint_candidates.py")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--output-root", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--record", type=Path, default=DEFAULT_RECORD)
    parser.add_argument("--rebuild-cache", action="store_true", dest="rebuild_cache")
    parser.add_argument("--self-check-only", action="store_true")
    parser.add_argument("--branch", choices=("ppt", "pptx", "both"), default="both")
    args = parser.parse_args(argv)
    global _FORCE_REBUILD
    _FORCE_REBUILD = bool(args.rebuild_cache)

    log("== stage 0: pre-training gate (static-only extractors, tiny fixtures)")
    check = self_check()
    log("   static-only proven; fixtures deterministic and finite")
    if args.self_check_only:
        log(json.dumps(check, indent=2))
        return 0

    if wrote_production_model_dir(args.output_root):
        raise SystemExit(f"refusing output inside the production model dir: {args.output_root}")
    args.output_root.mkdir(parents=True, exist_ok=True)
    cache_dir = args.output_root / "cache"

    corpus_rows = load_corpus(args.corpus)
    branches = ["ppt", "pptx"] if args.branch == "both" else [args.branch]
    results = {}
    for branch in branches:
        subset = [r for r in corpus_rows if r["branch"] == branch]
        log(f"== branch {branch}: {len(subset)} corpus rows")
        if not subset:
            log("   no rows; skipping")
            continue
        benign = sum(1 for r in subset if r["label"] == "benign")
        malicious = len(subset) - benign
        min_mal = 100 if branch == "ppt" else 25
        if benign < 50 or malicious < min_mal:
            raise SystemExit(
                f"branch {branch} corpus too small to train honestly "
                f"(benign={benign}, malicious={malicious}, required_malicious>={min_mal})"
            )
        results[branch] = train_branch(branch, subset, cache_dir, args.output_root)

    record = {
        "run_name": RUN_NAME,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "objective": (
            "dedicated PowerPoint malware detection: one specialist candidate "
            "per format branch (legacy OLE .ppt and OOXML .pptx/.pptm), "
            "trained on the consolidated multi-source corpus, validated with a "
            "single held-out test read and a <=2% benign-FPR budget"
        ),
        "self_check": check,
        "branches": results,
        "fpr_budget": MAX_BENIGN_FPR,
        "security": {
            "all_analysis_static": True,
            "extractor_static_only_proof": check["no_execution"],
        },
    }
    args.record.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    log(f"== record: {args.record}")
    log("== POWERPOINT_CANDIDATES_CREATED")
    return 0


_FORCE_REBUILD = False


if __name__ == "__main__":
    raise SystemExit(main())
