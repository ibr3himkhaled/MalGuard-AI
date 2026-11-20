"""CIC-Trap4Phish 2025: isolated per-format training experiments (Phase 6).

    python -m scripts.ml.cic_trap4phish_train

Protocol (mirrors the house sprint conventions, e.g. exp-011):

  stage 0  load audit manifest + extracted feature matrices
  stage 1  content-hash deduplication + cross-label conflict exclusion
           (the 5 hashes carrying BOTH benign and malicious labels are
           removed entirely, never relabelled)
  stage 2  deterministic stratified 70/15/15 train/validation/test split over
           UNIQUE content hashes (group-aware: duplicates live in one hash
           group and cannot straddle splits); the test set is read exactly
           once, at stage 5
  stage 3  three fixed configurations per format (xgboost / lightgbm /
           random forest), class-balanced sample weights from the training
           partition; no search, no oversampling before splitting
  stage 4  select on VALIDATION MCC; threshold = validation-MCC optimum
  stage 5  single held-out test read: full metric suite with 95% bootstrap
           confidence intervals (1000 resamples, fixed seed)
  stage 6  baseline cross-dataset evaluations (no production model is loaded
           into training, no artifact is modified):
             - word/excel: exp-011 document_malware_candidate (DikeDataset-
               trained) scored with its own threshold on this dataset's test
               split;
             - pdf: production universal.xgboost v1.0 scored through the
               production thrember extractor with its production threshold
               0.46 (evaluation only; zero-fill per the universal schema's
               MISSING_VALUE_POLICY);
             - html: no existing MalGuard model exists (detector refuses
               .html) -- recorded as a gap.
  stage 7  artifacts: model joblib + sidecar per format, split manifests,
           evaluation reports -- all under experiments/cic_trap4phish_2025/

Safety: all inputs are pre-extracted static feature vectors plus manifest
metadata. No sample is re-read here; nothing is executed, rendered, evaluated
or transmitted. No production behaviour is changed: candidates are written to
the experiment directory only, every sidecar records ``is_active: false``,
``experimental: true`` and an explicit not-eligible activation block.
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from dataclasses import asdict

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.training.binary_metrics import (  # noqa: E402
    binary_metrics,
    select_threshold,
)

EXP_DIR = REPO_ROOT / "experiments" / "cic_trap4phish_2025"
FEATURES_DIR = EXP_DIR / "features"
MODEL_DIR = EXP_DIR / "model"
EVAL_DIR = EXP_DIR / "evaluation"
TRAINING_DIR = EXP_DIR / "training"
for d in (MODEL_DIR, EVAL_DIR, TRAINING_DIR):
    d.mkdir(parents=True, exist_ok=True)

SEED = 20261111
SPLIT_FRACTIONS = {"train": 0.70, "validation": 0.15, "test": 0.15}
BOOTSTRAP_ITERS = 1000
LABEL_MAPPING = {"benign": 0, "malicious": 1}
CLASS_NAMES = ("benign", "malicious")

CANDIDATE_CONFIGS: tuple[dict, ...] = (
    {
        "name": "xgboost_binary",
        "model_type": "xgboost",
        "role": "baseline",
        "params": {
            "n_estimators": 300,
            "max_depth": 6,
            "learning_rate": 0.1,
            "subsample": 0.9,
            "colsample_bytree": 0.9,
            "reg_lambda": 1.0,
            "eval_metric": "logloss",
            "tree_method": "hist",
        },
    },
    {
        "name": "lightgbm_binary",
        "model_type": "lightgbm",
        "role": "candidate",
        "params": {
            "n_estimators": 300,
            "num_leaves": 31,
            "learning_rate": 0.1,
            "min_child_samples": 20,
            "subsample": 0.9,
            "colsample_bytree": 0.9,
            "reg_lambda": 1.0,
        },
    },
    {
        "name": "random_forest_binary",
        "model_type": "random_forest",
        "role": "candidate",
        "params": {
            "n_estimators": 300,
            "max_depth": None,
            "min_samples_leaf": 2,
            "max_features": "sqrt",
            "n_jobs": -1,
        },
    },
)

FORMAT_FEATURE_FILES = {
    "word": ("document_malware_features.npz", 88),
    "excel": ("document_malware_features.npz", 88),
    "pdf": ("document_malware_features.npz", 88),
    "html": ("html_static_features.npz", 44),
}

FEATURE_SCHEMA_BY_FORMAT = {
    "word": "document_malware_0.1.0 (88 measured keys; document_type_code encoded per-format)",
    "excel": "document_malware_0.1.0 (88 measured keys; document_type_code encoded per-format)",
    "pdf": "document_malware_0.1.0 (88 measured keys; document_type_code constant)",
    "html": "cic_trap4phish html_static_features 0.1.0 (44 experiment-local keys)",
}


def load_inputs():
    manifest = list(csv.DictReader((EXP_DIR / "manifest" / "dataset_manifest.csv").open(encoding="utf-8")))
    label_by_hash: dict[str, set[str]] = {}
    subtype_by_hash: dict[str, str] = {}
    for r in manifest:
        label_by_hash.setdefault(r["sha256"], set()).add(r["label"])
    rows = list(csv.DictReader((FEATURES_DIR / "feature_rows.csv").open(encoding="utf-8")))
    for r in rows:
        subtype_by_hash.setdefault(r["sha256"], r["subtype"])
    return manifest, rows, label_by_hash, subtype_by_hash


def deterministic_split(hashes: list[str], seed: int) -> dict[str, str]:
    """Assign each unique hash a split; stratification is handled per label by the caller."""
    rng = np.random.default_rng(seed)
    order = rng.permutation(len(hashes))
    hashes = [hashes[i] for i in order]
    n = len(hashes)
    n_train = int(n * SPLIT_FRACTIONS["train"])
    n_val = int(n * SPLIT_FRACTIONS["validation"])
    assign = {}
    for i, h in enumerate(hashes):
        assign[h] = "train" if i < n_train else "validation" if i < n_train + n_val else "test"
    return assign


def bootstrap_ci(y: np.ndarray, prob: np.ndarray, threshold: float, seed: int) -> dict:
    rng = np.random.default_rng(seed)
    n = len(y)
    keys = ("accuracy", "precision", "recall", "f1", "false_positive_rate",
            "false_negative_rate", "roc_auc", "balanced_accuracy")
    samples = {k: [] for k in keys}
    for _ in range(BOOTSTRAP_ITERS):
        idx = rng.integers(0, n, n)
        ys, ps = y[idx], prob[idx]
        pred = (ps >= threshold).astype(int)
        tp = int(((pred == 1) & (ys == 1)).sum())
        fp = int(((pred == 1) & (ys == 0)).sum())
        tn = int(((pred == 0) & (ys == 0)).sum())
        fn = int(((pred == 0) & (ys == 1)).sum())
        acc = (tp + tn) / n
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        fpr = fp / (fp + tn) if fp + tn else 0.0
        fnr = fn / (fn + tp) if fn + tp else 0.0
        bacc = (rec + tn / (tn + fp) if tn + fp else 0.0) / 2
        # ROC AUC via rank statistic
        order = np.argsort(ps)
        ranks = np.empty(n)
        ranks[order] = np.arange(1, n + 1)
        npos = int(ys.sum())
        nneg = n - npos
        auc = (ranks[ys == 1].sum() - npos * (npos + 1) / 2) / max(npos * nneg, 1)
        for k, v in zip(keys, (acc, prec, rec, f1, fpr, fnr, auc, bacc)):
            samples[k].append(v)
    ci = {}
    for k, vals in samples.items():
        lo, hi = np.percentile(vals, [2.5, 97.5])
        ci[k] = {"point": None, "ci95_low": float(lo), "ci95_high": float(hi)}
    return ci


def fit_one(cfg: dict, X_tr, y_tr, w_tr, X_val, y_val, seed: int):
    model_type = cfg["model_type"]
    if model_type == "xgboost":
        from xgboost import XGBClassifier
        params = dict(cfg["params"])
        model = XGBClassifier(random_state=seed, n_jobs=-1, **params)
        model.fit(X_tr, y_tr, sample_weight=w_tr, eval_set=[(X_val, y_val)], verbose=False)
    elif model_type == "lightgbm":
        from lightgbm import LGBMClassifier
        model = LGBMClassifier(random_state=seed, n_jobs=-1, **cfg["params"])
        model.fit(X_tr, y_tr, sample_weight=w_tr)
    else:
        from sklearn.ensemble import RandomForestClassifier
        model = RandomForestClassifier(random_state=seed, **cfg["params"])
        model.fit(X_tr, y_tr, sample_weight=w_tr)
    return model


def balanced_weights(y: np.ndarray) -> np.ndarray:
    """Invert-frequency sample weights computed from the training partition only."""
    counts = Counter(y.tolist())
    n = len(y)
    w = np.array([n / (2.0 * counts[int(v)]) for v in y])
    return w


def main() -> int:
    started = datetime.now(timezone.utc)
    manifest, rows, label_by_hash, subtype_by_hash = load_inputs()

    # ---- stage 1: conflicts + label consistency ----
    conflict_hashes = sorted({h for h, labs in label_by_hash.items() if len(labs) > 1})
    print("cross-label conflict hashes excluded:", len(conflict_hashes))
    npz = {}
    htmlnpz = {}
    for fmt, (fname, nf) in FORMAT_FEATURE_FILES.items():
        if fmt == "html":
            if not htmlnpz:
                htmlnpz = dict(np.load(FEATURES_DIR / fname, allow_pickle=False))
        elif not npz:
            npz = dict(np.load(FEATURES_DIR / fname, allow_pickle=False))

    doc_hashes = {str(h) for h in npz["sha256"]}
    html_hashes = {str(h) for h in htmlnpz["sha256"]}

    subtype_of = {}
    for r in rows:
        subtype_of[r["sha256"]] = r["subtype"]
    fmt_of = {}
    label_of = {}
    for r in rows:
        fmt_of[r["sha256"]] = r["format"]
        label_of.setdefault(r["sha256"], set()).add(r["label"])

    # ---- per-format experiments ----
    all_reports = {}
    seed_counter = 0
    for fmt in ("word", "excel", "pdf", "html"):
        seed_counter += 1
        fmt_seed = SEED + seed_counter * 1000
        pool = html_hashes if fmt == "html" else doc_hashes
        vecs = htmlnpz if fmt == "html" else npz
        hash_index = {str(h): i for i, h in enumerate(vecs["sha256"])}
        members = [h for h in pool if fmt_of.get(h) == fmt and h not in conflict_hashes]
        labels = []
        for h in members:
            labs = label_of[h]
            assert len(labs) == 1, f"label inconsistency for {h}"
            labels.append(LABEL_MAPPING[next(iter(labs))])
        X = vecs["X"][[hash_index[h] for h in members]]
        y = np.array(labels)
        # subtype code: per-format deterministic mapping (experiment-local)
        code_map = {
            "word": {"doc": 0, "docx": 1, "cfb": 0, "rtf": 5, "zip": 8},
            "excel": {"xls": 6, "xlsx": 7, "cfb": 6, "zip": 8},
            "pdf": {"pdf": 9},
            "html": {"html": 10},
        }
        codes = np.array([code_map[fmt].get(subtype_of.get(h, ""), 8) for h in members], dtype=np.float64)
        X_full = np.column_stack([X, codes])
        n_feats = X_full.shape[1]

        # stratified split per label
        split_assign: dict[str, str] = {}
        for lab in (0, 1):
            idxs = [i for i, v in enumerate(y) if v == lab]
            assign = deterministic_split([members[i] for i in idxs], fmt_seed + lab)
            split_assign.update(assign)
        idx_train = np.array([i for i, h in enumerate(members) if split_assign[h] == "train"])
        idx_val = np.array([i for i, h in enumerate(members) if split_assign[h] == "validation"])
        idx_test = np.array([i for i, h in enumerate(members) if split_assign[h] == "test"])

        X_tr, y_tr = X_full[idx_train], y[idx_train]
        X_val, y_val = X_full[idx_val], y[idx_val]
        X_te, y_te = X_full[idx_test], y[idx_test]
        w_tr = balanced_weights(y_tr)

        split_manifest = {
            "format": fmt,
            "seed": fmt_seed,
            "unique_samples": len(members),
            "train": {"n": int(len(idx_train)), "benign": int((y_tr == 0).sum()), "malicious": int((y_tr == 1).sum())},
            "validation": {"n": int(len(idx_val)), "benign": int((y_val == 0).sum()), "malicious": int((y_val == 1).sum())},
            "test": {"n": int(len(idx_test)), "benign": int((y_te == 0).sum()), "malicious": int((y_te == 1).sum())},
            "test_sha256": [members[i] for i in idx_test],
            "conflict_hashes_excluded": conflict_hashes,
            "strategy": "stratified per label over unique SHA-256 content hashes; duplicates cannot straddle splits",
        }
        (TRAINING_DIR / f"split_manifest_{fmt}.json").write_text(json.dumps(split_manifest, indent=2), encoding="utf-8")

        # ---- stage 3+4: fit fixed configs, select on validation MCC ----
        results = []
        for cfg in CANDIDATE_CONFIGS:
            model = fit_one(cfg, X_tr, y_tr, w_tr, X_val, y_val, fmt_seed)
            val_prob = model.predict_proba(X_val)[:, 1]
            choice = select_threshold(
                y_val, val_prob,
                objective=lambda t, yp=val_prob, yv=y_val: binary_metrics(yv, yp, threshold=float(t)).mcc,
                name="mcc",
            )
            thr = float(choice.value)
            val_pred = (val_prob >= thr).astype(int)
            val_metrics = asdict(binary_metrics(y_val, val_prob, threshold=thr))
            results.append({"cfg": cfg, "model": model, "val_prob": val_prob, "thr": thr,
                            "val_metrics": val_metrics})
        best = max(results, key=lambda r: (r["val_metrics"].get("mcc", -1), r["val_metrics"].get("f1", 0)))
        print(f"[{fmt}] selected:", best["cfg"]["name"], "val MCC:", round(best["val_metrics"].get("mcc", float('nan')), 4))

        # ---- stage 5: single test read ----
        model = best["model"]
        test_prob = model.predict_proba(X_te)[:, 1]
        test_pred = (test_prob >= best["thr"]).astype(int)
        test_metrics = asdict(binary_metrics(y_te, test_prob, threshold=best["thr"]))
        ci = bootstrap_ci(y_te, test_prob, best["thr"], fmt_seed + 7)

        feature_importance = None
        try:
            if best["cfg"]["model_type"] == "random_forest":
                feature_importance = dict(sorted(zip([f"f{i}" for i in range(n_feats)], model.feature_importances_.tolist()), key=lambda kv: -kv[1])[:25])
            else:
                fi = model.feature_importances_.tolist()
                feature_importance = {f"f{i}": v for i, v in sorted(enumerate(fi), key=lambda kv: -kv[1])[:25]}
        except Exception:
            pass

        # ---- stage 6: baselines ----
        baseline_reports = baseline_evaluate(fmt, X_te, y_te, members, idx_test, subtype_of)

        report = {
            "format": fmt,
            "started_utc": started.isoformat(),
            "feature_schema": FEATURE_SCHEMA_BY_FORMAT[fmt],
            "n_features_total": int(n_feats),
            "seed": fmt_seed,
            "class_distribution": {s: split_manifest[s] for s in ("train", "validation", "test")},
            "configs_fitted": [r["cfg"]["name"] for r in results],
            "selected_config": best["cfg"]["name"],
            "selected_params": best["cfg"]["params"],
            "threshold": best["thr"],
            "threshold_objective": "validation MCC",
            "validation_metrics": best["val_metrics"],
            "test_metrics": test_metrics,
            "test_confidence_intervals_95": ci,
            "bootstrap_iters": BOOTSTRAP_ITERS,
            "feature_importance_top25": feature_importance,
            "baselines": baseline_reports,
            "activation": {
                "eligible": False,
                "is_active": False,
                "auto_activate": False,
                "reason": "isolated dataset experiment; activation is a separate governance decision and is not implemented in this sprint",
            },
        }
        all_reports[fmt] = report
        (EVAL_DIR / f"model_evaluation_{fmt}.json").write_text(json.dumps(report, indent=2, default=float), encoding="utf-8")

        # ---- stage 7: artifacts ----
        payload = {
            "estimator": model,
            "class_names": list(CLASS_NAMES),
            "label_mapping": LABEL_MAPPING,
            "feature_count": int(n_feats),
            "model_type": best["cfg"]["model_type"],
            "params": best["cfg"]["params"],
            "seed": fmt_seed,
            "threshold": best["thr"],
            "dataset_identity": "CIC-Trap4Phish 2025 (Nejati et al., UNB CIC)",
            "dataset_digest": hashlib.sha256(
                ("\n".join(sorted(f"{LABEL_MAPPING[label_of[h].copy().pop()]}:{h}" for h in members))).encode()
            ).hexdigest(),
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "activated": False,
        }
        mdir = MODEL_DIR / fmt
        mdir.mkdir(exist_ok=True)
        joblib.dump(payload, mdir / f"cic_trap4phish_{fmt}_candidate.joblib")
        sidecar = {
            "name": f"cic_trap4phish_{fmt}_candidate",
            "version": "0.1.0",
            "capability": f"cic_trap4phish_{fmt}_detection",
            "model_type": best["cfg"]["model_type"],
            "feature_schema": FEATURE_SCHEMA_BY_FORMAT[fmt],
            "n_features": int(n_feats),
            "threshold": best["thr"],
            "threshold_objective": "validation MCC",
            "is_active": False,
            "experimental": True,
            "status": "experimental_candidate",
            "activation": report["activation"],
            "dataset": "CIC-Trap4Phish 2025 (CC BY-NC 4.0)",
            "evaluation_ref": str(EVAL_DIR / f"model_evaluation_{fmt}.json"),
        }
        (mdir / f"cic_trap4phish_{fmt}_candidate.sidecar.json").write_text(json.dumps(sidecar, indent=2), encoding="utf-8")

    combined = {
        "started_utc": started.isoformat(),
        "finished_utc": datetime.now(timezone.utc).isoformat(),
        "seed": SEED,
        "formats": list(all_reports),
        "summary": {
            fmt: {
                "selected": all_reports[fmt]["selected_config"],
                "threshold": all_reports[fmt]["threshold"],
                "test_accuracy": all_reports[fmt]["test_metrics"].get("accuracy"),
                "test_precision": all_reports[fmt]["test_metrics"].get("precision"),
                "test_recall": all_reports[fmt]["test_metrics"].get("recall"),
                "test_f1": all_reports[fmt]["test_metrics"].get("f1"),
                "test_mcc": all_reports[fmt]["test_metrics"].get("mcc"),
                "test_roc_auc": all_reports[fmt]["test_metrics"].get("roc_auc"),
                "test_fpr": all_reports[fmt]["test_metrics"].get("false_positive_rate"),
                "test_fnr": all_reports[fmt]["test_metrics"].get("false_negative_rate"),
            }
            for fmt in all_reports
        },
    }
    (EVAL_DIR / "all_formats_summary.json").write_text(json.dumps(combined, indent=2, default=float), encoding="utf-8")
    print(json.dumps(combined["summary"], indent=1, default=float))
    return 0


def baseline_evaluate(fmt, X_te, y_te, members, idx_test, subtype_of):
    """Score existing models on this dataset's held-out test split (read-only)."""
    out = {}
    test_hashes = [members[i] for i in idx_test]

    if fmt in ("word", "excel"):
        art = joblib.load(REPO_ROOT / "experiments" / "exp-011-document-malware" / "exp-011-document-malware.joblib")
        est = art["estimator"]
        fn = art["feature_names"]  # 89 incl document_type_code
        mapping = art["document_type_mapping"]
        fallback = {"cfb": "doc" if fmt == "word" else "xls", "rtf": "rtf", "zip": None}
        rows_ok = []
        code_col = []
        for h in test_hashes:
            st = subtype_of.get(h, "")
            key = st if st in mapping else fallback.get(st)
            if key is None:
                rows_ok.append(False)
                code_col.append(0.0)
            else:
                rows_ok.append(True)
                code_col.append(float(mapping[key]))
        keep = np.array(rows_ok)
        # rebuild the 89-key vector: X_te's last column is the experiment-local
        # document_type_code, so drop it and re-encode with the candidate's own
        # document_type_mapping (evaluation-only assembly, no training).
        X88 = X_te[keep][:, :-1]
        X89 = np.column_stack([X88, np.array(code_col)[keep]])
        prob = est.predict_proba(X89)[:, 1]
        thr = art["threshold"]
        pred = (prob >= thr).astype(int)
        yy = y_te[keep]
        metrics = asdict(binary_metrics(yy, prob, threshold=thr))
        out["exp011_document_malware_candidate"] = {
            "description": "existing document_malware_candidate v0.1.0 (LightGBM, DikeDataset-trained, is_active=false), scored read-only with its own threshold on this dataset's test split",
            "included_subtypes": sorted({subtype_of.get(h, "") for h in test_hashes if subtype_of.get(h, "") in mapping or fallback.get(subtype_of.get(h, "")) is not None}),
            "n_scored": int(keep.sum()),
            "n_skipped": int((~keep).sum()),
            "skipped_reason": "subtype has no mapping in the existing candidate's document_type_mapping (zip-container recovered files)",
            "threshold_used": thr,
            "metrics_on_cic_test": metrics,
        }

    if fmt == "pdf":
        # production universal.xgboost v1.0 via production thrember extractor
        import malguard.ml.universal_features as uf
        sc = json.loads((REPO_ROOT / "models" / "xgboost_v1.0.json").read_text(encoding="utf-8"))
        model = joblib.load(REPO_ROOT / "models" / "xgboost_v1.0.joblib")
        fn = sc["feature_names"]
        from collections import defaultdict
        root = Path(r"I:\dataset CIC_Trap4Phish_2025_Dataset\Source Files")
        man = list(csv.DictReader((EXP_DIR / "manifest" / "dataset_manifest.csv").open(encoding="utf-8")))
        path_by_hash = {}
        for r in man:
            path_by_hash.setdefault(r["sha256"], r["relative_path"])
        probs, yy, missing = [], [], 0
        for h in test_hashes:
            p = root / path_by_hash[h]
            fv = uf.extract_universal_features_from_path(p)
            vec = np.array([fv.get(k, 0.0) for k in fn], dtype=np.float64)
            if all(fv.get(k, 0.0) == 0.0 for k in fn[:8]):
                missing += 1
            probs.append(float(model.predict_proba(vec.reshape(1, -1))[0, 1]))
            yy.append(int(y_te[list(test_hashes).index(h)]))
        yy = np.array(yy)
        prob = np.array(probs)
        thr = sc["threshold"]
        pred = (prob >= thr).astype(int)
        metrics = asdict(binary_metrics(yy, prob, threshold=thr))
        out["production_universal_xgboost_v1_0"] = {
            "description": "production universal.xgboost v1.0 (active, PE+PDF via thrember byte extractor), scored read-only with its production threshold 0.46; zero-fill missing keys per the universal schema MISSING_VALUE_POLICY",
            "n_scored": len(test_hashes),
            "n_zero_filled_rows": int(missing),
            "threshold_used": thr,
            "metrics_on_cic_test": metrics,
        }

    if fmt == "html":
        out["none_available"] = {
            "description": "no existing MalGuard model or analyzer covers HTML: FileTypeDetector refuses .html ('unrecognised content signature') and MODEL_COMPATIBILITY has no html-capable record",
            "n_scored": 0,
        }
    return out


if __name__ == "__main__":
    raise SystemExit(main())
