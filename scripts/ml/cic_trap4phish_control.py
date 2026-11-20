"""Control experiment: does the near-perfect Word/Excel result survive when
benign and malicious samples share the SAME container format?

    python -m scripts.ml.cic_trap4phish_control

Hypothesis being tested: the full word/excel models may separate classes
trivially through container format (benign = 100% OOXML zip; malicious include
.doc/.xls/CFB/encrypted OLE), i.e. "OLE magic = malicious" rather than genuine
content discrimination. The control retrains on same-subtype subsets:

  word: benign .docx  vs  malicious OOXML .docx (zip container with
        [Content_Types].xml)
  excel: benign .xlsx  vs  malicious OOXML .xlsx

Same protocol: hash-dedup, conflict exclusion, stratified 70/15/15 split
(different seeds from the main run), fixed xgboost config, validation-MCC
threshold, single test read.
"""

from __future__ import annotations

import csv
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

from malguard.ml.training.binary_metrics import binary_metrics, select_threshold  # noqa: E402

EXP_DIR = REPO_ROOT / "experiments" / "cic_trap4phish_2025"
FEATURES_DIR = EXP_DIR / "features"
EVAL_DIR = EXP_DIR / "evaluation"
TRAINING_DIR = EXP_DIR / "training"

SEED = 20261112
SPLIT_FRACTIONS = {"train": 0.70, "validation": 0.15, "test": 0.15}
LABEL_MAPPING = {"benign": 0, "malicious": 1}


def deterministic_split(hashes: list[str], seed: int) -> dict[str, str]:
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


def balanced_weights(y):
    counts = Counter(y.tolist())
    n = len(y)
    return np.array([n / (2.0 * counts[int(v)]) for v in y])


def main() -> int:
    manifest = list(csv.DictReader((EXP_DIR / "manifest" / "dataset_manifest.csv").open(encoding="utf-8")))
    label_by_hash: dict[str, set[str]] = {}
    detected_by_hash: dict[str, str] = {}
    ext_by_hash: dict[str, set[str]] = {}
    for r in manifest:
        label_by_hash.setdefault(r["sha256"], set()).add(r["label"])
        detected_by_hash.setdefault(r["sha256"], r["detected_file_type"])
        ext_by_hash.setdefault(r["sha256"], set()).add(r["extension"])
    conflict_hashes = {h for h, labs in label_by_hash.items() if len(labs) > 1}

    vecs = dict(np.load(FEATURES_DIR / "document_malware_features.npz", allow_pickle=False))
    hash_index = {str(h): i for i, h in enumerate(vecs["sha256"])}

    rows = list(csv.DictReader((FEATURES_DIR / "feature_rows.csv").open(encoding="utf-8")))
    fmt_of = {}
    for r in rows:
        fmt_of.setdefault(r["sha256"], r["format"])

    reports = {}
    controls = {
        # benign ext (with dot), malicious requires true OOXML zip structure
        "word": (".docx", "ooxml"),
        "excel": (".xlsx", "ooxml"),
    }
    for fmt, (benign_ext, mal_detected) in controls.items():
        members, labels = [], []
        for h, i in hash_index.items():
            if fmt_of.get(h) != fmt or h in conflict_hashes:
                continue
            labs = label_by_hash[h]
            if len(labs) != 1:
                continue
            lab = next(iter(labs))
            if lab == "benign":
                if benign_ext not in ext_by_hash[h]:
                    continue
            else:
                if detected_by_hash[h] != mal_detected:
                    continue
            members.append(h)
            labels.append(LABEL_MAPPING[lab])
        if len(set(labels)) < 2 or len(members) < 100:
            reports[fmt] = {
                "control": f"{fmt}: benign {benign_ext} (OOXML zip) vs malicious same-container OOXML",
                "unique_samples": len(members),
                "feasible": False,
                "evidence": "no same-container malicious subset exists (see dataset_inventory findings)",
            }
            print(fmt, "control infeasible: members =", len(members))
            continue
        y = np.array(labels)
        X = vecs["X"][[hash_index[h] for h in members]]
        # constant document_type_code per control (same-subtype design)
        X_full = np.column_stack([X, np.full(len(members), 1.0 if fmt == "word" else 7.0)])

        split_assign: dict[str, str] = {}
        for lab in (0, 1):
            idxs = [i for i, v in enumerate(y) if v == lab]
            split_assign.update(deterministic_split([members[i] for i in idxs], SEED + (0 if lab == 0 else 1)))
        idx_train = np.array([i for i, h in enumerate(members) if split_assign[h] == "train"])
        idx_val = np.array([i for i, h in enumerate(members) if split_assign[h] == "validation"])
        idx_test = np.array([i for i, h in enumerate(members) if split_assign[h] == "test"])
        X_tr, y_tr = X_full[idx_train], y[idx_train]
        X_val, y_val = X_full[idx_val], y[idx_val]
        X_te, y_te = X_full[idx_test], y[idx_test]

        from xgboost import XGBClassifier
        model = XGBClassifier(
            n_estimators=300, max_depth=6, learning_rate=0.1, subsample=0.9,
            colsample_bytree=0.9, reg_lambda=1.0, eval_metric="logloss",
            tree_method="hist", random_state=SEED, n_jobs=-1,
        )
        model.fit(X_tr, y_tr, sample_weight=balanced_weights(y_tr), eval_set=[(X_val, y_val)], verbose=False)
        val_prob = model.predict_proba(X_val)[:, 1]
        choice = select_threshold(y_val, val_prob, objective=lambda t, yp=val_prob, yv=y_val: binary_metrics(yv, yp, threshold=float(t)).mcc, name="mcc")
        thr = float(choice.value)
        test_prob = model.predict_proba(X_te)[:, 1]
        m = asdict(binary_metrics(y_te, test_prob, threshold=thr))

        # which features carry the split?
        fi = model.feature_importances_.tolist()
        from malguard.ml.document_malware_schema import REQUIRED_KEYS
        names = list(REQUIRED_KEYS) + ["document_type_code"]
        top = sorted(zip(names, fi), key=lambda kv: -kv[1])[:12]

        reports[fmt] = {
            "control": f"{fmt}: benign {benign_ext} (OOXML zip) vs malicious same-container OOXML",
            "unique_samples": len(members),
            "train_n": int(len(idx_train)), "val_n": int(len(idx_val)), "test_n": int(len(idx_test)),
            "test_benign": int((y_te == 0).sum()), "test_malicious": int((y_te == 1).sum()),
            "threshold": thr,
            "test_metrics": m,
            "top_features": [{"feature": k, "gain_share": round(float(v), 4)} for k, v in top],
        }
        print(fmt, "n=", len(members), "test acc:", round(m["accuracy"], 4), "mcc:", round(m.get("mcc", 0), 4))
        print("  top:", [(k, round(v, 3)) for k, v in top[:6]])

    (EVAL_DIR / "same_container_control.json").write_text(
        json.dumps({"run_utc": datetime.now(timezone.utc).isoformat(), "seed": SEED, "controls": reports}, indent=2, default=float),
        encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
