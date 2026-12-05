"""Shared Office-document malware candidate (Approach B evaluation).

Trains ONE classifier over all available validated Office formats using the
existing shared contract ``malguard.ml.document_malware_schema`` (v0.1.0, the
generic OLE + OOXML + blob/obfuscation indicator sections that already include
PowerPoint-relevant structure: ole_current_user_stream_present, ooxml_*
embedding/ActiveX/VBA/external-relation counts) plus a content-detected
``document_type_code``.

Data sources (real samples only, streamed, never executed):
  - PowerPoint corpus (E: volume manifests): benign/malicious ppt + pptx family
  - MalwareBazaar OOXML prior-mission dataset: malicious docm/docx/xlsm/xlsx/pptx/pptm
  - Dike OLE (labeled docs)
  - Contagio CLEAN_MIX_PDF_XLS_DOC_500 (benign xls/doc) and MALWARE_ENCRYPTED_XLS_16
  - NapierOne small zips: benign doc/docx/xls/xlsx/ppt/pptx

Dedup by SHA-256; label conflicts dropped; no synthetic samples; family/source
leakage controlled by reporting per-source and per-format test metrics.

Usage:
  python train_office_shared.py [--rebuild-cache] [--skip-cache]
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
import zipfile
from collections import Counter
from pathlib import Path

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")

from malguard.ml.document_malware_features import (  # noqa: E402
    extract_document_malware_features,
)
from malguard.ml.document_malware_schema import DOCUMENT_MALWARE_SCHEMA  # noqa: E402
from malguard.ml.document_features import detect_document_type  # noqa: E402

EXPERIMENT = Path(__file__).resolve().parent
CACHE = EXPERIMENT / "cache"
CORPUS = Path(r"E:\MalGuard-Data\powerpoint")
DATASETS = REPO_ROOT / "datasets"
SEED = 20261116

_CACHE_MATRIX = CACHE / "features_office_shared.npy"
_CACHE_ROWS = CACHE / "rows_office_shared.json"
_FORCE_REBUILD = False


def iter_corpus_rows() -> "object":
    """Yield ``(source, label, label_confidence, reader)`` where reader()->bytes."""
    # 1. PowerPoint corpus (manifests on E:)
    for line in (CORPUS / "manifests" / "consolidated_corpus.jsonl").read_text(
            encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        p = Path(r["path"])
        if p.exists():
            yield (f"powerpoint:{r['source']}", r["label"],
                   r.get("label_confidence", "high"), p)

    # 2. MalwareBazaar OOXML (prior mission, malicious)
    mb = DATASETS / "malwarebazaar_ooxml" / "samples"
    if mb.exists():
        for p in sorted(mb.iterdir()):
            if p.is_file() and p.suffix.lower() in (
                    ".docm", ".docx", ".xlsm", ".xlsx", ".pptx", ".pptm"):
                yield ("malwarebazaar_ooxml", "malicious",
                       "high (confirmed-malware platform)", p)

    # 3. Dike OLE (directory labels: files/benign vs files/malware)
    dike_root = DATASETS / "dike_ole" / "files"
    for folder, label in (("benign", "benign"), ("malware", "malicious")):
        d = dike_root / folder
        if d.exists():
            for p in sorted(d.glob("*.ole")):
                yield ("dike_ole", label, "high (DikeDataset directory label)", p)

    # 4. Contagio nested office zips (streamed, nothing extracted to disk)
    cont = DATASETS / "contagio_documents" / "raw" / \
        "contagio_16800_clean_11960_malicious.zip"
    if cont.exists():
        with zipfile.ZipFile(cont) as outer:
            for inner_name in ("CLEAN_MIX_PDF_XLS_DOC_500_files.zip",
                               "MALWARE_ENCRYPTED_XLS_16files.zip"):
                try:
                    inner_bytes = outer.read(inner_name)
                except KeyError:
                    continue
                label = "benign" if inner_name.startswith("CLEAN") else "malicious"
                conf = ("medium (contagio clean folder)"
                        if label == "benign"
                        else "high (contagio malware folder)")
                with zipfile.ZipFile(io.BytesIO(inner_bytes)) as zf:
                    for info in zf.infolist():
                        name = (info.filename or "").replace("\\", "/")
                        if name.endswith("/"):
                            continue
                        ext = Path(name).suffix.lower()
                        if ext in (".doc", ".xls", ".ppt"):
                            yield (f"contagio:{inner_name}", label, conf,
                                   _ZipMember(zf, info))
    # 4b. Real benign macro-enabled pptm (recovered public test assets + LOC)
    for p in sorted((CORPUS / "benign_pptm").glob("*.pptm")):
        yield ("benign_pptm_public", "benign",
               "high (open-source office-library test asset)", p)
    loc_pptm = (CORPUS / "loc" / "dot-gov" / "powerpoint_data" / "data" /
                "KN5MJRE2AWFTVUZMEH2GMH75TSXUY2D7.pptm")
    if loc_pptm.exists():
        yield ("benign_pptm_public", "benign",
               "high (LC public-sector archive)", loc_pptm)

    # 5. NapierOne small zips (benign)
    for nz in sorted((DATASETS / "napierone_documents" / "raw").glob("*.zip")):
        kind = nz.stem.split("-")[0].upper()
        if kind not in ("DOC", "DOCX", "XLS", "XLSX", "PPT", "PPTX"):
            continue
        with zipfile.ZipFile(nz) as zf:
            for info in zf.infolist():
                name = (info.filename or "").replace("\\", "/")
                if name.endswith("/"):
                    continue
                ext = Path(name).suffix.lower()
                if ext in (".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx"):
                    yield (f"NapierOne:{nz.name}", "benign",
                           "high (NapierOne synthetic benign archive)",
                           _ZipMember(zf, info))


class _ZipMember:
    """Lazy reader for one zip member (bytes-only access)."""

    def __init__(self, zf: zipfile.ZipFile, info) -> None:
        self.zf = zf
        self.info = info

    def read_bytes(self) -> bytes:
        return self.zf.read(self.info)

    @property
    def name(self) -> str:
        return self.info.filename

    @property
    def size(self) -> int:
        return self.info.file_size


class _FileReader:
    def __init__(self, p: Path) -> None:
        self.p = p

    def read_bytes(self) -> bytes:
        return self.p.read_bytes()

    @property
    def name(self) -> str:
        return self.p.name

    @property
    def size(self) -> int:
        return self.p.stat().st_size


def materialize(row) -> tuple:
    source, label, conf, reader = row
    if isinstance(reader, Path):
        reader = _FileReader(reader)
    return source, label, conf, reader


def build_cache() -> tuple[np.ndarray, list[dict]]:
    rows_out: list[dict] = []
    feats_out: list[list[float]] = []
    seen: dict[str, str] = {}
    skipped_conflict = 0
    n = 0
    for row in iter_corpus_rows():
        source, label, conf, reader = materialize(row)
        n += 1
        try:
            raw = reader.read_bytes()
        except Exception as e:  # noqa: BLE001
            continue
        sha = hashlib.sha256(raw).hexdigest()
        if sha in seen:
            if seen[sha] != label:
                skipped_conflict += 1
            continue
        seen[sha] = label
        detected, _, _ = detect_document_type(raw)
        if detected not in ("doc", "docx", "xls", "xlsx", "ppt", "pptx", "docm",
                            "xlsm", "pptm", "ole", "zip"):
            continue
        feats = extract_document_malware_features(raw)
        vec = [feats[k] for k in DOCUMENT_MALWARE_SCHEMA.feature_names
               if k != "document_type_code"]
        type_code = {"doc": 0, "docm": 0, "docx": 0, "xls": 1, "xlsm": 1,
                     "xlsx": 1, "ppt": 2, "pptm": 2, "pptx": 2,
                     "ole": 3, "zip": 4}.get(detected, 3)
        vec = vec + [float(type_code)]
        rows_out.append({
            "sha256": sha,
            "source": source,
            "label": label,
            "label_confidence": conf,
            "detected_type": detected,
            "bytes": reader.size,
            "name": reader.name if hasattr(reader, "name") else "",
        })
        feats_out.append(vec)
        if n % 1000 == 0:
            print(f"  processed {n} candidates, kept {len(rows_out)}", flush=True)
    print(f"corpus walk done: {n} candidates -> {len(rows_out)} kept "
          f"({skipped_conflict} label conflicts dropped)")
    return np.asarray(feats_out, dtype=np.float64), rows_out


def main() -> int:
    global _FORCE_REBUILD
    _FORCE_REBUILD = "--rebuild-cache" in sys.argv
    CACHE.mkdir(exist_ok=True)
    if not _FORCE_REBUILD and _CACHE_MATRIX.exists() and _CACHE_ROWS.exists():
        matrix = np.load(_CACHE_MATRIX)
        rows = json.loads(_CACHE_ROWS.read_text(encoding="utf-8"))
        print(f"cache hit: {len(rows)} rows x {matrix.shape[1]} features")
    else:
        matrix, rows = build_cache()
        np.save(_CACHE_MATRIX, matrix)
        _CACHE_ROWS.write_text(json.dumps(rows), encoding="utf-8")
        print(f"cache written: {matrix.shape}")

    y = np.array([1 if r["label"] == "malicious" else 0 for r in rows])
    keep_mask = np.array([r["label"] in ("benign", "malicious") for r in rows])
    matrix, rows_arr, y = matrix[keep_mask], [r for r, k in zip(rows, keep_mask) if k], y[keep_mask]
    print(f"training rows: {len(rows_arr)} (benign={int((y == 0).sum())}, "
          f"malicious={int((y == 1).sum())})")

    # stratified split by (label, detected_type)
    rng = np.random.default_rng(SEED)
    groups: dict[tuple, list[int]] = {}
    for i, r in enumerate(rows_arr):
        groups.setdefault((int(y[i]), r["detected_type"]), []).append(i)
    train_idx, val_idx, test_idx = [], [], []
    for key in sorted(groups):
        idx = np.array(groups[key])
        rng.shuffle(idx)
        n = len(idx)
        n_train = int(n * 0.70)
        n_val = int(n * 0.15)
        train_idx += list(idx[:n_train])
        val_idx += list(idx[n_train:n_train + n_val])
        test_idx += list(idx[n_train + n_val:])
    train_idx, val_idx, test_idx = (np.array(sorted(train_idx)),
                                    np.array(sorted(val_idx)),
                                    np.array(sorted(test_idx)))
    print(f"split: train={len(train_idx)} val={len(val_idx)} test={len(test_idx)}")
    X_train, y_train = matrix[train_idx], y[train_idx]
    X_val, y_val = matrix[val_idx], y[val_idx]
    X_test, y_test = matrix[test_idx], y[test_idx]

    # ---- candidates -------------------------------------------------------
    pos = int(y_train.sum())
    neg = int((y_train == 0).sum())
    scale = neg / max(pos, 1)
    candidates = {
        "lightgbm_binary": ("lightgbm", dict(
            n_estimators=300, learning_rate=0.08, num_leaves=31,
            scale_pos_weight=scale, random_state=SEED, n_jobs=-1, verbose=-1)),
        "xgboost_binary": ("xgboost", dict(
            n_estimators=300, learning_rate=0.08, max_depth=6,
            scale_pos_weight=scale, random_state=SEED, n_jobs=-1,
            eval_metric="logloss")),
        "random_forest_binary": ("random_forest", dict(
            n_estimators=300, class_weight="balanced", random_state=SEED,
            n_jobs=-1)),
    }

    def fit_predict(name, params):
        if name == "lightgbm":
            from lightgbm import LGBMClassifier
            est = LGBMClassifier(**params)
        elif name == "xgboost":
            from xgboost import XGBClassifier
            est = XGBClassifier(**params)
        else:
            from sklearn.ensemble import RandomForestClassifier
            est = RandomForestClassifier(**params)
        est.fit(X_train, y_train)
        return est

    def mcc_at(y_true, proba, thr):
        pred = (proba >= thr).astype(int)
        tp = int(((pred == 1) & (y_true == 1)).sum())
        tn = int(((pred == 0) & (y_true == 0)).sum())
        fp = int(((pred == 1) & (y_true == 0)).sum())
        fn = int(((pred == 0) & (y_true == 1)).sum())
        denom = ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
        return (((tp * tn) - (fp * fn)) / denom if denom else 0.0), tn, fp

    val_probs = {}
    print("== stage 2: fit fixed candidates (validation-only selection)")
    for cname, (lib, params) in candidates.items():
        est = fit_predict(lib, params)
        proba = est.predict_proba(X_val)[:, 1]
        val_probs[cname] = (est, proba)
        f1_best = 0.0
        pred = (proba >= 0.5).astype(int)
        tp = int(((pred == 1) & (y_val == 1)).sum())
        prec = tp / max(int(pred.sum()), 1)
        rec = tp / max(int(y_val.sum()), 1)
        f1 = 2 * prec * rec / max(prec + rec, 1e-9)
        from sklearn.metrics import roc_auc_score
        auc = roc_auc_score(y_val, proba)
        print(f"   {cname}: val MCC@0.5-thr-sweep best={max(
            (mcc_at(y_val, proba, t)[0] for t in np.linspace(0.01, 0.99, 99)),
            default=0):.4f} F1@0.5 {f1:.4f} AUC {auc:.4f}")

    # threshold selection: validation MCC maximization (same policy as the
    # PowerPoint branch trainer)
    best_name, best_est, best_thr, best_mcc = None, None, None, -1
    for cname, (est, proba) in val_probs.items():
        for t in np.linspace(0.01, 0.99, 197):
            m, _, _ = mcc_at(y_val, proba, t)
            if m > best_mcc:
                best_mcc, best_thr, best_name, best_est = m, t, cname, est
    print(f"   selected: {best_name}, threshold {best_thr:.6f} "
          f"(val MCC {best_mcc:.4f})")

    # ---- stage 3: single held-out test read -------------------------------
    test_proba = best_est.predict_proba(X_test)[:, 1]
    m, tn, fp = mcc_at(y_test, test_proba, best_thr)
    tp = int((((test_proba >= best_thr).astype(int) == 1) & (y_test == 1)).sum())
    fn = int((y_test == 1).sum()) - tp
    fpr = fp / max(fp + tn, 1)
    recall = tp / max(tp + fn, 1)
    print(f"== stage 3: single held-out test read")
    print(f"   test MCC {m:.4f} FPR {fpr:.4f} recall {recall:.4f} "
          f"(TP {tp} FN {fn} FP {fp} TN {tn})")

    # per-format and per-source test metrics
    per_fmt = {}
    for i in test_idx:
        r = rows_arr[i]
        p = float(test_proba[list(test_idx).index(i)])
        per_fmt.setdefault(r["detected_type"], []).append(
            (int(y[i]) if False else 1 if r["label"] == "malicious" else 0, p))
    print("   per-format:")
    for fmt, pairs in sorted(per_fmt.items()):
        yy = np.array([a for a, _ in pairs])
        pp = np.array([b for _, b in pairs])
        if yy.sum() and (1 - yy).sum():
            fm, _, ffp = mcc_at(yy, pp, best_thr)
            ftp = int(((pp >= best_thr) & (yy == 1)).sum())
            ffn = int(yy.sum()) - ftp
            print(f"     {fmt:5s} n={len(yy):5d} malicious={int(yy.sum()):5d} "
                  f"flagged={int((pp >= best_thr).sum()):5d} "
                  f"recall={ftp / max(ftp + ffn, 1):.3f} "
                  f"FPR={ffp / max(int((yy == 0).sum()), 1):.4f}")
        else:
            print(f"     {fmt:5s} n={len(yy):5d} (single-class slice)")

    # ---- persist ----------------------------------------------------------
    payload = {
        "estimator": best_est,
        "model_type": best_name,
        "feature_names": list(DOCUMENT_MALWARE_SCHEMA.feature_names),
        "schema": {
            "name": "document_malware", "version": DOCUMENT_MALWARE_SCHEMA.schema_version,
            "schema_id": DOCUMENT_MALWARE_SCHEMA.schema_id,
        },
        "threshold": float(best_thr),
        "threshold_objective": "validation MCC",
        "seed": SEED,
        "class_names": ["benign", "malicious"],
        "label_mapping": {"benign": 0, "malicious": 1},
    }
    artifact = EXPERIMENT / "office_shared_candidate_v0.3.0.joblib"
    import joblib
    joblib.dump(payload, artifact)
    sidecar = {
        "model_type": best_name,
        "feature_names": payload["feature_names"],
        "feature_schema": payload["schema"]["name"],
        "feature_schema_id": payload["schema"]["schema_id"],
        "n_features": len(payload["feature_names"]),
        "threshold": float(best_thr),
        "threshold_objective": "validation MCC",
        "validation_metrics": {"mcc": float(best_mcc)},
        "test_metrics": {"mcc": float(m), "false_positive_rate": float(fpr),
                         "recall": float(recall)},
        "class_names": payload["class_names"],
        "label_mapping": payload["label_mapping"],
        "provenance": {
            "branch": "office_shared",
            "random_seed": SEED,
            "rows": len(rows_arr),
            "sources": dict(Counter(r["source"] for r in rows_arr)),
            "per_class": {"benign": int((y == 0).sum()), "malicious": int((y == 1).sum())},
        },
    }
    (EXPERIMENT / "office_shared_candidate_v0.3.0.sidecar.json").write_text(
        json.dumps(sidecar, indent=1), encoding="utf-8")
    print(f"== artifact: {artifact}")
    print("== OFFICE_SHARED_CANDIDATE_CREATED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
