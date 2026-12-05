"""Phase 6: INDEPENDENT evaluation of pptx_candidate v0.5.0 vs v0.6.0.

Holdout sets (none of these files appear in either model's training data):
  - benign: benign_macro_holdout_manifest.jsonl (17 files: 15 pptm + 2 potm)
  - malicious: independent_malicious_manifest.jsonl (~67 files: pptm/ppam/pptx)
All scores from the frozen sidecar threshold of each model artifact.
Per-format metrics + Wilson 95% CIs for the benign FPR.
"""
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")
import joblib  # noqa: E402
from malguard.ml.powerpoint_features import extract_pptx_features  # noqa: E402

EXP = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion")
MODELS = {
    "v0.5.0": (Path(r"D:\MalGuard\experiments\powerpoint_model"
                    r"\pptx_candidate_v0.5.0.joblib"),
               0.5258467245269347),
    "v0.6.0": (Path(r"D:\MalGuard\experiments\powerpoint_model"
                    r"\pptx_candidate_v0.6.0.joblib"), None),
}

ben_hold = [json.loads(l) for l in Path(
    r"E:\MalGuard-Data\powerpoint\manifests"
    r"\benign_macro_holdout_manifest.jsonl").read_text(
    encoding="utf-8").splitlines() if l.strip()]
mal_hold = [json.loads(l) for l in (EXP / "independent_malicious_manifest.jsonl")
            .read_text(encoding="utf-8").splitlines() if l.strip()]
print(f"independent benign holdout: {len(ben_hold)} "
      f"({sum(1 for r in ben_hold if r['structural_format'] == 'pptm')} pptm, "
      f"{sum(1 for r in ben_hold if r['structural_format'] == 'potm')} potm)")
print(f"independent malicious: {len(mal_hold)} "
      f"({dict((k, sum(1 for r in mal_hold if r['structural_format'] == k)) for k in {'pptm', 'ppam', 'pptx'})})")

# the benign pptm manifest files are NOT holdout (6 in training since v0.5.0)
excluded_in_sample = [json.loads(l) for l in Path(
    r"E:\MalGuard-Data\powerpoint\manifests\benign_pptm_manifest.jsonl")
    .read_text(encoding="utf-8").splitlines() if l.strip()]


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    den = 1 + z * z / n
    center = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return center - half, center + half


def score(model_key: str, path: Path, threshold: float):
    payload = joblib.load(MODELS[model_key][0])
    est = payload["estimator"]
    feat_names = payload["feature_names"]
    feats = extract_pptx_features(path.read_bytes())
    vec = [feats[k] for k in feat_names]
    return float(est.predict_proba([vec])[0][1])


def metrics(y, p, thr):
    y, p = list(y), list(p)
    tp = sum(1 for a, b in zip(y, p) if a == 1 and b >= thr)
    tn = sum(1 for a, b in zip(y, p) if a == 0 and b < thr)
    fp = sum(1 for a, b in zip(y, p) if a == 0 and b >= thr)
    fn = sum(1 for a, b in zip(y, p) if a == 1 and b < thr)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-9)
    fpr = fp / max(fp + tn, 1)
    fnr = fn / max(tp + fn, 1)
    denom = ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
    mcc = ((tp * tn) - (fp * fn)) / denom if denom else 0.0
    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn, "precision": prec,
            "recall": rec, "f1": f1, "fpr": fpr, "fnr": fnr, "mcc": mcc}


def evaluate(model_key: str, threshold: float):
    print(f"\n===== pptx_candidate {model_key} (threshold {threshold:.6f})")
    out = {"threshold": threshold}
    yb, pb, fb = [], [], []
    for r in ben_hold:
        p = score(model_key, Path(r["path"]), threshold)
        yb.append(0)
        pb.append(p)
        flag = p >= threshold
        fb.append(flag)
        print(f"  benign {r['structural_format']:4s} p={p:.4f} "
              f"{'FLAG' if flag else 'ok   '} "
              f"{Path(r['path']).name[:52]} [{r['source_group'][:28]}]")
    ben_fpr = metrics(yb, pb, threshold)
    lo, hi = wilson(ben_fpr["fp"], len(yb))
    ben_fpr["fpr_ci95"] = [lo, hi]
    print(f"  benign slice: FP={ben_fpr['fp']}/{len(yb)} "
          f"FPR={ben_fpr['fpr']:.4f} CI95=[{lo:.4f},{hi:.4f}]")
    # per benign format
    for fmt in sorted({r["structural_format"] for r in ben_hold}):
        idx = [i for i, r in enumerate(ben_hold)
               if r["structural_format"] == fmt]
        f = metrics([0] * len(idx), [pb[i] for i in idx], threshold)
        print(f"  benign {fmt}: FP={f['fp']}/{len(idx)}")
    ym, pm = [], []
    for r in mal_hold:
        p = score(model_key, Path(r["path"]), threshold)
        ym.append(1)
        pm.append(p)
    mal = metrics(ym, pm, threshold)
    lo, hi = wilson(mal["fn"], len(ym))
    mal["recall_ci95"] = [1 - hi, 1 - lo]
    print(f"  malicious slice: TP={mal['tp']} FN={mal['fn']} of {len(ym)} "
          f"recall={mal['recall']:.4f} CI95=[{mal['recall_ci95'][0]:.4f},"
          f"{mal['recall_ci95'][1]:.4f}] MCC={mal['mcc']:.4f} "
          f"precision={mal['precision']:.4f}")
    for fmt in sorted({r["structural_format"] for r in mal_hold}):
        idx = [i for i, r in enumerate(mal_hold)
               if r["structural_format"] == fmt]
        f = metrics([1] * len(idx), [pm[i] for i in idx], threshold)
        print(f"  malicious {fmt}: TP={f['tp']} FN={f['fn']} "
              f"recall={f['recall']:.4f} (n={len(idx)})")
    # combined
    comb = metrics(yb + ym, pb + pm, threshold)
    print(f"  combined: MCC={comb['mcc']:.4f} F1={comb['f1']:.4f} "
          f"PR-AUC approx (not computed here)")
    out.update({"benign": ben_fpr, "benign_probs": pb, "malicious": mal,
                "malicious_probs": pm, "n_benign": len(yb), "n_mal": len(ym)})
    return out


results = {}
for key, (art, thr) in MODELS.items():
    if not art.exists():
        print(f"{key}: artifact missing, skipping")
        continue
    if thr is None:
        side = json.loads(Path(str(art).replace(".joblib", ""))
                          .with_suffix("").parent.joinpath(
            "pptx_candidate.sidecar.json").read_text(encoding="utf-8"))
        thr = side["threshold"]
    results[key] = evaluate(key, thr)

(EXP / "independent_evaluation.json").write_text(
    json.dumps(results, indent=1), encoding="utf-8")
print("\nindependent_evaluation.json written")
