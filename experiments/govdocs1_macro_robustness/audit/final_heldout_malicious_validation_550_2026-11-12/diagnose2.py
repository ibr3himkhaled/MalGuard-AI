import csv, hashlib, json, pickle, sys
from pathlib import Path
import numpy as np, joblib
REPO = Path(r"D:\MalGuard")
sys.path.insert(0, str(REPO))
from malguard.ml.document_malware_schema import FEATURE_NAMES
CANON = list(FEATURE_NAMES)[:88]
REPAIR = REPO / "experiments" / "govdocs1_macro_robustness" / "repair_v2"
AUD = REPO / "experiments" / "govdocs1_macro_robustness" / "audit" / "final_heldout_malicious_validation_550_2026-11-12"
CACHE = REPAIR / "cache"
path_index = pickle.load((CACHE / "cic_path_index.pkl").open("rb"))
cic_man = list(csv.DictReader((REPO / "experiments" / "cic_trap4phish_2025" / "manifest" / "dataset_manifest.csv").open(encoding="utf-8")))
cic_by_sha = {}
for r in cic_man:
    cic_by_sha.setdefault(r["sha256"].lower(), []).append(r)
mal_test = [r["sha256"] for r in csv.DictReader((AUD / "malicious_test_550_manifest.csv").open(encoding="utf-8"))]
from malguard.ml.document_malware_features import extract_document_malware_features
X = []
for h in mal_test:
    r = cic_by_sha[h][0]
    p = path_index[Path(r["relative_path"]).name.lower()][0]
    b = Path(p).read_bytes()
    assert hashlib.sha256(b).hexdigest() == h
    f = extract_document_malware_features(b)
    X.append([float(f[k]) for k in CANON])
X = np.asarray(X)
res = {}
for pth in sorted((REPAIR / "model").glob("*.joblib")):
    a = joblib.load(pth)
    if a["family"] != "excel":
        continue
    ci = [CANON.index(k) for k in a["feature_names"]]
    diffs = []
    probs = []
    for rep in range(3):
        pr = a["estimator"].predict_proba(X[:, ci])[:, 1]
        probs.append(pr)
    m = max(float(np.abs(probs[i] - probs[0]).max()) for i in range(1, 3))
    # also check row-shuffled batch vs single-row predictions (batch-invariance)
    order = np.random.RandomState(0).permutation(len(X))
    pr_shuf = a["estimator"].predict_proba(X[order][:, ci])[:, 1]
    inv = np.empty_like(order); inv[order] = np.arange(len(order))
    m2 = float(np.abs(pr_shuf[inv] - probs[0]).max())
    res[pth.stem] = {"repeat_maxdiff": m, "batch_invariance_maxdiff": m2}
    print(f"{pth.stem}: repeat_maxdiff={m:.3e} batch_invariance_maxdiff={m2:.3e}")
(AUD / "inference_determinism_probe.json").write_text(json.dumps(res, indent=2))
print("saved inference_determinism_probe.json")
