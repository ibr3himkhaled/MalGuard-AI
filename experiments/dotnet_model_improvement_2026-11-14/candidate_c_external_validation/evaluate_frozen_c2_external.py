"""External malware validation, step 8: frozen Candidate C2 evaluation on the
newly acquired managed .NET malware holdout.

- Verifies the frozen artifact SHA-256 before and after evaluation.
- Uses the UNMODIFIED production-compatible extraction path (373 PE features +
  96 dotnet_metadata_v1 features = 469; hybrid schema b8183b1021864992).
- Uses the frozen threshold 0.05529586085077469; positive = 1 (malicious).
- Extraction failures / inference failures / abstentions are recorded
  separately and never counted as benign predictions.
- Malware-only metrics: recall/FNR + exact (Clopper-Pearson) binomial CIs.
  No FPR/AUC/precision claims (no benign comparison population in this eval).
- No model, threshold, or schema modification of any kind.
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import joblib
import numpy as np
from scipy.stats import beta

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
CB = BASE / "candidate_b"
CC = BASE / "candidate_c"
EV = BASE / "candidate_c_external_validation"

sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(CB))
sys.path.insert(0, str(CB / "schema"))

from dotnet_metadata_v1 import N_FEATURES, missing_vector  # noqa: E402
from malguard.ml.pe_schema import PE_SCHEMA  # noqa: E402
from malguard.ml.universal_features import extract_raw_features  # noqa: E402
from malguard.ml.pe_features import flatten_pe_features  # noqa: E402
from extractor.extract import extract_features  # noqa: E402

PE_NAMES = list(PE_SCHEMA.feature_names)
THRESHOLD = 0.05529586085077469
ARTIFACT = CC / "candidate_c2" / "candidate_c2_v0.1.0.joblib"
RECORD = CC / "candidate_c2" / "candidate_c2_record.json"

# ---- integrity before ----
rec = json.load(open(RECORD, encoding="utf-8"))
sha_before = hashlib.sha256(ARTIFACT.read_bytes()).hexdigest()
assert sha_before == rec["artifact_sha256"], "C2 artifact hash mismatch BEFORE evaluation"
print("artifact verified before evaluation:", sha_before[:16], "...")

model = joblib.load(ARTIFACT)
print("model loaded; classes_:", model.model.classes_ if hasattr(model, "model") else "?")

manifest = [json.loads(l) for l in open(EV / "external_holdout_manifest.jsonl", encoding="utf-8")]
included = [m for m in manifest if m["inclusion"] == "INCLUDED"]
print("included samples:", len(included))


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> dict:
    lo = 0.0 if k == 0 else beta.ppf(alpha / 2, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(1 - alpha / 2, k + 1, n - k)
    return {"point": k / n if n else None, "ci95_low": float(lo), "ci95_high": float(hi),
            "method": "exact binomial (Clopper-Pearson), two-sided 95%"}


pred_path = EV / "frozen_c2_predictions.jsonl"
results = []
pfile = open(pred_path, "w", encoding="utf-8")
fail = {"extraction_failure": 0, "inference_failure": 0, "abstention": 0}
tp = fn = processed = 0
per_sample_detail = []
for i, m in enumerate(included):
    path = Path(m["path"]) if "path" in m else None
    if path is None:
        # resolve from source cohort
        sub = {"malwarebazaar_dotnet_tag": "malwarebazaar",
               "oosa_managed_dotnet": "orderofsixangles_managed_dotnet",
               "dikediataset": "dikediataset"}[m["source_cohort"]]
        path = Path("D:/MalGuard-ResearchData/dotnet_external_malware") / sub / f"{m['sha256']}.bin"
        if not path.exists():
            path = path.with_suffix(".exe")
    probs = {}
    status = "ok"
    try:
        data = path.read_bytes()
        sink = io.StringIO()
        with redirect_stdout(sink), redirect_stderr(io.StringIO()):
            vec, diag = extract_features(data)
            Xm = vec if diag["ok"] else missing_vector()
            flat = flatten_pe_features(extract_raw_features(data))
            Xp = [float(flat.get(n, 0.0)) for n in PE_NAMES]
        X = np.hstack([np.array(Xp, dtype="<f8"), np.asarray(Xm, dtype="<f8").ravel()])[None, :]
        if X.shape[1] != 469:
            status = "extraction_failure"
            fail["extraction_failure"] += 1
        else:
            p = float(model.predict_proba(X)[:, 1][0])
            probs["p_malicious"] = p
            decided = p >= THRESHOLD
            probs["decided_malicious"] = bool(decided)
            if decided:
                tp += 1
            else:
                fn += 1
            processed += 1
    except Exception as e:  # noqa: BLE001
        status = f"inference_failure:{type(e).__name__}"
        fail["inference_failure"] += 1
        probs["error"] = str(e)[:160]
    row = {"sha256": m["sha256"], "source_cohort": m["source_cohort"], "tier": m["tier"],
           "family": m.get("family"), "machine": m.get("machine"), "is_dll": m.get("is_dll"),
           "obfuscation_name_indicators": m.get("obfuscation_name_indicators", []),
           "status": status, **probs}
    results.append(row)
    pfile.write(json.dumps(row) + "\n")
    if (i + 1) % 50 == 0:
        print(f"{i + 1}/{len(included)} processed={processed} tp={tp} fn={fn} fail={fail}", flush=True)
pfile.close()

n_proc = tp + fn
print(f"FINAL: processed={n_proc} tp={tp} fn={fn} fail={fail}")

# ---- integrity after ----
sha_after = hashlib.sha256(ARTIFACT.read_bytes()).hexdigest()
assert sha_after == rec["artifact_sha256"], "C2 artifact hash mismatch AFTER evaluation"
print("artifact verified after evaluation:", sha_after[:16], "...")

# ---- aggregate evaluations ----
def summarize(rows, tag):
    tp_ = sum(1 for r in rows if r.get("decided_malicious"))
    fn_ = sum(1 for r in rows if r.get("p_malicious") is not None and not r.get("decided_malicious"))
    n_ = tp_ + fn_
    out = {"slice": tag, "n_eligible": len(rows), "n_processed": n_,
           "extraction_or_inference_failures": len(rows) - n_,
           "true_positives": tp_, "false_negatives": fn_,
           "recall": clopper_pearson(tp_, n_) if n_ else None,
           "fnr": clopper_pearson(fn_, n_) if n_ else None}
    if fn_ and n_:
        out["missed_sha256"] = [r["sha256"] for r in rows if r.get("p_malicious") is not None and not r.get("decided_malicious")]
    return out


def sel(rows, **conds):
    out = rows
    for k, v in conds.items():
        if callable(v):
            out = [r for r in out if v(r.get(k))]
        else:
            out = [r for r in out if r.get(k) == v]
    return out


R = [r for r in results if r["status"] == "ok"]
bazaar = [r for r in R if r["source_cohort"] == "malwarebazaar_dotnet_tag"]
oosa = [r for r in R if r["source_cohort"] == "oosa_managed_dotnet"]

eval_out = {
    "evaluation_date": "2026-11-15",
    "model": "candidate_c2_v0.1.0 (FROZEN - unmodified)",
    "artifact_sha256_verified_before_and_after": rec["artifact_sha256"],
    "schema": {"n_features": 469, "pe_features": 373, "meta_features": 96,
               "hybrid_schema_id": "b8183b1021864992", "metadata_schema_id": "2fa0eee5d754d14f"},
    "threshold": THRESHOLD,
    "positive_class": 1,
    "metric_scope": "malware-only external evaluation; recall/FNR with exact binomial CIs only; no FPR/AUC/precision claims",
    "overall": summarize(R, "all_included_managed"),
    "by_cohort": {
        "malwarebazaar": {
            "note": "new hashes from a previously used provenance source - fresh temporal/provider cohort, NOT an independent upstream source",
            "all": summarize(bazaar, "bazaar_all"),
            "i386": summarize([r for r in bazaar if r["machine"] == "I386"], "bazaar_i386"),
            "amd64": summarize([r for r in bazaar if r["machine"] == "AMD64"], "bazaar_amd64"),
            "exe": summarize([r for r in bazaar if not r["is_dll"]], "bazaar_exe"),
            "dll": summarize([r for r in bazaar if r["is_dll"]], "bazaar_dll"),
            "tier_b": summarize(bazaar, "bazaar_tierB"),
        },
        "oosa": {
            "note": "distinct curated distributor, undisclosed upstream provenance; collection-level labels",
            "all": summarize(oosa, "oosa_all"),
            "managed_valid": summarize([r for r in oosa], "oosa_managed_valid"),
            "tier_a_corroborated": summarize([r for r in oosa if r["tier"] == "A"], "oosa_tierA_cross_corroborated"),
            "i386": summarize([r for r in oosa if r["machine"] == "I386"], "oosa_i386"),
            "amd64": summarize([r for r in oosa if r["machine"] == "AMD64"], "oosa_amd64"),
        },
    },
    "by_tier": {
        "tier_a": summarize([r for r in R if r["tier"] == "A"], "tierA_primary"),
        "tier_b": summarize([r for r in R if r["tier"] == "B"], "tierB_diagnostic"),
    },
    "by_family": {},
    "by_obfuscation_indicator": {
        "flagged": summarize([r for r in R if r["obfuscation_name_indicators"]], "obf_flagged"),
        "not_flagged": summarize([r for r in R if not r["obfuscation_name_indicators"]], "obf_not_flagged"),
    },
    "failures": {**fail, "note": "extraction/inference failures are excluded from recall denominators and reported separately; they are never counted as benign predictions"},
}

fam_rows: dict[str, list] = {}
for r in R:
    if r["family"]:
        fam_rows.setdefault(r["family"], []).append(r)
for fam, rows in sorted(fam_rows.items()):
    eval_out["by_family"][fam] = summarize(rows, f"family:{fam}")

json.dump(eval_out, open(EV / "external_detection_evaluation.json", "w", encoding="utf-8"), indent=1)
print("saved external_detection_evaluation.json")
print(json.dumps(eval_out["overall"], indent=1))
print("bazaar recall:", eval_out["by_cohort"]["malwarebazaar"]["all"]["recall"])
print("bazaar amd64 recall:", eval_out["by_cohort"]["malwarebazaar"]["amd64"]["recall"])
print("oosa recall:", eval_out["by_cohort"]["oosa"]["all"]["recall"])
