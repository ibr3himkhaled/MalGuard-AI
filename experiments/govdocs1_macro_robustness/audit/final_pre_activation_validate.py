"""Final pre-activation validation of the legacy_excel macro_benign_included candidate.
Read-only over all artifacts and datasets. Static analysis only.
Evidence -> experiments/govdocs1_macro_robustness/audit/final_pre_activation_2026-11-12/
"""
import csv, json, sys, time, hashlib, struct, zipfile, io, math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import joblib

REPO = Path(r"D:\MalGuard")
BASE = Path(r"E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB")
QUAR = BASE / "quarantine"
FOLLOWUP = REPO / "experiments" / "govdocs1_pilot" / "audit" / "followup_2026-11-12"
EXP = REPO / "experiments" / "govdocs1_macro_robustness"
OUT = EXP / "audit" / "final_pre_activation_2026-11-12"
OUT.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(REPO))
from malguard.ml.document_malware_features import extract_document_malware_features  # noqa: E402

VARIANT = "macro_benign_included"
ART_PATH = EXP / "model" / f"govdocs1_macro_robustness_legacy_excel_{VARIANT}_candidate.joblib"
art = joblib.load(ART_PATH)
results_prev = json.load((EXP / "ablation_and_robustness_results.json").open(encoding="utf-8"))
prev_rob = results_prev["robustness"]

evidence = {"date": "2026-11-12", "variant": VARIANT, "artifact": str(ART_PATH),
            "is_active_in_artifact": art.get("is_active"), "threshold": art["threshold"],
            "n_features_declared": art["n_features"]}
print("artifact:", art["name"], "| is_active:", art["is_active"], "| thr:", art["threshold"])

# ------------------------------------------------------------------ helpers
def sha256_file(p):
    h = hashlib.sha256()
    with Path(p).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def extract(path):
    return extract_document_malware_features(Path(path).read_bytes())

def vec_stats(v, keys):
    arr = np.asarray([float(v[k]) for k in keys])
    return arr

# ==================================================================
# 1) FEATURE EXTRACTION SANITY CHECK
# ==================================================================
inv = list(csv.DictReader((BASE / "manifests" / "file_inventory.csv").open(encoding="utf-8")))
inv_xls_cfb_benign = [r for r in inv if r["declared_ext"] == ".xls" and r["detected_container"] == "ole_cfb"
                      and r["label"] == "provisional_benign_candidate"]
mac_rows = list(csv.DictReader((FOLLOWUP / "macro_population_inventory.csv").open(encoding="utf-8")))
mac_benign_xls = [r for r in mac_rows if r["declared_ext"] == ".xls" and r["container"] == "ole_cfb"
                  and "vba" in r["macro_techs"] and (int(r["n_suspicious_hits"] or 0) == 0)]

cic_root = Path(r"I:\dataset CIC_Trap4Phish_2025_Dataset\Source Files\Excel\Malicious_Excel")
cic_man = list(csv.DictReader((REPO / "experiments" / "cic_trap4phish_2025" / "manifest" / "dataset_manifest.csv").open(encoding="utf-8")))
mal_xls_manifest = [r for r in cic_man if r["format_folder"] == "excel" and r["label"] == "malicious"
                    and r["detected_file_type"] in ("ole_cfb", "legacy_office")]
# resolve actual malicious .xls files on disk
mal_files = []
by_sha = {}
for p in cic_root.rglob("*.xls*"):
    by_sha[p.name] = p
sha_to_path = {}
for p in cic_root.rglob("*"):
    if p.is_file():
        sha_to_path.setdefault(p.name.lower(), p)

sanity = {"groups": {}}
KEYS = None
groups = [
    ("macro_free_xls", inv_xls_cfb_benign[:6], None),
    ("benign_macro_xls", mac_benign_xls[:6], QUAR),
]
for gname, rows, prefix in groups:
    recs = []
    for r in rows:
        path = r["file"] if prefix is None else prefix / r["file"]
        try:
            f1 = extract(path)
            if KEYS is None:
                KEYS = sorted(f1)
            v1 = vec_stats(f1, KEYS)
            f2 = extract(path)
            v2 = vec_stats(f2, KEYS)
            rec = {"file": str(path), "sha256": r.get("sha256", ""), "size": Path(path).stat().st_size,
                   "n_features": len(KEYS), "deterministic": bool(np.array_equal(v1, v2)),
                   "n_nan": int(np.isnan(v1).sum()), "n_inf": int(np.isinf(v1).sum()),
                   "n_nonzero": int((v1 != 0).sum()), "all_zero": bool((v1 == 0).all()),
                   "top_features": {KEYS[i]: float(v1[i]) for i in np.argsort(-np.abs(v1))[:6]}}
        except Exception as e:
            rec = {"file": str(path), "error": f"{type(e).__name__}: {e}"[:150]}
        recs.append(rec)
    sanity["groups"][gname] = {"n": len(recs), "records": recs}
    print(gname, "done", flush=True)

# malicious samples: match manifest rows to files on disk by name; hash to confirm
mal_recs = []
n_try = 0
for r in mal_xls_manifest:
    if len(mal_recs) >= 6: break
    n_try += 1
    p = cic_root / r["relative_path"].split("Malicious_Excel/")[-1] if "Malicious_Excel/" in r["relative_path"] else None
    if p is None or not p.exists():
        # fallback: search by basename
        cand = list(cic_root.rglob(Path(r["relative_path"]).name))
        p = cand[0] if cand else None
    if p is None or not p.exists():
        continue
    h = sha256_file(p)
    try:
        f1 = extract(p); f2 = extract(p)
        if KEYS is None: KEYS = sorted(f1)
        v1 = vec_stats(f1, KEYS)
        mal_recs.append({"file": str(p), "sha256_manifest": r["sha256"], "sha256_disk": h,
                         "sha_match": h == r["sha256"].lower(),
                         "n_features": len(KEYS), "deterministic": bool(np.array_equal(v1, vec_stats(f2, KEYS))),
                         "n_nan": int(np.isnan(v1).sum()), "n_inf": int(np.isinf(v1).sum()),
                         "n_nonzero": int((v1 != 0).sum()), "all_zero": bool((v1 == 0).all()),
                         "top_features": {KEYS[i]: float(v1[i]) for i in np.argsort(-np.abs(v1))[:6]}})
    except Exception as e:
        mal_recs.append({"file": str(p), "error": f"{type(e).__name__}: {e}"[:150]})
sanity["groups"]["malicious_xls"] = {"n": len(mal_recs), "records": mal_recs}
print("malicious done", flush=True)

# schema verification against artifact
feat_match = sorted(art["feature_names"]) == KEYS
schema = {"extractor_keys": len(KEYS), "artifact_feature_names": len(art["feature_names"]),
          "sorted_names_identical": feat_match,
          "ordering_check": "artifact.feature_names is stored as the extractor's sorted key list",
          "artifact_feature_names_equal_sorted_keys": list(art["feature_names"]) == KEYS}
sanity["schema"] = schema
# all-zero explanation: check file size / structural evidence for any all-zero vector
for gname, g in sanity["groups"].items():
    for rec in g["records"]:
        if rec.get("all_zero"):
            p = Path(rec["file"])
            head = p.read_bytes()[:8]
            rec["zero_vector_evidence"] = {"size": rec.get("size"), "first_bytes": head.hex(),
                                           "note": "all-zero only possible if every feature (incl. size/entropy/byte stats) is 0 -> empty or trivially tiny file"}

# score the sanity samples with the artifact
def score_samples(recs, keys):
    outs = []
    for rec in recs:
        if "error" in rec: continue
        f = extract(rec["file"])
        v = np.asarray([[float(f[k]) for k in keys]])
        X = v[:, art["cols"]]
        prob = float(art["estimator"].predict_proba(X)[:, 1][0])
        outs.append({"file": rec["file"], "score": prob, "flagged": prob >= art["threshold"]})
    return outs

sanity["scores"] = {}
for gname in ("macro_free_xls", "benign_macro_xls", "malicious_xls"):
    s = score_samples(sanity["groups"][gname]["records"], KEYS)
    sanity["scores"][gname] = s
    if s:
        pr = [x["score"] for x in s]
        print(gname, "scores:", [round(x, 4) for x in pr], flush=True)

# ==================================================================
# 2) LEAKAGE CHECK (recompute the exact deterministic pools/splits)
# ==================================================================
CIC_EXP = REPO / "experiments" / "cic_trap4phish_2025"
SPLIT = (0.70, 0.15, 0.15)
dike_sha = set()
_dike_base = Path(r"E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup\DikeDataset\labels")
for _n in ("benign.csv", "malware.csv"):
    for _r in csv.DictReader((_dike_base / _n).open(encoding="utf-8")):
        dike_sha.add(_r["hash"].lower())
cic_all = {r["sha256"].lower() for r in cic_man}

seen = set(); uniq = []
for r in inv:
    if r["sha256"] in seen: continue
    seen.add(r["sha256"]); uniq.append(r)
overlap = {r["sha256"] for r in uniq if r["sha256"] in cic_all or r["sha256"] in dike_sha}
clean = [r for r in uniq if r["sha256"] not in overlap and r["label"] == "provisional_benign_candidate"]
xls_cfb_clean = [r for r in clean if r["declared_ext"] == ".xls" and r["detected_container"] == "ole_cfb"]

def pick(rows, n):
    rows = sorted(rows, key=lambda r: r["sha256"])
    if len(rows) <= n: return rows
    step = len(rows) / n
    return [rows[int(i * step)] for i in range(n)]

xls_train_pool = pick(xls_cfb_clean, 4000)
train_shas = {r["sha256"] for r in xls_train_pool}

# macro benign candidates: replicate val construction
def label_row(r):
    techs = r["macro_techs"]
    hits = int(r["n_suspicious_hits"]) if r["n_suspicious_hits"] else 0
    if "encrypted" in techs or "encrypted_ooxml" in techs: return "encrypted_unresolved"
    if not techs: return "invalid_or_corrupt" if r.get("error") or r.get("olevba_error") else "macro_present_unresolved"
    return "benign_macro_candidate" if hits == 0 else "macro_present_unresolved"

val = {}
for r in mac_rows:
    if r["declared_ext"] == ".xls" and r["container"] == "ole_cfb" and "vba" in r["macro_techs"]:
        val.setdefault(label_row(r), []).append({"path": str(QUAR / r["file"]), "sha256": r["sha256"], "src": "govdocs1_quarantine"})
for r in csv.DictReader((FOLLOWUP / "doc_postinventory_705_screening.csv").open(encoding="utf-8")):
    if r["macro_indicators"]:
        val.setdefault("benign_macro_candidate", []).append({"path": r["file"], "sha256": r["sha256"], "src": "govdocs1_postinventory_doc"})
DIKE = Path(r"E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup\DikeDataset\files\benign")
CFB_SIG = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
def cfb_stream_names(data):
    if len(data) < 512 or data[:8] != CFB_SIG: return None, False
    def u16(b, o): return struct.unpack_from("<H", b, o)[0]
    def u32(b, o): return struct.unpack_from("<I", b, o)[0]
    try:
        ss = 1 << u16(data, 30); n_fat = u32(data, 44); dir_start = u32(data, 48)
        d_fat_start = u32(data, 68); n_d_fat = u32(data, 72)
        fat_secs = [u32(data, 76 + 4 * k) for k in range(min(109, n_fat))]
        fat = []
        for fs in fat_secs[:n_fat]:
            off = 512 + fs * ss
            if off + ss <= len(data): fat.extend(u32(data, off + 4 * k) for k in range(ss // 4))
        names, sec, sn = [], dir_start, set()
        while sec != 0xFFFFFFFE and sec not in sn and len(sn) < 65536:
            sn.add(sec); off = 512 + sec * ss
            if off + ss > len(data): break
            for i in range(ss // 128):
                en = data[off + i * 128: off + (i + 1) * 128]
                nl = u16(en, 64); ot = en[66]
                if 2 <= nl <= 64 and ot in (1, 2, 5):
                    nm = en[:nl - 2].decode("utf-16-le", "replace")
                    if nm: names.append(nm)
            if sec >= len(fat): break
            sec = fat[sec]
        return sorted(set(names)), True
    except Exception:
        return None, False
def has_vba_cfb(buf):
    names, ok = cfb_stream_names(buf)
    return ok and any("vba" in x.lower() or "_vba_project" in x.lower() for x in names)
def has_vba_zip(p):
    try:
        zf = zipfile.ZipFile(io.BytesIO(p.read_bytes()))
        return any("vbaproject.bin" in n.lower() for n in zf.namelist())
    except Exception:
        return False
for p in sorted(DIKE.glob("*.ole")):
    b = p.read_bytes()
    ok = (b[:8] == CFB_SIG and has_vba_cfb(b)) or (b[:4] == b"PK\x03\x04" and has_vba_zip(p))
    val.setdefault("benign_macro_candidate" if ok else "macro_present_unresolved", []).append(
        {"path": str(p), "sha256": hashlib.sha256(b).hexdigest(), "src": "dike"})
POI = Path(r"E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup\poi\test-data")
for p in sorted((POI / "spreadsheet").glob("*.xls*")) + sorted((POI / "document").glob("*.doc*")):
    b = p.read_bytes(); ext = p.suffix.lower()
    if ext in (".xls", ".doc"):
        if b[:8] != CFB_SIG or not has_vba_cfb(b): continue
    elif ext in (".xlsx", ".xlsm", ".docx", ".docm"):
        if b[:4] != b"PK\x03\x04": continue
        if ext in (".xlsx", ".docx") and not has_vba_zip(p): continue
    else:
        continue
    val.setdefault("benign_macro_candidate", []).append({"path": str(p), "sha256": hashlib.sha256(b).hexdigest(), "src": "poi"})
mc = []
sset = set()
for r in sorted(val.get("benign_macro_candidate", []), key=lambda x: x["sha256"]):
    if r["sha256"] in sset: continue
    sset.add(r["sha256"]); mc.append(r)
MACRO_TRAIN_CAP = 2000
mac_train_shas = [r["sha256"] for r in mc[:MACRO_TRAIN_CAP]]
mac_hold_rows = mc[MACRO_TRAIN_CAP:]
hold_shas = [r["sha256"] for r in mac_hold_rows]

# malicious pool (same as training)
z = np.load(CIC_EXP / "features" / "document_malware_features.npz", allow_pickle=False)
cic_sha_npz = list(z["sha256"])
idx_of = {h: i for i, h in enumerate(cic_sha_npz)}
mal_by_hash = {}
for r in cic_man:
    if r["label"] != "malicious" or r["sha256"] in overlap: continue
    mal_by_hash.setdefault((r["format_folder"], r["sha256"]), set()).add(r["detected_file_type"])
mal_x = sorted({h for (f, h), ts in mal_by_hash.items() if f == "excel" and ts & {"ole_cfb", "legacy_office"}})
mal_pool = [h for h in mal_x if h in idx_of]

# split (same group_split)
hashes = sorted(set(list(train_shas) + mac_train_shas + mal_pool))
def group_split(hs):
    order = sorted(hs); n = len(order)
    n_tr = int(n * SPLIT[0]); n_va = int(n * SPLIT[1])
    return {h: ("train" if i < n_tr else "validation" if i < n_tr + n_va else "test") for i, h in enumerate(order)}
split = group_split(hashes)
tr = {h for h in hashes if split[h] == "train"}
va = {h for h in hashes if split[h] == "validation"}
te = {h for h in hashes if split[h] == "test"}

leak = {
    "benign_macrofree_pool": len(train_shas),
    "macro_train_pool": len(mac_train_shas),
    "malicious_pool": len(mal_pool),
    "dike_overlap_excluded_from_malicious_pool": len(mal_x) - len(mal_pool),
    "dike_overlap_total_relevant": len(mal_x),
    "split_sizes": {"train": len(tr), "validation": len(va), "test": len(te)},
    "split_pairwise_disjoint": len(tr & va) == 0 and len(tr & te) == 0 and len(va & te) == 0,
    "split_intersection_counts": {"tr_va": len(tr & va), "tr_te": len(tr & te), "va_te": len(va & te)},
    "macro_holdout_n": len(hold_shas),
    "holdout_overlap_with_benign_train": len(set(hold_shas) & train_shas),
    "holdout_overlap_with_macro_train": len(set(hold_shas) & set(mac_train_shas)),
    "holdout_overlap_with_malicious_pool": len(set(hold_shas) & set(mal_pool)),
    "holdout_in_any_split": len(set(hold_shas) & set(hashes)),
    "dup_in_benign_pool": len(train_shas) - len(xls_train_pool),
    "dup_in_macro_pool": len(mac_train_shas) - MACRO_TRAIN_CAP,
    "dup_in_malicious_pool": len(mal_pool) - len(set(mal_pool)),
    "cic_vs_govdocs_cross_dup": len(set(cic_sha_npz) & train_shas),
    "cic_govdocs_macro_cross_dup": len(set(cic_sha_npz) & set(hold_shas)),
    "govdocs_dup_across_pools": len((train_shas & set(mac_train_shas)) | (train_shas & set(hold_shas)) | (set(mac_train_shas) & set(hold_shas))),
}
print(json.dumps(leak, indent=1), flush=True)

# consistency vs recorded training counts
rec = results_prev["variants"]["legacy_excel"][VARIANT]
leak["matches_recorded_counts"] = {
    "n_benign": leak["benign_macrofree_pool"] + leak["macro_train_pool"] == rec["n_benign"],
    "n_malicious": leak["malicious_pool"] == rec["n_malicious"],
    "recorded": {"n_benign": rec["n_benign"], "n_malicious": rec["n_malicious"]},
}

# ==================================================================
# 3) REPRODUCE EXISTING METRICS (holdout + VAL-B)
# ==================================================================
def extract_rows(rows, tag):
    X = []; ok = []
    t0 = time.time()
    for i, r in enumerate(rows):
        try:
            f = extract(r["path"])
            X.append([float(f[k]) for k in KEYS]); ok.append(r)
        except Exception:
            pass
        if (i + 1) % 500 == 0:
            print(f"  {tag} {i+1}/{len(rows)} ({time.time()-t0:.0f}s)", flush=True)
    return ok, np.asarray(X)

def eval_pop(rows, X, tag):
    Xk = X[:, art["cols"]]
    prob = art["estimator"].predict_proba(Xk)[:, 1]
    thr = art["threshold"]
    fp = int((prob >= thr).sum())
    out = {"population": tag, "n": len(prob), "fpr_count": fp, "fpr": fp / len(prob),
           "threshold": thr,
           "score_stats": {"min": float(prob.min()), "median": float(np.median(prob)),
                           "p95": float(np.quantile(prob, .95)), "max": float(prob.max())},
           "n_above_0.5": int((prob >= .5).sum())}
    prev = prev_rob.get(tag, {}).get(VARIANT) or prev_rob.get(tag, {}).get("pilot")
    if prev:
        out["previous_report"] = {k: prev.get(k) for k in ("n", "fpr_count", "fpr", "threshold")}
        out["previous_score_max"] = prev.get("score_stats", {}).get("max")
        out["discrepancy_vs_previous"] = {
            "n": out["n"] == prev.get("n"), "fpr_count": out["fpr_count"] == prev.get("fpr_count"),
            "fpr": abs(out["fpr"] - (prev.get("fpr") or -1)) < 1e-12,
            "max_score_close": prev.get("score_stats", {}).get("max") is not None and
                               abs(out["score_stats"]["max"] - prev["score_stats"]["max"]) < 1e-6}
    return out

print("scoring macro holdout (4218)...", flush=True)
hold_ok, Xh = extract_rows(mac_hold_rows, "holdout")
evals = {"VAL_A_holdout_govdocs_macro_xls": eval_pop(hold_ok, Xh, "VAL_A_holdout_govdocs_macro_xls")}
print("holdout:", json.dumps(evals["VAL_A_holdout_govdocs_macro_xls"], indent=1), flush=True)

valb_rows = [r for r in mac_rows if r["declared_ext"] == ".xls" and r["container"] == "ole_cfb"
             and "vba" in r["macro_techs"] and label_row(r) == "macro_present_unresolved"]
valb_rows = [{"path": str(QUAR / r["file"]), "sha256": r["sha256"], "src": "govdocs1_quarantine"} for r in valb_rows]
valb_rows = sorted({r["sha256"]: r for r in valb_rows}.values(), key=lambda r: r["sha256"])
print("scoring VAL-B (", len(valb_rows), ")...", flush=True)
vb_ok, Xv = extract_rows(valb_rows, "valB")
evals["VAL_B_govdocs_quarantine_macro_xls_unresolved"] = eval_pop(vb_ok, Xv, "VAL_B_govdocs_quarantine_macro_xls_unresolved")
print("VAL-B:", json.dumps(evals["VAL_B_govdocs_quarantine_macro_xls_unresolved"], indent=1), flush=True)

# macro-free regression probe
probe = pick([r for r in xls_cfb_clean if r["sha256"] not in train_shas], 2000)
probe_rows = [{"path": r["file"], "sha256": r["sha256"], "src": "govdocs1_macrofree_probe"} for r in probe]
pr_ok, Xp = extract_rows(probe_rows, "probe")
evals["macrofree_govdocs_probe_xls"] = eval_pop(pr_ok, Xp, "macrofree_govdocs_probe_xls")
print("probe:", json.dumps(evals["macrofree_govdocs_probe_xls"], indent=1), flush=True)

evidence.update({
    "sanity": sanity, "schema": schema, "leakage": leak, "reproduced_metrics": evals,
    "notes": [
        "Static analysis only; no macro executed; no external uploads; artifacts untouched (loaded read-only).",
        "Provisional benign candidates are provenance+static based, NOT AV-confirmed (no AV engine on host).",
        "Split/pool hashes recomputed with the identical deterministic code path (SHA-ordered, seed-independent selection), not retrained.",
    ],
    "finished": datetime.now(timezone.utc).isoformat(),
})
(OUT / "final_pre_activation_evidence.json").write_text(json.dumps(evidence, indent=2, default=str))
print("WROTE", OUT / "final_pre_activation_evidence.json")
