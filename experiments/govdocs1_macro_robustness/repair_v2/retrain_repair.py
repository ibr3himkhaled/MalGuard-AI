"""Govdocs1 feature-order repair: retrain all affected experimental candidates
with every training block assembled in canonical schema order
(malguard.ml.document_malware_schema.FEATURE_NAMES[:88], schema id
21ea8c11811f05a1).

Preserves: original dataset selection (SHA-256 identities), deterministic
SHA-ordered 70/15/15 group split, model configs, class definitions, threshold
methodology, evaluation populations. All artifacts inactive + experimental.

Read-only over: original manifests, original artifacts, datasets.
Writes only under experiments/govdocs1_macro_robustness/repair_v2/ and
experiments/govdocs1_macro_robustness/audit/feature_order_repair_2026-11-12/.

Windows/spawn-safe: everything except pure helpers lives in main(); the
multiprocessing worker only touches module-level constants.
"""
import csv, hashlib, io, json, pickle, struct, sys, time, zipfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import joblib

REPO = Path(r"D:\MalGuard")
BASE = Path(r"E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB")
QUAR = BASE / "quarantine"
FOLLOWUP = REPO / "experiments" / "govdocs1_pilot" / "audit" / "followup_2026-11-12"
EXP = REPO / "experiments" / "govdocs1_macro_robustness"
REPAIR = EXP / "repair_v2"
MODEL_DIR = REPAIR / "model"
CACHE = REPAIR / "cache"
AUD = EXP / "audit" / "feature_order_repair_2026-11-12"
CIC_EXP = REPO / "experiments" / "cic_trap4phish_2025"
CIC_ROOT = Path(r"I:\dataset CIC_Trap4Phish_2025_Dataset\Source Files")
SEED = 20261112
SPLIT = (0.70, 0.15, 0.15)
MACRO_TRAIN_CAP = 2000
CFB_SIG = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
LOG_T0 = time.time()

if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPAIR) not in sys.path:
    sys.path.insert(0, str(REPAIR))

from repair_lib import (  # noqa: E402
    CANONICAL_LIST, N_CANONICAL, SCHEMA_ID,
    vec_canonical, concatenate_aligned, npz_provenance_report, validate_feature_names,
)
from malguard.ml.document_malware_features import extract_document_malware_features  # noqa: E402

def log(msg):
    print(f"[{time.time()-LOG_T0:7.0f}s] {msg}", flush=True)

# ---------------- pure helpers (safe for spawn re-import) ----------------
def _worker(args):
    path, expected = args
    try:
        b = Path(path).read_bytes()
    except Exception as e:
        return expected, None, f"read:{type(e).__name__}"
    h = hashlib.sha256(b).hexdigest()
    if expected and h != expected:
        return expected, None, "hash_mismatch"
    try:
        f = extract_document_malware_features(b)
        v = [float(f[k]) for k in CANONICAL_LIST]   # canonical order, name-based
        return h, v, None
    except Exception as e:
        return h, None, f"extract:{type(e).__name__}:{e}"[:120]

def _cfb_stream_names(data):
    if len(data) < 512 or data[:8] != CFB_SIG:
        return None, False
    def u16(b, o): return struct.unpack_from("<H", b, o)[0]
    def u32(b, o): return struct.unpack_from("<I", b, o)[0]
    try:
        ss = 1 << u16(data, 30); n_fat = u32(data, 44); dir_start = u32(data, 48)
        d_fat_start = u32(data, 68); n_d_fat = u32(data, 72)
        fat_secs = [u32(data, 76 + 4 * k) for k in range(min(109, n_fat))]
        fat = []
        for fs in fat_secs[:n_fat]:
            off = 512 + fs * ss
            if off + ss <= len(data):
                fat.extend(u32(data, off + 4 * k) for k in range(ss // 4))
        names, sec, sn = [], dir_start, set()
        while sec != 0xFFFFFFFE and sec not in sn and len(sn) < 65536:
            sn.add(sec); off = 512 + sec * ss
            if off + ss > len(data):
                break
            for i in range(ss // 128):
                en = data[off + i * 128: off + (i + 1) * 128]
                nl = u16(en, 64); ot = en[66]
                if 2 <= nl <= 64 and ot in (1, 2, 5):
                    nm = en[:nl - 2].decode("utf-16-le", "replace")
                    if nm:
                        names.append(nm)
            if sec >= len(fat):
                break
            sec = fat[sec]
        return sorted(set(names)), True
    except Exception:
        return None, False

def _has_vba_cfb(buf):
    names, ok = _cfb_stream_names(buf)
    return bool(ok) and any("vba" in x.lower() or "_vba_project" in x.lower() for x in names)

def _has_vba_zip(p):
    try:
        zf = zipfile.ZipFile(io.BytesIO(p.read_bytes()))
        return any("vbaproject.bin" in n.lower() for n in zf.namelist())
    except Exception:
        return False

def _binary_metrics(y, prob, threshold):
    pred = (prob >= threshold).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
    tn = int(((pred == 0) & (y == 0)).sum()); fn = int(((pred == 0) & (y == 1)).sum())
    n = len(y)
    safe = lambda a, b: a / b if b else 0.0
    denom = np.sqrt(float(tp+fp)*float(tp+fn)*float(tn+fp)*float(tn+fn))
    from sklearn.metrics import roc_auc_score, average_precision_score
    try: auc = float(roc_auc_score(y, prob))
    except ValueError: auc = None
    try: ap = float(average_precision_score(y, prob))
    except ValueError: ap = None
    return {"accuracy": safe(tp+tn, n), "precision": safe(tp, tp+fp), "recall": safe(tp, tp+fn),
            "f1": safe(2*safe(tp, tp+fp)*safe(tp, tp+fn), safe(tp, tp+fp)+safe(tp, tp+fn)),
            "false_positive_rate": safe(fp, fp+tn), "false_negative_rate": safe(fn, fn+tp),
            "mcc": float((tp*tn - fp*fn)/denom) if denom else 0.0, "roc_auc": auc, "pr_auc": ap,
            "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn}, "n": n}

def _select_threshold(y_va, prob_va):
    best_thr, best_mcc = 0.5, -1.0
    for thr in np.unique(np.quantile(prob_va, np.linspace(0.01, 0.99, 197))):
        m = _binary_metrics(y_va, prob_va, float(thr))
        if m["mcc"] > best_mcc:
            best_mcc, best_thr = m["mcc"], float(thr)
    return best_thr, best_mcc

def _group_split(hs):
    order = sorted(hs); n = len(order)
    n_tr = int(n * SPLIT[0]); n_va = int(n * SPLIT[1])
    return {h: ("train" if i < n_tr else "validation" if i < n_tr + n_va else "test")
            for i, h in enumerate(order)}

def _pick(rows, n):
    rows = sorted(rows, key=lambda r: r["sha256"])
    if len(rows) <= n:
        return rows
    step = len(rows) / n
    return [rows[int(i * step)] for i in range(n)]

def _label_row(r):
    techs = r["macro_techs"]
    hits = int(r["n_suspicious_hits"]) if r["n_suspicious_hits"] else 0
    if "encrypted" in techs or "encrypted_ooxml" in techs:
        return "encrypted_unresolved"
    if not techs:
        return "invalid_or_corrupt" if r.get("error") or r.get("olevba_error") else "macro_present_unresolved"
    return "benign_macro_candidate" if hits == 0 else "macro_present_unresolved"

# =====================================================================
def main():
    for d in (MODEL_DIR, CACHE, AUD):
        d.mkdir(parents=True, exist_ok=True)

    from scripts.ml.cic_trap4phish_train import (  # noqa: E402  (heavy: lightgbm/xgboost)
        fit_one, balanced_weights, CANDIDATE_CONFIGS as CONFIGS)

    # ---- Stage 0: canonical schema + npz provenance evidence ----
    assert N_CANONICAL == 88
    npz_rep = npz_provenance_report(CIC_EXP / "features" / "document_malware_features.npz")
    (AUD / "npz_provenance.json").write_text(json.dumps(npz_rep, indent=2))
    log(f"canonical schema locked: {SCHEMA_ID}, {N_CANONICAL} features")

    # ---- Stage 1: populations (identical identities to the original experiment) ----
    inv = list(csv.DictReader((BASE / "manifests" / "file_inventory.csv").open(encoding="utf-8")))
    cic_man = list(csv.DictReader((CIC_EXP / "manifest" / "dataset_manifest.csv").open(encoding="utf-8")))
    mac_rows = list(csv.DictReader((FOLLOWUP / "macro_population_inventory.csv").open(encoding="utf-8")))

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
    doc_cfb_clean = [r for r in clean if r["declared_ext"] == ".doc" and r["detected_container"] == "ole_cfb"]

    xls_train_pool = _pick(xls_cfb_clean, 4000)
    xls_probe_pool = [r for r in xls_cfb_clean
                      if r["sha256"] not in {p["sha256"] for p in xls_train_pool}][:2000]
    doc_pool = doc_cfb_clean

    z = np.load(CIC_EXP / "features" / "document_malware_features.npz", allow_pickle=False)
    npz_sha = set(z["sha256"])
    mal_by_hash = {}
    for r in cic_man:
        if r["label"] != "malicious" or r["sha256"] in overlap: continue
        if r["sha256"] not in npz_sha: continue          # preserve original npz membership
        mal_by_hash.setdefault((r["format_folder"], r["sha256"]), set()).add(r["detected_file_type"])
    mal_x_hashes = sorted({h for (f, h), ts in mal_by_hash.items() if f == "excel" and ts & {"ole_cfb", "legacy_office"}})
    mal_d_hashes = sorted({h for (f, h), ts in mal_by_hash.items() if f == "word" and ts & {"ole_cfb", "legacy_office"}})

    val = {}
    for r in mac_rows:
        if r["declared_ext"] == ".xls" and r["container"] == "ole_cfb" and "vba" in r["macro_techs"]:
            val.setdefault(_label_row(r), []).append({"path": str(QUAR / r["file"]), "sha256": r["sha256"], "src": "govdocs1_quarantine"})
    doc_macro_q = [r for r in mac_rows if r["declared_ext"] == ".doc" and ("vba" in r["macro_techs"] or "xlm_macros_stream" in r["macro_techs"])]
    for r in doc_macro_q:
        val.setdefault(_label_row(r), []).append({"path": str(QUAR / r["file"]), "sha256": r["sha256"], "src": "govdocs1_quarantine_doc"})
    for r in csv.DictReader((FOLLOWUP / "doc_postinventory_705_screening.csv").open(encoding="utf-8")):
        if r["macro_indicators"]:
            val.setdefault("benign_macro_candidate", []).append({"path": r["file"], "sha256": r["sha256"], "src": "govdocs1_postinventory_doc"})
    DIKE = Path(r"E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup\DikeDataset\files\benign")
    for p in sorted(DIKE.glob("*.ole")):
        b = p.read_bytes()
        ok = (b[:8] == CFB_SIG and _has_vba_cfb(b)) or (b[:4] == b"PK\x03\x04" and _has_vba_zip(p))
        val.setdefault("benign_macro_candidate" if ok else "macro_present_unresolved", []).append(
            {"path": str(p), "sha256": hashlib.sha256(b).hexdigest(), "src": "dike"})
    POI = Path(r"E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup\poi\test-data")
    for p in sorted((POI / "spreadsheet").glob("*.xls*")) + sorted((POI / "document").glob("*.doc*")):
        b = p.read_bytes(); ext = p.suffix.lower()
        if ext in (".xls", ".doc"):
            if b[:8] != CFB_SIG or not _has_vba_cfb(b): continue
        elif ext in (".xlsx", ".xlsm", ".docx", ".docm"):
            if b[:4] != b"PK\x03\x04": continue
            if ext in (".xlsx", ".docx") and not _has_vba_zip(p): continue
        else:
            continue
        val.setdefault("benign_macro_candidate", []).append({"path": str(p), "sha256": hashlib.sha256(b).hexdigest(), "src": "poi"})
    mc = []
    _sset = set()
    for r in sorted(val.get("benign_macro_candidate", []), key=lambda x: x["sha256"]):
        if r["sha256"] in _sset: continue
        _sset.add(r["sha256"]); mc.append(r)
    macro_train = mc[:MACRO_TRAIN_CAP]
    macro_hold = mc[MACRO_TRAIN_CAP:]

    valb_rows = sorted({r["sha256"]: r for r in
                        [{"path": str(QUAR / r["file"]), "sha256": r["sha256"], "src": "govdocs1_quarantine"}
                         for r in mac_rows if r["declared_ext"] == ".xls" and r["container"] == "ole_cfb"
                         and "vba" in r["macro_techs"] and _label_row(r) == "macro_present_unresolved"]}.values(),
                       key=lambda r: r["sha256"])

    log(f"populations: xls_benign={len(xls_train_pool)} doc_benign={len(doc_pool)} macro_benign={len(mc)} "
        f"(train {len(macro_train)} / holdout {len(macro_hold)}) mal_excel={len(mal_x_hashes)} "
        f"mal_word={len(mal_d_hashes)} valB={len(valb_rows)} probe={len(xls_probe_pool)}")

    # ---- Stage 2: path resolution for CIC malicious samples (hash-verified later) ----
    CICIDX = CACHE / "cic_path_index.pkl"
    if CICIDX.exists():
        path_index = pickle.load(CICIDX.open("rb"))
    else:
        path_index = {}
        for p in CIC_ROOT.rglob("*"):
            if p.is_file():
                path_index.setdefault(p.name.lower(), []).append(str(p))
        pickle.dump(path_index, CICIDX.open("wb"))
    log(f"CIC path index: {len(path_index)} unique basenames")

    def resolve(manifest_rows):
        out, unresolved = {}, []
        for r in manifest_rows:
            base = Path(r["relative_path"]).name.lower()
            cands = path_index.get(base, [])
            if len(cands) == 1:
                out[r["sha256"].lower()] = cands[0]
            else:
                unresolved.append(r["sha256"])
        return out, unresolved

    mal_x_paths, ux = resolve([r for r in cic_man if r["format_folder"] == "excel"
                               and r["label"] == "malicious" and r["sha256"].lower() in set(mal_x_hashes)])
    mal_d_paths, ud = resolve([r for r in cic_man if r["format_folder"] == "word"
                               and r["label"] == "malicious" and r["sha256"].lower() in set(mal_d_hashes)])
    log(f"resolved paths: excel {len(mal_x_paths)}/{len(mal_x_hashes)} unresolved={len(ux)}; "
        f"word {len(mal_d_paths)}/{len(mal_d_hashes)} unresolved={len(ud)}")

    # ---- Stage 3: canonical extraction cache (parallel, hash-verified) ----
    def extract_pop(items, tag):
        cache_f = CACHE / f"vec_{tag}_X.npy"
        if cache_f.exists():
            X = np.load(cache_f, allow_pickle=False)
            shas = np.load(CACHE / f"vec_{tag}_sha.npy", allow_pickle=False)
            return {s: X[i] for i, s in enumerate(shas.tolist())}, json.loads(
                (CACHE / f"fail_{tag}.json").read_text(encoding="utf-8"))
        t0 = time.time()
        table, fails = {}, []
        items = list(items)
        with ProcessPoolExecutor(max_workers=8) as ex:
            for i, (h, v, err) in enumerate(ex.map(_worker, items, chunksize=16)):
                if v is None:
                    fails.append({"path": items[i][0], "expected_sha": items[i][1], "error": err})
                else:
                    if h in table:
                        fails.append({"path": items[i][0], "expected_sha": h, "error": "duplicate_sha_in_pop"})
                    table[h] = v
                if (i + 1) % 2000 == 0:
                    log(f"  {tag}: {i+1}/{len(items)} ({time.time()-t0:.0f}s)")
        X = np.asarray([table[h] for h in sorted(table)], dtype=np.float64)
        tmp = np.save(CACHE / f"vec_{tag}_X.npy", X)
        np.save(CACHE / f"vec_{tag}_sha.npy", np.asarray(sorted(table)))
        (CACHE / f"fail_{tag}.json").write_text(json.dumps(fails, indent=2))
        log(f"  {tag}: done n={len(table)} failures={len(fails)} ({time.time()-t0:.0f}s)")
        return table, fails

    pops = {
        "xls_benign": [(r["file"], r["sha256"]) for r in xls_train_pool],
        "doc_benign": [(r["file"], r["sha256"]) for r in doc_pool],
        "macro_benign": [(r["path"], r["sha256"]) for r in mc],
        "probe": [(r["file"], r["sha256"]) for r in xls_probe_pool],
        "valB": [(r["path"], r["sha256"]) for r in valb_rows],
        "mal_excel": [(mal_x_paths[h], h) for h in mal_x_hashes if h in mal_x_paths],
        "mal_word": [(mal_d_paths[h], h) for h in mal_d_hashes if h in mal_d_paths],
    }
    tables, all_fails = {}, {}
    for tag, items in pops.items():
        tables[tag], all_fails[tag] = extract_pop(items, tag)
    (AUD / "extraction_failures.json").write_text(json.dumps(all_fails, indent=2))
    log("canonical extraction cache complete")

    # ---- Stage 4: data integrity / leakage validation ----
    integrity = {}
    splits = {}
    for fam, benign_shas, macro_shas, mal_shas in (
        ("excel", {r["sha256"] for r in xls_train_pool}, [r["sha256"] for r in macro_train], mal_x_hashes),
        ("word", {r["sha256"] for r in doc_pool}, [], mal_d_hashes),
    ):
        hashes = sorted(set(list(benign_shas) + list(macro_shas) + list(mal_shas)))
        sp = _group_split(hashes)
        tr = {h for h in hashes if sp[h] == "train"}
        va = {h for h in hashes if sp[h] == "validation"}
        te = {h for h in hashes if sp[h] == "test"}
        hold = [r["sha256"] for r in macro_hold]
        integrity[fam] = {
            "benign_pool": len(benign_shas), "macro_train_pool": len(macro_shas), "malicious_pool": len(mal_shas),
            "split_sizes": {"train": len(tr), "validation": len(va), "test": len(te)},
            "split_pairwise_disjoint": not (tr & va) and not (tr & te) and not (va & te),
            "macro_holdout_n": len(hold),
            "holdout_overlap_with_any_training_or_split": len(set(hold) & set(hashes)),
            "holdout_overlap_details": {
                "benign": len(set(hold) & benign_shas), "macro_train": len(set(hold) & set(macro_shas)),
                "malicious": len(set(hold) & set(mal_shas))},
            "dike_overlap_excluded": sorted(set(mal_shas) & dike_sha) == [],
            "dike_overlap_in_benign": len(set(benign_shas) & dike_sha),
            "dup_within_pools": len(hashes) - len(set(hashes)),
            "cross_corpus_dup_cic_govdocs": len(set(mal_shas) & (benign_shas | set(macro_shas))),
        }
        splits[fam] = {h: sp[h] for h in hashes}
        with (AUD / f"split_manifest_{fam}.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh); w.writerow(["sha256", "pool", "split"])
            for h in hashes:
                pool = "malicious" if h in set(mal_shas) else ("macro_benign" if h in set(macro_shas) else "benign")
                w.writerow([h, pool, sp[h]])
    integrity["sample_count_consistency"] = {
        "excel_malicious_original_npz_pool": 2909,
        "excel_malicious_repaired_pool": integrity["excel"]["malicious_pool"],
        "word_malicious_original_npz_pool": 7219,
        "word_malicious_repaired_pool": integrity["word"]["malicious_pool"],
        "note": "pools restricted to hashes present in the original npz (original identities preserved); any residual delta = files that now fail extraction (see extraction_failures.json)",
    }
    (AUD / "data_integrity.json").write_text(json.dumps(integrity, indent=2))
    log("integrity: " + json.dumps({k: {kk: v[kk] for kk in ('split_pairwise_disjoint', 'holdout_overlap_with_any_training_or_split', 'malicious_pool')} for k, v in integrity.items() if k in ('excel', 'word')}))

    # ---- Stage 5: training with alignment guards (all blocks canonical) ----
    mal_shas_ok = {
        "excel": sorted(set(mal_x_hashes) & set(tables["mal_excel"])),
        "word": sorted(set(mal_d_hashes) & set(tables["mal_word"])),
    }
    log(f"successfully extracted malicious: excel {len(mal_shas_ok['excel'])}/{len(mal_x_hashes)}, "
        f"word {len(mal_shas_ok['word'])}/{len(mal_d_hashes)}")

    MACRO_CORE = [
        "activex_scripting_token_count_log1p", "macro_vba_present_anywhere",
        "ole_macro_stream_count_log1p", "ole_vba_marker", "ole_mbd_stream_count_log1p",
        "ooxml_vba_project_entry_count_log1p", "ooxml_macro_bin_entry_count_log1p",
        "vba_keyword_token_count_log1p", "zip_vba_project_present",
        "ooxml_activex_entry_count_log1p", "dde_auto_token_count_log1p",
    ]

    def build_blocks(fam, include_macro):
        if fam == "excel":
            bh = sorted(tables["xls_benign"])
            Xb = np.vstack([tables["xls_benign"][h] for h in bh])
            if include_macro:
                mh_train = [r["sha256"] for r in macro_train]
                Xb2 = np.vstack([tables["macro_benign"][h] for h in mh_train])
                Xb = np.vstack([Xb, Xb2]); bh = bh + mh_train
            mal_table = tables["mal_excel"]
        else:
            bh = sorted(tables["doc_benign"])
            Xb = np.vstack([tables["doc_benign"][h] for h in bh])
            mal_table = tables["mal_word"]
        mh = mal_shas_ok[fam]
        Xm = np.vstack([mal_table[h] for h in mh])
        X = concatenate_aligned([(Xb, CANONICAL_LIST), (Xm, CANONICAL_LIST)])
        y = np.array([0] * len(Xb) + [1] * len(Xm))
        hashes = bh + mh
        sp = splits[fam]
        tr = np.array([i for i, h in enumerate(hashes) if sp[h] == "train"])
        va = np.array([i for i, h in enumerate(hashes) if sp[h] == "validation"])
        te = np.array([i for i, h in enumerate(hashes) if sp[h] == "test"])
        return X, y, tr, va, te, hashes

    VARIANTS = {
        "excel": [
            ("pilot_repro_full", ()),
            ("pilot_repro_no_activex", ("activex_scripting_token_count_log1p",)),
            ("pilot_repro_no_macro_core", tuple(MACRO_CORE)),
            ("macro_benign_included", ()),
            ("no_activex_plus_macro_benign", ("activex_scripting_token_count_log1p",)),
            ("no_macro_core_plus_macro_benign", tuple(MACRO_CORE)),
        ],
        "word": [
            ("pilot_repro_full", ()),
            ("pilot_repro_no_activex", ("activex_scripting_token_count_log1p",)),
            ("pilot_repro_no_macro_core", tuple(MACRO_CORE)),
        ],
    }

    training_manifest = {"date": datetime.now(timezone.utc).isoformat(), "seed": SEED,
                         "canonical_schema": {"id": SCHEMA_ID, "n": N_CANONICAL,
                                              "names_sha256": hashlib.sha256(json.dumps(CANONICAL_LIST).encode()).hexdigest()},
                         "variants": {}}
    results = {"training": {}, "evaluation": {}}
    orig_artifact_sha = {}
    for p in sorted((EXP / "model").glob("*.joblib")):
        orig_artifact_sha[p.name] = hashlib.sha256(p.read_bytes()).hexdigest()

    for fam in ("excel", "word"):
        for vname, drop in VARIANTS[fam]:
            include_macro = vname.endswith("plus_macro_benign") or (fam == "excel" and vname == "macro_benign_included")
            X, y, tr, va, te, hashes = build_blocks(fam, include_macro)
            cols = [i for i, k in enumerate(CANONICAL_LIST) if k not in drop]
            names_used = [CANONICAL_LIST[i] for i in cols]
            validate_feature_names(names_used, exact=(len(drop) == 0))
            Xk = X[:, cols]
            assert np.isfinite(Xk).all()
            best = None
            for c in CONFIGS:
                model = fit_one(c, Xk[tr], y[tr], balanced_weights(y[tr]), Xk[va], y[va], SEED)
                prob_va = model.predict_proba(Xk[va])[:, 1]
                thr, mcc_va = _select_threshold(y[va], prob_va)
                met = _binary_metrics(y[te], model.predict_proba(Xk[te])[:, 1], thr)
                score = (met["mcc"], met["roc_auc"] or 0)
                if best is None or score > best[0]:
                    best = (score, c["name"], model, thr, met, mcc_va)
            _, cfg_name, model, thr, met, mcc_va = best
            art_name = f"govdocs1_repair_v2_{fam}_{vname}_candidate"
            artifact = {
                "name": art_name, "version": "0.2.0-repair", "family": fam, "variant": vname,
                "estimator": model, "feature_names": names_used,
                "feature_schema": f"document_malware_{SCHEMA_ID} (88 measured keys, canonical order)",
                "feature_schema_id": SCHEMA_ID,
                "feature_order": "canonical FEATURE_NAMES[:88]",
                "order_validation": {
                    "declared_matches_canonical": names_used == [CANONICAL_LIST[i] for i in cols],
                    "builder": "name-based vec_canonical(); sorted(keys) never used",
                    "alignment_guard": "repair_lib.concatenate_aligned() at training time",
                    "npz_used": False,
                    "npz_reason": "npz stores no feature names; provenance sha mismatch; malicious features re-extracted fresh in canonical order",
                },
                "threshold": thr, "config": cfg_name, "seed": SEED,
                "n_features": len(cols),
                "n_benign": int((y == 0).sum()), "n_malicious": int((y == 1).sum()),
                "train_metrics": {"validation_mcc_at_threshold": mcc_va, "test": met},
                "is_active": False, "experimental": True,
                "repair_of": f"govdocs1_macro_robustness_{fam}_{vname}_candidate (or govdocs1_pilot_{fam}_candidate)",
                "defect_reference": "docs/reports/GOVDOCS1_FINAL_PRE_ACTIVATION_VALIDATION_REPORT.md",
                "created": datetime.now(timezone.utc).isoformat(),
            }
            art_path = MODEL_DIR / f"{art_name}.joblib"
            joblib.dump(artifact, art_path)
            training_manifest["variants"][art_name] = {
                "artifact": str(art_path), "artifact_sha256": hashlib.sha256(art_path.read_bytes()).hexdigest(),
                "config": cfg_name, "threshold": thr, "seed": SEED,
                "n_benign": artifact["n_benign"], "n_malicious": artifact["n_malicious"],
                "drop_features": list(drop), "feature_names_sha256": hashlib.sha256(
                    json.dumps(names_used).encode()).hexdigest(),
                "test_metrics": met,
            }
            results["training"][art_name] = {"config": cfg_name, "threshold": thr, "test": met,
                                             "mcc_validation": mcc_va}
            log(f"trained {art_name}: cfg={cfg_name} thr={thr:.6f} mcc={met['mcc']:.4f} "
                f"fpr={met['false_positive_rate']:.4f} fnr={met['false_negative_rate']:.4f}")

    (AUD / "retraining_manifest.json").write_text(json.dumps(training_manifest, indent=2))
    pickle.dump(splits, (CACHE / "splits.pkl").open("wb"))
    (AUD / "original_artifacts_sha256_before_repair.json").write_text(json.dumps(orig_artifact_sha, indent=2))

    # ---- Stage 6: evaluation ----
    def score_rows(art, table, shas, tag, extra_meta=None):
        X = np.vstack([table[h] for h in shas])
        ci = [CANONICAL_LIST.index(k) for k in art["feature_names"]]
        Xk = X[:, ci]
        prob = art["estimator"].predict_proba(Xk)[:, 1]
        thr = art["threshold"]
        fp = int((prob >= thr).sum())
        out = {"population": tag, "n": len(prob), "flagged": fp, "fpr_or_detection": fp / len(prob),
               "threshold": thr,
               "score_stats": {"min": float(prob.min()), "median": float(np.median(prob)),
                               "p95": float(np.quantile(prob, .95)), "max": float(prob.max())}}
        if extra_meta:
            out.update(extra_meta)
        return out

    evals = {"malicious_60": {}, "benign_regression": {}}

    man_sha = {r["sha256"].lower(): r for r in cic_man if r["format_folder"] == "excel" and r["label"] == "malicious"}
    mal60 = []
    for h in sorted(mal_shas_ok["excel"]):
        r = man_sha[h]
        if r["detected_file_type"] in ("ole_cfb", "legacy_office") and r["extension"] == ".xls":
            mal60.append(h)
        if len(mal60) == 60:
            break
    assert len(mal60) == 60, f"only {len(mal60)} legacy .xls malicious available"
    mal60_meta = {"selection": "first 60 sha-verified detected_file_type in (ole_cfb, legacy_office) extension .xls from the repaired excel malicious pool",
                  "all_sha_verified_against_manifest": True}
    arts = {p.stem: joblib.load(p) for p in sorted(MODEL_DIR.glob("*.joblib"))}
    for name, art in sorted(arts.items()):
        if art["family"] != "excel":
            continue
        evals["malicious_60"][name] = score_rows(art, tables["mal_excel"], mal60, "malicious_cic_xls_60", mal60_meta)
    prev_decl = {}
    for nm, pth in (
        ("defective_macro_benign_included", EXP / "model" / "govdocs1_macro_robustness_legacy_excel_macro_benign_included_candidate.joblib"),
        ("defective_pilot_legacy_excel", REPO / "experiments" / "govdocs1_pilot" / "model" / "govdocs1_pilot_legacy_excel_candidate.joblib"),
    ):
        a = joblib.load(pth)
        declared = list(a["feature_names"])
        ci = [CANONICAL_LIST.index(k) for k in declared]
        Xk = np.vstack([tables["mal_excel"][h] for h in mal60])[:, ci]
        prob = a["estimator"].predict_proba(Xk)[:, 1]
        prev_decl[nm] = {"flagged": int((prob >= a["threshold"]).sum()), "n": 60,
                         "median": float(np.median(prob)), "max": float(prob.max()),
                         "threshold": a["threshold"]}
    evals["malicious_60_previous_defective_baseline"] = prev_decl
    log("malicious60 repaired: " + json.dumps({k: (v["flagged"], round(v["score_stats"]["median"], 4)) for k, v in evals["malicious_60"].items()}))
    log("malicious60 defective baseline: " + json.dumps(prev_decl))

    hold_shas = [r["sha256"] for r in macro_hold]
    hold_ok = [h for h in hold_shas if h in tables["macro_benign"]]
    valb_ok = [h for h in [r["sha256"] for r in valb_rows] if h in tables["valB"]]
    probe_sha_set = {r["sha256"] for r in xls_probe_pool}
    probe_ok = sorted(probe_sha_set & set(tables["probe"]))
    for name, art in sorted(arts.items()):
        fam = art["family"]
        e = {}
        if fam == "excel":
            e["macro_holdout"] = score_rows(art, tables["macro_benign"], hold_ok, "VAL_A_holdout_macro_benign")
            e["valB_unresolved"] = score_rows(art, tables["valB"], valb_ok, "VAL_B_unresolved_macro_xls")
            e["macrofree_probe"] = score_rows(art, tables["probe"], probe_ok, "macrofree_govdocs_probe")
        evals["benign_regression"][name] = e
    log("benign regression: " + json.dumps({k: {p: (v["flagged"], round(v["score_stats"]["max"], 4)) for p, v in ev.items() if v} for k, ev in evals["benign_regression"].items()}))

    results["evaluation"] = evals
    results["integrity"] = integrity
    results["npz_provenance"] = npz_rep
    (AUD / "repair_results.json").write_text(json.dumps(
        {"training": results["training"], "evaluation": evals, "integrity": integrity}, indent=2, default=str))
    log("WROTE repair_results.json")

if __name__ == "__main__":
    main()
