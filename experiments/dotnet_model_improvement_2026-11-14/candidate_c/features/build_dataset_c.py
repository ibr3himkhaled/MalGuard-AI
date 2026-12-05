"""Candidate C dataset assembly.

Inputs:
 - previous corpus: features/rows.jsonl (8,408 rows: 7,653 benign EXE-ish / 755 malicious)
 - Source A triage: source_a_triage.jsonl (managed_exe/managed_dll accepted)
 - Source B manifest: source_b_manifest.jsonl (accepted managed DLLs)

Outputs (candidate_c/features/):
 - c_rows.jsonl           unified per-row records
 - X_pe.f64               373-feature matrix (parent rows reuse exp cache; new rows computed)
 - X_meta.f64             96-feature matrix (all rows)
Split decision is separate (splits/build_splits_c.py).

Labeling policy:
 - previous malicious 755: weak_tag_provenance (unchanged)
 - previous benign: medium_source_provenance
 - Source A managed: medium_source_provenance (self-described clean Win11; signature
   presence recorded but not verified)
 - Source B accepted: strong_official_feed
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
CB = BASE / "candidate_b"
CC = BASE / "candidate_c"
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(CB))

from schema.dotnet_metadata_v1 import N_FEATURES, missing_vector  # noqa: E402
from extractor.extract import extract_features  # noqa: E402
from malguard.ml.pe_schema import PE_SCHEMA  # noqa: E402
from malguard.ml.universal_features import extract_raw_features  # noqa: E402
from malguard.ml.pe_features import flatten_pe_features  # noqa: E402

import io
from contextlib import redirect_stderr, redirect_stdout  # noqa: E402

PE_NAMES = list(PE_SCHEMA.feature_names)


def pe_vec(data: bytes) -> list[float]:
    flat = flatten_pe_features(extract_raw_features(data))
    return [float(flat.get(n, 0.0)) for n in PE_NAMES]


def meta_vec(data: bytes):
    sink = io.StringIO()
    with redirect_stdout(sink), redirect_stderr(io.StringIO()):
        vec, diag = extract_features(data)
    return vec, diag


def main() -> None:
    rows_out = []
    n_new = 0

    # 1) previous corpus rows (reuse cached feature matrices)
    parent = [json.loads(l) for l in open(BASE / "features" / "rows.jsonl", encoding="utf-8")]
    Xp_old = np.memmap(BASE / "features" / "X_new.f64", dtype="<f8", mode="r", shape=(len(parent), 373))
    Xm_old = np.memmap(CB / "features" / "X_meta.f64", dtype="<f8", mode="r", shape=(len(parent), N_FEATURES))
    Xp_list = [np.asarray(Xp_old)]
    Xm_list = [np.asarray(Xm_old)]
    seen_hashes = set()
    # full historical exclusion: previous corpus + EMBER inventory + reserved holdout
    for i, r in enumerate(parent):
        rows_out.append({**r, "row_kind": "previous_corpus", "sig_present": None})
        seen_hashes.add(r["sha256"])
    print("previous corpus rows:", len(parent))
    import numpy as _np
    ember_p = BASE / "dataset" / "ember_e412_distinct_hashes.npy"
    ember_hashes = set(_np.load(ember_p).tolist()) if ember_p.exists() else set()
    print("ember exclusion hashes:", len(ember_hashes))
    hold_hashes = set()
    hm_v2 = json.load(open(CB / "external_holdout" / "nuget_holdout_manifest_v2.json", encoding="utf-8"))
    for f in hm_v2["files"]:
        if f.get("sha256"):
            hold_hashes.add(f["sha256"])
    print("reserved holdout hashes:", len(hold_hashes))

    # 2) Source A managed rows
    triage = [json.loads(l) for l in open(CC / "dataset" / "source_a_triage.jsonl", encoding="utf-8")]
    aman = {json.loads(l)["file"]: json.loads(l) for l in open(CC / "dataset" / "source_a_manifest.jsonl", encoding="utf-8")}
    acc_a = 0
    for t in triage:
        if t["class"] not in ("managed_exe", "managed_dll"):
            continue
        path = Path("D:/MalGuard-ResearchData/dotnet_candidate_c/source_a_muharrem") / t["file"]
        h = aman[t["file"]]["sha256"]
        if h in seen_hashes or h in ember_hashes or h in hold_hashes:
            if h in ember_hashes or h in hold_hashes:
                excluded_hist = getattr(main, "_excl", 0)
                main._excl = excluded_hist + 1
                continue
            continue
        seen_hashes.add(h)
        data = path.read_bytes()
        rows_out.append({
            "sha256": h, "label": "benign", "label_confidence": "medium_source_provenance",
            "source": "source_a_muharrem_benign_dataset", "path": str(path),
            "machine": t.get("machine"), "kind": t["class"], "row_kind": "source_a",
            "sig_present": None, "size": t["size"], "runtime": t.get("runtime"),
        })
        Xp_list.append(np.asarray([pe_vec(data)], dtype="<f8"))
        v, _ = meta_vec(data)
        Xm_list.append(np.asarray([v], dtype="<f8"))
        acc_a += 1
        n_new += 1
        if acc_a % 500 == 0:
            print(f"  source A processed {acc_a}")
    print("source A managed accepted:", acc_a, "| excluded historical/holdout:", getattr(main, "_excl", 0))

    # 3) Source B accepted rows
    sbman = [json.loads(l) for l in open(CC / "dataset" / "source_b_manifest.jsonl", encoding="utf-8")]
    acc_b = 0
    for r in sbman:
        if r.get("status") != "accepted" or not r.get("saved"):
            continue
        if r["sha256"] in seen_hashes or r["sha256"] in ember_hashes or r["sha256"] in hold_hashes:
            if r["sha256"] in ember_hashes or r["sha256"] in hold_hashes:
                main._excl_b = getattr(main, "_excl_b", 0) + 1
            continue
        seen_hashes.add(r["sha256"])
        path = Path(r["saved"])
        data = path.read_bytes()
        rows_out.append({
            "sha256": r["sha256"], "label": "benign", "label_confidence": "strong_official_feed",
            "source": "source_b_nuget", "path": str(path), "package": r["package"],
            "package_version": r["version"], "tfm": r["tfm"], "machine": r.get("machine"),
            "kind": "managed_dll", "row_kind": "source_b", "sig_present": None, "size": r["size"],
        })
        Xp_list.append(np.asarray([pe_vec(data)], dtype="<f8"))
        v, _ = meta_vec(data)
        Xm_list.append(np.asarray([v], dtype="<f8"))
        acc_b += 1
        n_new += 1
        if acc_b % 500 == 0:
            print(f"  source B processed {acc_b}")
    print("source B accepted:", acc_b, "| excluded historical/holdout:", getattr(main, "_excl_b", 0))

    n = len(rows_out)
    Xp = np.vstack(Xp_list)
    Xm = np.vstack(Xm_list)
    assert Xp.shape == (n, 373) and Xm.shape == (n, N_FEATURES), (Xp.shape, Xm.shape, n)

    CC.mkdir(parents=True, exist_ok=True)
    (CC / "features").mkdir(exist_ok=True)
    Xp.astype("<f8").tofile(CC / "features" / "X_pe.f64")
    Xm.astype("<f8").tofile(CC / "features" / "X_meta.f64")
    with open(CC / "features" / "c_rows.jsonl", "w", encoding="utf-8") as f:
        for i, r in enumerate(rows_out):
            r = {**r, "row": i}
            f.write(json.dumps(r) + "\n")
    print("TOTAL rows:", n, "(new:", n_new, ") -> candidate_c/features/")


if __name__ == "__main__":
    main()
