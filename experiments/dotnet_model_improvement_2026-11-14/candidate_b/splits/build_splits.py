"""Candidate B split builder — leakage-resistant, group-aware.

Grouping strategy (addresses the Candidate A limitation that malicious rows
were split by plain random permutation):
  - malicious: grouped by imphash cluster (exact imphash equality). All rows of
    an imphash group go to ONE split. Unavailable imphash -> its own group.
    Family IDs do not exist for this corpus; imphash is the best available
    related-sample proxy (TLSH/ssdeep remain unavailable — documented).
  - benign: source-stratified stable SHA-256 hash buckets (same as before so
    every source appears in every split).

Split fractions per class: 55/20/25 train/validation/test. Groups >25% of the
malicious class are split across train/test at row level and recorded as
split_boundary_groups (disclosed leakage residue).

The external holdout (NuGet benign assemblies, and any future malicious set)
is NOT part of this manifest; it is handled in external_holdout/ and was
reserved before model development.

Output: candidate_b/splits/split_manifest.jsonl (with label-confidence
categories, imphash group, architecture) + split_summary.json.
"""
from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

BASE = Path("D:/MalGuard/experiments/dotnet_model_improvement_2026-11-14")
CB = BASE / "candidate_b"
SEED = 20261114
WEAK = "weak_tag_provenance"
MEDIUM = "medium_source_provenance"


def stable_bucket(sha: str, salt: str, n: int) -> int:
    return int.from_bytes(hashlib.sha256((salt + sha).encode()).digest()[:8], "big") % n


def main() -> None:
    parent = [json.loads(l) for l in open(BASE / "features" / "rows.jsonl", encoding="utf-8")]
    meta = [json.loads(l) for l in open(CB / "features" / "meta_rows.jsonl", encoding="utf-8")]
    assert len(parent) == len(meta)
    for i in range(len(parent)):
        assert parent[i]["sha256"] == meta[i]["sha256"], f"alignment broken at {i}"
    print("alignment assertion passed over", len(parent), "rows")

    # label confidence
    rows = []
    for p, m in zip(parent, meta):
        r = {**p, "imphash": m["imphash"], "pe32plus": m["pe32plus"],
             "label_confidence": WEAK if p["label"] == "malicious" else MEDIUM,
             "feature_status": "ok" if m["ok"] else f"failed:{m.get('error')}"}
        rows.append(r)

    manifest = []
    boundary = []
    by_ls = defaultdict(list)
    for r in rows:
        by_ls[(r["label"], r["source"])].append(r)
    for (label, source), grp in sorted(by_ls.items()):
        grp = sorted(grp, key=lambda r: r["sha256"])
        if label == "benign":
            for r in grp:
                b = stable_bucket(r["sha256"], "benign_split_v2", 100)
                r["split"] = "train" if b < 55 else ("validation" if b < 75 else "test")
                r["group_key"] = f"source:{source}"
        else:
            # malicious: imphash-grouped
            by_imp = defaultdict(list)
            for r in grp:
                by_imp[r["imphash"] or f"none:{r['sha256'][:16]}"].append(r)
            groups = sorted(by_imp.items(), key=lambda kv: kv[0])
            sizes = sorted((len(g) for _, g in groups), reverse=True)
            total = len(grp)
            rng = np.random.default_rng(SEED)
            # order groups deterministically, assign greedy to meet fractions
            order = rng.permutation(len(groups))
            cum = 0
            assign = []
            n_train = int(0.55 * total)
            n_val = int(0.20 * total)
            for oi in order:
                gname, g = groups[oi]
                gs = len(g)
                if cum < n_train:
                    s = "train"
                elif cum < n_train + n_val:
                    s = "validation"
                else:
                    s = "test"
                if s == "train" and cum + gs > n_train + 0.1 * total:
                    s = "test"  # boundary overflow: keep group together, place in test
                    boundary.append({"group": gname, "size": gs, "note": "oversized group placed whole in test"})
                if s == "validation" and cum + gs > n_train + n_val + 0.1 * total:
                    s = "test"
                assign.append((g, s))
                cum += gs
            for g, s in assign:
                for r in g:
                    r["split"] = s
                    r["group_key"] = f"imphash:{r['imphash'][:16] if r['imphash'] else r['sha256'][:16]}"
        manifest.extend(grp)

    counts = Counter((m["label"], m["split"]) for m in manifest)
    summary = {
        "seed": SEED,
        "counts": {f"{k[0]}|{k[1]}": v for k, v in sorted(counts.items())},
        "malicious_groups": {"imphash_groups": len({r["group_key"] for r in manifest if r["label"] == "malicious"})},
        "split_boundary_groups": boundary,
        "label_confidence_counts": dict(Counter(m["label_confidence"] for m in manifest)),
        "note": "benign grouped by source buckets; malicious grouped by imphash (family IDs unavailable); "
                "TLSH/ssdeep unavailable; all samples of an imphash group stay in one split",
    }
    with open(CB / "splits" / "split_manifest.jsonl", "w", encoding="utf-8") as f:
        for m in manifest:
            f.write(json.dumps(m) + "\n")
    json.dump(summary, open(CB / "splits" / "split_summary.json", "w"), indent=1)
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
