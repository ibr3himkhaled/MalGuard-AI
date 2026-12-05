"""dotnet model improvement: leakage-resistant split builder.

Split policy (documented limitations included):
- benign samples are grouped by SOURCE (CNET / SourceForge / Softonic / Windows /
  other / Canadian-AI benign); splits are made within each source so every
  source appears in every split, and per-source slices are evaluated later;
- malicious samples have NO family identifiers available (the Canadian AI repo
  distributes bare binaries from a MalwareBazaar .net-tag scrape), so the
  malicious split is stratified random with a fixed seed — disclosed as a
  residual family-leakage risk;
- exact duplicates are already removed; related-variant (fuzzy) grouping is not
  computable here (no TLSH/ssdeep in the environment) — disclosed;
- the 966,261 historical EMBER hashes are excluded (done in extraction);
- the 842-sample EMBER challenge set is NOT part of this corpus at all.

Output: splits/split_manifest.jsonl (one row per accepted sample) +
splits/split_summary.json. Seed fixed and recorded.
"""
from __future__ import annotations

import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
SEED = 20261114
FRACTIONS = {"train": 0.55, "validation": 0.20, "test": 0.25}


def stable_bucket(sha: str, salt: str, n: int) -> int:
    return int.from_bytes(hashlib.sha256((salt + sha).encode()).digest()[:8], "big") % n


def main() -> None:
    meta = [json.loads(l) for l in open(BASE / "features" / "rows.jsonl", encoding="utf-8")]
    ok = [m for m in meta if "extraction_failed" not in m]
    print("usable rows:", len(ok), "of", len(meta))

    rng = np.random.default_rng(SEED)
    by_group = defaultdict(list)
    for m in ok:
        by_group[(m["label"], m["source"])].append(m)

    manifest = []
    for (label, source), rows in sorted(by_group.items()):
        rows = sorted(rows, key=lambda r: r["sha256"])
        n = len(rows)
        # stratified within-source assignment: benign by source-stratified hash
        # buckets; malicious by seeded RNG (single-source, no families)
        if label == "benign":
            for r in rows:
                b = stable_bucket(r["sha256"], "benign_split_v1", 100)
                r["split"] = "train" if b < 55 else ("validation" if b < 75 else "test")
        else:
            order = rng.permutation(n)
            rank = np.empty(n, dtype=np.int64)
            rank[order] = np.arange(n)
            for i, r in enumerate(rows):
                frac = rank[i] / n
                r["split"] = "train" if frac < 0.55 else ("validation" if frac < 0.75 else "test")
        manifest.extend(rows)

    counts = defaultdict(int)
    for m in manifest:
        counts[(m["label"], m["split"])] += 1
    summary = {"seed": SEED, "fractions": FRACTIONS, "counts": {f"{k[0]}|{k[1]}": v for k, v in sorted(counts.items())}}
    print(json.dumps(summary["counts"], indent=1))

    with open(BASE / "splits" / "split_manifest.jsonl", "w", encoding="utf-8") as f:
        for m in manifest:
            f.write(json.dumps(m) + "\n")
    json.dump(summary, open(BASE / "splits" / "split_summary.json", "w"), indent=1)
    print("split manifest saved")


if __name__ == "__main__":
    main()
