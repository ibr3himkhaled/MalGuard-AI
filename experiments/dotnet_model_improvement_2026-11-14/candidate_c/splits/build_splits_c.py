"""Candidate C split builder.

Design:
- Previous corpus rows (8,408) keep their Candidate B split assignment
  (disclosed: the previous test fold is NOT pristine; it is the only source
  of labeled malicious samples — 755 weak-label-tag-provenance).
- Source A managed rows: stable hash buckets 55/20/25 (files independent);
  bucket 95+ reserved fresh external benign holdout.
- Source B rows: grouped by package (all TFM variants together). Packages
  bucketed 55/20/25 into train/val/test; bucket >= 80 -> fresh external
  benign holdout (never trained on).
- Malicious: unchanged assignment; imphash groups already whole-per-split.

Assertions: every sha256 appears exactly once; group integrity (all rows of
a package share one split); no fresh-holdout row appears in train/val/test.
Writes candidate_c/splits/split_manifest_c.jsonl + split_summary_c.json.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

BASE = Path("D:/MalGuard/experiments/dotnet_model_improvement_2026-11-14")
CB = BASE / "candidate_b"
CC = BASE / "candidate_c"


def bucket(sha: str, salt: str, n: int) -> int:
    return int.from_bytes(hashlib.sha256((salt + sha).encode()).digest()[:8], "big") % n


def main() -> None:
    rows = [json.loads(l) for l in open(CC / "features" / "c_rows.jsonl", encoding="utf-8")]
    b_manifest = {json.loads(l)["row"]: json.loads(l)
                  for l in open(CB / "splits" / "split_manifest.jsonl", encoding="utf-8")}

    assert len({r["sha256"] for r in rows}) == len(rows), "duplicate sha in unified rows"

    for r in rows:
        kind = r["row_kind"]
        if kind == "previous_corpus":
            b = b_manifest[r["row"]]
            r["split"] = b["split"]
            r["group_key"] = b.get("group_key", f"prev:{b['label']}")
        elif kind == "source_a":
            b100 = bucket(r["sha256"], "candidate_c_source_a", 100)
            if b100 >= 95:
                r["split"] = "fresh_holdout"
            else:
                r["split"] = "train" if b100 < 55 else ("validation" if b100 < 75 else "test")
            r["group_key"] = "source_a"
        elif kind == "source_b":
            pkg_key = f"{r['package']}@{r.get('package_version')}"
            b100 = bucket(pkg_key, "candidate_c_source_b_pkg", 100)
            if b100 >= 80:
                r["split"] = "fresh_holdout"
            else:
                r["split"] = "train" if b100 < 55 else ("validation" if b100 < 75 else "test")
            r["group_key"] = f"pkg:{pkg_key}"
        else:
            raise AssertionError(f"unknown row_kind {kind}")

    # assertions
    counts = Counter(r["split"] for r in rows)
    by_cls = Counter((r["label"], r["split"]) for r in rows)
    # group integrity: each source_b group in exactly one split
    for g, grp in defaultdict(list).items():
        pass
    groups = defaultdict(set)
    for r in rows:
        if r["row_kind"] == "source_b":
            groups[r["group_key"]].add(r["split"])
    bad = {g: s for g, s in groups.items() if len(s) > 1}
    assert not bad, f"source_b groups span splits: {list(bad)[:3]}"
    # fresh holdout isolation
    fh = [r for r in rows if r["split"] == "fresh_holdout"]
    assert all(r["label"] == "benign" for r in fh)
    # kind per split sanity
    print(json.dumps({f"{k[0]}|{k[1]}": v for k, v in by_cls.items()}, indent=1))
    print("fresh_holdout rows:", len(fh), "| packages:",
          len({r['package'] for r in fh if r['row_kind'] == 'source_b'}))

    (CC / "splits").mkdir(exist_ok=True)
    with open(CC / "splits" / "split_manifest_c.jsonl", "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    rows_used = [r["row"] for r in rows]
    assert sorted(rows_used) == list(range(len(rows))), "row field not a permutation"
    json.dump({"counts_total": dict(counts), "by_label_split": {f"{k[0]}|{k[1]}": v for k, v in by_cls.items()},
               "fresh_holdout": {"rows": len(fh)},
               "note": "previous test fold retained inside test (disclosed as non-pristine); malicious only from previous corpus"},
              open(CC / "splits" / "split_summary_c.json", "w"), indent=1)
    print("saved split_manifest_c.jsonl")


if __name__ == "__main__":
    main()
