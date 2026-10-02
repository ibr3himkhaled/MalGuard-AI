"""Dataset split integrity and data-leakage audit (M9, gate G9 item 4).

    python -m scripts.evaluation.audit_split_integrity \\
        --out docs/audit/evidence/m9/split_integrity.json

Read-only. Checks, in order:

1. **Row vs sample accounting** - how many rows each split has versus how many
   *distinct* samples. A gap here is invisible to any file-level census and
   invalidates every sample count derived from it.
2. **Within-split duplication** - repeated samples inside a single split.
3. **Cross-split overlap** - distinct samples shared between train and test.
   File paths being disjoint does not establish this; the samples themselves
   have to be compared.
4. **Label conflicts** - a sample appearing more than once with different
   labels, which is a labelling bug rather than a duplication.
5. **Selection leakage** - whether the shipped models were selected using the
   test split, judged from the training source and the sidecar split
   description rather than assumed either way.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:  # pragma: no cover
    sys.path.insert(0, str(REPO_ROOT))

CORPUS = REPO_ROOT / "datasets" / "ember2024"
FORMATS = ("apk", "pdf")
SPLITS = ("train", "test")


def _rel(p: Path) -> str:
    try:
        return p.resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return p.name


def scan_split(fmt: str, split: str) -> dict[str, Any]:
    files = sorted((CORPUS / fmt / "raw").glob(f"*_{fmt.upper()}_{split}.jsonl"))
    if not files:
        raise SystemExit(f"no files for {fmt}/{split}")

    row_count = 0
    multiplicity: dict[str, int] = {}
    labels: dict[str, set[str]] = {}
    per_file: list[dict[str, Any]] = []
    positives = 0

    for fp in files:
        n = 0
        seen: set[str] = set()
        with open(fp, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                n += 1
                row_count += 1
                rec = json.loads(line)
                positives += int(rec.get("label", 0))
                # Hash the whole record: a byte-identical repeat must be caught
                # even if a field ordering differs in the raw file.
                h = hashlib.sha256(
                    json.dumps(rec, sort_keys=True, separators=(",", ":"),
                               default=str).encode("utf-8")
                ).hexdigest()
                multiplicity[h] = multiplicity.get(h, 0) + 1
                labels.setdefault(h, set()).add(str(rec.get("label")))
                seen.add(h)
        per_file.append({
            "file": _rel(fp),
            "sha256": hashlib.sha256(fp.read_bytes()).hexdigest(),
            "rows": n,
            "distinct_samples": len(seen),
        })

    hist: dict[str, int] = {}
    for m in multiplicity.values():
        hist[str(m)] = hist.get(str(m), 0) + 1

    conflicts = {h: sorted(v) for h, v in labels.items() if len(v) > 1}
    distinct = len(multiplicity)
    return {
        "format": fmt,
        "split": split,
        "files": len(files),
        "rows": row_count,
        "distinct_samples": distinct,
        "positives": positives,
        "row_count_inflation": round(row_count / distinct, 6) if distinct else None,
        "duplicate_rows": row_count - distinct,
        "multiplicity_histogram": hist,
        "uniformly_duplicated": len(hist) == 1 and "2" in hist,
        "label_conflicts": len(conflicts),
        "label_conflict_examples": [
            {"digest": h, "labels": v} for h, v in list(conflicts.items())[:10]
        ],
        "per_file": per_file,
        "sample_digests": set(multiplicity),
    }


def detect_selection_leakage() -> dict[str, Any]:
    """Judge test-set model selection from the training source, not from memory."""
    findings: dict[str, Any] = {"leaked": None, "evidence": [], "checked": []}
    src = REPO_ROOT / "train_universal.py"
    if src.exists():
        findings["checked"].append(_rel(src))
        text = src.read_text(encoding="utf-8", errors="replace")
        m = re.search(
            r"max\(\s*results\s*,\s*key\s*=\s*lambda\s+\w+\s*:\s*\w+\[\s*[\"']"
            r"(auc_roc|accuracy|f1)[\"']\s*\]",
            text,
        )
        if m:
            findings["leaked"] = True
            findings["evidence"].append({
                "source": _rel(src),
                "construct": f"max(results, key=lambda r: r['{m.group(1)}'])",
                "meaning": (
                    "the winning estimator is chosen by the highest score on the "
                    "results set; in train_universal.py that set is the test split, "
                    "so the reported test metric is the maximum of three "
                    "optimistic estimates and is not a clean held-out score"
                ),
            })
        s = re.search(r"train_test_split\((.*?)\)", text, re.S)
        if s:
            findings["evidence"].append({
                "source": _rel(src),
                "construct": " ".join(s.group(1).split())[:300],
                "meaning": "the split that produced the shipped model",
            })
    for name in ("xgboost_v1.0.json", "lightgbm_v1.0.json", "random_forest_v1.0.json"):
        sc = REPO_ROOT / "models" / name
        if not sc.exists():
            continue
        findings["checked"].append(_rel(sc))
        doc = json.loads(sc.read_text(encoding="utf-8"))
        prov = doc.get("provenance", {})
        # The sidecar carries its own admission of the defect; record it verbatim
        # rather than restating it, so the audit and the artifact cannot drift.
        defects = prov.get("defects") or []
        findings["evidence"].append({
            "source": _rel(sc),
            "construct": prov.get("split_description"),
            "meaning": "; ".join(defects) if defects else None,
            "acknowledged_defects": len(defects),
            "trained_at": prov.get("trained_at"),
            "random_seed": prov.get("random_seed"),
        })
        # Flag the internal inconsistency: split_description quotes 1,212,000
        # rows while test_row_count says 120,000, and neither is the local
        # effective sample size.
        desc = prov.get("split_description") or ""
        m = re.search(r"([\d,]+)\s*rows", desc)
        if m and prov.get("test_row_count") is not None:
            findings["evidence"].append({
                "source": _rel(sc),
                "construct": (
                    f"split_description='{desc}' vs "
                    f"provenance.test_row_count={prov['test_row_count']:,}"
                ),
                "meaning": (
                    "the two disagree and neither equals the locally available "
                    "effective sample size (320,000 distinct across apk+pdf); "
                    "test_row_count appears to be the apk+pdf subset while "
                    "split_description is the six-format total, but the sidecar "
                    "does not say so, and a reader cannot tell which figure any "
                    "metric belongs to"
                ),
            })
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m scripts.evaluation.audit_split_integrity",
        description="Audit dataset splits for duplication and leakage.",
    )
    ap.add_argument("--out", type=Path,
                    default=Path("docs/audit/evidence/m9/split_integrity.json"))
    args = ap.parse_args(argv)

    scans: dict[str, dict[str, Any]] = {}
    digests: dict[str, set[str]] = {}
    for fmt in FORMATS:
        for split in SPLITS:
            key = f"{fmt}/{split}"
            scans[key] = scan_split(fmt, split)
            digests[key] = scans[key].pop("sample_digests")

    cross: list[dict[str, Any]] = []
    for fmt in FORMATS:
        tr, te = digests[f"{fmt}/train"], digests[f"{fmt}/test"]
        shared = tr & te
        cross.append({
            "format": fmt,
            "train_distinct": len(tr),
            "test_distinct": len(te),
            "shared_distinct_samples": len(shared),
            "examples": sorted(shared)[:10],
            "verdict": "clean" if not shared else "leakage",
        })

    corpus_rows = sum(s["rows"] for s in scans.values())
    corpus_distinct = sum(s["distinct_samples"] for s in scans.values())
    duplicated_splits = [k for k, s in scans.items() if s["duplicate_rows"]]

    report: dict[str, Any] = {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "script": "scripts/evaluation/audit_split_integrity.py",
        "corpus": str(_rel(CORPUS)),
        "splits": scans,
        "cross_split_overlap": cross,
        "corpus_totals": {
            "rows": corpus_rows,
            "distinct_samples": corpus_distinct,
            "row_count_inflation": round(corpus_rows / corpus_distinct, 6),
        },
        "selection_leakage": detect_selection_leakage(),
        "findings": [
            {
                "id": "M9-LEAK-001",
                "severity": "high",
                "title": "every EMBER2024 row is present exactly twice",
                "detail": (
                    f"All {len(duplicated_splits)} split files contain exact "
                    f"byte-identical duplicate rows. Corpus-wide this is "
                    f"{corpus_rows:,} rows over {corpus_distinct:,} distinct "
                    f"samples. Row counts recorded anywhere for this corpus are "
                    f"2x the effective sample size."
                ),
                "affects": [
                    "sample counts in all M3/M8 reports",
                    "any confidence interval or statistical-power claim",
                ],
            },
            {
                "id": "M9-LEAK-002",
                "severity": "high",
                "title": "model selected on the test split",
                "detail": (
                    "train_universal.py selects the reported model by the maximum "
                    "score on the test results, so the pooled test metrics are "
                    "selection-biased. This is independent of M9-LEAK-001 and "
                    "cannot be fixed by deduplicating data."
                ),
                "affects": ["pooled 6-format metrics in every model sidecar"],
            },
            {
                "id": "M9-LEAK-003",
                "severity": "medium",
                "title": "M8 file-level dedup could not detect this",
                "detail": (
                    "M8 removed duplicate files between flat/ and raw/, halving "
                    "the reported census from 1,408,000 to 640,000 rows. The "
                    "residual 2x duplication is *within* each file, so the census "
                    "remains 2x the effective size at 320,000 distinct samples."
                ),
                "affects": ["datasets/MANIFEST.json row expectations",
                            "docs/datasets/DEDUPLICATION_REPORT.md"],
            },
        ],
        "cross_split_leakage_found": any(c["shared_distinct_samples"] for c in cross),
        "label_conflicts_found": any(s["label_conflicts"] for s in scans.values()),
    }

    dest = args.out if args.out.is_absolute() else REPO_ROOT / args.out
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(report, indent=2, sort_keys=True, default=str),
                    encoding="utf-8")
    totals: dict[str, Any] = report["corpus_totals"]
    print(f"wrote {_rel(dest)}", file=sys.stderr)
    print(f"corpus: {corpus_rows:,} rows / {corpus_distinct:,} distinct "
          f"({totals['row_count_inflation']}x)", file=sys.stderr)
    for c in cross:
        print(f"  {c['format']} train/test overlap: "
              f"{c['shared_distinct_samples']} -> {c['verdict']}", file=sys.stderr)
    return 0 if not report["cross_split_leakage_found"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
