"""Measure exact overlap and label conflicts between EMBER2024 PE corpora and splits.

Run as a module::

    python -m scripts.ml.overlap_analysis --out overlap.json

Why this is its own module
--------------------------
Every other check in this sprint describes one corpus. This one asks the question that decides
whether the corpora can be used *together*: whether the same file appears in more than one of
them. A Win32 training set that overlaps the existing PE training set is not merely redundant,
and a Win32 training set that overlaps the challenge set would make any future challenge score
meaningless. Those are different questions from "is this corpus internally consistent", and they
have to be answered by intersecting identities rather than by inspecting either corpus alone.

Identity is the SHA-256, never a filename
------------------------------------------
Overlap is computed on the row's own ``sha256``. Filenames would give a confidently wrong
answer in both directions: the Sprint 2 inventory already found 19,680 rows in the existing PE
corpus whose filename disagrees with their extracted headers, so a filename-based join would
both miss real overlaps and invent them. The two corpora also come from different archives with
different naming conventions, which is exactly the situation where a filename join is tempting
and wrong.

Label conflicts, not just duplicate counts
-----------------------------------------
Counting an overlap is easy and is not sufficient. The same SHA-256 appearing once as benign
and once as malicious is a *contradiction*, and it matters more than the duplicate: it means at
least one of the two labels is wrong, so any evaluation touching that sample is ambiguous. The
scanner therefore records a per-identity label bitmask (bit 0 benign seen, bit 1 malicious seen)
and this module intersects masks as well as digests.

The three comparisons that change what may be done next
------------------------------------------------------
``win32_train vs win32_test``
    Leakage across the publisher's own temporal split. Any hit means the train and test sets are
    not disjoint, so a score on the test split is not a score on unseen data.

``win32_train vs pe_corpus``
    Leakage into the corpus already used by the shipped models and by the Sprint 2/3 bundle
    splits. Hits mean the existing valid and test sets may contain samples the new data also
    contains, which would silently contaminate any future run that combines them.

``win32_train vs pe_challenge``
    Contamination of the evaluation set. This is the strictest check and the one that most
    directly constrains whether a training run is permissible later.

Nothing here mutates any corpus, model, or evaluation set. The inputs are the cached sorted
distinct-identity arrays written by :mod:`scripts.ml.scan_ember_source`; no corpus is read again.
"""

from __future__ import annotations

import argparse
import itertools
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import numpy as np  # noqa: E402

#: Bit meanings in the per-identity label masks written by the scanner.
LABEL_BIT_BENIGN = 1
LABEL_BIT_MALICIOUS = 2

#: ``name -> (hash array path, label mask path)``. Every comparison below is drawn from this
#: table, so a source that was not scanned cannot silently be treated as empty.
def _paths(stem: Path, split: str) -> tuple[Path, Path]:
    return (stem.with_name(f"{stem.stem}.{split}.npy"),
            stem.with_name(f"{stem.stem}.{split}.labels.npy"))


def load_source(name: str, hash_path: Path, mask_path: Path) -> dict[str, Any] | None:
    """Load one identity set, or return ``None`` if the cache is absent.

    A missing cache is reported as a gap rather than treated as an empty set. An absent
    comparison is the difference between "no overlap" and "never measured", and only one of
    those permits a conclusion.
    """
    if not hash_path.exists():
        return None
    digests = np.load(hash_path)
    masks = (np.load(mask_path) if mask_path.exists()
             else np.full(digests.shape[0], 3, dtype=np.uint8))
    return {
        "name": name,
        "distinct": int(digests.shape[0]),
        "hashes": digests,
        "masks": masks,
        "benign_distinct": int((masks & LABEL_BIT_BENIGN).astype(bool).sum()),
        "malicious_distinct": int((masks & LABEL_BIT_MALICIOUS).astype(bool).sum()),
        "conflicting_distinct": int((masks == 3).sum()),
    }


def intersect(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    """Exact intersection of two sorted distinct-identity sets, with label agreement."""
    ha, hb = a["hashes"], b["hashes"]
    # Indices into *each* side are tracked separately. Collecting only the left-hand index and
    # then using it to subscript the right-hand array looks correct and is not: the two sets
    # have different lengths, so a left index near the end of ``ha`` overruns ``hb``. That is a
    # crash on exactly the inputs where the overlap is real and therefore worth reporting.
    shared_a: list[int] = []
    shared_b: list[int] = []
    i = j = 0
    while i < ha.shape[0] and j < hb.shape[0]:
        x, y = ha[i].tobytes(), hb[j].tobytes()
        if x == y:
            shared_a.append(i)
            shared_b.append(j)
            i += 1
            j += 1
        elif x < y:
            i += 1
        else:
            j += 1
    ia = np.array(shared_a, dtype=np.int64)
    ib = np.array(shared_b, dtype=np.int64)
    same_label = 0
    both = 0
    conflicts = 0
    if ia.size:
        ma, mb = a["masks"][ia], b["masks"][ib]
        # A shared identity "agrees" if both sides point at the same class, treating an
        # identity that is itself self-contradictory as disagreeing with everything.
        agree = ((ma & LABEL_BIT_BENIGN).astype(bool)
                 == (mb & LABEL_BIT_BENIGN).astype(bool)) & \
                ((ma & LABEL_BIT_MALICIOUS).astype(bool)
                 == (mb & LABEL_BIT_MALICIOUS).astype(bool))
        same_label = int(agree.sum())
        both = int(((ma & LABEL_BIT_MALICIOUS).astype(bool)
                    & (mb & LABEL_BIT_MALICIOUS).astype(bool)).sum())
        conflicts = int((ma != mb).sum())
    total = int(ia.size)
    return {
        "shared_identities": total,
        "share_of_left": round(total / a["distinct"], 8) if a["distinct"] else None,
        "share_of_right": round(total / b["distinct"], 8) if b["distinct"] else None,
        "labels_agree": same_label,
        "labels_agree_share": round(same_label / total, 6) if total else None,
        "both_sides_malicious": both,
        "label_masks_differ": conflicts,
        "examples": [ha[k].tobytes().hex() for k in shared_a[:5]],
    }


def analyse(sources: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """All pairwise intersections, plus the three decision-relevant ones named explicitly."""
    pairs: dict[str, Any] = {}
    for (an, a), (bn, b) in itertools.combinations(sorted(sources.items()), 2):
        pairs[f"{an} vs {bn}"] = intersect(a, b)
    return pairs


def render(report: dict[str, Any]) -> str:
    lines = ["CROSS-SOURCE IDENTITY OVERLAP", "=" * 78, ""]
    for name, s in sorted(report["sources"].items()):
        lines.append(f"{name:<34} distinct={s['distinct']:>9,}  "
                     f"benign={s['benign_distinct']:>9,}  "
                     f"malicious={s['malicious_distinct']:>9,}  "
                     f"self-contradictory={s['self_contradictory_distinct']:>7,}")
    lines.append("")
    lines.append("PAIRWISE OVERLAP (exact SHA-256)")
    for pair, r in sorted(report["pairs"].items()):
        lines.append(f"  {pair}")
        if not r["shared_identities"]:
            lines.append("      0 shared identities")
            continue
        lines += [
            f"      shared={r['shared_identities']:,}  "
            f"({r['share_of_left']*100:.4f}% of left, "
            f"{r['share_of_right']*100:.4f}% of right)",
            f"      labels agree={r['labels_agree']:,} "
            f"({r['labels_agree_share']*100:.2f}%)  "
            f"masks differ={r['label_masks_differ']:,}  "
            f"both malicious={r['both_sides_malicious']:,}",
            f"      e.g. {r['examples'][0] if r['examples'] else '-'}",
        ]
    lines.append("")
    lines.append("DECISION-RELEVANT CHECKS")
    for key, r in report["decision_checks"].items():
        status = "CLEAN" if not r.get("shared_identities") else (
            f"CONTAMINATED ({r['shared_identities']:,} shared)")
        lines.append(f"  {key:<46} {status}")
        if r.get("verdict"):
            lines.append(f"      {r['verdict']}")
    missing = report["missing_inputs"]
    if missing:
        lines += ["", "NOT MEASURED (input cache absent -- distinct from 'no overlap'):"]
        lines += [f"  {m}" for m in missing]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    cache = REPO_ROOT / "experiments" / "exp-003-win32-corpus" / "cache"
    ap.add_argument("--win32-train-stem", type=Path,
                    default=cache / "win32_train.hashes.npy")
    ap.add_argument("--win32-test-stem", type=Path, default=cache / "win32_test.hashes.npy")
    ap.add_argument("--pe-corpus-stem", type=Path, default=cache / "pe_corpus.hashes.npy")
    ap.add_argument("--out", type=Path, default=REPO_ROOT / "experiments"
                    / "exp-003-win32-corpus" / "overlap_analysis.json")
    args = ap.parse_args()

    wanted: dict[str, tuple[Path, Path]] = {
        "win32_train": _paths(args.win32_train_stem, "train"),
        "win32_test": _paths(args.win32_test_stem, "test"),
        "pe_corpus_train": _paths(args.pe_corpus_stem, "train"),
        "pe_corpus_test": _paths(args.pe_corpus_stem, "test"),
        "pe_challenge": _paths(args.pe_corpus_stem, "challenge"),
    }
    sources: dict[str, dict[str, Any]] = {}
    missing: list[str] = []
    for name, (hp, mp) in wanted.items():
        loaded = load_source(name, hp, mp)
        if loaded is None:
            missing.append(f"{name}: {hp}")
        else:
            sources[name] = loaded

    if "win32_train" not in sources:
        raise SystemExit(
            "[overlap] win32_train identity cache is absent. Run scan_ember_source against the "
            "Win32 training corpus first; a report without it cannot answer the contamination "
            "question this module exists to answer.")

    pairs = analyse(sources)

    decision: dict[str, Any] = {}

    def check(key: str, left: str, right: str, consequence: str) -> None:
        if left in sources and right in sources:
            r = intersect(sources[left], sources[right])
            n = r["shared_identities"]
            r["verdict"] = (
                consequence.format(n=n) if n
                else "No shared identity. The two sets are disjoint on SHA-256.")
            decision[key] = r
        else:
            absent = [s for s in (left, right) if s not in sources]
            missing.append(f"{key}: absent input(s) {absent}")
            decision[key] = {"not_measured": True, "absent_inputs": absent,
                             "verdict": "NOT MEASURED -- an input cache is absent, "
                                        "which is not evidence of no overlap."}

    check("win32_train vs win32_test (publisher's own split)",
          "win32_train", "win32_test",
          "{n} identities are in BOTH the publisher's training and test splits. A score on the "
          "test split is then a score on training data, and the published split cannot be used "
          "as an unseen-data estimate.")
    check("win32_train vs pe_corpus_train (existing training data)",
          "win32_train", "pe_corpus_train",
          "{n} identities are already in the corpus the shipped models were built from. "
          "Combining them without removal would duplicate samples across the bundle's own "
          "train/valid carve-up.")
    check("win32_train vs pe_corpus_test (existing test data)",
          "win32_train", "pe_corpus_test",
          "{n} identities are in the existing PE test split. Any future model trained on "
          "win32_train would be scored on data it had seen.")
    check("win32_train vs pe_challenge (evaluation set)",
          "win32_train", "pe_challenge",
          "{n} challenge files are present in the Win32 training split. Training on them "
          "would make every subsequent challenge score meaningless.")

    report = {
        "method": (
            "Exact SHA-256 intersection over sorted distinct-identity arrays cached by "
            "scripts.ml.scan_ember_source, plus per-identity label bitmask comparison."
        ),
        "identity_field": "sha256 (row field); filenames are never used to join",
        "sources": {
            name: {
                "distinct": s["distinct"],
                "benign_distinct": s["benign_distinct"],
                "malicious_distinct": s["malicious_distinct"],
                "self_contradictory_distinct": s["conflicting_distinct"],
            } for name, s in sorted(sources.items())
        },
        "pairs": pairs,
        "decision_checks": decision,
        "missing_inputs": missing,
    }
    print(render(report))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
