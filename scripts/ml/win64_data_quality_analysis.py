"""Sprint 9 -- Win64 data quality and coverage investigation.

Answers one question that Sprint 8 left open: *are the AV-evasive challenge
labels reliable enough to be used as evidence for model improvement?*

Sprint 8 established that the 352 Win64 challenge false negatives sit in a
region of feature space the training corpus labels benign, and that a second,
independently trained model misses 348 of the same rows. That moved the
interesting question off the model and onto the data. This script measures the
data.

What it does differently from a re-derivation of Sprint 8:

* **The difficult region is imported, not redefined.** ``region_cut`` is read
  verbatim from ``experiments/win64_challenge_investigation.json``. If that file
  is absent the script stops rather than recomputing a cut of its own, because
  a second, slightly different region definition would make every number here
  incomparable to the sprint that produced the question.
* **Label strength is read from the local raw source.** The repository already
  holds ``datasets/ember2024/pe/raw/*.jsonl``, and every row in it carries a
  ``detection_ratio`` (engines detecting / engines scanning), a ``label``, a
  ``file_type``, a ``family`` and two timestamps. Nothing is downloaded and
  nothing is relabelled: this is the provenance the corpus was built from,
  read back out. It is the only evidence in the repository bearing on whether
  a challenge label is *well supported* rather than merely *present*.
* **No retraining, no activation, no threshold work.** Frozen artifacts are
  read to produce scores and nothing else.

Read-only throughout. The only file written is the ``--json`` artifact.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any, Sequence

import numpy as np

from malguard.ml.training.preparation import _SPLIT_NAMES
from scripts.ml import win64_challenge_investigation as s8
from scripts.ml.score_incumbent import (
    _load_corpus_cache,
    _rebuild_split,
    _subtypes,
)
from scripts.ml.subtype_candidate_evaluation import Scorer
from scripts.ml.subtype_inventory import detect_subtypes
from scripts.ml.win64_challenge_investigation import (
    SEED,
    K,
    SubtypeReference,
)

#: Must match Sprint 8 exactly. The k-NN reference is a seeded subsample of the
#: training rows, so a different seed produces a *different* geometry and the
#: region shares would no longer be comparable to the sprint being continued.
S8_SEED = SEED

#: Rows of the training population sampled to estimate how much of it falls
#: inside the difficult region. The full training set is 433,517 rows; at this
#: size the Wilson interval on a 0.35 prevalence is about +-0.005, which is far
#: tighter than any conclusion drawn from it, and it keeps the run to minutes
#: rather than a quarter of an hour.
TRAINING_REGION_SAMPLE = 30_000

#: Same reasoning for the test-malicious control. Its region prevalence in
#: Sprint 8 was 0.0249 on the full split; a 20,000-row sample reproduces that
#: to about +-0.002.
TEST_MALICIOUS_SAMPLE = 20_000

#: Bytes of each source line inspected by the label scanner. The fields of
#: interest -- sha256, both timestamps, detection_ratio, label, file_type,
#: family -- all sit inside the first few hundred bytes of an EMBER row, so
#: slicing keeps a full-corpus scan cheap without ever materialising a row.
SCAN_PREFIX = 4096

_SOURCE_PAT = re.compile(
    rb'"sha256":\s*"([0-9a-f]{64})"'
    rb'.{0,400}?"first_submission_date":\s*(\d+)'
    rb',\s*"last_analysis_date":\s*(\d+)'
    rb',\s*"detection_ratio":\s*"(\d+)/(\d+)"'
    rb',\s*"label":\s*(\d+)'
    rb',\s*"file_type":\s*"([^"]*)"'
    rb',\s*"family":\s*(null|"[^"]{0,63})'
)

# Individually tolerant versions, used only when the combined pattern misses.
# A miss here is counted and reported rather than silently dropped: a scanner
# that quietly reads 98% of a corpus produces a report that looks identical to
# one that read all of it.
_FALLBACK: dict[str, re.Pattern[bytes]] = {
    "sha256": re.compile(rb'"sha256":\s*"([0-9a-f]{64})"'),
    "first": re.compile(rb'"first_submission_date":\s*(\d+)'),
    "last": re.compile(rb'"last_analysis_date":\s*(\d+)'),
    "det": re.compile(rb'"detection_ratio":\s*"(\d+)/(\d+)"'),
    "label": re.compile(rb'"label":\s*(\d+)'),
    "file_type": re.compile(rb'"file_type":\s*"([^"]*)"'),
    "family": re.compile(rb'"family":\s*(null|"[^"]{0,63})'),
}

_HEX = np.zeros(256, dtype=bool)
_HEX[np.frombuffer(b"0123456789abcdef", np.uint8)] = True


# --------------------------------------------------------------------------- #
# Pure helpers. Everything below this point up to ``scan_source_rows`` takes
# arrays and returns numbers, so the tests can exercise it on fixtures with
# known answers instead of the 9.2 GB corpus.
# --------------------------------------------------------------------------- #
def invalid_digests(ids: np.ndarray) -> dict[str, Any]:
    """Count sample identities that are not a lowercase 64-character hex digest.

    Vectorised through a 256-entry lookup table rather than a Python regex per
    row: a corpus identity column has 1.9 million entries, and a per-row
    ``re.fullmatch`` there costs more than reading the feature matrix.

    A shorter-than-64 identity is stored NUL-padded, and NUL is not in the
    table, so wrong-length digests are caught by the same pass.
    """
    arr = np.asarray(ids)
    if arr.dtype.kind == "U":
        arr = np.char.encode(arr, "ascii")
    if arr.size == 0:
        return {"count": 0, "examples": [], "distinct_checked": 0}
    uniq = np.unique(arr)
    raw = uniq.view(np.uint8).reshape(uniq.size, uniq.dtype.itemsize)
    bad = ~_HEX[raw].all(axis=1)
    bad_ids = uniq[bad]
    return {
        "count": int(bad.sum()),
        "distinct_checked": int(uniq.size),
        "examples": [x.decode("ascii", "replace").rstrip("\x00") for x in bad_ids[:5]],
    }


def label_conflicts(ids: np.ndarray, labels: np.ndarray) -> dict[str, Any]:
    """Sample identities that appear with more than one distinct label.

    Sorts once and reduces over the resulting contiguous groups, which is the
    same definition of a conflicting identity the corpus audit uses: identity,
    not feature vector. Returns group counts as well as row counts, because
    "three identities disagree across four rows" and "four thousand rows
    disagree" are different findings and a single number cannot say which.
    """
    ids = np.asarray(ids)
    labels = np.asarray(labels)
    out: dict[str, Any] = {
        "distinct_identities": 0,
        "conflicting_identities": 0,
        "rows_in_conflict": 0,
        "examples": [],
    }
    if ids.size == 0:
        return out
    order = np.argsort(ids, kind="stable")
    s_ids, s_lab = ids[order], labels[order]
    starts = np.concatenate(([0], np.flatnonzero(s_ids[1:] != s_ids[:-1]) + 1))
    out["distinct_identities"] = int(starts.size)
    lo = np.minimum.reduceat(s_lab, starts)
    hi = np.maximum.reduceat(s_lab, starts)
    conflict = lo != hi
    if not conflict.any():
        return out
    ends = np.concatenate((starts[1:], [s_ids.size]))
    out["conflicting_identities"] = int(conflict.sum())
    out["rows_in_conflict"] = int((ends - starts)[conflict].sum())
    out["examples"] = [
        {"id": s_ids[i].decode("ascii", "replace"), "labels": [int(lo[i]), int(hi[i])]}
        for i in np.flatnonzero(conflict)[:5]
    ]
    return out


def conflicting_identity_set(ids: np.ndarray, labels: np.ndarray) -> np.ndarray:
    """Just the identities that disagree, as an array.

    :func:`label_conflicts` reports counts and a few examples; a per-row question
    like "is *this* challenge identity one of them" needs membership, and doing
    that from five examples would silently answer "no" for every identity past
    the fifth.
    """
    ids = np.asarray(ids)
    labels = np.asarray(labels)
    if ids.size == 0:
        return np.zeros(0, dtype=ids.dtype)
    order = np.argsort(ids, kind="stable")
    s_ids, s_lab = ids[order], labels[order]
    starts = np.concatenate(([0], np.flatnonzero(s_ids[1:] != s_ids[:-1]) + 1))
    conflict = np.minimum.reduceat(s_lab, starts) != np.maximum.reduceat(s_lab, starts)
    if not conflict.any():
        return np.zeros(0, dtype=ids.dtype)
    return s_ids[starts[np.flatnonzero(conflict)]]


def multiplicity_histogram(ids: np.ndarray) -> dict[int, int]:
    """How many identities appear 1x, 2x, ... times.

    Takes the identity column itself rather than a per-row multiplicity, so the
    two can never be swapped by a caller: the corpus audit reports
    ``{1: 6315, 2: 959892, 4: 54}`` -- identities grouped by how often they
    recur, summing to the 966,261 distinct samples -- and a per-row array would
    instead report the number of *rows* at each multiplicity, a different
    number that still sums to something plausible. Keys are serialised as str
    for JSON, so this returns ints and the writer converts.
    """
    ids = np.asarray(ids)
    if ids.size == 0:
        return {}
    _, counts = np.unique(ids, return_counts=True)
    vals, nums = np.unique(counts, return_counts=True)
    return {int(v): int(n) for v, n in zip(vals, nums)}


def identity_multiplicities(ids: np.ndarray) -> np.ndarray:
    """Occurrence count of each row's identity, in the row's own order."""
    ids = np.asarray(ids)
    if ids.size == 0:
        return np.zeros(0, dtype=np.int64)
    _, inverse, counts = np.unique(ids, return_inverse=True, return_counts=True)
    return counts[inverse]


def unseen_values(train_values: np.ndarray, other_values: np.ndarray) -> np.ndarray:
    """Distinct values present in ``other`` but never in ``train``."""
    train_values = np.asarray(train_values)
    other_values = np.asarray(other_values)
    if other_values.size == 0:
        return np.zeros(0, dtype=train_values.dtype)
    seen = np.unique(train_values)
    return np.unique(other_values)[~np.isin(np.unique(other_values), seen)]


def value_coverage(
    train_columns: dict[str, np.ndarray], other_columns: dict[str, np.ndarray]
) -> dict[str, Any]:
    """Row-level value coverage over the fields both sides carry.

    Coverage is measured per row, not per field: a field with one unseen value
    that occurs on a single row is a 1-row gap, and reporting it as "field x is
    uncovered" overstates it exactly the way Sprint 8 refused to overstate the
    single ARM64 row.
    """
    fields: list[dict[str, Any]] = []
    unseen_rows = np.zeros(
        next(iter(other_columns.values())).size, dtype=bool
    ) if other_columns else np.zeros(0, dtype=bool)
    for name, tr in train_columns.items():
        ot = other_columns.get(name)
        if ot is None:
            continue
        un = unseen_values(tr, ot)
        if un.size:
            mask = np.isin(ot, un)
            unseen_rows = unseen_rows | mask
            fields.append(
                {
                    "field": name,
                    "unseen_values": [ _scalar(v) for v in un[:10] ],
                    "unseen_value_count": int(un.size),
                    "rows_affected": int(mask.sum()),
                }
            )
    n = next(iter(other_columns.values())).size if other_columns else 0
    fields.sort(key=lambda f: -f["rows_affected"])
    return {
        "fields_checked": len([f for f in train_columns if f in other_columns]),
        "fields_with_unseen_values": len(fields),
        "rows_with_any_unseen_value": int(unseen_rows.sum()),
        "rows_covered": float(1.0 - (unseen_rows.mean() if n else 0.0)),
        "worst_fields": fields[:15],
    }


def _scalar(v: Any) -> Any:
    if isinstance(v, np.generic):
        return v.item()
    return v


def region_mask(share: np.ndarray, cut: float) -> np.ndarray:
    """Sprint 8's difficult-region membership: neighbour-malicious share at or
    below the cut, inclusive, on a vector aligned to the rows being asked
    about."""
    share = np.asarray(share, dtype=np.float64)
    return share <= float(cut)


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion.

    Used instead of the normal approximation because the interesting
    proportions here include values near 0.02, where ``p +- 1.96*sqrt(p(1-p)/n)``
    goes negative and reads as "prevalence between -0.004 and 0.054".
    """
    if n <= 0:
        return (0.0, 1.0)
    p = k / n
    d = 1.0 + z * z / n
    centre = p + z * z / (2 * n)
    half = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (float(max(0.0, (centre - half) / d)), float(min(1.0, (centre + half) / d)))


def proportion(k: int, n: int) -> dict[str, Any]:
    lo, hi = wilson(k, n)
    return {
        "count": int(k),
        "n": int(n),
        "proportion": float(k / n) if n else None,
        "wilson95": [lo, hi],
    }


def detection_summary(
    detected: np.ndarray, scanned: np.ndarray, labels: np.ndarray
) -> dict[str, Any]:
    """Label-strength profile from the local ``detection_ratio`` field.

    ``detected`` and ``scanned`` are engine counts taken verbatim from the raw
    source rows; ``scanned`` of 0 means the field was absent and the row is
    excluded rather than counted as zero detections.
    """
    detected = np.asarray(detected, dtype=np.float64)
    scanned = np.asarray(scanned, dtype=np.float64)
    labels = np.asarray(labels)
    usable = scanned > 0
    if not usable.any():
        return {"rows": 0, "with_detection_ratio": 0, "note": "no detection_ratio present"}
    frac = detected[usable] / scanned[usable]
    lab = labels[usable]
    return {
        "rows": int(labels.size),
        "with_detection_ratio": int(usable.sum()),
        "without_detection_ratio": int((~usable).sum()),
        "label_counts": {str(int(v)): int((lab == v).sum()) for v in np.unique(lab)},
        "engines_scanned_median": float(np.median(scanned[usable])),
        "detection_fraction": {
            "mean": float(frac.mean()),
            "median": float(np.median(frac)),
            **{f"p{q}": float(np.quantile(frac, q / 100)) for q in (1, 5, 25, 75, 95)},
        },
        "weak_label_fraction_lt_10pct": proportion(int((frac < 0.10).sum()), int(frac.size)),
        "weak_label_fraction_lt_25pct": proportion(int((frac < 0.25).sum()), int(frac.size)),
        "strong_label_fraction_ge_50pct": proportion(int((frac >= 0.50).sum()), int(frac.size)),
        "label_by_detection_cross_tab": {
            "label_1_but_under_10pct": int(((lab == 1) & (frac < 0.10)).sum()),
            "label_0_but_at_least_50pct": int(((lab == 0) & (frac >= 0.50)).sum()),
        },
        # Split by label, because that is the only way to answer "is the
        # AV-evasive *malicious* population underrepresented in training".
        # Pooled over both labels the ratio is dominated by the benign class,
        # which sits at zero detections by definition and would make every
        # population look equally evasive regardless of what it contains.
        "by_label": {
            str(int(v)): _label_slice(frac, lab, v)
            for v in (0, 1) if np.any(lab == v)
        },
    }


def _label_slice(frac: np.ndarray, lab: np.ndarray, value: int) -> dict[str, Any]:
    """Detection-strength profile restricted to one label."""
    sel = lab == value
    f = frac[sel]
    return {
        "rows": int(sel.sum()),
        "median_detection_fraction": float(np.median(f)),
        "mean_detection_fraction": float(f.mean()),
        "share_below_10pct": float((f < 0.10).mean()),
        "share_below_25pct": float((f < 0.25).mean()),
        "share_at_least_50pct": float((f >= 0.50).mean()),
    }


def _corroboration_block(r3: dict[str, Any], r2: dict[str, Any]) -> dict[str, Any]:
    """How far the local ``detection_ratio`` can confirm the labels at all.

    This is the only independent signal available locally: ``label`` and
    ``detection_ratio`` arrive on the same source row, but ``label`` is the
    verdict carried into the corpus while ``detection_ratio`` is AV-engine
    agreement, so the two are not the same assertion. Nothing else in the
    repository -- no second opinion, no sandbox verdict, no external feed
    fetched for this sprint -- can confirm a label.

    The block therefore reports the share of challenge labels that get no
    meaningful engine agreement, and the same figure for the training labels as
    the control. A challenge set selected for evasiveness is *expected* to sit
    lower; what matters for the decision is how large the unverifiable remainder
    is, because that is the part no local evidence can settle either way.
    """
    lab = r3["label_strength"].get("by_label", {}).get("1", {})
    train_lab = r2["label_strength_from_source"].get("by_label", {}).get("1", {})
    xtab = r3["label_strength"].get("label_by_detection_cross_tab", {})
    weak = xtab.get("label_1_but_under_10pct", 0)
    n = int(r3["rows"])
    return {
        "independent_source_available": False,
        "independent_source_statement": (
            "no independent label source exists in this repository. The only "
            "locally available corroboration is detection_ratio, which ships on "
            "the same source rows as the label itself."
        ),
        "challenge_rows": n,
        "challenge_labels_below_10pct_engine_support": int(weak),
        "challenge_share_below_10pct_engine_support": float(weak / n) if n else None,
        "challenge_median_detection_fraction": lab.get("median_detection_fraction"),
        "training_median_detection_fraction": train_lab.get("median_detection_fraction"),
        "training_share_below_10pct_engine_support": train_lab.get("share_below_10pct"),
        "read_across": (
            "if training's malicious labels sit at a similar share, low engine "
            "agreement is how this corpus labels malicious samples in general "
            "and says nothing about the challenge set in particular"
        ),
        "what_this_cannot_settle": (
            "a row labelled malicious and detected by three engines of "
            "seventy-seven is either a genuinely evasive sample or a label the "
            "engines disagree with. Local evidence cannot separate the two, and "
            "nothing in this repository can be asked to."
        ),
    }


def decide(answers: dict[str, str], feature_evidence: bool = False) -> dict[str, Any]:
    """Phase 9, written as a function so the decision rule is testable.

    Ordered conservatively, and deliberately so:

    1. a label-quality problem blocks every data-dependent action, because
       curating or retraining on labels that cannot be checked is the one
       outcome that makes the next sprint worse rather than merely unhelpful;
    2. an established coverage or provenance gap points at the data, whatever
       else is also true;
    3. ``RETRAIN_WIN64`` is reached only when *every* quality and coverage
       question comes back a clean NO **and** the data is judged able to carry
       an experiment. An INCONCLUSIVE anywhere is not a NO, so it falls through
       to keeping the candidate experimental rather than being read as
       permission;
    4. feature evidence, if it exists, outranks retraining -- refitting the same
       columns reproduces the same ceiling.
    """
    a = {k.upper(): v.upper() for k, v in answers.items()}
    q1, q2, q3, q4, q5 = (a.get("Q1"), a.get("Q2"), a.get("Q3"),
                          a.get("Q4"), a.get("Q5"))

    if q2 == "YES":
        return {
            "action": "KEEP_WIN64_EXPERIMENTAL",
            "because": "label quality problems are present, so no data-dependent action "
                       "is safe until they are resolved",
        }
    if q1 == "YES" or q4 == "YES":
        return {
            "action": "CURATE_EXPAND_WIN64_DATA",
            "because": "coverage around the difficult population is demonstrably short",
        }
    if q3 == "YES":
        return {
            "action": "CURATE_EXPAND_WIN64_DATA",
            "because": "a concrete temporal or provenance gap is measurable and is a "
                       "data problem rather than a model problem",
        }
    if q1 == "NO" and q2 == "NO" and q3 == "NO" and q4 == "NO" and q5 == "YES":
        if feature_evidence:
            return {
                "action": "ADD_WIN64_FEATURES",
                "because": "data quality and coverage are adequate, so the remaining "
                           "evidence points at what the features cannot express",
            }
        return {
            "action": "RETRAIN_WIN64",
            "because": "labels are trustworthy, coverage is not deficient and no "
                       "temporal gap remains, so a retraining experiment is justified",
        }
    return {
        "action": "KEEP_WIN64_EXPERIMENTAL",
        "because": "the evidence neither establishes a coverage gap nor validates a "
                   "change; an inconclusive answer is not a permission",
    }


# --------------------------------------------------------------------------- #
# Phase 1 -- inventory
# --------------------------------------------------------------------------- #
def sha256_file(path: Path, chunk: int = 8 << 20) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def manifest_digest(source_files: list[dict[str, Any]]) -> str:
    """One digest over the corpus's own per-file digests.

    Rehashing ~35 GB of raw JSONL to prove a manifest that already carries
    SHA-256 for every file would be an expensive way to agree with it. Instead
    the manifest is digested as a whole, and a sample of it is verified
    independently -- see ``verify_source_files``.
    """
    h = hashlib.sha256()
    for f in sorted(source_files, key=lambda x: x["name"]):
        h.update(f"{f['name']}|{f['sha256']}|{f['bytes']}|{f['week_id']}\n".encode())
    return h.hexdigest()


def verify_source_files(raw_dir: Path, source_files: list[str]) -> dict[str, Any]:
    """Rehash a named subset of source files against the manifest's digests."""
    by_name = {f["name"]: f for f in source_files}
    checked, mismatches = 0, []
    missing = []
    for name in sorted(by_name):
        p = raw_dir / name
        if not p.exists():
            missing.append(name)
            continue
        got = sha256_file(p)
        checked += 1
        if got != by_name[name]["sha256"]:
            mismatches.append({"name": name, "expected": by_name[name]["sha256"], "got": got})
    return {
        "files_checked": checked,
        "files_missing": missing,
        "digest_mismatches": mismatches,
        "all_match": not mismatches and not missing,
    }


def phase1_inventory(cache_dir: Path, key: str, meta: dict[str, Any],
                     docs_dir: Path, raw_dir: Path, verify_all: bool) -> dict[str, Any]:
    files = []
    for p in sorted(cache_dir.iterdir()):
        files.append({
            "name": p.name,
            "bytes": p.stat().st_size,
            "sha256": sha256_file(p),
        })
    source_files = meta["audit"]["splits"]["source_files"]
    to_verify = source_files if verify_all else [
        f for f in source_files if f["split"] == "challenge"
    ]
    reports = [
        {"name": p.name, "bytes": p.stat().st_size, "sha256": sha256_file(p)}
        for p in sorted(docs_dir.glob("*.md"))
        if re.search(r"AUDIT|VALIDAT|CARDINALITY|LEAKAGE|PROVENANCE|QUALITY|COVERAGE", p.name)
    ]
    return {
        "cache_directory": str(cache_dir),
        "cache_key": key,
        "cache_files": files,
        "schema_id": meta.get("schema_id"),
        "schema_version": meta.get("schema_version"),
        "rows": int(meta["n_rows"]),
        "features": int(meta["n_features"]),
        "corpus_audit": {
            "volume": meta["audit"]["volume"],
            "labels": meta["audit"]["labels"],
            "validity": meta["audit"]["validity"],
            "feature_coverage": meta["audit"]["feature_coverage"],
            "cross_split_duplicates": meta["audit"]["splits"]["cross_split_duplicates"],
            "rows_per_source_split": meta["audit"]["splits"]["rows_per_source_split"],
        },
        "source_manifest": {
            "files": len(source_files),
            "digest_over_manifest": manifest_digest(source_files),
            "note": "per-file sha256 values live in the cache meta and are digested "
                    "here as a unit; a subset is rehashed independently",
        },
        "source_verification": verify_source_files(raw_dir, to_verify),
        "existing_quality_reports": reports,
        "independent_label_source": {
            "present": True,
            "where": str(raw_dir),
            "fields": ["detection_ratio", "label", "file_type", "family",
                       "first_submission_date", "last_analysis_date"],
            "note": "pre-existing local provenance of the corpus, not an external "
                    "verdict source and not a download",
        },
    }


# --------------------------------------------------------------------------- #
# Phase 3 -- label scanner over the local raw source rows
# --------------------------------------------------------------------------- #
def scan_line(line: bytes) -> dict[str, Any] | None:
    """Extract provenance fields from one raw JSONL row.

    Only the first ``SCAN_PREFIX`` bytes are inspected: every field of interest
    precedes the first bulk array in an EMBER row, and searching the whole
    line would cost the full 35 GB scan rather than a few seconds.
    """
    head = line[:SCAN_PREFIX]
    m = _SOURCE_PAT.search(head)
    if m:
        return {
            "sha256": m.group(1),
            "first": int(m.group(2)),
            "last": int(m.group(3)),
            "det": int(m.group(4)),
            "scan": int(m.group(5)),
            "label": int(m.group(6)),
            "file_type": m.group(7).decode("ascii", "replace"),
            "family": m.group(8).decode("ascii", "replace").strip('"'),
        }
    # Tolerant pass. Counted by the caller.
    g = {k: p.search(head) for k, p in _FALLBACK.items()}
    if g["sha256"] is None or g["label"] is None:
        return None
    det = g["det"]
    fam = g["family"]
    return {
        "sha256": g["sha256"].group(1),
        "first": int(g["first"].group(1)) if g["first"] else 0,
        "last": int(g["last"].group(1)) if g["last"] else 0,
        "det": int(det.group(1)) if det else 0,
        "scan": int(det.group(2)) if det else 0,
        "label": int(g["label"].group(1)),
        "file_type": g["file_type"].group(1).decode("ascii", "replace") if g["file_type"] else "",
        "family": fam.group(1).decode("ascii", "replace").strip('"') if fam else "",
        "_fallback": True,
    }


def scan_source_rows(raw_dir: Path, source_files: list[dict[str, Any]]) -> dict[str, Any]:
    """Read every raw source row once and return columnar provenance arrays."""
    rows: list[dict[str, Any]] = []
    per_file: dict[str, int] = {}
    fallbacks = 0
    unparsed = 0
    bytes_read = 0
    for f in sorted(source_files, key=lambda x: x["name"]):
        p = raw_dir / f["name"]
        if not p.exists():
            per_file[f["name"]] = -1
            continue
        n = 0
        with p.open("rb") as fh:
            for line in fh:
                if not line.strip():
                    continue
                r = scan_line(line)
                if r is None:
                    unparsed += 1
                    continue
                if r.pop("_fallback", False):
                    fallbacks += 1
                r["split"] = f["split"]
                r["week_id"] = f["week_id"]
                r["source"] = f["name"]
                rows.append(r)
                n += 1
        per_file[f["name"]] = n
        bytes_read += p.stat().st_size
    if not rows:
        return {"rows": 0, "note": "no source rows read"}
    return {
        "rows": len(rows),
        "columns": {
            "sha256": np.array([r["sha256"] for r in rows]),
            "first_submission": np.array([r["first"] for r in rows], dtype=np.int64),
            "last_analysis": np.array([r["last"] for r in rows], dtype=np.int64),
            "detected": np.array([r["det"] for r in rows], dtype=np.int32),
            "scanned": np.array([r["scan"] for r in rows], dtype=np.int32),
            "label": np.array([r["label"] for r in rows], dtype=np.uint8),
            "file_type": np.array([r["file_type"] for r in rows]),
            "family": np.array([r["family"] for r in rows]),
            "split": np.array([r["split"] for r in rows]),
            "week_id": np.array([r["week_id"] for r in rows], dtype=np.int64),
            "source": np.array([r["source"] for r in rows]),
        },
        "per_file_rows": per_file,
        "combined_pattern_misses": fallbacks,
        "unparsed_rows": unparsed,
        "bytes_read": bytes_read,
    }


def join_by_sha(src_sha: np.ndarray, want: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Index every ``want`` identity into ``src_sha``, plus a found-mask.

    Uses a sorted unique table and one ``searchsorted`` rather than a Python
    dict, because ``want`` is 1.9 million identities and a dict lookup per row
    at that size dominates the whole scan.
    """
    want = np.asarray(want)
    found = np.zeros(want.size, dtype=bool)
    idx = np.full(want.size, -1, dtype=np.int64)
    if src_sha.size == 0 or want.size == 0:
        return idx, found
    uniq, first = np.unique(src_sha, return_index=True)
    order = np.argsort(uniq, kind="stable")
    srt_uniq, srt_first = uniq[order], first[order]
    pos = np.searchsorted(srt_uniq, want)
    pos_clipped = np.clip(pos, 0, srt_uniq.size - 1)
    hit = srt_uniq[pos_clipped] == want
    found = hit
    idx[hit] = srt_first[pos_clipped[hit]]
    return idx, found


def source_label_conflicts(src: dict[str, Any]) -> dict[str, Any]:
    """Identities whose raw source rows disagree on ``label`` or on
    ``detection_ratio`` -- the "same digest, different verdict" check."""
    cols = src["columns"]
    by_sha = np.argsort(cols["sha256"], kind="stable")
    sha = cols["sha256"][by_sha]
    lab = cols["label"][by_sha]
    starts = np.concatenate(([0], np.flatnonzero(sha[1:] != sha[:-1]) + 1))
    lo = np.minimum.reduceat(lab.astype(np.int32), starts)
    hi = np.maximum.reduceat(lab.astype(np.int32), starts)
    conflict = lo != hi
    # Detection ratio disagreement among identically-labelled duplicates: the
    # same sample re-analysed at two dates is expected, so this is reported as
    # a spread rather than a defect.
    det = cols["detected"][by_sha].astype(np.float64)
    den = cols["scanned"][by_sha].astype(np.float64)
    frac = np.divide(det, den, out=np.zeros_like(det), where=den > 0)
    f_lo = np.minimum.reduceat(frac, starts)
    f_hi = np.maximum.reduceat(frac, starts)
    span = f_hi - f_lo
    conflict_ids = sha[starts[np.flatnonzero(conflict)]]
    return {
        "_conflicting_ids": conflict_ids,  # popped by the caller; not JSON
        "distinct_identities": int(starts.size),
        "label_conflicting_identities": int(conflict.sum()),
        "label_conflict_examples": [
            {"sha256": sha[starts[i]].decode(), "labels": [int(lo[i]), int(hi[i])]}
            for i in np.flatnonzero(conflict)[:5]
        ],
        "detection_fraction_span": {
            "max": float(span.max()) if span.size else 0.0,
            "mean": float(span.mean()) if span.size else 0.0,
            "identities_reanalysed_with_changed_ratio": int((span > 1e-9).sum()),
        },
    }


# --------------------------------------------------------------------------- #
# Phase 2 -- training population quality
# --------------------------------------------------------------------------- #
def identity_block(ids: np.ndarray, labels: np.ndarray,
                   weeks: np.ndarray) -> dict[str, Any]:
    """Duplicate, conflict and validity measures for one population."""
    mult = identity_multiplicities(ids)
    hist = multiplicity_histogram(ids)
    distinct = int(np.unique(ids).size)
    return {
        "rows": int(ids.size),
        "distinct_identities": distinct,
        "duplicate_rows": int(ids.size - distinct),
        "exact_duplicate_rate": float(1.0 - distinct / ids.size) if ids.size else 0.0,
        "multiplicity_histogram": {str(k): v for k, v in sorted(hist.items())},
        # Reconciliation, printed rather than asserted: identities must sum to
        # ``distinct`` and multiplicities x identities must sum to ``rows``.
        # A histogram that reconciles both ways cannot be the per-row array in
        # disguise, which is the mistake this function's signature now prevents.
        "multiplicity_histogram_reconciles": bool(
            sum(hist.values()) == distinct
            and sum(k * v for k, v in hist.items()) == int(ids.size)
        ),
        "largest_duplicate_group": int(mult.max()) if mult.size else 0,
        "label_conflicts": label_conflicts(ids, labels),
        "invalid_digests": invalid_digests(ids),
        "class_balance": {
            str(int(v)): int((labels == v).sum()) for v in np.unique(labels)
        },
        "missing_labels": int((~np.isin(labels, (0, 1))).sum()),
        "missing_week_metadata": int((weeks <= 0).sum()),
        "temporal": {
            "weeks_distinct": int(np.unique(weeks).size),
            "week_id_min": int(weeks.min()) if weeks.size else None,
            "week_id_max": int(weeks.max()) if weeks.size else None,
        },
    }


def subtype_stored_vs_detected(stored: np.ndarray,
                               detected: np.ndarray) -> dict[str, Any]:
    """Agreement between the cache's stored subtype column and the detector.

    Reported corpus-wide because the per-population check answers a narrower
    question than it appears to: a population is *selected* by ``detected``, so
    "zero disagreements inside this population" only says the detector never
    places a row here that the stored column puts elsewhere. It says nothing
    about rows the stored column claims for this subtype and the detector sends
    somewhere else -- those are invisible from inside the population they were
    excluded from. Both directions are counted here.
    """
    stored = np.asarray(stored)
    detected = np.asarray(detected)
    crosstab: dict[str, int] = {}
    for a in np.unique(stored):
        for b in np.unique(detected):
            k = int(((stored == a) & (detected == b)).sum())
            if k:
                crosstab[f"{a.decode()}->{b.decode()}"] = k
    disagree = int((stored != detected).sum())
    return {
        "rows_checked": int(stored.size),
        "stored_values": {k.decode(): int(v)
                          for k, v in zip(*np.unique(stored, return_counts=True))},
        "detected_values": {k.decode(): int(v)
                            for k, v in zip(*np.unique(detected, return_counts=True))},
        "crosstab": crosstab,
        "disagreeing_rows": disagree,
        "disagreeing_row_share": float(disagree / stored.size) if stored.size else 0.0,
    }


def row_accounting(physical_rows: int, train_source_rows: int,
                   training_pool_rows: int) -> dict[str, Any]:
    """Where the physical rows of a split go, in the two steps that remove them.

    Physical rows reach the training pool by passing through de-duplication and
    then through the temporal validation cut, and those are different events for
    different reasons. Subtracting the pool from the physical count and naming
    the whole difference "removed by deduplication" -- as the first run of this
    analysis did -- overstates de-duplication by exactly the size of the
    validation split, 79,590 Win64 rows here, and would credit the duplicate
    handling with work the split did. The three counts are returned separately
    and are asserted to reconcile by the caller's reading of them, not by an
    exception: this is a report of what happened, not a precondition.
    """
    return {
        "physical_rows_before_deduplication": int(physical_rows),
        "rows_removed_by_deduplication": int(physical_rows - train_source_rows),
        "rows_held_out_as_validation_by_the_temporal_split":
            int(train_source_rows - training_pool_rows),
        "rows_in_the_training_pool": int(training_pool_rows),
        "reconciles": bool(
            (physical_rows - train_source_rows)
            + (train_source_rows - training_pool_rows)
            + training_pool_rows == physical_rows
        ),
        "steps": (
            "physical rows -> one row per identity (deduplicate) -> earliest "
            "weeks only (make_temporal_split carves the latest "
            "validation_fraction off as validation)"
        ),
    }


def pe_metadata_coverage(X: np.ndarray, names: list[str],
                         rows: np.ndarray) -> dict[str, Any]:
    """Coverage of the PE fields the subtype detector and the models depend on.

    Deliberately a handful of structurally meaningful columns rather than all
    373: "is the metadata there" is a question about fields that must be
    present for a row to describe a PE at all, and a per-column non-zero rate
    over every feature is the kind of exhaustive table that reads as analysis
    while saying nothing.
    """
    idx = {n: i for i, n in enumerate(names)}
    want = [n for n in ("dos_e_magic", "machine", "dd_15_size", "num_pe_warnings",
                        "ac_has_signature", "checksum", "num_sections")
            if n in idx]
    out: dict[str, Any] = {"fields": {}}
    if rows.size == 0:
        return out
    block = np.asarray(X[np.asarray(rows)[:, None], np.array([idx[n] for n in want])])
    for j, name in enumerate(want):
        col = block[:, j]
        finite = np.isfinite(col)
        vals, nums = np.unique(col[finite], return_counts=True)
        top = sorted(zip(vals, nums), key=lambda t: -t[1])[:6]
        out["fields"][name] = {
            "non_finite": int((~finite).sum()),
            "non_zero_rate": float((col[finite] != 0).mean()) if finite.any() else None,
            "distinct_values": int(vals.size),
            "most_common": [{"value": _scalar(v), "rows": int(n)} for v, n in top],
        }
    out["rows_checked"] = int(rows.size)
    return out


def nonfinite_cells(X: np.ndarray, rows: np.ndarray, sample: int = 40_000,
                    seed: int = SEED) -> dict[str, Any]:
    """NaN/Inf cells over a seeded sample of a population.

    The cache meta already reports zero non-finite cells corpus-wide; this is a
    check that the property survives into the population actually being
    discussed rather than a re-scan of 9.2 GB.
    """
    rows = np.asarray(rows)
    if rows.size == 0:
        return {"rows_checked": 0, "nonfinite_cells": 0}
    if rows.size > sample:
        rows = np.sort(np.random.default_rng(seed).choice(rows, sample, replace=False))
    block = np.asarray(X[rows])
    bad = ~np.isfinite(block)
    return {
        "rows_checked": int(rows.size),
        "nonfinite_cells": int(bad.sum()),
        "rows_with_nonfinite": int(bad.any(1).sum()),
    }


# --------------------------------------------------------------------------- #
# Phase 6 -- feature-space density, reusing Sprint 8's reference geometry
# --------------------------------------------------------------------------- #
def share_and_density(ref: SubtypeReference, rows: np.ndarray,
                      block: int = 2048) -> tuple[np.ndarray, np.ndarray]:
    """Neighbour-malicious share **and** distance to the K-th neighbour.

    One pass rather than two. The share is Sprint 8's statistic, recomputed
    here only for rows Sprint 8 never measured (the training population); the
    K-th neighbour distance is the new quantity, and it is what "is there
    enough training density *around* this subpopulation" actually asks --
    mean distance to K neighbours answers a different question than distance to
    the closest one.
    """
    rows = np.asarray(rows)
    Z = np.ascontiguousarray(ref.z_of(rows))
    share = np.empty(Z.shape[0], dtype=np.float64)
    kdist = np.empty(Z.shape[0], dtype=np.float64)
    for s in range(0, Z.shape[0], block):
        d = ref._squared_distances(Z[s : s + block])
        nn = np.argpartition(d, K, axis=1)[:, :K]
        share[s : s + block] = ref.reference_y[nn].mean(1)
        part = np.partition(d, K - 1, axis=1)[:, K - 1]
        kdist[s : s + block] = np.sqrt(np.maximum(part, 0.0))
    return share, kdist


def training_sample_for_density(train: np.ndarray, reference_rows: np.ndarray,
                                k: int, rng: np.random.Generator) -> np.ndarray:
    """Training rows that may legitimately be measured against the k-NN reference.

    A row that is *in* the reference has distance zero to it by construction, so
    leaving one in would report the training population as infinitely dense and
    every percentile taken against it as meaningless.

    Filtering after the draw is not enough. NumPy's
    ``Generator.choice(n, k, replace=False)`` returns the first *k* elements of
    one seeded permutation, so with the same seed a 30,000-row draw from a
    433,517-row training set is a *strict subset* of the 120,000-row reference
    drawn from that same set: the filter then removes all 30,000 and the
    density block is emitted with no distances at all, which surfaces much later
    as a missing ``kth_nn_distance`` key in an unrelated phase. Drawing from the
    complement makes the exclusion true by construction instead of by luck.
    """
    train = np.asarray(train)
    not_in_ref = np.setdiff1d(train, np.asarray(reference_rows))
    if not_in_ref.size <= k:
        return np.sort(not_in_ref)
    return np.sort(rng.choice(not_in_ref, k, replace=False))


def density_block(label: str, kdist: np.ndarray, share: np.ndarray | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"label": label, "n": int(kdist.size)}
    if kdist.size:
        out["kth_nn_distance"] = {
            "mean": float(kdist.mean()),
            **{f"p{q}": float(np.quantile(kdist, q / 100)) for q in (5, 25, 50, 75, 95)},
        }
    if share is not None and share.size:
        out["share"] = {"mean": float(share.mean()),
                        "median": float(np.median(share))}
    return out


def percentile_within(reference: np.ndarray, values: np.ndarray) -> dict[str, Any]:
    """Where a population's distances fall inside a reference distribution.

    Reported as a percentile rather than a raw distance because a K-th
    neighbour distance of 2.1 means nothing on its own -- it means something
    only relative to how far apart ordinary training rows sit. The reference is
    sorted once and every value is looked up with a single ``searchsorted``;
    sorting it inside the loop would re-sort 30,000 floats once per query row.
    """
    reference = np.asarray(reference, dtype=np.float64)
    values = np.asarray(values, dtype=np.float64)
    if reference.size == 0 or values.size == 0:
        return {"n": int(values.size), "median_percentile": None, "reference_n":
                int(reference.size)}
    ordered = np.sort(reference)
    pct = np.searchsorted(ordered, values) / reference.size
    return {
        "n": int(values.size),
        "median_percentile": float(np.median(pct)),
        "mean_percentile": float(pct.mean()),
        "share_below_training_median": float((pct < 0.5).mean()),
        "reference_n": int(reference.size),
    }


# --------------------------------------------------------------------------- #
# Assembly
# --------------------------------------------------------------------------- #
def load_region_cut(path: Path) -> dict[str, dict[str, float]]:
    """Read Sprint 8's difficult-region cuts verbatim.

    Refuses rather than falling back to a locally computed cut: the whole point
    of Phase 4 is to ask how the training population sits in *the region Sprint
    8 identified*, and a silently substituted percentile would answer a
    different question while printing a comparable-looking number.
    """
    if not path.exists():
        raise SystemExit(
            f"{path} is required: Sprint 9 imports the difficult-region "
            "definition from Sprint 8 rather than recomputing it. Run "
            "scripts/ml/win64_challenge_investigation.py first."
        )
    rep = json.loads(path.read_text(encoding="utf-8"))
    subs = rep["phase5_win64_vs_dotnet"]["subtypes"]
    return {
        s: {
            "cut": float(v["prevalence_in_benign_labelled_region"]["cut_share"]),
            "sprint8_test_malicious": float(
                v["prevalence_in_benign_labelled_region"]["test_malicious"]
            ),
            "sprint8_challenge_all": float(
                v["prevalence_in_benign_labelled_region"]["challenge_all"]
            ),
            "sprint8_challenge_fn": float(
                v["prevalence_in_benign_labelled_region"]["challenge_false_negative"]
            ),
            "sprint8_share_fn": float(v["neighbour_malicious_share"]["challenge_false_negative"]),
            "provenance": str(path),
        }
        for s, v in subs.items()
    }


def build_report(args: argparse.Namespace) -> dict[str, Any]:
    raw_dir = Path(args.raw_sources)
    cache = _load_corpus_cache(args.cache, args.cache_key)
    names = list(cache["feature_names"])
    X = cache["X"]
    y = cache["y"]
    ids = _subtypes(cache["ids"])
    weeks = cache["weeks"]
    meta = cache["meta"]
    n = int(y.size)

    # SubtypeReference resolves the feature matrix through its *own* module's
    # module-level global, which that module's build_report sets and this one
    # deliberately does not call. Without this line, X_of indexes None and the
    # run dies in Phase 4 with a TypeError that says nothing about data quality.
    s8.X = X
    s8.ref_names = names

    detected = detect_subtypes(X, names, np.arange(n))
    stored = _subtypes(cache["subtypes"])
    bundle, kept, dedup_audit = _rebuild_split(
        cache, validation_fraction=args.validation_fraction, challenge_fraction=0.1
    )

    cuts = load_region_cut(Path(args.sprint8))

    report: dict[str, Any] = {
        "investigation": {
            "question": "are the AV-evasive challenge labels reliable and the Win64 "
                        "training coverage sufficient to justify a data change?",
            "sprint8_reference": args.sprint8,
            "region_definition": "imported verbatim from Sprint 8; not recomputed",
            "seed": SEED,
            "cache_key": args.cache_key,
            "schema_id": meta.get("schema_id"),
            "constraints_honoured": [
                "no model trained, modified or activated",
                "no threshold fitted, searched or changed",
                "no feature extraction, schema or routing change",
                "all datasets and frozen caches opened read-only",
                "no dataset downloaded; source rows read from the local repository",
                "the only file written is the --json analysis artifact",
            ],
        },
        "phase1_inventory": phase1_inventory(
            Path(args.cache), args.cache_key, meta, Path(args.docs), raw_dir,
            verify_all=args.verify_all_sources,
        ),
    }

    # ---------------- source provenance scan (Phase 1/3) --------------------- #
    src = scan_source_rows(raw_dir, meta["audit"]["splits"]["source_files"])
    report["phase1_inventory"]["source_scan"] = {
        k: v for k, v in src.items() if k != "columns"
    }
    cols = src["columns"]
    src_conflicts = source_label_conflicts(src)
    source_conflict_ids = src_conflicts.pop("_conflicting_ids")
    corpus_conflict_ids = conflicting_identity_set(ids, y)
    report["phase1_inventory"]["source_identity_conflicts"] = src_conflicts
    idx, found = join_by_sha(cols["sha256"], ids)

    # ---------------- subtypes, models, populations -------------------------- #
    def rows_of(code: bytes, arr: np.ndarray) -> np.ndarray:
        return arr[detected[arr] == code]

    specs = {
        "win64": (args.win64, args.win64_run),
        "dotnet": (args.dotnet, args.dotnet_run),
    }
    pops: dict[str, Any] = {}
    for sub, (art, run) in specs.items():
        rec = json.loads(Path(run).read_text(encoding="utf-8"))
        thr = float(rec["threshold"]["value"])
        scorer = Scorer(sub, Path(art), X, names, threshold=thr,
                        threshold_source="recorded in the training run record",
                        extra={"trained_subtypes": [rec["subtype"]], "seed": rec["seed"],
                               "dataset_digest": rec["dataset_digest"]})
        ecode = sub.encode("ascii")
        pops[sub] = {
            "run": rec,
            "threshold": thr,
            "train": rows_of(ecode, bundle.train),
            "validation": rows_of(ecode, bundle.validation),
            "test": rows_of(ecode, bundle.test),
            "challenge": rows_of(ecode, bundle.challenge),
            "scorer": scorer,
        }

    # ---------------- Phase 2: training population quality ------------------- #
    split_of = {name: code for code, name in _SPLIT_NAMES.items()}
    train_code = split_of["train"]
    corpus_conflicts = label_conflicts(ids, y)

    phase2: dict[str, Any] = {}
    # Corpus-wide, once: the per-population check below is selected by
    # ``detected`` and so cannot see the rows the stored column claims for this
    # subtype but the detector sends elsewhere.
    stored_vs_detected = subtype_stored_vs_detected(stored, detected)
    for sub, e in pops.items():
        code = sub.encode("ascii")
        # Physical rows: the split as it exists in the cache, before the
        # protocol's de-duplication. Both counts are reported because "how much
        # data is there" and "how much distinct data is there" differ by exactly
        # the quantity a duplication problem would show up in.
        physical = np.flatnonzero((cache["codes"] == train_code) & (detected == code))
        block = identity_block(ids[e["train"]], y[e["train"]], weeks[e["train"]])
        block["physical_distinct_identities"] = int(np.unique(ids[physical]).size)
        train_source_rows = rows_of(code, np.concatenate(
            [bundle.train, bundle.validation]))
        block.update(row_accounting(physical.size, train_source_rows.size,
                                    e["train"].size))
        block["deduplication"] = {
            "definition": "malguard.ml.training.preparation.deduplicate, reused unchanged",
            "corpus_audit": dedup_audit,
        }
        block["subtype_consistency"] = {
            "rows_checked": int(e["train"].size),
            "stored_subtype_disagreements": int(
                (stored[e["train"]] != detected[e["train"]]).sum()
            ),
            "population_selected_by": (
                "the feature-derived detect_subtypes, so this count answers "
                "'rows the detector places here that the cache stores "
                "elsewhere'. The reverse direction is counted corpus-wide in "
                "stored_vs_detected_corpuswide, because rows the stored column "
                "claims here and the detector excludes are not observable from "
                "inside a population defined by the detector"
            ),
            "stored_vs_detected_corpuswide": stored_vs_detected,
        }
        block["nonfinite_sample"] = nonfinite_cells(X, e["train"])
        block["pe_metadata"] = pe_metadata_coverage(X, names, e["train"])
        block["label_strength_from_source"] = _strength_for(
            cols, idx, found, e["train"], y[e["train"]]
        )
        block["source_label_conflicts"] = src_conflicts
        block["corpus_label_conflicts"] = corpus_conflicts
        phase2[sub] = block

    # ---------------- Phase 3: challenge label quality ----------------------- #
    def challenge_block(sub: str) -> dict[str, Any]:
        e = pops[sub]
        rows = e["challenge"]
        other_mask = np.ones(n, dtype=bool)
        other_mask[rows] = False
        same_elsewhere = np.isin(ids[rows], ids[other_mask])
        lab = y[rows]
        pos = np.clip(idx[rows], 0, None)
        ok = found[rows]
        src_lab = np.where(ok, cols["label"][pos], 255)
        weeks_rows = weeks[rows]
        train_weeks = np.unique(weeks[e["train"]])
        ft = np.where(ok, cols["file_type"][pos], "")
        fam = np.where(ok, cols["family"][pos], "unjoined")
        src_names = np.where(ok, cols["source"][pos], "UNJOINED")
        det_n = np.where(ok, cols["detected"][pos], 0)
        det_d = np.where(ok, cols["scanned"][pos], 0)
        mult = identity_multiplicities(ids[rows])
        challenge_files = [
            f["name"] for f in meta["audit"]["splits"]["source_files"]
            if f["split"] == "challenge"
        ]
        absent_weeks = np.setdiff1d(np.unique(weeks_rows), train_weeks)
        first_sub = cols["first_submission"][pos]
        return {
            "rows": int(rows.size),
            "label_distribution": {str(int(v)): int((lab == v).sum()) for v in np.unique(lab)},
            "source_row_join": {
                "rows_joined_to_source": int(found[rows].sum()),
                "rows_absent_from_source": int((~found[rows]).sum()),
            },
            "source_label_distribution": {
                str(int(v)): int((src_lab == v).sum()) for v in np.unique(src_lab)
            },
            "source_vs_cache_label_disagreements": int((ok & (src_lab != lab)).sum()),
            "duplicate_identities_within_population": {
                "distinct": int(np.unique(ids[rows]).size),
                "rows": int(rows.size),
                "largest_group": int(mult.max()) if mult.size else 0,
                "histogram": {str(k): v for k, v in sorted(
                    multiplicity_histogram(ids[rows]).items())},
            },
            "identity_appears_elsewhere_in_corpus": proportion(
                int(same_elsewhere.sum()), int(rows.size)
            ),
            "label_conflicts_involving_these_identities": int(
                np.isin(ids[rows], corpus_conflict_ids).sum()
            ),
            "source_row_identity_conflicts": int(
                np.isin(
                    ids[rows],
                    source_conflict_ids,
                ).sum()
            ) if source_conflict_ids.size else 0,
            "subtype_consistency": {
                # The stored column is never populated for the challenge split:
                # all 6,315 singleton rows read `unknown` while this analysis
                # re-derives their subtype by detection. Printing the raw
                # inequality would say "814 disagreements" about a field that was
                # simply never filled in -- a vacuous number dressed up as a
                # finding. Both halves are stated so neither reading is the one
                # a reader has to guess at.
                "stored_values_on_these_rows": {
                    str(k.decode()): int(v)
                    for k, v in zip(*np.unique(stored[rows], return_counts=True))
                },
                "stored_subtype_unpopulated_rows": int(
                    (stored[rows] == b"unknown").sum()
                ),
                "stored_vs_detected_disagreements_where_stored_is_populated": int(
                    ((stored[rows] != b"unknown")
                     & (stored[rows] != detected[rows])).sum()
                ),
                "stored_column_note": (
                    "the cache's stored subtype reads 'unknown' for every "
                    "challenge row: the field is unpopulated for the challenge "
                    "split rather than in conflict with the detected subtype, so "
                    "disagreement is counted only where a stored value exists"
                ),
                "source_file_type_counts": {
                    str(k): int(v) for k, v in zip(*np.unique(ft, return_counts=True))
                },
                "detected_subtype_counts": {
                    str(k.decode()): int(v)
                    for k, v in zip(*np.unique(detected[rows], return_counts=True))
                },
            },
            "provenance": {
                "distinct_source_files": int(np.unique(src_names).size),
                "challenge_source_files_in_manifest": len(challenge_files),
                "challenge_source_names_declare_malicious": int(
                    sum(1 for nm in challenge_files if "challenge_malicious" in nm)
                ),
                "note_on_label_origin": (
                    "the challenge label is asserted by the source file name "
                    "('..._challenge_malicious.jsonl'); no per-row engine verdict "
                    "other than detection_ratio is recorded"
                ),
                "family_counts_top": [
                    {"family": str(k), "rows": int(v)}
                    for k, v in zip(*np.unique(fam[fam != "null"], return_counts=True))
                ][:10] if (fam != "null").any() else [],
                "rows_without_family": int((fam == "null").sum()),
            },
            "temporal": {
                "weeks_distinct": int(np.unique(weeks_rows).size),
                "week_id_min": int(weeks_rows.min()),
                "week_id_max": int(weeks_rows.max()),
                "weeks_absent_from_training": [int(w) for w in absent_weeks],
                "rows_in_weeks_absent_from_training": int(
                    np.isin(weeks_rows, absent_weeks).sum()
                ),
                "first_submission_range_joined_rows": [
                    int(first_sub[ok].min()), int(first_sub[ok].max())
                ] if ok.any() else None,
                "first_submission_range_unjoined_rows_count": int((~ok).sum()),
            },
            "label_strength": detection_summary(det_n, det_d, lab),
            "pe_metadata": pe_metadata_coverage(X, names, rows),
            "nonfinite": nonfinite_cells(X, rows, sample=rows.size),
            "label_concentration": {
                "distinct_labels": int(np.unique(lab).size),
                "note": "every challenge row carries label 1 by construction of the "
                        "challenge split; concentration alone is not a defect",
            },
        }

    report["phase2_training_population_quality"] = phase2
    report["phase3_challenge_label_quality"] = {
        sub: challenge_block(sub) for sub in pops
    }

    # ---------------- Phase 4: difficult-region coverage --------------------- #
    region: dict[str, Any] = {
        "definition": {
            "source": args.sprint8,
            "statistic": "neighbour-malicious share from SubtypeReference, K=15, "
                         f"{120_000} reference rows, seed {SEED}",
            "cuts": {s: v["cut"] for s, v in cuts.items()},
            "recomputed_here": False,
        },
        "subtypes": {},
    }
    for sub, e in pops.items():
        ref = SubtypeReference(X, names, e["train"], y)
        cut = cuts[sub]["cut"]
        rng = np.random.default_rng(SEED)

        def sample(rows: np.ndarray, k: int) -> np.ndarray:
            if rows.size <= k:
                return rows
            return np.sort(rng.choice(rows, k, replace=False))

        tr_samp = training_sample_for_density(
            e["train"], ref.reference_rows, TRAINING_REGION_SAMPLE, rng
        )
        # Nothing in `tr_samp` can be in the reference, so the sample is also
        # the measurement set; `training_sample_for_density` is what keeps the
        # two from drifting apart.
        tr_measure = tr_samp

        tr_share, tr_kd = share_and_density(ref, tr_measure)
        c_share, c_kd = share_and_density(ref, e["challenge"])
        tm_samp = sample(e["test"][y[e["test"]] == 1], TEST_MALICIOUS_SAMPLE)
        tm_share, tm_kd = share_and_density(ref, tm_samp)

        probs = e["scorer"].score(e["challenge"])
        missed = probs < e["threshold"]

        tr_region = region_mask(tr_share, cut)
        c_region = region_mask(c_share, cut)
        tm_region = region_mask(tm_share, cut)

        # Value coverage *inside* the region -- the targeted question Phase 4
        # asks that Sprint 8's corpus-wide value check could not answer.
        tr_idx = {nm: i for i, nm in enumerate(names)}
        discrete = _discrete_fields(X, names, tr_measure)
        in_region_rows = e["challenge"][c_region]
        # The coverage baseline is *every* training row for this subtype, not
        # the 30,000-row sample the region share was estimated on. A value
        # carried by 40 of the 433,517 training rows is a value training saw;
        # calling it unseen because a 6.9% sample happened to miss it reports
        # sampling noise as a coverage gap, and the first run did exactly that
        # on six of its eight reported fields. The sampled reading is kept
        # alongside so the size of that effect is visible rather than asserted.
        train_cols = {k: np.asarray(X[e["train"], tr_idx[k]]) for k in discrete}
        sampled_cols = {k: np.asarray(X[tr_measure, tr_idx[k]]) for k in discrete}
        if in_region_rows.size:
            other_cols = {k: np.asarray(X[in_region_rows, tr_idx[k]])
                          for k in discrete}
            region_coverage = value_coverage(train_cols, other_cols)
            region_coverage["baseline"] = (
                f"every one of the {e['train'].size} training rows for this subtype"
            )
            sampled = value_coverage(sampled_cols, other_cols)
            region_coverage["if_baseline_were_the_region_sample"] = {
                "rows_with_any_unseen_value": sampled["rows_with_any_unseen_value"],
                "rows_covered": sampled["rows_covered"],
                "fields_with_unseen_values": sampled["fields_with_unseen_values"],
                "note": (
                    f"the same measurement against the {tr_measure.size} sampled "
                    "training rows, which is what a coverage check keyed to the "
                    "region sample would have reported"
                ),
            }
        else:
            region_coverage = {"fields_checked": 0, "fields_with_unseen_values": 0,
                               "rows_with_any_unseen_value": 0, "rows_covered": 1.0,
                               "worst_fields": []}

        region["subtypes"][sub] = {
            "threshold": e["threshold"],
            "training_reference": {
                "rows_total": int(e["train"].size),
                "rows_sampled_for_region": int(tr_samp.size),
                "rows_dropped_because_in_knn_reference": int(ref.reference_rows.size),
                "region_membership": proportion(int(tr_region.sum()), int(tr_region.size)),
                "region_membership_by_class": {
                    str(int(c)): proportion(
                        int((tr_region & (y[tr_measure] == c)).sum()),
                        int((y[tr_measure] == c).sum()),
                    ) for c in np.unique(y[tr_measure])
                },
                "region_membership_95ci_note": "Wilson interval on the sampled rows",
            },
            "challenge": {
                "region_membership": proportion(int(c_region.sum()), int(c_region.size)),
                "region_membership_among_false_negatives": proportion(
                    int((c_region & missed).sum()), int(missed.sum())
                ),
                "region_membership_among_true_positives": proportion(
                    int((c_region & ~missed).sum()), int((~missed).sum())
                ),
                "fn_n": int(missed.sum()),
                "tp_n": int((~missed).sum()),
            },
            "test_malicious_control": {
                "rows_sampled": int(tm_samp.size),
                "region_membership": proportion(int(tm_region.sum()), int(tm_region.size)),
                "sprint8_full_split_value": cuts[sub]["sprint8_test_malicious"],
                "difference_from_sprint8": float(
                    tm_region.mean() - cuts[sub]["sprint8_test_malicious"]
                ),
            },
            "sprint8_reproduction_check": {
                "note": "recomputed share means against the values Sprint 8 recorded, "
                        "from the same seed and reference; a mismatch here would mean "
                        "the geometry drifted and every region figure above is "
                        "incomparable",
                "challenge_share_mean": float(c_share.mean()),
                "challenge_false_negative_share_mean_sprint8": cuts[sub]["sprint8_share_fn"],
                "absolute_difference": float(
                    abs(c_share[missed].mean() - cuts[sub]["sprint8_share_fn"])
                ),
                "challenge_region_prevalence_sprint8": cuts[sub]["sprint8_challenge_all"],
                "challenge_region_prevalence_recomputed": float(c_region.mean()),
                "reproduced": bool(
                    abs(c_share[missed].mean() - cuts[sub]["sprint8_share_fn"]) < 1e-9
                    and abs(c_region.mean() - cuts[sub]["sprint8_challenge_all"]) < 1e-9
                ),
            },
            "value_coverage_inside_region": region_coverage,
            "density": {
                "training_population": density_block("training_sample", tr_kd, tr_share),
                "challenge_false_negative": density_block(
                    "challenge_fn", c_kd[missed], c_share[missed]
                ),
                "challenge_true_positive": density_block(
                    "challenge_tp", c_kd[~missed], c_share[~missed]
                ),
                "test_malicious_control": density_block("test_malicious", tm_kd, tm_share),
                "fn_vs_training_percentile": percentile_within(tr_kd, c_kd[missed]),
                "tp_vs_training_percentile": percentile_within(tr_kd, c_kd[~missed]),
                "interpretation_rule": (
                    "percentile is where the population's K-th neighbour distance "
                    "falls inside the training population's own; below 0.5 means "
                    "denser than typical training rows, above 0.5 means sparser"
                ),
            },
            "_challenge_share_mean": float(c_share.mean()),
            "_training_sample_rows": int(tr_measure.size),
        }
        pops[sub]["_challenge_share"] = c_share
        pops[sub]["_missed"] = missed
        pops[sub]["_challenge_kd"] = c_kd
        # ``ref`` is deliberately not retained: each one holds a 120,000 x 373
        # float64 reference block (~358 MB) that nothing after Phase 4 reads.
        del ref

    report["phase4_difficult_region_coverage"] = region

    # ---------------- Phase 5: temporal coverage ----------------------------- #
    report["phase5_temporal_coverage"] = temporal_block(cache, detected, pops, kept)

    # ---------------- Phase 7: Win64 vs .NET --------------------------------- #
    report["phase7_win64_vs_dotnet"] = comparison_block(report, pops, phase2)

    # ---------------- Phases 8/9: evidence and decision ---------------------- #
    answers, evidence = evidence_block(report, pops)
    report["phase8_evidence_assessment"] = {"answers": answers, "evidence": evidence}
    # Sprint 8 tested the feature question directly and found it weakly
    # supported at best: the failures are measured, and measured as benign.
    # Nothing this sprint found reopens it, so no feature evidence is passed.
    report["phase9_decision"] = decide(answers, feature_evidence=False)
    report["phase9_decision"]["answers"] = answers
    report["phase9_decision"]["not_an_action_taken"] = (
        "a decision recorded by this analysis; no model was retrained, activated "
        "or modified"
    )
    report["phase10_limitations"] = limitations(report)
    return report


def _discrete_fields(X: np.ndarray, names: list[str], rows: np.ndarray,
                     max_distinct: int = 200, sample: int = 20_000,
                     seed: int = SEED) -> list[str]:
    """Fields worth a distinct-value coverage test.

    Same rule as Sprint 8: integer-valued with a small number of distinct
    training values. A distinct-value test over a continuous float column is
    vacuous -- every value is distinct -- and would report every field as
    uncovered.
    """
    rows = np.asarray(rows)
    if rows.size > sample:
        rows = np.random.default_rng(seed).choice(rows, sample, replace=False)
    block = np.asarray(X[rows])
    out = []
    for j, nm in enumerate(names):
        col = block[:, j]
        if not np.all(col == np.floor(col)):
            continue
        if np.unique(col).size <= max_distinct:
            out.append(nm)
    return out


def _strength_for(cols: dict[str, np.ndarray], idx: np.ndarray, found: np.ndarray,
                  rows: np.ndarray, labels: np.ndarray) -> dict[str, Any]:
    """Label strength for one population, paired with the label it trained on.

    ``labels`` is the *cache* label, not the source one: the question is how
    well supported the label the model actually learned is. Disagreement between
    the two is a separate measurement, taken in Phase 3.
    """
    pos = np.clip(idx[rows], 0, None)
    ok = found[rows]
    return detection_summary(
        np.where(ok, cols["detected"][pos], 0),
        np.where(ok, cols["scanned"][pos], 0),
        np.asarray(labels),
    )


def temporal_block(cache: dict[str, Any], detected: np.ndarray, pops: dict[str, Any],
                   kept: np.ndarray) -> dict[str, Any]:
    weeks = cache["weeks"]
    out: dict[str, Any] = {"by_population": {}}
    # Weeks the *fit* window never saw and weeks the *corpus* never held are
    # different questions, and only the second one is a gap. The protocol cuts
    # the latest validation_fraction of the train partition's weeks off as a
    # validation split (malguard.ml.training.selection.make_temporal_split) and
    # the test partition is later still, so the fit window is a strict prefix of
    # the corpus by construction. Counting weeks outside the fit window as
    # absent reports the temporal split as a hole -- and closing that hole would
    # mean fitting on validation and test weeks, which is the leakage the split
    # exists to prevent. The first reading is kept alongside the second because
    # it is what a reader will reach for; the verdict rests on the second.
    for sub, e in pops.items():
        tr = np.unique(weeks[e["train"]])
        va = np.unique(weeks[e["validation"]])
        te = np.unique(weeks[e["test"]])
        ch = np.unique(weeks[e["challenge"]])
        held_in = np.union1d(np.union1d(tr, va), te)
        outside_fit = np.setdiff1d(ch, tr)
        absent = np.setdiff1d(ch, held_in)

        def _range(ws: np.ndarray) -> dict[str, Any]:
            if ws.size == 0:
                return {"n": 0, "min": None, "max": None}
            return {"n": int(ws.size), "min": int(ws.min()), "max": int(ws.max())}

        out["by_population"][sub] = {
            "fit_window": _range(tr),
            "validation_window": _range(va),
            "test_window": _range(te),
            "challenge_window": _range(ch),
            "held_in_window": _range(held_in),
            "split_decomposition_note": (
                "the fit window is the earliest 85% of the train partition's "
                "weeks; the latest 15% are the validation split and the test "
                "partition is later still, so weeks outside the fit window are "
                "the temporal split working as designed rather than missing data"
            ),
            "challenge_weeks_outside_the_fit_window": sorted(
                int(w) for w in outside_fit),
            "rows_outside_the_fit_window": int(
                np.isin(weeks[e["challenge"]], outside_fit).sum()),
            "challenge_weeks_absent_from_every_held_in_split": sorted(
                int(w) for w in absent),
            "rows_in_weeks_absent_from_every_held_in_split": int(
                np.isin(weeks[e["challenge"]], absent).sum()),
            "training_covers_challenge_window": bool(
                ch.min() >= tr.min() and ch.max() <= tr.max()),
            "week_gaps_in_fit_window": _gaps(tr),
            "week_gaps_across_held_in_splits": _gaps(held_in),
        }
    # Failure clustering by week, for the difficult population specifically.
    w = pops["win64"]
    missed = w["_missed"]
    ch_weeks = weeks[w["challenge"]]
    per_week = []
    for wk in np.unique(ch_weeks):
        m = ch_weeks == wk
        if m.sum() == 0:
            continue
        per_week.append({"week_id": int(wk), "n": int(m.sum()),
                         "false_negatives": int((missed & m).sum()),
                         "fnr": float((missed & m).sum() / m.sum())})
    fnrs = np.array([p["fnr"] for p in per_week])
    out["win64_false_negatives_by_week"] = {
        "weeks": per_week,
        "fnr_mean": float(fnrs.mean()) if fnrs.size else None,
        "fnr_sd": float(fnrs.std(ddof=1)) if fnrs.size > 1 else None,
        "fnr_min": float(fnrs.min()) if fnrs.size else None,
        "fnr_max": float(fnrs.max()) if fnrs.size else None,
        "weeks_with_zero_failures": int((fnrs == 0).sum()) if fnrs.size else 0,
        "weeks_with_total_failures": int((fnrs == 1).sum()) if fnrs.size else 0,
    }
    return out


def _gaps(week_ids: np.ndarray) -> list[int]:
    """Week ids absent from an otherwise continuous range of them.

    ``week_id`` is a date at week granularity, so consecutive weeks are seven
    units apart. Filling the range one unit at a time reports every intervening
    *day* as a gap -- 301 of them for a 44-week range that has none at all --
    which reads as a broken calendar rather than the empty result it should be.
    The spacing is taken from the observed ids rather than assumed, so an id
    space that really is unit-spaced still reports true gaps, and a genuine
    missing week (two adjacent ids 14 apart) is still caught because the
    spacing is measured from the *minimum* difference, not the mean.
    """
    if week_ids.size < 2:
        return []
    w = np.unique(week_ids)
    step = int(np.diff(w).min())
    if step <= 1:
        step = 1
    return [int(x) for x in np.setdiff1d(np.arange(w.min(), w.max() + step, step), w)]


def comparison_block(report: dict[str, Any], pops: dict[str, Any],
                     phase2: dict[str, Any]) -> dict[str, Any]:
    """Side-by-side Win64 and .NET on the measures that could show a data
    problem unique to one of them.

    Stated in the output: a lower challenge FNR for .NET does not make .NET's
    data better. The comparison is only about whether a *quality or coverage*
    measurement is different, and each subtype is measured against its own
    training rows so the two are not confounded by different reference sets.
    """
    r4 = report["phase4_difficult_region_coverage"]["subtypes"]
    r3 = report["phase3_challenge_label_quality"]
    rows: dict[str, Any] = {}
    for sub in ("win64", "dotnet"):
        rows[sub] = {
            "challenge_n": int(pops[sub]["challenge"].size),
            "fn_n": int(pops[sub]["_missed"].sum()),
            "challenge_fnr": float(pops[sub]["_missed"].mean()),
            "training_rows": phase2[sub]["rows"],
            "training_exact_duplicate_rate": phase2[sub]["exact_duplicate_rate"],
            "training_label_conflicts": phase2[sub]["label_conflicts"]["conflicting_identities"],
            "training_invalid_digests": phase2[sub]["invalid_digests"]["count"],
            "training_missing_labels": phase2[sub]["missing_labels"],
            "challenge_label_conflicts": r3[sub]["label_conflicts_involving_these_identities"],
            "challenge_source_join": r3[sub]["source_row_join"],
            "challenge_label_disagreements": r3[sub]["source_vs_cache_label_disagreements"],
            "challenge_detection_fraction_median": r3[sub]["label_strength"]
                .get("detection_fraction", {}).get("median"),
            "challenge_strong_label_fraction": r3[sub]["label_strength"]
                .get("strong_label_fraction_ge_50pct", {}).get("proportion"),
            "challenge_weak_label_fraction": r3[sub]["label_strength"]
                .get("weak_label_fraction_lt_25pct", {}).get("proportion"),
            "region_cut": report["phase4_difficult_region_coverage"]
                          ["definition"]["cuts"][sub],
            "training_region_prevalence": r4[sub]["training_reference"]
                                          ["region_membership"]["proportion"],
            "challenge_region_prevalence": r4[sub]["challenge"]
                                           ["region_membership"]["proportion"],
            "region_value_coverage": r4[sub]["value_coverage_inside_region"]["rows_covered"],
            "fn_density_median": r4[sub]["density"]["challenge_false_negative"]
                                 ["kth_nn_distance"]["p50"],
            "training_density_median": r4[sub]["density"]["training_population"]
                                       ["kth_nn_distance"]["p50"],
            "challenge_weeks_outside_the_fit_window": report["phase5_temporal_coverage"]
                ["by_population"][sub]["challenge_weeks_outside_the_fit_window"][:5],
            "challenge_weeks_absent_from_every_held_in_split":
                report["phase5_temporal_coverage"]
                ["by_population"][sub]
                ["challenge_weeks_absent_from_every_held_in_split"][:5],
        }
    return {
        "note": "each subtype measured against its own training rows. A lower .NET "
                "challenge FNR is not evidence that .NET data is better -- only "
                "these quality and coverage measurements bear on that.",
        "measures": rows,
    }


def _reason(verdict: str, triggers: dict[str, bool], clean: str) -> str:
    """Say which checks produced a verdict, or that all of them came back clean.

    A verdict with no stated reason is one the reader has to reconstruct from
    the trigger dictionary by eye -- and "no trigger fired" is a different claim
    from "these things were checked and were clean", which is the claim a NO is
    actually making.
    """
    fired = [k for k, v in triggers.items() if v]
    quiet = [k for k, v in triggers.items() if not v]
    if verdict == "INCONCLUSIVE":
        head = "partly: " + ", ".join(fired) if fired else "nothing fired"
        return f"{head}; unsettled: {', '.join(quiet) or 'nothing'}"
    if fired:
        return "fired: " + ", ".join(fired)
    return clean


def evidence_block(report: dict[str, Any], pops: dict[str, Any]) -> tuple[dict[str, str],
                                                dict[str, Any]]:
    r4 = report["phase4_difficult_region_coverage"]["subtypes"]
    r2 = report["phase2_training_population_quality"]["win64"]
    r3 = report["phase3_challenge_label_quality"]["win64"]
    r5 = report["phase5_temporal_coverage"]["by_population"]["win64"]
    # Bound to a distinct name from the `s8` *module* alias used in build_report:
    # one is the Sprint 8 source file's contents, the other the Sprint 8 code.
    sprint8 = json.loads(
        Path(report["investigation"]["sprint8_reference"]).read_text(encoding="utf-8")
    )
    s8_chal = sprint8["phase5_win64_vs_dotnet"]["subtypes"]["win64"]

    ev: dict[str, Any] = {}

    # Q1 -- training data insufficient around the difficult population.
    s8_dist = sprint8["phase6_training_coverage"]["distance_to_training"]
    tr_reg = r4["win64"]["training_reference"]["region_membership"]
    tr_mal = r4["win64"]["training_reference"]["region_membership_by_class"].get("1")
    cov = r4["win64"]["value_coverage_inside_region"]
    ev["Q1"] = {
        "training_region_rows": tr_reg,
        "training_malicious_region_rows": tr_mal,
        "region_value_coverage": cov["rows_covered"],
        "region_unseen_fields": cov["fields_with_unseen_values"],
        "fn_nearest_training_percentile": r4["win64"]["density"]
            ["fn_vs_training_percentile"]["median_percentile"],
        "sprint8_1nn_medians": s8_dist,
        "sprint8_finding": (
            "sprint 8 measured median 1-neighbour distance to training of "
            f"{s8_dist['challenge_false_negative_median']:.3f} for the failures "
            f"against {s8_dist['challenge_true_positive_median']:.3f} for the "
            "successes: the rows that fail are not the rows standing away from "
            "the training set"
        ),
    }
    # Q2 -- labels unreliable or internally contradictory.
    ev["Q2"] = {
        "label_conflicts_in_corpus": r2["label_conflicts"],
        "source_label_conflicts": report["phase2_training_population_quality"]
                                    ["win64"]["source_label_conflicts"],
        "challenge_cache_vs_source_label_disagreements": r3["source_vs_cache_label_disagreements"],
        "challenge_identity_duplicates": r3["duplicate_identities_within_population"],
        "challenge_identity_appears_elsewhere": r3["identity_appears_elsewhere_in_corpus"],
        "cross_split_duplicates": report["phase1_inventory"]["corpus_audit"]
                                    ["cross_split_duplicates"],
        "challenge_label_strength": r3["label_strength"],
        "invalid_digests": r2["invalid_digests"],
    }
    # Q3 -- temporal / provenance gap.
    # Two readings, and they are not interchangeable. The fit window is a
    # strict prefix of the corpus by construction, so weeks outside it are the
    # temporal split, not a hole; a week no held-in split covers at all is a
    # hole. The verdict rests on the second.
    ev["Q3"] = {
        "reading_the_verdict_rests_on":
            "challenge weeks with no row in the fit, validation or test split -- "
            "a week the corpus holds only as challenge rows is a week nothing "
            "was ever trained or evaluated on",
        "challenge_weeks_absent_from_every_held_in_split":
            r5["challenge_weeks_absent_from_every_held_in_split"],
        "rows_in_weeks_absent_from_every_held_in_split":
            r5["rows_in_weeks_absent_from_every_held_in_split"],
        "reading_reported_for_transparency":
            "challenge rows outside the fit window. These fall in weeks the "
            "protocol holds as validation and test, so they are not missing data",
        "challenge_weeks_outside_the_fit_window":
            r5["challenge_weeks_outside_the_fit_window"],
        "rows_outside_the_fit_window": r5["rows_outside_the_fit_window"],
        "split_decomposition_note": r5["split_decomposition_note"],
        "training_covers_challenge_window": r5["training_covers_challenge_window"],
        "training_covers_challenge_window_note":
            "structurally false under any temporal split: the fit window is a "
            "prefix of the corpus and the challenge spans all of it",
        "week_gaps_in_fit_window": r5["week_gaps_in_fit_window"],
        "fnr_by_week": {k: v for k, v in report["phase5_temporal_coverage"]
                        ["win64_false_negatives_by_week"].items() if k != "weeks"},
        "control": (
            "the test split also sits entirely outside the fit window; Sprint 8 "
            f"recorded a Win64 test FNR of "
            f"{sprint8['phase7_prediction_scores']['recorded_test_fnr']:.5f} "
            f"against {sprint8['phase7_prediction_scores']['recorded_challenge_fnr']:.5f} "
            "on the challenge, so sitting outside the fit window does not by "
            "itself explain the challenge FNR"
        ),
    }
    # Q4 -- challenge population underrepresented in training.
    ev["Q4"] = {
        "challenge_region_prevalence": r4["win64"]["challenge"]["region_membership"],
        "training_region_prevalence": tr_reg,
        "test_malicious_region_prevalence": r4["win64"]["test_malicious_control"]
            ["region_membership"],
        "sprint8_region_prevalence_challenge": s8_chal["prevalence_in_benign_labelled_region"],
    }
    # Q5 -- can existing data support a defensible retraining experiment?
    ev["Q5"] = {
        "corpus_label_conflicts": r2["label_conflicts"],
        "missing_labels_in_training": r2["missing_labels"],
        "cache_vs_source_label_disagreements":
            r3["source_vs_cache_label_disagreements"],
        "duplicate_identities_within_challenge":
            r3["duplicate_identities_within_population"],
        "sprint8_two_models_agree":
            sprint8["phase3_false_negatives"]["cross_model_agreement"],
        "sprint8_threshold_conclusion": sprint8["phase7_prediction_scores"]["conclusion"],
        "note": "Q5 asks whether the data can *carry* an experiment, not whether "
                "it is plentiful: sparsity shows up in Q1/Q4 instead. What "
                "gates it here is integrity plus corroboration -- a label set "
                "that is clean but only partly checkable answers INCONCLUSIVE, "
                "and the decision rule treats that as a refusal rather than a "
                "quiet YES.",
    }
    # ---- the verdicts, each tied to a stated, checkable trigger ------------- #
    # Thresholds are declared here rather than inferred from the outcome. Two of
    # them are deliberately tolerant of single rows: Sprint 8 already found one
    # ARM64 challenge row whose ``machine`` value never occurs in training, and
    # a criterion that flips on one row out of 284 would be reporting an
    # anomaly as a coverage failure.
    fn_pct = r4["win64"]["density"]["fn_vs_training_percentile"]["median_percentile"]
    fn_pct = 1.0 if fn_pct is None else float(fn_pct)

    # Q1 -- training data insufficient around the difficult population.
    q1_triggers = {
        "region_value_coverage_below_99pct": cov["rows_covered"] < 0.99,
        "failures_sit_in_sparsest_decile_of_training_space": fn_pct >= 0.90,
        "difficult_region_holds_under_1pct_of_training": tr_reg["proportion"] < 0.01,
    }
    ev["Q1"]["triggers"] = q1_triggers
    ev["Q1"]["fn_density_percentile"] = fn_pct
    ev["Q1"]["verdict"] = "YES" if any(q1_triggers.values()) else "NO"
    ev["Q1"]["verdict_reason"] = _reason(
        ev["Q1"]["verdict"], q1_triggers,
        f"every in-region challenge row's discrete values occur in training "
        f"(rows_covered={cov['rows_covered']:.4f}), the failures sit at the "
        f"{fn_pct:.3f} quantile of training density rather than its tail, and "
        f"the region holds {tr_reg['proportion']:.4f} of training rows",
    )

    # Q2 -- labels unreliable or internally contradictory.
    # Only defects that are *demonstrated* count here. Low engine support for a
    # challenge row is deliberately not one: the set is selected for
    # evasiveness, so weak corroboration is a property of how it was chosen and
    # firing a defect on it would restate the selection criterion as a quality
    # finding. It is reported instead as the bound on what can be validated,
    # and it gates Q5, where "can this data carry an experiment" is asked.
    xt_train = (report["phase2_training_population_quality"]["win64"]
                ["label_strength_from_source"].get("label_by_detection_cross_tab", {}))
    xtab = r3["label_strength"].get("label_by_detection_cross_tab", {})
    q2_triggers = {
        "cache_disagrees_with_local_source_label":
            r3["source_vs_cache_label_disagreements"] > 0,
        "corpus_identity_carries_two_labels":
            r2["label_conflicts"]["conflicting_identities"] > 0,
        "challenge_identity_repeats_within_population":
            r3["duplicate_identities_within_population"]["largest_group"] > 1,
        "challenge_identity_labelled_differently_elsewhere":
            r3["label_conflicts_involving_these_identities"] > 0,
        "training_contains_malformed_digests": r2["invalid_digests"]["count"] > 0,
        "training_contains_missing_labels": r2["missing_labels"] > 0,
        "over_5pct_of_training_labelled_benign_but_detected_by_half_the_engines":
            xt_train.get("label_0_but_at_least_50pct", 0) > max(5, 0.05 * r2["rows"]),
        "challenge_labels_the_engines_actively_and_fully_contradict":
            xtab.get("label_1_but_under_10pct", 0) == r3["rows"] and r3["rows"] > 0,
    }
    ev["Q2"]["triggers"] = q2_triggers
    ev["Q2"]["verdict"] = "YES" if any(q2_triggers.values()) else "NO"
    ev["Q2"]["verdict_reason"] = _reason(
        ev["Q2"]["verdict"], q2_triggers,
        "no integrity defect demonstrated: every identity carries one label in "
        "both the corpus and the raw source, no digest is malformed, no label is "
        "missing, and the cache agrees with the source row for all "
        f"{r3['rows']} challenge rows",
    )
    ev["Q2"]["label_corroboration"] = _corroboration_block(r3, r2)

    # Q3 -- temporal / provenance gap.
    # The verdict rests on weeks no held-in split covers at all. The original
    # trigger used "challenge rows outside the fit window" combined with "fit
    # window does not span the challenge window" -- but both halves are
    # guaranteed by make_temporal_split, which holds the latest 15% of training
    # weeks as validation and leaves the test partition later still. That
    # trigger would fire on any corpus built with a temporal split, and a check
    # that cannot come back NO is not a check. It is recorded as superseded with
    # its measurement rather than quietly dropped.
    q3_triggers = {
        "challenge_rows_in_a_week_no_held_in_split_covers":
            r5["rows_in_weeks_absent_from_every_held_in_split"] > 0,
        "a_held_in_split_is_missing_entirely":
            r5["validation_window"]["n"] == 0 or r5["test_window"]["n"] == 0,
        "the_corpus_held_in_weeks_have_an_internal_gap":
            len(r5["week_gaps_across_held_in_splits"]) > 0,
    }
    q3_verdict = "YES" if any(q3_triggers.values()) else "NO"
    ev["Q3"]["triggers"] = q3_triggers
    ev["Q3"]["superseded_trigger"] = {
        "original": "challenge rows in weeks outside the fit window, and the fit "
                    "window not spanning the challenge window",
        "measured_rows_outside_the_fit_window": r5["rows_outside_the_fit_window"],
        "why_superseded": (
            "both halves are structural consequences of the temporal split: "
            "malguard.ml.training.selection.make_temporal_split holds the "
            "latest 15% of the train partition's weeks as validation and the "
            "test partition is later still, so no corpus built this way could "
            "answer NO. The measurement is retained because the number of "
            "challenge rows past the fit window is a real property of the "
            "population; it just is not a data gap"
        ),
    }
    ev["Q3"]["verdict"] = q3_verdict
    ev["Q3"]["verdict_reason"] = _reason(
        q3_verdict, q3_triggers,
        f"every one of the corpus's {r5['held_in_window']['n']} held-in weeks "
        "appears in the fit, validation or test split with no gap between them; "
        f"{r5['rows_outside_the_fit_window']} of the {r3['rows']} challenge rows "
        "sit outside the fit window but each of those weeks is held in as "
        "validation or test",
    )

    # Q4 -- is the AV-evasive challenge population underrepresented in training?
    # Two independent readings of "underrepresented": how much of the malicious
    # training population is itself evasive, and how the difficult region's
    # share of training compares with its share of the challenge. Either one is
    # sufficient on its own because they fail in opposite directions -- the
    # first can be short while the region is common, the second can be short
    # while evasive malicious rows are plentiful.
    chal_lbl = r3["label_strength"].get("by_label", {}).get("1", {})
    train_lbl = r2["label_strength_from_source"].get("by_label", {}).get("1", {})
    chal_weak, train_weak = (chal_lbl.get("share_below_25pct"),
                             train_lbl.get("share_below_25pct"))
    weak_ratio = (float(chal_weak) / max(float(train_weak), 1e-9)
                  if chal_weak is not None and train_weak is not None else None)
    chal_reg = r4["win64"]["challenge"]["region_membership"]["proportion"]
    share_ratio = float(chal_reg / max(tr_reg["proportion"], 1e-9))
    q4_triggers = {
        "challenge_malicious_at_least_3x_more_evasive_than_training_malicious":
            weak_ratio is not None and weak_ratio >= 3.0,
        "difficult_region_at_least_3x_more_prevalent_in_challenge":
            share_ratio >= 3.0 and tr_reg["proportion"] < 0.10,
    }
    ev["Q4"]["av_evasive_among_malicious"] = {
        "definition": "share of label-1 rows whose detection_ratio is under 25% "
                      "of the engines that scanned them",
        "challenge": chal_weak,
        "training": train_weak,
        "ratio_challenge_to_training": weak_ratio,
        "challenge_median_detection_fraction": chal_lbl.get("median_detection_fraction"),
        "training_median_detection_fraction": train_lbl.get("median_detection_fraction"),
    }
    ev["Q4"]["triggers"] = q4_triggers
    ev["Q4"]["ratio_challenge_to_training_region_prevalence"] = share_ratio
    ev["Q4"]["absolute_training_rows_in_region"] = tr_reg["count"]
    ev["Q4"]["verdict"] = "YES" if any(q4_triggers.values()) else "NO"
    ev["Q4"]["verdict_reason"] = _reason(
        ev["Q4"]["verdict"], q4_triggers,
        f"challenge label-1 rows sit at {chal_weak} below 25% engine detection "
        f"against {train_weak} in training (ratio "
        f"{weak_ratio if weak_ratio is not None else 'unmeasurable'} against a "
        f"declared 3.0 threshold), and the difficult region covers "
        f"{tr_reg['proportion']:.4f} of training rows so is not absent from it "
        f"(share ratio {share_ratio:.4f})",
    )
    ev["Q4"]["threshold_proximity_note"] = (
        "the evasiveness ratio sits close to its declared threshold; the "
        "threshold was fixed before these values were computed and is not "
        "adjusted now"
    )

    # Q5 -- can existing data support a defensible retraining experiment?
    # Three states, because the two failure modes are different: a broken label
    # set answers NO outright, while a label set that is clean but only partly
    # corroborated answers INCONCLUSIVE -- nothing is shown to be wrong, but an
    # experiment run on labels that cannot be checked is not one the next sprint
    # can defend. The decision rule reads INCONCLUSIVE as a refusal.
    q5_triggers = {
        "no_label_conflicts": r2["label_conflicts"]["conflicting_identities"] == 0,
        "no_missing_labels": r2["missing_labels"] == 0,
        "no_cache_vs_source_label_disagreement":
            r3["source_vs_cache_label_disagreements"] == 0,
        "no_duplicate_identities_in_challenge":
            r3["duplicate_identities_within_population"]["largest_group"] == 1,
        "no_malformed_digests": r2["invalid_digests"]["count"] == 0,
    }
    corrob = ev["Q2"]["label_corroboration"]
    q5_triggers["at_least_90pct_of_challenge_labels_have_engine_support"] = (
        (corrob["challenge_share_below_10pct_engine_support"] or 0.0) < 0.10
    )
    ev["Q5"]["triggers"] = q5_triggers
    if not all(q5_triggers[k] for k in (
        "no_label_conflicts", "no_missing_labels",
        "no_cache_vs_source_label_disagreement", "no_duplicate_identities_in_challenge",
        "no_malformed_digests",
    )):
        ev["Q5"]["verdict"] = "NO"
    elif q5_triggers["at_least_90pct_of_challenge_labels_have_engine_support"]:
        ev["Q5"]["verdict"] = "YES"
    else:
        ev["Q5"]["verdict"] = "INCONCLUSIVE"
    ev["Q5"]["verdict_reason"] = (
        "labels are internally sound but "
        f"{corrob['challenge_labels_below_10pct_engine_support']} of "
        f"{corrob['challenge_rows']} challenge labels have under 10% engine "
        "support and no other local source can confirm them"
        if ev["Q5"]["verdict"] == "INCONCLUSIVE" else
        "every integrity condition holds"
        if ev["Q5"]["verdict"] == "YES" else
        "at least one integrity condition failed"
    )

    answers = {
        "Q1": ev["Q1"]["verdict"],
        "Q2": ev["Q2"]["verdict"],
        "Q3": q3_verdict,
        "Q4": ev["Q4"]["verdict"],
        "Q5": ev["Q5"]["verdict"],
    }
    return answers, ev


def limitations(report: dict[str, Any]) -> dict[str, Any]:
    r3 = report["phase3_challenge_label_quality"]["win64"]
    return {
        "detection_ratio_is_not_an_independent_verdict": (
            "detection_ratio is the same VirusTotal analysis the corpus label came "
            "from, recorded per row. It measures how strongly a label is supported "
            "by engines, not whether a different source would agree."
        ),
        "no_second_label_source_in_repository": (
            "the repository holds no per-sample verdict from any engine other than "
            "the ratio embedded in the source rows, and nothing was downloaded to "
            "obtain one"
        ),
        "no_raw_bytes_for_re_extraction": (
            "the corpus stores feature vectors; the original PE bytes are not kept, "
            "so feature extraction cannot be re-verified from the binaries"
        ),
        "region_imported_not_redefined": (
            "every region figure inherits Sprint 8's definition and its seed; if "
            "Sprint 8's cut was wrong these numbers are wrong in the same direction"
        ),
        "training_region_prevalence_is_sampled": (
            f"{TRAINING_REGION_SAMPLE} training rows sampled for region membership; "
            "Wilson intervals are reported alongside"
        ),
        "challenge_rows_joined_to_source_by_sha256": (
            f"{r3['source_row_join']['rows_joined_to_source']} of "
            f"{r3['rows']} challenge rows matched a local source row; unmatched rows "
            "have no provenance record here"
        ),
        "corpus_labels_are_the_reference": (
            "no measurement here can establish ground truth; it can only establish "
            "whether the labels are internally consistent and well supported"
        ),
    }


def render(report: dict[str, Any]) -> None:
    p1 = report["phase1_inventory"]
    print("PHASE 1 -- inventory")
    print(f"  cache {p1['cache_directory']} key={p1['cache_key']}")
    print(f"  schema {p1['schema_id']} v{p1['schema_version']} rows={p1['rows']} "
          f"features={p1['features']}")
    print(f"  source manifest: {p1['source_manifest']['files']} files, "
          f"digest {p1['source_manifest']['digest_over_manifest'][:16]}")
    v = p1["source_verification"]
    print(f"  source verification: {v['files_checked']} files, "
          f"all_match={v['all_match']}, missing={len(v['files_missing'])}, "
          f"mismatches={len(v['digest_mismatches'])}")
    print(f"  existing quality reports catalogued: {len(p1['existing_quality_reports'])}")
    print(f"  independent label source present: {p1['independent_label_source']['present']}")

    print("\nPHASE 2 -- Win64 training population quality")
    r2 = report["phase2_training_population_quality"]["win64"]
    print(f"  rows={r2['rows']} distinct={r2['distinct_identities']} "
          f"duplicate_rate={r2['exact_duplicate_rate']:.6f} "
          f"largest_group={r2['largest_duplicate_group']}")
    print(f"  multiplicity={r2['multiplicity_histogram']}")
    print(f"  rows: {r2['physical_rows_before_deduplication']} physical "
          f"- {r2['rows_removed_by_deduplication']} duplicates "
          f"- {r2['rows_held_out_as_validation_by_the_temporal_split']} validation "
          f"= {r2['rows_in_the_training_pool']} pool "
          f"(reconciles={r2['reconciles']})")
    svd = r2["subtype_consistency"]["stored_vs_detected_corpuswide"]
    print(f"  stored vs detected corpus-wide: disagreeing={svd['disagreeing_rows']} "
          f"({svd['disagreeing_row_share']:.6f}) crosstab={svd['crosstab']}")
    print(f"  label_conflicts={r2['label_conflicts']['conflicting_identities']} "
          f"invalid_digests={r2['invalid_digests']['count']} "
          f"missing_labels={r2['missing_labels']} "
          f"missing_week={r2['missing_week_metadata']}")
    print(f"  class_balance={r2['class_balance']} "
          f"subtype_disagreements={r2['subtype_consistency']['stored_subtype_disagreements']}")
    print(f"  nonfinite={r2['nonfinite_sample']['nonfinite_cells']} "
          f"weeks={r2['temporal']['weeks_distinct']}")

    print("\nPHASE 3 -- Win64 challenge label quality")
    r3 = report["phase3_challenge_label_quality"]["win64"]
    print(f"  rows={r3['rows']} labels={r3['label_distribution']} "
          f"source_join={r3['source_row_join']}")
    print(f"  cache vs source label disagreements={r3['source_vs_cache_label_disagreements']}")
    print(f"  duplicate identities={r3['duplicate_identities_within_population']}")
    print(f"  identity elsewhere in corpus={r3['identity_appears_elsewhere_in_corpus']}")
    sc = r3["subtype_consistency"]
    print(f"  subtype: {sc['detected_subtype_counts']} "
          f"stored_disagreements_where_populated="
          f"{sc['stored_vs_detected_disagreements_where_stored_is_populated']} "
          f"stored_unpopulated={sc['stored_subtype_unpopulated_rows']}")
    ls = r3["label_strength"]
    print(f"  label strength: n={ls.get('with_detection_ratio')} "
          f"median_frac={ls.get('detection_fraction', {}).get('median')} "
          f"weak<25%={ls.get('weak_label_fraction_lt_25pct', {}).get('proportion')} "
          f"strong>=50%={ls.get('strong_label_fraction_ge_50pct', {}).get('proportion')}")
    print(f"  cross-tab={ls.get('label_by_detection_cross_tab')}")
    print(f"  weeks absent from training={r3['temporal']['weeks_absent_from_training']}")

    print("\nPHASE 4 -- difficult-region coverage")
    for sub, blk in report["phase4_difficult_region_coverage"]["subtypes"].items():
        tr = blk["training_reference"]["region_membership"]
        ch = blk["challenge"]["region_membership"]
        tm = blk["test_malicious_control"]["region_membership"]
        cov = blk["value_coverage_inside_region"]
        cuts_def = report['phase4_difficult_region_coverage']['definition']['cuts']
        print(f"  {sub}: cut={cuts_def[sub]}")
        print(f"    training region   {tr['count']}/{tr['n']} = {tr['proportion']:.4f} "
              f"CI[{tr['wilson95'][0]:.4f},{tr['wilson95'][1]:.4f}]")
        print(f"    challenge region  {ch['count']}/{ch['n']} = {ch['proportion']:.4f}")
        print(f"    test-malicious    {tm['count']}/{tm['n']} = {tm['proportion']:.4f}")
        print(f"    region value coverage={cov['rows_covered']:.6f} "
              f"unseen_fields={cov['fields_with_unseen_values']} "
              f"unseen_rows={cov['rows_with_any_unseen_value']}")
        d = blk["density"]
        print(f"    density p50: train={d['training_population']['kth_nn_distance']['p50']:.4f} "
              f"fn={d['challenge_false_negative']['kth_nn_distance']['p50']:.4f} "
              f"tp={d['challenge_true_positive']['kth_nn_distance']['p50']:.4f} "
              f"testmal={d['test_malicious_control']['kth_nn_distance']['p50']:.4f}")
        pct = d["fn_vs_training_percentile"]["median_percentile"]
        tpc = d["tp_vs_training_percentile"]["median_percentile"]
        print(f"    fn percentile in training={pct:.4f} tp={tpc:.4f}")

    print("\nPHASE 5 -- temporal coverage")
    for sub, blk in report["phase5_temporal_coverage"]["by_population"].items():
        print(f"  {sub}: fit {blk['fit_window']} validation {blk['validation_window']} "
              f"test {blk['test_window']} challenge {blk['challenge_window']}")
        print(f"    rows outside fit window={blk['rows_outside_the_fit_window']} "
              f"weeks absent from every held-in split="
              f"{blk['challenge_weeks_absent_from_every_held_in_split'][:8]} "
              f"rows={blk['rows_in_weeks_absent_from_every_held_in_split']} "
              f"covers_window={blk['training_covers_challenge_window']}")
    fw = report["phase5_temporal_coverage"]["win64_false_negatives_by_week"]
    print(f"  win64 FN by week: mean={fw['fnr_mean']:.4f} sd={fw['fnr_sd']:.4f} "
          f"min={fw['fnr_min']:.4f} max={fw['fnr_max']:.4f} "
          f"zero_weeks={fw['weeks_with_zero_failures']} "
          f"total_weeks={fw['weeks_with_total_failures']}")

    print("\nPHASE 7 -- Win64 vs .NET")
    for sub, m in report["phase7_win64_vs_dotnet"]["measures"].items():
        print(f"  {sub}: fnr={m['challenge_fnr']:.5f} train_rows={m['training_rows']} "
              f"dup={m['training_exact_duplicate_rate']:.6f} "
              f"det_med={m['challenge_detection_fraction_median']} "
              f"strong={m['challenge_strong_label_fraction']} "
              f"weak={m['challenge_weak_label_fraction']}")
        print(f"    region: train={m['training_region_prevalence']:.4f} "
              f"challenge={m['challenge_region_prevalence']:.4f} "
              f"value_cov={m['region_value_coverage']:.6f} "
              f"density p50 train={m['training_density_median']:.4f} "
              f"fn={m['fn_density_median']:.4f}")

    print("\nPHASE 8 -- evidence assessment")
    for q, a in report["phase8_evidence_assessment"]["answers"].items():
        print(f"  {q}: {a}")
    print("\nPHASE 9 -- decision")
    d = report["phase9_decision"]
    print(f"  {d['action']}")
    print(f"  because: {d['because']}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m scripts.ml.win64_data_quality_analysis",
        description="Sprint 9 -- Win64 data quality and coverage investigation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--cache", type=Path, required=True)
    p.add_argument("--cache-key", default="e412ee4ac6809f43")
    p.add_argument("--win64", type=Path, required=True)
    p.add_argument("--win64-run", type=Path, required=True)
    p.add_argument("--win64-label", default="win64_candidate")
    p.add_argument("--dotnet", type=Path, required=True)
    p.add_argument("--dotnet-run", type=Path, required=True)
    p.add_argument("--dotnet-label", default="dotnet_candidate")
    p.add_argument("--validation-fraction", type=float, default=0.15)
    p.add_argument("--sprint8", default="experiments/win64_challenge_investigation.json",
                   help="Sprint 8 artifact supplying the region definition")
    p.add_argument("--raw-sources",
                   default="datasets/ember2024/pe/raw",
                   help="local raw source rows (read-only)")
    p.add_argument("--docs", default="docs/ml",
                   help="directory searched for existing quality reports")
    p.add_argument("--json", type=Path,
                   default=Path("experiments/win64_data_quality_and_coverage.json"))
    p.add_argument("--verify-all-sources", action="store_true",
                   help="rehash every source file against the manifest instead of "
                        "only the challenge files")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = build_report(args)
    out = Path(args.json)
    out.parent.mkdir(parents=True, exist_ok=True)

    def enc(o: Any) -> Any:
        if isinstance(o, (np.integer,)):
            return int(o)
        if isinstance(o, (np.floating,)):
            return float(o)
        if isinstance(o, np.ndarray):
            return o.tolist()
        if isinstance(o, (np.bool_,)):
            return bool(o)
        # The de-duplication audit comes back from the shared preparation code
        # as a PreparationAudit dataclass. It is this report's job to record
        # that audit, not to re-derive it, so it is serialised through its own
        # exported form rather than flattened by hand here -- a hand-rolled
        # flattening would silently stop matching the day that class changes.
        if callable(getattr(o, "to_dict", None)):
            return o.to_dict()
        if is_dataclass(o) and not isinstance(o, type):
            return asdict(o)
        raise TypeError(f"not JSON serialisable: {type(o)}")

    out.write_text(json.dumps(report, indent=1, default=enc) + "\n", encoding="utf-8")
    render(report)
    print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
