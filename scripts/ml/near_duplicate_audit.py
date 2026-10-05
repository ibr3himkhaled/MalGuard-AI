"""Near-duplicate audit across split boundaries (PE Sprint 5, item 1).

Run as a module::

    python -m scripts.ml.near_duplicate_audit \
        --index E:/MalGuard/datasets/ember2024/pe_win32_curated/index/curated_index.npz

The question this answers is narrow and falsifiable: **do suspiciously similar samples cross
train/validation, train/test or training/challenge?** It does not try to enumerate every pair
of similar files inside one split, which would be the expensive O(n^2) problem the brief rules
out.

Why not an all-pairs similarity scan
-------------------------------------
1.5M x 1.5M is 2.3e12 pairs. No practical method compares them all, so every scalable audit
trades recall for cost and owes the reader an honest statement of *what it can miss*. This one
makes that trade explicitly:

* **Layer 1/2 -- exact identity.** SHA-256 and MD5 matched across every split pair. Full
  coverage, zero approximation. This is also item 3's "no sample identity crosses splits".
* **Layer 3 -- exact normalized fingerprint.** Byte-identical *content* fingerprints. Full
  coverage. This layer also runs the test that decides what counts as content: see below.
* **Layer 4 -- near fingerprint.** Content fingerprints within a bounded number of differing
  *bytes*, found by banding: the 34-byte fingerprint is cut into 11 bands (one of 4 bytes,
  ten of 3), and only pairs sharing at least one band are compared in full. By the pigeonhole
  principle a pair that differs in at most **10** of the 34 bytes must leave at least one band
  untouched, so recall at k<=10 is **guaranteed, not estimated**. Beyond 10 the method is
  probabilistic rather than complete, and the measured band statistics below say how starved
  or clustered the search actually was.
* **Layer 5 -- structural fingerprint.** Exact ``(size, entropy)`` collisions, full coverage.
* **Layer 6 -- sampled brute force.** Random cross-split pairs compared in full, so the
  near-match threshold can be read against the population instead of in isolation: if random
  pairs already sit at 34 of 34 differing bytes, a pair at 8 means something; if random pairs
  sit at 4, it does not.

Byte 0 is a checkcode, and this was measured rather than assumed
-----------------------------------------------------------------
The TLSH body decodes to 35 bytes, but byte 0 does not describe content. On this corpus:

* it is uniform across all 1,862,117 rows (chi-square 244 on 255 dof against an expected
  7,274 per bin; the 0.05 critical value is 293), while interior bytes are nowhere near
  uniform (byte 5 chi-square 972,351; byte 16 443,948; byte 33 1,377,730);
* among pairs whose content fingerprint is identical, it agrees 0.392% of the time, against
  0.392% predicted for two independent uniform bytes, while a content-derived byte would
  agree essentially always;
* it has no rank correlation with file size (+0.0013) or entropy (+0.0003).

The first run of this audit included it, and it accounted for 454,244 of the 455,187
single-byte disagreements. Every distance in this report is therefore taken over bytes 1..34.
That moves the metric in the conservative direction: a pair at fingerprint distance d was
being counted at d+1, so excluding the checkcode reports *more* near-duplicates at any given
threshold, not fewer.

What is *not* claimed
---------------------
TLSH's own distance function is a weighted byte comparison with a length term, not a Hamming
count, and the reference implementation would not build on this machine (no C toolchain).
Rather than reimplement a published metric from memory and risk a subtly wrong audit, the
threshold here is defined directly as *differing TLSH bytes*, which is a normalized PE
fingerprint measure in its own right and is stated as such. Nothing in this file reports a
"TLSH distance" of any kind.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.training.selection import make_temporal_split  # noqa: E402

#: The decoded TLSH body is 35 bytes, but it is not 35 bytes of content.
#:
#: Byte 0 is a **checkcode**, not part of the fingerprint. Measured on this corpus, not
#: assumed:
#:
#: * it is uniform across all 1,862,117 rows (chi-square 244 on 255 dof against an expected
#:   2,540,568/256 per bin; the 0.05 critical value is 293, so it is not distinguishable
#:   from uniform), while interior bytes are nowhere near uniform (byte 5 chi-square
#:   972,351; byte 16 443,948; byte 33 1,377,730);
#: * among 147,781 pairs whose content fingerprint is *identical*, it agrees 0.39180% of
#:   the time, against 0.39216% predicted for two independent uniform bytes. A
#:   content-derived byte would agree essentially always;
#: * Spearman correlation with file size +0.0013 and with entropy +0.0003.
#:
#: Leaving it in inflated every near-match distance by ~0.996 and put 454,244 of the
#: 455,187 single-byte disagreements in one position. Distances are therefore taken over
#: the 34-byte content fingerprint. This moves the metric in the *conservative* direction:
#: a pair at fingerprint distance d was being counted at d+1, so excluding it reports more
#: near-duplicates at any given threshold, not fewer.
CHECKCODE_BYTES = 1
FINGERPRINT_BYTES = 34

#: Band widths over the 34-byte content fingerprint. 4 + 10*3 = 34.
#:
#: A partition of 34 into parts of at least 3 can have at most 11 pieces, which is what this
#: one has, so the pigeonhole guarantee is as strong as the fingerprint allows: a pair
#: differing in at most ``len(BANDS) - 1 == 10`` fingerprint bytes is *guaranteed* to leave
#: one band byte-identical.
#:
#: Parts below 3 were tried and rejected on measurement, not on principle. The first draft
#: ended in a 2-byte band; a 16-bit key over 1.86M rows put 8,057 of them in a single bucket
#: (a 32-million-pair group, over the safety cap) because TLSH bytes are correlated rather
#: than independent. Widening the guarantee is a bonus here -- the point of the partition is
#: to keep candidate enumeration cheap and complete, and 3 bytes is the narrowest piece that
#: does both.
BANDS: tuple[int, ...] = (4, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3)
assert sum(BANDS) == FINGERPRINT_BYTES

#: Fingerprint-byte-Hamming thresholds reported. 10 is the hard pigeonhole guarantee; the
#: rest show the shape of the tail rather than a single pass/fail at one cutoff. Everything
#: reported here is inside the guaranteed range, so no number below rests on an approximation.
THRESHOLDS: tuple[int, ...] = (0, 1, 2, 3, 4, 5, 6, 8, 10)

SPLIT_ORDER = ("train", "validation", "test", "challenge")

#: The curated corpus lives on the data drive (it is ~33 GiB), so the default index path is
#: probed in both the checkout and the data-drive layout rather than assumed.
_INDEX_CANDIDATES = (
    "datasets/ember2024/pe_win32_curated/index/curated_index.npz",
    "E:/MalGuard/datasets/ember2024/pe_win32_curated/index/curated_index.npz",
)


def default_index() -> Path | None:
    for candidate in _INDEX_CANDIDATES:
        path = Path(candidate)
        if not path.is_absolute():
            path = REPO_ROOT / candidate
        if path.is_file():
            return path
    return None


DEFAULT_OUT = REPO_ROOT / "experiments" / "exp-004-win32-model" / "near_duplicate_audit.json"


def _log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def _hex_table() -> np.ndarray:
    table = np.full(256, -1, dtype=np.int8)
    for offset, char in enumerate(b"0123456789"):
        table[char] = offset
    for offset, char in enumerate(b"abcdef"):
        table[char] = 10 + offset
    for offset, char in enumerate(b"ABCDEF"):
        table[char] = 10 + offset
    return table


def decode_tlsh_body(digests: np.ndarray) -> tuple[np.ndarray, int]:
    """``S72`` TLSH strings -> ``(N, 35)`` uint8 body plus the malformed count.

    The stored field is the 72-character ASCII form (``T1`` + 70 hex chars), so the 35-byte
    fingerprint starts at character 2. Decoding is a table lookup rather than a per-row
    ``bytes.fromhex``: 1.5M calls through Python would dominate the whole audit.
    """
    if digests.size == 0:
        return np.zeros((0, 35), dtype=np.uint8), 0
    view = digests.view(np.uint8).reshape(len(digests), 72)
    ascii_part = view[:, 2:72]
    values = _hex_table()[ascii_part]
    # 'T' is 84 and '1' is 49. Checked on the prefix as well as the hex body: a row that is
    # not a TLSH digest at all (or is a different TLSH variant) must be counted as malformed
    # rather than silently decoded from characters the table maps to 0.
    malformed = int(
        np.count_nonzero(
            (values < 0).any(axis=1) | (view[:, 0] != 84) | (view[:, 1] != 49)
        )
    )
    values = np.maximum(values, 0).astype(np.uint32)
    hi = values[:, 0::2]
    lo = values[:, 1::2]
    body = ((hi << 4) | lo).astype(np.uint8)
    return body, malformed


def band_codes(body: np.ndarray, widths: tuple[int, ...]) -> list[np.ndarray]:
    """One uint32 code per band per row.

    Every band is <= 4 bytes, so the packed code always fits in 32 bits and two rows sharing
    a code share exactly that many consecutive digest bytes.
    """
    codes: list[np.ndarray] = []
    start = 0
    for width in widths:
        code = np.zeros(len(body), dtype=np.uint32)
        for column in range(start, start + width):
            code = (code << 8) | body[:, column].astype(np.uint32)
        codes.append(code)
        start += width
    return codes


def candidate_pairs(
    code: np.ndarray, cap: int
) -> tuple[np.ndarray, np.ndarray, dict[str, Any]]:
    """All index pairs sharing a band code, vectorised.

    Returns ``(i, j, stats)`` with ``i < j`` and at most one entry per pair *within this
    band* -- the caller unions across bands and de-duplicates, because a close pair will
    usually share several bands.

    The within-group expansion is a repeat-and-offset idiom: for the element at sorted
    position ``t`` sitting at position ``p`` inside its group of equal codes, its partners are
    exactly the ``p`` elements immediately before it in that group.
    """
    n = code.size
    if n < 2:
        return np.zeros(0, np.int64), np.zeros(0, np.int64), {"groups": 0}

    order = np.argsort(code, kind="stable")
    sorted_codes = code[order]
    is_new = np.empty(n, dtype=bool)
    is_new[0] = True
    np.not_equal(sorted_codes[1:], sorted_codes[:-1], out=is_new[1:])
    starts_sorted = np.flatnonzero(is_new)
    sizes = np.diff(np.append(starts_sorted, n))

    group_start = np.repeat(starts_sorted, sizes)
    within = np.arange(n) - group_start
    offsets = np.cumsum(within) - within
    total = int(within.sum())

    stats = {
        "groups": int(sizes.size),
        "groups_with_duplicates": int(np.count_nonzero(sizes > 1)),
        "largest_group": int(sizes.max()),
        "candidate_pairs": total,
        "capped": bool(total > cap),
    }

    if total > cap:
        # A cluster large enough to blow the cap is itself a finding (TLSH bytes are not
        # uniform), so report the shape rather than silently truncating the arithmetic.
        stats["groups_over_2"] = np.bincount(np.minimum(sizes, 33)).tolist()
        return np.zeros(0, np.int64), np.zeros(0, np.int64), stats

    right = np.repeat(np.arange(n), within)
    left = np.repeat(group_start, within) + (
        np.arange(total) - np.repeat(offsets, within)
    )
    return order[left], order[right], stats


def split_masks(
    arrays: dict[str, np.ndarray], validation_fraction: float
) -> tuple[dict[str, np.ndarray], dict[str, Any]]:
    """Boolean masks per logical split, using the same rule the trainer will use.

    Re-implemented on purpose: this audit runs *before* training, so if the two disagree the
    disagreement is a finding rather than something circularity hides. The trainer derives
    ``week_ids`` from each source filename's leading date, which is what the curation index
    records, so both see the same input.
    """
    parts = arrays["partition"]
    weeks = arrays["week"]

    train_part = parts == 0
    known = weeks[train_part & (weeks >= 0)]
    unique_weeks = np.unique(known)
    n_val_weeks = max(1, int(round(unique_weeks.size * validation_fraction)))
    val_weeks = unique_weeks[unique_weeks.size - n_val_weeks :]
    train_weeks = unique_weeks[: unique_weeks.size - n_val_weeks]

    masks = {
        "train": train_part & np.isin(weeks, train_weeks),
        "validation": train_part & np.isin(weeks, val_weeks),
        "test": parts == 1,
        "challenge": parts == 2,
    }

    # Cross-check the imported rule against the local one on the same inputs. A divergence
    # would mean the audit looked at a different validation set than the model will get.
    _train_rows, _val_rows, reference = make_temporal_split(
        np.flatnonzero(train_part),
        weeks.astype(np.int64),
        validation_fraction=validation_fraction,
    )
    reference_val = np.asarray(reference["validation_weeks"], dtype=np.int64)
    agreement = bool(
        reference_val.size == val_weeks.size and np.array_equal(reference_val, val_weeks)
    )

    details = {
        "rule": "temporal",
        "validation_fraction_of_weeks": validation_fraction,
        "weeks_observed": int(unique_weeks.size),
        "train_weeks": [int(w) for w in train_weeks],
        "validation_weeks": [int(w) for w in val_weeks],
        "n_validation_weeks": int(n_val_weeks),
        "counts": {name: int(mask.sum()) for name, mask in masks.items()},
        "agrees_with_selection.make_temporal_split": agreement,
        "kind": "measured",
    }
    if not agreement:
        raise SystemExit(
            "local temporal rule disagrees with selection.make_temporal_split; the audit "
            "would be measuring a different validation set than the model receives"
        )
    return masks, details


def partition_sets(
    arrays: dict[str, np.ndarray], mask: np.ndarray, field: str, exclude_zero: bool = False
) -> set[bytes]:
    values = arrays[field][mask]
    if exclude_zero:
        values = values[values != b"\x00" * values.dtype.itemsize]
    return set(map(bytes, values))


def exact_layer(
    arrays: dict[str, np.ndarray],
    masks: dict[str, np.ndarray],
    field: str,
    *,
    exclude_zero: bool = False,
    label: str,
) -> dict[str, Any]:
    """Full-coverage equality: one set per split, intersected pairwise."""
    sets = {
        name: partition_sets(arrays, mask, field, exclude_zero)
        for name, mask in masks.items()
    }
    pairs: dict[str, Any] = {}
    for index, left in enumerate(SPLIT_ORDER):
        for right in SPLIT_ORDER[index + 1 :]:
            shared = sets[left] & sets[right]
            pairs[f"{left}_{right}"] = {
                "shared": len(shared),
                "examples": sorted(x.hex() for x in list(shared)[:5]),
            }
    return {
        "field": label,
        "coverage": "exhaustive",
        "distinct": {name: len(values) for name, values in sets.items()},
        "pairs": pairs,
    }


def structural_layer(
    arrays: dict[str, np.ndarray], masks: dict[str, np.ndarray]
) -> dict[str, Any]:
    """Exact ``(size, entropy)`` collisions across splits.

    Packed into one uint64 so the join is a plain set intersection. Sizes at or above 2^32
    cannot be packed and are excluded; the count of those is reported rather than folded into
    a wrong bucket.
    """
    sizes = arrays["size"]
    entropy_bits = arrays["entropy"].view(np.uint32)
    too_large = sizes >= np.int64(1) << np.int64(32)
    packed = (sizes.astype(np.uint64) << np.uint64(32)) | entropy_bits.astype(np.uint64)

    sets: dict[str, set[int]] = {}
    excluded: dict[str, int] = {}
    for name, mask in masks.items():
        usable = mask & ~too_large
        excluded[name] = int((mask & too_large).sum())
        sets[name] = set(map(int, packed[usable]))

    pairs: dict[str, Any] = {}
    for index, left in enumerate(SPLIT_ORDER):
        for right in SPLIT_ORDER[index + 1 :]:
            pairs[f"{left}_{right}"] = len(sets[left] & sets[right])
    return {
        "definition": "exact equality of (file size, IEEE-754 single entropy)",
        "coverage": "exhaustive",
        "excluded_size_ge_2p32": excluded,
        "pairs": pairs,
    }


def near_match_layer(
    body: np.ndarray,
    masks: dict[str, np.ndarray],
    cap: int,
) -> dict[str, Any]:
    """Layer 4: TLSH near-matches across split boundaries, via banding."""
    started = time.time()
    fingerprint = body[:, CHECKCODE_BYTES:]
    codes = band_codes(fingerprint, BANDS)

    all_stats: dict[str, Any] = {"per_band": []}
    pair_i: list[np.ndarray] = []
    pair_j: list[np.ndarray] = []
    for band, code in enumerate(codes):
        left, right, stats = candidate_pairs(code, cap)
        stats["band"] = band
        stats["width"] = BANDS[band]
        all_stats["per_band"].append(stats)
        if left.size:
            pair_i.append(left)
            pair_j.append(right)

    if pair_i:
        raw_i = np.concatenate(pair_i)
        raw_j = np.concatenate(pair_j)
    else:
        raw_i = np.zeros(0, np.int64)
        raw_j = np.zeros(0, np.int64)

    all_stats["candidate_pairs_before_dedup"] = int(raw_i.size)
    all_stats["largest_band_group"] = max(
        (s["largest_group"] for s in all_stats["per_band"]), default=0
    )
    all_stats["capped"] = any(s["capped"] for s in all_stats["per_band"])

    if raw_i.size:
        # A pair sharing several bands is enumerated once per band; collapse to unique pairs
        # so a close pair is not counted nine times in the reported totals.
        low = np.minimum(raw_i, raw_j)
        high = np.maximum(raw_i, raw_j)
        combined = (low.astype(np.uint64) << np.uint64(32)) | high.astype(np.uint64)
        _, unique_index = np.unique(combined, return_index=True)
        raw_i = raw_i[unique_index]
        raw_j = raw_j[unique_index]

    hamming = np.zeros(raw_i.size, dtype=np.uint8)
    with_checkcode = np.zeros(raw_i.size, dtype=np.uint8)
    for start in range(0, raw_i.size, 200_000):
        stop = start + 200_000
        left = fingerprint[raw_i[start:stop]]
        right = fingerprint[raw_j[start:stop]]
        hamming[start:stop] = (left != right).sum(axis=1)
        left_full = body[raw_i[start:stop]]
        right_full = body[raw_j[start:stop]]
        with_checkcode[start:stop] = (left_full != right_full).sum(axis=1)

    split_of = np.where(
        masks["train"], 0, np.where(masks["validation"], 1, np.where(masks["test"], 2, 3))
    )
    split_i = split_of[raw_i]
    split_j = split_of[raw_j]

    # Canonical (min, max) split pair, packed into one integer, so bucketing the distances
    # is an equality test rather than two mirrored conjunctions per threshold.
    low = np.minimum(split_i, split_j)
    high = np.maximum(split_i, split_j)
    cross = low != high
    key_all = low.astype(np.int64) * 4 + high.astype(np.int64)
    key_cross = key_all[cross]
    cross_distances = hamming[cross]
    cross_i = raw_i[cross]
    cross_j = raw_j[cross]
    cross_si = split_i[cross]

    split_sizes = {name: int(mask.sum()) for name, mask in masks.items()}
    total_rows = sum(split_sizes.values())
    total_possible_pairs = total_rows * (total_rows - 1) / 2

    # Every pair within the guaranteed range, split-crossing or not. This is what makes a
    # chance comparison possible: the sampled layer above can only observe rare events, so
    # its rate is estimated from almost nothing. The complete count is not.
    all_at_or_below = {
        str(threshold): int(np.count_nonzero(hamming <= threshold))
        for threshold in THRESHOLDS
    }

    results: dict[str, Any] = {}
    for left_index, left in enumerate(SPLIT_ORDER):
        for right_index in range(left_index + 1, len(SPLIT_ORDER)):
            right = SPLIT_ORDER[right_index]
            select = key_cross == left_index * 4 + right_index
            distances = cross_distances[select]
            # `raw_i`/`raw_j` are ordered by index, not by split, so the side each row
            # belongs to has to be resolved before counting distinct samples.
            on_left = cross_si[select] == left_index
            left_rows = np.where(on_left, cross_i[select], cross_j[select])
            right_rows = np.where(on_left, cross_j[select], cross_i[select])

            coverage: dict[str, Any] = {}
            for threshold in (0, 2, max(THRESHOLDS)):
                near = distances <= threshold
                distinct_left = int(np.unique(left_rows[near]).size)
                distinct_right = int(np.unique(right_rows[near]).size)
                coverage[str(threshold)] = {
                    "distinct_samples_left": distinct_left,
                    "distinct_samples_right": distinct_right,
                    "left_fraction": round(distinct_left / max(split_sizes[left], 1), 6),
                    "right_fraction": round(distinct_right / max(split_sizes[right], 1), 6),
                }

            n_left = split_sizes[left]
            n_right = split_sizes[right]
            possible = n_left * n_right
            expected = {
                str(threshold): all_at_or_below[str(threshold)]
                * possible
                / total_possible_pairs
                for threshold in THRESHOLDS
            }

            results[f"{left}_{right}"] = {
                "pairs_compared": int(distances.size),
                "possible_pairs": int(possible),
                "at_or_below": {
                    str(threshold): int(np.count_nonzero(distances <= threshold))
                    for threshold in THRESHOLDS
                },
                # What chance alone would produce, given the *observed* number of near pairs
                # in the whole corpus and the size of this split pair. A ratio near 1 means
                # the near pairs are spread across splits the way a random partition would
                # spread them, which is a very different finding from an excess.
                "expected_if_splits_were_independent": {
                    key: round(value, 1) for key, value in expected.items()
                },
                "observed_over_expected": {
                    key: round(
                        int(np.count_nonzero(distances <= int(key)))
                        / value,
                        3,
                    )
                    if value > 0
                    else None
                    for key, value in expected.items()
                },
                "sample_coverage": coverage,
                "minimum": int(distances.min()) if distances.size else None,
                "median": float(np.median(distances)) if distances.size else None,
            }

    # Which fingerprint bytes actually differ, and how often the checkcode disagrees as a
    # control. The first run of this audit compared all 35 bytes and produced a 243x jump
    # between k=0 and k=1; almost every near pair disagreed in exactly one position, which
    # turned out to be byte 0. Reporting per-position rates settles whether that position is
    # content or something else, and re-measuring it here on the *near* set confirms the
    # checkcode behaves the same way among near pairs as it does corpus-wide.
    near_mask = hamming <= max(THRESHOLDS)
    differing_at = np.zeros(35, dtype=np.int64)
    sole_culprit_at = np.zeros(FINGERPRINT_BYTES, dtype=np.int64)
    if near_mask.any():
        diff_full = body[raw_i[near_mask]] != body[raw_j[near_mask]]
        differing_at = diff_full.sum(axis=0).astype(np.int64)
        diff_fp = diff_full[:, CHECKCODE_BYTES:]
        single = (hamming[near_mask] == 1)[:, None]
        sole_culprit_at = (single & diff_fp).sum(axis=0).astype(np.int64)

    inspected = max(int(near_mask.sum()), 1)
    byte_positions = {
        "near_pairs_inspected": int(near_mask.sum()),
        "checkcode_disagreement_rate": round(float(differing_at[0]) / inspected, 6),
        "checkcode_disagreement_rate_if_uniform": round(254 / 255, 6),
        "fingerprint_positions_by_disagreement_rate": [
            {
                "position": int(CHECKCODE_BYTES + offset),
                "differing_pairs": int(count),
                "rate": round(float(count) / inspected, 6),
            }
            for offset, count in sorted(
                enumerate(differing_at[CHECKCODE_BYTES:]), key=lambda item: -item[1]
            )
            if count
        ][:8],
        "per_position_sole_differing_fingerprint_byte": {
            str(int(CHECKCODE_BYTES + offset)): int(count)
            for offset, count in enumerate(sole_culprit_at)
            if count
        },
        "sole_culprit_rank": [
            str(int(CHECKCODE_BYTES + offset))
            for offset in np.argsort(-sole_culprit_at)
            if sole_culprit_at[offset] > 0
        ][:5],
        "note": (
            "positions are absolute byte positions in the 35-byte digest. The checkcode "
            "disagreement rate should sit at ~254/255 if byte 0 carries no content; the "
            "fingerprint ranking says which content byte moves most among near pairs, and "
            "the sole-culprit ranks say whether any one content byte is unstable the way "
            "the checkcode is"
        ),
    }

    examples: list[dict[str, Any]] = []
    if hamming.size:
        for position in np.argsort(hamming, kind="stable")[:50]:
            examples.append(
                {
                    "left_split": SPLIT_ORDER[int(split_i[position])],
                    "right_split": SPLIT_ORDER[int(split_j[position])],
                    "differing_bytes": int(hamming[position]),
                }
            )

    return {
        "definition": (
            "TLSH content fingerprints (bytes 1..34 of the digest) within k differing "
            "byte positions. Byte 0 is a checkcode and is excluded -- see "
            "checkcode_evidence for the measurement that justifies that."
        ),
        "coverage": {
            "kind": "banding with a pigeonhole guarantee",
            "bands": list(BANDS),
            "bands_over_bytes": f"{CHECKCODE_BYTES}..{CHECKCODE_BYTES + FINGERPRINT_BYTES - 1}",
            "guaranteed_recall_up_to_differing_bytes": len(BANDS) - 1,
            "guarantee": (
                f"a pair differing in <= len(BANDS)-1 = {len(BANDS) - 1} of the "
                f"{FINGERPRINT_BYTES} fingerprint bytes must leave at least one band "
                "byte-identical, so it is always a candidate. Beyond that the method is "
                "probabilistic and recall is not claimed. A pair within that bound on the "
                "fingerprint is also within it on the full 35-byte body, so this search "
                "covers both readings."
            ),
            "not_claimed": (
                "TLSH's published distance function is not implemented here; the measure is "
                "differing fingerprint bytes, defined explicitly."
            ),
        },
        "band_search": all_stats,
        "pairs_considered": int(hamming.size),
        "cross_split_pairs": int(cross.sum()),
        "all_pairs_including_within_split": all_at_or_below,
        "total_possible_pairs": int(total_possible_pairs),
        "checkcode_evidence": {
            "body_bytes": int(body.shape[1]),
            "excluded_positions": list(range(CHECKCODE_BYTES)),
            "if_the_checkcode_were_left_in": {
                "cross_split_pairs_at_or_below_0": int(
                    np.count_nonzero(with_checkcode[cross] <= 0)
                ),
                "cross_split_pairs_at_or_below_1": int(
                    np.count_nonzero(with_checkcode[cross] <= 1)
                ),
                "note": (
                    "the first figure is what the metric reported before the checkcode was "
                    "identified; the second is the same pairs counted on the content "
                    "fingerprint. The gap is the checkcode, not a change in the corpus."
                ),
            },
            "byte_position_analysis": byte_positions,
        },
        "per_split_pair": results,
        "closest_examples": examples[:20],
        "seconds": round(time.time() - started, 1),
    }


def sampled_bruteforce(
    body: np.ndarray,
    masks: dict[str, np.ndarray],
    samples: int,
    seed: int,
) -> dict[str, Any]:
    """Layer 6: random cross-split pairs, compared in full.

    Context for layer 4's thresholds. The minimum over a large random sample says how rare a
    low Hamming count is in the population, which is the only way to tell "we found no
    near-duplicates" from "our cutoff was never capable of firing".

    Distances are taken over the content fingerprint, the same measure layer 4 reports, so
    the two can be read against each other without a unit conversion.
    """
    fingerprint = body[:, CHECKCODE_BYTES:]
    split_of = np.where(
        masks["train"], 0, np.where(masks["validation"], 1, np.where(masks["test"], 2, 3))
    )
    n = body.shape[0]
    if n < 2 or samples == 0:
        return {"samples": 0, "note": "index too small"}

    rng = np.random.default_rng(seed)
    left = rng.integers(0, n, size=samples, dtype=np.int64)
    right = rng.integers(0, n, size=samples, dtype=np.int64)
    keep = left != right
    left, right = left[keep], right[keep]
    cross = split_of[left] != split_of[right]
    left, right = left[cross], right[cross]

    distances = np.empty(left.size, dtype=np.uint8)
    for start in range(0, left.size, 200_000):
        stop = start + 200_000
        distances[start:stop] = (
            fingerprint[left[start:stop]] != fingerprint[right[start:stop]]
        ).sum(axis=1)

    if distances.size == 0:
        return {"samples": 0, "note": "no cross-split pairs drawn"}

    histogram = np.bincount(distances.astype(np.int64), minlength=36)
    return {
        "coverage": "random sample; not exhaustive",
        "seed": seed,
        "cross_split_pairs_sampled": int(distances.size),
        "minimum": int(distances.min()),
        "p01": int(np.percentile(distances, 1)),
        "median": float(np.median(distances)),
        "mean": float(distances.mean()),
        "histogram_by_differing_bytes": {
            str(i): int(count) for i, count in enumerate(histogram) if count
        },
        # Reported over the same thresholds as the banding layer so the two can be read
        # side by side. The banding layer is *complete* up to 8 and only probabilistic
        # beyond it, so a count above 8 from banding is a lower bound while this sample is
        # an estimate; they are deliberately not presented as the same quantity.
        "at_or_below": {
            str(threshold): int(np.count_nonzero(distances <= threshold))
            for threshold in THRESHOLDS
        },
        "interpretation": (
            "the population floor. A near-match threshold is only meaningful against this: "
            "if random pairs never fall below this minimum, a pair that does is genuinely "
            "anomalous rather than routine."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.ml.near_duplicate_audit",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--index", type=Path, default=default_index())
    parser.add_argument("--out", type=Path, default=Path(DEFAULT_OUT))
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    parser.add_argument("--sample-pairs", type=int, default=2_000_000)
    parser.add_argument("--seed", type=int, default=20251004)
    parser.add_argument(
        "--max-band-pairs",
        type=int,
        default=50_000_000,
        help="Safety cap per band. Exceeding it is reported, not silently truncated.",
    )
    args = parser.parse_args()

    started = time.time()
    if not args.index.exists():
        raise SystemExit(
            f"missing {args.index}; run scripts.ml.curate_win32_dataset first"
        )

    _log(f"loading {args.index}")
    with np.load(args.index) as archive:
        arrays = {name: archive[name] for name in archive.files}

    masks, split_details = split_masks(arrays, args.validation_fraction)
    _log(
        "splits: "
        + ", ".join(f"{name}={int(mask.sum()):,}" for name, mask in masks.items())
    )
    if not all(bool(mask.any()) for mask in masks.values()):
        empty = [name for name, mask in masks.items() if not mask.any()]
        raise SystemExit(f"empty split(s): {', '.join(empty)}; nothing to compare")

    _log("decoding TLSH bodies")
    body, malformed = decode_tlsh_body(arrays["tlsh"])

    _log("layer 1/6: exact SHA-256 identity")
    identity = exact_layer(arrays, masks, "identity", label="sha256")
    _log("layer 2/6: exact MD5")
    md5 = exact_layer(arrays, masks, "md5", label="md5", exclude_zero=True)
    _log("layer 5/6: exact (size, entropy)")
    structural = structural_layer(arrays, masks)
    _log("layer 4/6: TLSH near-match by banding")
    near = near_match_layer(body, masks, args.max_band_pairs)
    _log("layer 6/6: sampled brute force")
    sampled = sampled_bruteforce(body, masks, args.sample_pairs, args.seed)

    index_digest = hashlib.sha256(args.index.read_bytes()).hexdigest()

    identity_shared = {
        key: value["shared"] for key, value in identity["pairs"].items()
    }
    contamination = {
        key: value
        for key, value in identity_shared.items()
        if key.startswith(("train_", "validation_"))
    }

    report: dict[str, Any] = {
        "schema": "malguard.near_duplicate_audit/1",
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "sprint": "CORE PE Sprint 5, item 1",
        "input": {
            "index": str(args.index),
            "index_sha256": index_digest,
            "rows": int(arrays["identity"].size),
            "index_written_by": "scripts.ml.curate_win32_dataset",
        },
        "splits": split_details,
        "method": {
            "question": (
                "do suspiciously similar samples cross train/validation, train/test or "
                "training/challenge?"
            ),
            "not_attempted": (
                "an exhaustive all-pairs similarity scan over 1.5M samples (2.3e12 pairs); "
                "the brief rules out an O(n^2) comparison"
            ),
            "fingerprint": (
                f"TLSH bytes {CHECKCODE_BYTES}..{CHECKCODE_BYTES + FINGERPRINT_BYTES - 1} "
                f"({FINGERPRINT_BYTES} content bytes). Byte 0 is a checkcode, measured as "
                "such on this corpus and excluded from every distance here."
            ),
            "layers": [
                "exact sha256 (exhaustive)",
                "exact md5 (exhaustive)",
                "exact content fingerprint (exhaustive)",
                f"content fingerprint within k differing bytes via {len(BANDS)}-band LSH "
                f"(guaranteed complete for k <= {len(BANDS) - 1})",
                "exact (size, entropy) (exhaustive)",
                "random cross-split brute force (sampled)",
            ],
        },
        "layers": {
            "exact_sha256": identity,
            "exact_md5": md5,
            "exact_tlsh": near_match_exact(body, masks),
            "structural_fingerprint": structural,
            "tlsh_near_match": near,
            "sampled_brute_force": sampled,
        },
        "findings": {
            "cross_split_identity_shared": identity_shared,
            "cross_split_identity_contamination": contamination,
            "cross_split_identity_contaminated": any(contamination.values()),
            "tlsh_malformed_rows": malformed,
            "near_match_cross_split": {
                key: {
                    "observed_at_or_below_guarantee": value["at_or_below"][
                        str(max(THRESHOLDS))
                    ],
                    "expected_if_splits_were_independent": value[
                        "expected_if_splits_were_independent"
                    ][str(max(THRESHOLDS))],
                    "observed_over_expected": value["observed_over_expected"][
                        str(max(THRESHOLDS))
                    ],
                    "left_fraction_with_a_near_match": value["sample_coverage"][
                        str(max(THRESHOLDS))
                    ]["left_fraction"],
                    "right_fraction_with_a_near_match": value["sample_coverage"][
                        str(max(THRESHOLDS))
                    ]["right_fraction"],
                }
                for key, value in near["per_split_pair"].items()
            },
            "near_match_reading": (
                "observed_over_expected compares the near-pairs that actually cross each "
                "split boundary against what random split membership would have produced "
                "from this corpus's total near-pair pool. A ratio at or below 1.0 means the "
                "temporal split spreads near-duplicate families across boundaries no more "
                "than a random partition would; the corpus contains such families and no "
                "split of it can remove them. Only a ratio materially above 1.0 would point "
                "at the split itself as the source of leakage."
            ),
            "kind": "measured",
        },
        "checks": {},
    }

    failures: list[str] = []
    if any(contamination.values()):
        failures.append(
            "sample identity crosses a training split boundary: "
            + ", ".join(f"{k}={v}" for k, v in contamination.items() if v)
        )
    if near["band_search"]["capped"]:
        failures.append(
            "a TLSH band cluster exceeded --max-band-pairs; near-match coverage is partial"
        )
    report["checks"] = {"failures": failures, "ok": not failures}

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=False), encoding="utf-8")

    _log("")
    _log(f"cross-split identity : {identity_shared}")
    _log(
        f"content fingerprint near-match (k<={max(THRESHOLDS)}): "
        + ", ".join(
            f"{key}={value['at_or_below'][str(max(THRESHOLDS))]}"
            for key, value in near["per_split_pair"].items()
        )
    )
    _log(f"band search          : {near['band_search']['candidate_pairs_before_dedup']:,} "
         f"candidates, largest group {near['band_search']['largest_band_group']}")
    _log(f"sampled floor        : min {sampled.get('minimum')} over "
         f"{sampled.get('cross_split_pairs_sampled', 0):,} random cross-split pairs")
    _log(
        "observed/expected    : "
        + ", ".join(
            f"{key}={value['observed_over_expected'][str(max(THRESHOLDS))]}"
            for key, value in near["per_split_pair"].items()
        )
    )
    _log(f"seconds              : {time.time() - started:.1f}")
    _log(f"report               : {args.out}")
    _log(f"checks               : {'ok' if not failures else 'FAILED'}")
    if failures:
        _log("")
        for failure in failures:
            _log(f"FAIL: {failure}")
        return 1
    return 0


def near_match_exact(body: np.ndarray, masks: dict[str, np.ndarray]) -> dict[str, Any]:
    """Layer 3: byte-identical content fingerprints, exhaustively.

    Groups on the 34-byte fingerprint rather than the whole body, so this is the k=0 point
    of the same metric layer 4 uses. Grouping is by a 64-bit hash of the fingerprint, which
    is only a bucketing key: a hash collision would add a *false* candidate that the explicit
    byte comparison below rejects, and the number rejected is reported rather than assumed
    to be zero.

    It also measures the checkcode directly. Within every group of rows whose fingerprint is
    identical, byte 0 is compared -- the test that decides whether byte 0 belongs in the
    metric at all. A content-derived byte would agree for content-identical rows; a uniform
    one agrees 1/255 of the time. That distinction is measured here on the frozen index
    rather than read off the format documentation.
    """
    if body.size == 0:
        return {"coverage": "exhaustive", "pairs": {key: 0 for key in _all_pairs()}}

    split_of = np.where(
        masks["train"], 0, np.where(masks["validation"], 1, np.where(masks["test"], 2, 3))
    )
    fingerprint = body[:, CHECKCODE_BYTES:]

    # Hash each fingerprint to 64 bits so grouping is one pass over a compact key space.
    # The hash is only a bucketing key: a collision would add a *false* candidate that the
    # explicit byte comparison below then rejects, so the count of rejections is reported
    # rather than assumed to be zero.
    keys = np.zeros(len(body), dtype=np.uint64)
    for column in range(FINGERPRINT_BYTES):
        keys = (keys * np.uint64(1099511628211)) ^ fingerprint[:, column].astype(np.uint64)

    order = np.argsort(keys, kind="stable")
    sorted_keys = keys[order]
    is_new = np.empty(len(keys), dtype=bool)
    is_new[0] = True
    np.not_equal(sorted_keys[1:], sorted_keys[:-1], out=is_new[1:])
    starts = np.flatnonzero(is_new)
    sizes = np.diff(np.append(starts, len(keys)))

    pairs = {key: 0 for key in _all_pairs()}
    rejected = 0
    checkcode_pairs = 0
    checkcode_agreeing = 0
    duplicated = np.flatnonzero(sizes > 1)
    for group_start, size in zip(starts[duplicated], sizes[duplicated]):
        members = order[group_start : group_start + size]
        for a in range(len(members)):
            for b in range(a + 1, len(members)):
                first, second = int(members[a]), int(members[b])
                if not np.array_equal(fingerprint[first], fingerprint[second]):
                    rejected += 1
                    continue
                checkcode_pairs += 1
                if body[first, 0] == body[second, 0]:
                    checkcode_agreeing += 1
                left, right = sorted((int(split_of[first]), int(split_of[second])))
                if left == right:
                    continue
                pairs[f"{SPLIT_ORDER[left]}_{SPLIT_ORDER[right]}"] += 1

    rate = (checkcode_agreeing / checkcode_pairs) if checkcode_pairs else None
    if rate is None:
        verdict = "inconclusive (no identical-fingerprint pairs)"
    elif rate < 0.5 and abs(rate - 1 / 255) < 0.005:
        verdict = "byte 0 is uniform and independent of the content fingerprint"
    elif rate > 0.5:
        verdict = "byte 0 tracks the content fingerprint"
    else:
        verdict = "byte 0 is neither uniform nor content-derived; investigate before use"

    return {
        "coverage": "exhaustive over the frozen index",
        "fingerprint_bytes": FINGERPRINT_BYTES,
        "groups_with_identical_fingerprint": int(duplicated.size),
        "pairs": pairs,
        "hash_collisions_rejected_by_explicit_compare": rejected,
        "checkcode_test": {
            "identical_fingerprint_pairs_examined": checkcode_pairs,
            "byte0_agreeing_pairs": checkcode_agreeing,
            "byte0_agreement_rate": round(rate, 6) if rate is not None else None,
            "expected_if_two_independent_uniform_bytes": round(1 / 255, 6),
            "expected_if_byte0_were_content_derived": 1.0,
            "verdict": verdict,
        },
    }


def _all_pairs() -> list[str]:
    return [
        f"{left}_{right}"
        for index, left in enumerate(SPLIT_ORDER)
        for right in SPLIT_ORDER[index + 1 :]
    ]


if __name__ == "__main__":
    raise SystemExit(main())
