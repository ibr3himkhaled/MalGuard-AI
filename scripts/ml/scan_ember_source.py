"""Stream an EMBER2024 JSONL directory once and index it for validation.

Run as a module::

    python -m scripts.ml.scan_ember_source --root E:/.../pe_win32_train/raw --label win32_train

One pass, everything
--------------------
Reading this corpus is the expensive part -- tens of gigabytes of JSONL -- so the scanner
extracts *every* field the validation needs in a single pass and keeps them in row-aligned
arrays. A second pass to pick up the label would double a 50-minute read for no reason.

Row-aligned columns, not per-row dicts
--------------------------------------
A dict per row for 3.1M rows is tens of gigabytes of Python objects and would not fit in the
15.8 GiB this machine has. Instead each field becomes one flat column: a ``bytearray`` of
32-byte SHA-256 digests, and ``array`` objects of one byte or one int per row. Total footprint
is a few hundred megabytes regardless of corpus size, and every downstream question -- class
balance per subtype, duplicate multiplicity, per-week splits, cross-source overlap -- becomes a
vectorised numpy operation rather than a Python loop.

Identity is the SHA-256, never the filename
-------------------------------------------
Filenames are read for exactly two things: the split (train/test/challenge) and the ISO week
window. The *declared* subtype comes from each row's own ``file_type`` field, and the *detected*
subtype comes from the production detector via the production PE constants. Nothing in this
module infers a sample's identity from a name -- that discipline is the reason the Sprint 2
inventory could find 19,680 rows whose filename disagrees with their headers.

Subtype classification is delegated, not reimplemented
-----------------------------------------------------
:meth:`malguard.ml.pe_subtypes.detect_pe_subtype` is called with the two signals it consumes,
``machine`` and ``dd_15_size``, in exactly the form the router supplies them. If that detector's
rules change, this report changes with it -- which is the point. A validation script with its own
private copy of "what counts as Win32" would be able to disagree with the thing it is validating
and would be right by accident.

The distinction Sprint 3 had to add is preserved: a row whose PE header *omits* a field the
detector needs is **unreadable**, which is not the same as **detected unknown**. "The detector ran
and recognised nothing" and "the detector had nothing to read" are separate buckets.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from array import array
from collections import Counter
from pathlib import Path
from typing import Any, Iterator

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.pe_constants import machine_code  # noqa: E402
from malguard.ml.pe_subtypes import CLR_HEADER_FEATURE, PESubtype  # noqa: E402

#: ``2023-09-24_2023-09-30_Dot_Net_train.jsonl`` /
#: ``2023-09-24_2023-09-30_challenge_malicious.jsonl`` /
#: ``2024-09-22_2024-09-28_Win32_test.jsonl``.
#: Used for the split and the week window only -- never for a sample's identity or subtype.
#:
#: The trailing token is captured wholesale and classified by :func:`split_from_name` rather than
#: by one fixed pattern. Challenge files are named ``challenge_malicious``, which a single
#: ``_<split>`` alternation cannot match; getting that wrong silently files all 64 challenge
#: weeks as "unknown", which would quietly remove the challenge set from the leakage analysis.
FILENAME_RE = re.compile(
    r"^(?P<start>\d{4}-\d{2}-\d{2})_(?P<end>\d{4}-\d{2}-\d{2})_(?P<token>.+)\.jsonl$"
)


def split_from_name(token: str) -> str:
    """Split implied by a filename's trailing token.

    ``challenge`` wins over everything: the challenge files are named
    ``challenge_malicious`` and also sort after ``test``, so an ordering-based rule would be
    wrong in a way that is easy to miss.
    """
    lowered = token.lower()
    if "challenge" in lowered:
        return "challenge"
    if lowered.endswith("_test"):
        return "test"
    if lowered.endswith("_train"):
        return "train"
    return "unknown"

#: Sentinel column values, chosen so a real datum can never collide with them.
LABEL_UNKNOWN = -1
LABEL_INVALID = -2
WEEK_UNKNOWN = -1
DATE_UNKNOWN = -(1 << 62)
CLR_UNKNOWN = -(1 << 62)

SUBTYPE_ORD = {s: i for i, s in enumerate(PESubtype)}
#: Reverse of :data:`SUBTYPE_ORD`. ``PESubtype`` is a *str*-valued enum, so ``PESubtype(i)`` looks
#: a value up rather than an ordinal -- the reverse list is the only correct way back.
ORD_SUBTYPE = list(PESubtype)
#: Beyond the four subtypes: the row's PE header omitted a field the detector needs.
UNREADABLE = len(SUBTYPE_ORD)

#: Ordinals used in the "detected" comparison for a row whose header could not be read.
UNREADABLE_TEXT = "<unreadable>"

#: Proportion of rows sampled for the (expensive) reason strings, to keep them representative
#: without retaining one per row.
REASON_SAMPLE_EVERY = 5000


def _hex_to_bytes(value: Any, nbytes: int) -> bytes:
    try:
        raw = bytes.fromhex(str(value))
    except (TypeError, ValueError):
        return b"\x00" * nbytes
    return raw if len(raw) == nbytes else b"\x00" * nbytes


def _valid_hash(value: Any, nbytes: int) -> bool:
    if not isinstance(value, str) or len(value) != nbytes * 2:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def iter_rows(path: Path) -> Iterator[dict[str, Any]]:
    """Yield parsed rows, counting rather than dying on a malformed line.

    A single unparseable line in a 50 GB corpus should be a reported finding, not a lost
    afternoon. The count is reported alongside the results.
    """
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                yield {"__unparseable__": True}
                continue
            if isinstance(row, dict):
                yield row


def classify_subtype(row: dict[str, Any]) -> tuple[int, str | None]:
    """Detected subtype ordinal, or :data:`UNREADABLE`, plus the detector's reason.

    Returns the *ordinal* rather than a string because this runs millions of times and the
    ordinals go straight into a numpy column. The reason string is only materialised for the
    sampled rows.

    Unreadable versus unknown
    -------------------------
    The production detector answers ``unknown`` in two structurally different situations, and
    this wrapper is where they are separated:

    * every signal it needs was **present** and none of them matched a supported architecture --
        genuinely unknown;
    * a signal it needs was **absent**, so no conclusion was available either way -- unreadable.

    ``detect_pe_subtype`` deliberately refuses to classify on machine type alone when the CLR
    header is absent, because a missing signal is not a negative one. Honouring that means a row
    with a readable machine but no CLR data directory is *unreadable*, not "unknown": we cannot
    rule out a .NET assembly. Sprint 3's inventory merged these two buckets, which roughly
    doubled the reported malformed-PE population.

    An absent CLR header is still not fatal when it is present-and-zero, and an absent machine
    code is still not fatal when the CLR header proves the image is managed -- both are decided
    by the detector, not here. This function only classifies *its* ``unknown`` answers.
    """
    header = row.get("header")
    coff = (header or {}).get("coff") if isinstance(header, dict) else None
    machine_present = isinstance(coff, dict) and "machine" in coff and coff["machine"] is not None
    machine_value = coff.get("machine") if isinstance(coff, dict) else None

    directories = row.get("datadirectories")
    clr_present = False
    clr_value = None
    if isinstance(directories, list):
        # Index 15 is IMAGE_DIRECTORY_ENTRY_COM. A short list means the header never
        # declared it, which is an absent signal rather than a zero one.
        if len(directories) > 15 and isinstance(directories[15], dict):
            if "size" in directories[15]:
                clr_present = True
                clr_value = directories[15]["size"]

    features: dict[str, Any] = {}
    if machine_present:
        code = machine_code(machine_value)
        features["machine"] = float(code) if code is not None else machine_value
    if clr_present:
        try:
            features[CLR_HEADER_FEATURE] = float(clr_value)
        except (TypeError, ValueError):
            features[CLR_HEADER_FEATURE] = clr_value

    from malguard.ml.pe_subtypes import detect_pe_subtype  # local: keeps import cost off the module

    try:
        detection = detect_pe_subtype(features)
    except Exception as exc:  # noqa: BLE001 -- 3M rows is a lot of chances to raise
        return UNREADABLE, f"detector raised {type(exc).__name__}: {exc}"

    if detection.subtype is PESubtype.UNKNOWN and not (machine_present and clr_present):
        missing = [name for name, seen in (("machine", machine_present),
                                           (CLR_HEADER_FEATURE, clr_present)) if not seen]
        return UNREADABLE, (
            f"detector could not classify because {', '.join(missing)} is absent from the "
            f"row; reported reason was: {detection.reason}")

    return SUBTYPE_ORD[detection.subtype], detection.reason


def scan(root: Path, label: str, sample_every: int = 1) -> dict[str, Any]:
    """Walk every JSONL under ``root`` and build the row-aligned index."""
    files = sorted(root.glob("*.jsonl"))
    if not files:
        raise SystemExit(f"[scan] no JSONL files under {root}")

    hashes = bytearray()
    md5s = bytearray()
    sha1s = bytearray()
    labels = array("h")
    subtypes = array("b")
    declared = array("b")
    weeks = array("h")
    submissions = array("q")
    sizes = array("q")
    machines = array("h")
    file_index = array("h")
    splits = array("b")

    machine_ord: dict[str, int] = {}
    declared_ord: dict[str, int] = {}
    declared_names: list[str] = []
    split_ord: dict[str, int] = {}
    split_names: list[str] = []

    declared_counter: Counter[str] = Counter()
    subtype_counter: Counter[str] = Counter()
    label_counter: Counter[str] = Counter()
    machine_counter: Counter[str] = Counter()
    disagreements: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    field_presence: Counter[str] = Counter()
    per_file: list[dict[str, Any]] = []

    unparseable = 0
    row = 0
    started = time.monotonic()

    for fi, path in enumerate(files):
        match = FILENAME_RE.match(path.name)
        split = split_from_name(match.group("token")) if match else "unknown"
        week_token = match.group("start") if match else "unknown"
        f_rows = f_unreadable = 0
        f_started = time.monotonic()

        for rec in iter_rows(path):
            if rec.get("__unparseable__"):
                unparseable += 1
                continue

            digest = rec.get("sha256")
            hashes += _hex_to_bytes(digest, 32)
            md5s += _hex_to_bytes(rec.get("md5"), 16)
            sha1s += _hex_to_bytes(rec.get("sha1"), 20)
            if not _valid_hash(digest, 32):
                field_presence["invalid_sha256"] += 1

            raw_label = rec.get("label")
            if raw_label is None:
                labels.append(LABEL_UNKNOWN)
                label_counter["<absent>"] += 1
            elif isinstance(raw_label, bool) or not isinstance(raw_label, int):
                labels.append(LABEL_INVALID)
                label_counter[f"<invalid:{type(raw_label).__name__}>"] += 1
            elif raw_label in (0, 1):
                labels.append(raw_label)
                label_counter["benign" if raw_label == 0 else "malicious"] += 1
            else:
                labels.append(LABEL_INVALID)
                label_counter[f"<out_of_range:{raw_label}>"] += 1

            ordinal, reason = classify_subtype(rec)
            subtypes.append(ordinal)
            if ordinal == UNREADABLE:
                f_unreadable += 1
                subtype_counter["<unreadable>"] += 1
            else:
                subtype_counter[ORD_SUBTYPE[ordinal].value] += 1
            if reason and row % REASON_SAMPLE_EVERY == 0:
                reasons[reason] += 1

            declared_value = rec.get("file_type")
            declared_text = str(declared_value) if declared_value is not None else "<absent>"
            declared_counter[declared_text] += 1
            if declared_text not in declared_ord:
                declared_ord[declared_text] = len(declared_names)
                declared_names.append(declared_text)
            declared.append(declared_ord[declared_text])

            week = rec.get("week_id")
            weeks.append(week if isinstance(week, int) and not isinstance(week, bool)
                         and 0 <= week < 32767 else WEEK_UNKNOWN)

            submitted = rec.get("first_submission_date")
            submissions.append(submitted if isinstance(submitted, int)
                               and not isinstance(submitted, bool) else DATE_UNKNOWN)

            general = rec.get("general")
            gsize = general.get("size") if isinstance(general, dict) else None
            sizes.append(gsize if isinstance(gsize, int) and not isinstance(gsize, bool)
                         else CLR_UNKNOWN)

            header = rec.get("header")
            coff = (header or {}).get("coff") if isinstance(header, dict) else None
            mname = coff.get("machine") if isinstance(coff, dict) else None
            mtext = str(mname) if mname is not None else "<absent>"
            machine_counter[mtext] += 1
            if mtext not in machine_ord:
                machine_ord[mtext] = -32768
            machines.append(machine_ord[mtext])
            file_index.append(fi)
            if split not in split_ord:
                split_ord[split] = len(split_names)
                split_names.append(split)
            splits.append(split_ord[split])

            for key in ("sha256", "label", "file_type", "week_id", "first_submission_date",
                        "md5", "sha1", "header", "datadirectories", "general"):
                if key in rec:
                    field_presence[key] += 1

            # Declared-vs-detected, using the row's own file_type -- not the filename.
            detected_text = (UNREADABLE_TEXT if ordinal == UNREADABLE
                             else ORD_SUBTYPE[ordinal].value)
            if declared_text.lower() != detected_text:
                disagreements[f"{declared_text} -> {detected_text}"] += 1

            f_rows += 1
            row += 1
            if sample_every > 1 and row % 200000 == 0:
                rate = row / max(time.monotonic() - started, 1e-9)
                print(f"[scan] {label}: {row:,} rows  {rate:,.0f} rows/s  "
                      f"{path.name}", flush=True)

        per_file.append({
            "name": path.name,
            "split_from_filename": split,
            "week_token": week_token,
            "rows": f_rows,
            "unreadable": f_unreadable,
            "bytes": path.stat().st_size,
            "seconds": round(time.monotonic() - f_started, 2),
        })
        print(f"[scan] {label}: {path.name}  {f_rows:,} rows  "
              f"{per_file[-1]['seconds']:.1f}s", flush=True)

    elapsed = time.monotonic() - started
    index = {
        "label": label,
        "root": str(root),
        "protocol": {
            "files": [p.name for p in files],
            "file_count": len(files),
            "rows": row,
            "unparseable_lines": unparseable,
            "seconds": round(elapsed, 2),
            "rows_per_second": round(row / max(elapsed, 1e-9), 1),
            "bytes_read": sum(p.stat().st_size for p in files),
            "throughput_mib_per_second": round(
                sum(p.stat().st_size for p in files) / 2**20 / max(elapsed, 1e-9), 2),
            "rss_mib_observed_by_scanner": None,
            "identity": "sha256 (row field). Filenames are used only for split and week window.",
            "subtype_rule": "malguard.ml.pe_subtypes.detect_pe_subtype "
                             "via pe_constants.machine_code",
            "sample_every": sample_every,
        },
        "counts": {
            "physical_rows": row,
            "label": dict(label_counter),
            "detected_subtype": dict(subtype_counter),
            "declared_file_type": dict(declared_counter),
            "machine": dict(machine_counter),
            "declared_versus_detected": dict(disagreements),
            "field_presence": dict(field_presence),
            "detector_reasons_sampled": dict(reasons),
        },
        "per_file": per_file,
    }
    return {
        "summary": index,
        "columns": {
            "sha256": bytes(hashes),
            "md5": bytes(md5s),
            "sha1": bytes(sha1s),
            "label": labels,
            "subtype": subtypes,
            "declared": declared,
            "declared_names": declared_names,
            "week": weeks,
            "submission": submissions,
            "size": sizes,
            "machine": machines,
            "machine_names": machine_counter,
            "file_index": file_index,
            "split": splits,
            "split_names": split_names,
        },
    }


def analyse(result: dict[str, Any]) -> dict[str, Any]:
    """Vectorised post-pass: duplicates, class balance per subtype, per-week, identity sets."""
    summary = result["summary"]
    cols = result["columns"]

    n = summary["counts"]["physical_rows"]
    digests = np.frombuffer(cols["sha256"], dtype=np.uint8).reshape(n, 32)
    labels = np.frombuffer(np.array(cols["label"], dtype=np.int16), dtype=np.int16)
    subtypes = np.frombuffer(np.array(cols["subtype"], dtype=np.int8), dtype=np.int8)
    weeks = np.frombuffer(np.array(cols["week"], dtype=np.int16), dtype=np.int16)
    submissions = np.frombuffer(np.array(cols["submission"], dtype=np.int64), dtype=np.int64)
    file_index = np.frombuffer(np.array(cols["file_index"], dtype=np.int16), dtype=np.int16)
    split_ord = np.frombuffer(np.array(cols["split"], dtype=np.int8), dtype=np.int8)
    split_names = list(cols["split_names"])

    # Distinct identities. The digest is reshaped to a structured void dtype so numpy can
    # deduplicate rows of bytes directly instead of me building a 3M-element Python set.
    void = np.dtype((np.void, 32))
    rows_view = digests.view(void).reshape(-1)
    uniq, counts = np.unique(rows_view, return_counts=True)

    # An unparseable digest is stored as 32 zero bytes, so an all-zero digest is the marker for
    # "this row had no usable sha256". It has to be removed from the identity set, and counted
    # in *rows*, not in bytes: ``(~valid).sum()`` on the (N, 32) byte array would report the
    # number of zero bytes, which is a meaningless larger number that looks like a row count.
    uniq_bytes = uniq.view(np.uint8).reshape(-1, 32)
    zero_mask = ~uniq_bytes.any(axis=1)
    invalid_identities = int(zero_mask.sum())
    invalid_hash_rows = int(counts[zero_mask].sum()) if invalid_identities else 0
    if invalid_identities:
        uniq, counts = uniq[~zero_mask], counts[~zero_mask]

    multiplicity = Counter(int(c) for c in counts)

    # Distinct identities per detected subtype, and class balance within each.
    per_subtype: dict[str, Any] = {}
    for ordinal, name in ([(o, s.value) for o, s in enumerate(ORD_SUBTYPE)]
                     + [(UNREADABLE, UNREADABLE_TEXT)]):
        mask = subtypes == ordinal
        rows_i = int(mask.sum())
        if not rows_i:
            per_subtype[name] = {"rows": 0, "present": False}
            continue
        sub_digests = digests[mask].view(void).reshape(-1)
        sub_uniq = np.unique(sub_digests)
        benign = int(((labels == 0) & mask).sum())
        mal = int(((labels == 1) & mask).sum())
        other = rows_i - benign - mal
        per_subtype[name] = {
            "present": True,
            "rows": rows_i,
            "distinct_samples": int(len(sub_uniq)),
            "duplicate_rows": rows_i - int(len(sub_uniq)),
            "benign_rows": benign,
            "malicious_rows": mal,
            "other_label_rows": other,
            "benign_share_of_labelled": (
                round(benign / (benign + mal), 6) if (benign + mal) else None),
            "benign_distinct": int(np.unique(sub_digests[labels[mask] == 0]).shape[0]),
            "malicious_distinct": int(np.unique(sub_digests[labels[mask] == 1]).shape[0]),
            "row_share": round(rows_i / n, 6) if n else None,
            "empty_digest_rows": int(
                (sub_digests.view(np.uint8).reshape(-1, 32) == 0).all(axis=1).sum()),
        }

    # Per-week, so temporal structure is measured rather than inferred from filenames.
    per_week: dict[str, Any] = {}
    for w in np.unique(weeks):
        if w == WEEK_UNKNOWN:
            per_week["<unknown>"] = {"rows": int((weeks == WEEK_UNKNOWN).sum())}
            continue
        mask = weeks == w
        wk_digests = digests[mask].view(void).reshape(-1)
        files_seen = sorted(
            {summary["per_file"][int(f)]["name"] for f in np.unique(file_index[mask])})
        per_week[int(w)] = {
            "rows": int(mask.sum()),
            "distinct_samples": int(np.unique(wk_digests).shape[0]),
            "benign_rows": int(((labels == 0) & mask).sum()),
            "malicious_rows": int(((labels == 1) & mask).sum()),
            "files": files_seen,
            "files_count": len(files_seen),
        }

    real = submissions[submissions != DATE_UNKNOWN]
    md5_view = np.frombuffer(cols["md5"], dtype=np.uint8).reshape(n, 16)
    md5_void = np.dtype((np.void, 16))
    md5_uniq = np.unique(md5_view.view(md5_void).reshape(-1))

    summary["duplicates"] = {
        "distinct_sha256": int(len(uniq)),
        "duplicate_rows": int(n - len(uniq)),
        "duplicate_share": round(float((n - len(uniq)) / n), 6) if n else None,
        "multiplicity_histogram": {str(k): v for k, v in sorted(multiplicity.items())},
        "max_multiplicity": int(counts.max()) if len(counts) else 0,
        "rows_with_invalid_or_missing_sha256": invalid_hash_rows,
        "distinct_md5": int(len(md5_uniq)),
        "note": (
            "Multiplicity is the number of physical rows sharing one SHA-256. A value of 2 "
            "for every identity would mean each sample is present twice."
        ),
    }
    summary["by_detected_subtype"] = per_subtype
    summary["by_week"] = per_week

    # Per-split breakdown. The split comes from the filename and is used for exactly that; a
    # sample's identity and subtype never come from a name. Partitioning here rather than
    # scanning a directory three times keeps the 36 GiB .NET+Win64 corpus to a single read.
    by_split: dict[str, Any] = {}
    hashes_by_split: dict[str, np.ndarray] = {}
    label_masks_by_split: dict[str, np.ndarray] = {}
    for si, sname in enumerate(split_names):
        mask = split_ord == si
        rows_i = int(mask.sum())
        if not rows_i:
            by_split[sname] = {"rows": 0, "present": False}
            continue
        # Sort this split's *rows* by digest so that one contiguous run of equal digests is one
        # identity. Sorting rows (rather than deduplicating into a Python set) keeps the label
        # bits and the file index aligned with each identity, which is what makes a
        # same-hash-different-label conflict detectable at all.
        #
        # The sort must be over the whole 32-byte row, not column by column:
        # ``np.argsort(digests, axis=0)`` orders each of the 32 byte columns independently and
        # therefore produces a permutation that is not sorted by digest at all. Viewing the
        # rows as one opaque void value per row is what makes the sort lexicographic.
        sub_digests = digests[mask]
        order = np.argsort(sub_digests.view(void).reshape(-1), kind="stable")
        sorted_bytes = sub_digests[order]
        rows_in_split = sorted_bytes.shape[0]
        changed = ((sorted_bytes[1:] != sorted_bytes[:-1]).any(axis=1)
                   if rows_in_split > 1
                   else np.zeros(0, dtype=bool))
        starts = np.concatenate(([0], np.flatnonzero(changed) + 1)).astype(np.int64)
        sub_uniq = sorted_bytes[starts].view(void).reshape(-1)
        multiplicities = np.diff(np.append(starts, rows_in_split))

        sub_labels = labels[mask][order]
        # Bit 0 = seen labelled benign, bit 1 = seen labelled malicious. A value of 3 is an
        # identity carrying both labels, which is a label conflict rather than a duplicate.
        label_bits = np.where(sub_labels == 0, 1, np.where(sub_labels == 1, 2, 0)).astype(np.uint8)
        label_masks = np.bitwise_or.reduceat(label_bits, starts)
        zero_identities = ~sub_uniq.view(np.uint8).reshape(-1, 32).any(axis=1)
        if zero_identities.any():
            label_masks = label_masks[~zero_identities]
            sub_uniq = sub_uniq[~zero_identities]
            multiplicities = multiplicities[~zero_identities]

        hashes_by_split[sname] = np.ascontiguousarray(
            sub_uniq.view(np.uint8).reshape(-1, 32))
        label_masks_by_split[sname] = label_masks
        weeks_here = sorted({int(w) for w in np.unique(weeks[mask]) if w != WEEK_UNKNOWN})
        conflicts = int((label_masks == 3).sum())
        by_split[sname] = {
            "present": True,
            "rows": rows_i,
            "distinct_samples": int(len(sub_uniq)),
            "duplicate_rows": rows_i - int(len(sub_uniq)),
            "duplicate_share": round(float((rows_i - len(sub_uniq)) / rows_i), 6),
            "benign_rows": int(((labels == 0) & mask).sum()),
            "malicious_rows": int(((labels == 1) & mask).sum()),
            "other_label_rows": rows_i - int(((labels == 0) & mask).sum())
            - int(((labels == 1) & mask).sum()),
            "identities_with_conflicting_labels": conflicts,
            "identities_with_conflicting_labels_share": (
                round(conflicts / len(sub_uniq), 8) if len(sub_uniq) else None),
            "benign_share_of_labelled": (
                round(float(((labels == 0) & mask).sum()
                            / max(1, int(((labels <= 1) & mask).sum()))), 6)),
            "files_count": len({summary["per_file"][int(f)]["name"]
                                for f in np.unique(file_index[mask])}),
            "week_id_min": min(weeks_here) if weeks_here else None,
            "week_id_max": max(weeks_here) if weeks_here else None,
            "weeks_contiguous": weeks_here == list(range(min(weeks_here), max(weeks_here) + 1))
            if weeks_here else None,
            "multiplicity_histogram": {
                str(k): v for k, v in sorted(
                    Counter(int(c) for c in multiplicities).items())},
        }
        # How many identities appear in more than one *file* of this split. A 2x multiplicity
        # confined to a single file is a within-file repeat; the same 2x spread across two files
        # means the publisher shipped the sample in two weekly files.
        files_touched = file_index[mask][order]
        per_identity_files: dict[bytes, set[int]] = {}
        for d, f in zip(sorted_bytes.view(void).reshape(-1), files_touched):
            key = d.tobytes()
            s_ = per_identity_files.get(key)
            if s_ is None:
                per_identity_files[key] = {int(f)}
            else:
                s_.add(int(f))
        spanning = sum(1 for v in per_identity_files.values() if len(v) > 1)
        by_split[sname]["identities_spanning_multiple_files"] = spanning
        by_split[sname]["identities_spanning_multiple_files_share"] = (
            round(spanning / len(per_identity_files), 6) if per_identity_files else None)
        by_split[sname]["identities_total"] = len(per_identity_files)
        del per_identity_files
    summary["by_split"] = by_split

    summary["temporal"] = {
        "first_submission_min": int(real.min()) if real.size else None,
        "first_submission_max": int(real.max()) if real.size else None,
        "rows_without_submission_date": int((submissions == DATE_UNKNOWN).sum()),
        "distinct_weeks": int(len([w for w in per_week if w != "<unknown>"])),
        "weeks_contiguous_from_zero": (
            sorted(int(w) for w in per_week if w != "<unknown>")
            == list(range(len([w for w in per_week if w != "<unknown>"])))
        ),
    }
    return {"summary": summary, "hashes": uniq.view(np.uint8).reshape(-1, 32).copy(),
            "hashes_by_split": hashes_by_split,
            "label_masks_by_split": label_masks_by_split,
            "md5_count": int(len(md5_uniq))}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--hash-npy", type=Path, default=None,
                    help="where to cache the sorted distinct SHA-256 array for overlap work")
    ap.add_argument("--summary-only", action="store_true")
    args = ap.parse_args()

    result = scan(args.root, args.label)
    print(f"[scan] {args.label}: {result['summary']['counts']['physical_rows']:,} rows in "
          f"{result['summary']['protocol']['seconds']:.0f}s "
          f"({result['summary']['protocol']['rows_per_second']:,.0f} rows/s)", flush=True)

    if not args.summary_only:
        extra = analyse(result)
        hashes = extra["hashes"]
        if args.hash_npy:
            args.hash_npy.parent.mkdir(parents=True, exist_ok=True)
            np.save(args.hash_npy, hashes)
            result["summary"]["hash_cache"] = str(args.hash_npy)
            result["summary"]["hash_cache_bytes"] = int(hashes.nbytes)
            # Per-split caches are what the leakage analysis intersects. Saving them here means
            # that pass is set arithmetic on small arrays instead of another 36 GiB read.
            for sname, arr in extra.get("hashes_by_split", {}).items():
                safe = sname.replace("/", "_").replace(" ", "_")
                sp = args.hash_npy.with_name(f"{args.hash_npy.stem}.{safe}.npy")
                np.save(sp, arr)
                result["summary"]["by_split"][sname]["hash_cache"] = str(sp)
                result["summary"]["by_split"][sname]["hash_cache_bytes"] = int(arr.nbytes)
                masks = extra.get("label_masks_by_split", {}).get(sname)
                if masks is not None:
                    mp = sp.with_name(sp.stem + ".labels.npy")
                    np.save(mp, masks)
                    result["summary"]["by_split"][sname]["label_mask_cache"] = str(mp)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result["summary"], indent=2), encoding="utf-8")
    print(f"[scan] wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
