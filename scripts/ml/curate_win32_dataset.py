"""Freeze a versioned, curated Win32 PE dataset out of EMBER2024 (PE Sprint 5, item 2).

Run as a module::

    python -m scripts.ml.curate_win32_dataset \
        --out E:/MalGuard/datasets/ember2024/pe_win32_curated

This is the artifact the rest of the sprint trains and evaluates against: a deterministic,
re-derivable transform of three published corpora that records enough identity (source
digests, curated digests, counts, rules, week boundaries) for a later reader to check the
claims rather than take them on trust.

What "curated" means here, and why
-----------------------------------
Three decisions, each of which would otherwise fail silently rather than raise:

1. **Duplicates.** ``Win32_train.zip`` holds 3,120,000 physical rows over 1,560,000 distinct
   SHA-256 values -- multiplicity exactly 2. A row loader would double-weight every sample and
   report a training set twice its true size. Curation keeps **one row per identity**,
   retaining the first occurrence in (``first_submission_date``, ``sha256``) order over files
   processed in sorted-name order. Where a later occurrence had an *earlier* date the kept row
   may not be the earliest one; that is counted as ``reordering_violations`` and must read 0,
   because otherwise "first by date" would be a claim and not a measurement.

2. **Subtype.** All 3,120,000 rows *declare* ``file_type: "Win32"``, but only 1,509,249 of the
   1,560,000 distinct samples survive classification on **extracted PE metadata** -- the
   publisher's label is an assertion, not a measurement. The filter is
   :func:`malguard.ml.pe_subtypes.detect_pe_subtype`, called through
   :func:`scripts.ml.scan_ember_source.classify_subtype` exactly as the router calls it, so a
   row kept here is a row the production router would also send to the Win32 model. Allowing
   the two to drift is how a "Win32 model" ends up trained on .NET assemblies.

3. **The test split keeps only detected Win32**, because the trained subtype defines the
   evaluated one. The rows it rejects are **not** thrown away: they go to ``eval_pool/`` and
   are used solely for the per-subtype evaluation in item 7, which needs Win64 and .NET
   samples that are neither. ``eval_pool`` is never trained on, never selected on, and is not
   part of the frozen dataset.

The challenge set is copied **byte for byte** -- unfiltered, undeduplicated, publisher's
duplicates intact. It is evaluation-only (item 8), and modifying it would make prior sprint
measurements unrecoverable.

One pass, and what it costs
---------------------------
Reading tens of gigabytes of JSONL is the expensive part, so every field the manifest and the
near-duplicate audit need (identity, TLSH, label, week, size, entropy, detected subtype) is
harvested in the same pass that decides membership. A second read for fingerprints would
double a ~20 minute job for no reason. Source and curated file digests are hashed *while* the
bytes stream past, so neither costs an extra read.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.pe_subtypes import PESubtype  # noqa: E402
from malguard.ml.training.preparation import _week_from_name  # noqa: E402
from scripts.ml.scan_ember_source import (  # noqa: E402
    ORD_SUBTYPE,
    SUBTYPE_ORD,
    UNREADABLE,
    UNREADABLE_TEXT,
    classify_subtype,
)

WIN32_ORD = SUBTYPE_ORD[PESubtype.WIN32]

PARTITION_TRAIN = 0
PARTITION_TEST = 1
PARTITION_CHALLENGE = 2
PARTITION_NAMES = {
    PARTITION_TRAIN: "train",
    PARTITION_TEST: "test",
    PARTITION_CHALLENGE: "challenge",
}

LABEL_INVALID = 255

#: Sentinel for an unparseable ``first_submission_date``. Large so an unknown date *loses*
#: the "earliest wins" comparison. Winning it would silently pick the wrong row to keep;
#: losing it only costs a counted violation.
DATE_UNKNOWN = (1 << 62) - 1

#: Row-aligned sidecar captured while writing. Fixed-width so the near-duplicate audit can
#: memmap it instead of re-parsing 30 GB of JSON.
INDEX_DTYPES: dict[str, str] = {
    "identity": "S32",
    "md5": "S32",
    "tlsh": "S72",
    "label": "u1",
    "partition": "u1",
    "subtype": "u1",
    "week": "i4",
    "size": "i8",
    "entropy": "f4",
}

#: The corpora do not all live under the repo: the 50 GiB Win32 *train* corpus sits on the
#: data drive because a repository checkout is the wrong home for it. Both plausible
#: locations are probed rather than one being hard-coded, so the script still works if the
#: checkout or the data drive moves.
_CORPUS_CANDIDATES: dict[str, tuple[str, ...]] = {
    "train_root": (
        "datasets/ember2024/pe_win32_train/raw",
        "E:/MalGuard/datasets/ember2024/pe_win32_train/raw",
    ),
    "test_root": (
        "datasets/ember2024/pe_win32_test/raw",
        "E:/MalGuard/datasets/ember2024/pe_win32_test/raw",
    ),
    "challenge_root": (
        "datasets/ember2024/pe/raw",
        "E:/MalGuard/datasets/ember2024/pe/raw",
    ),
}


def corpus_root(key: str) -> Path | None:
    """First existing candidate for a corpus root, or ``None`` if none are present."""
    for candidate in _CORPUS_CANDIDATES[key]:
        path = Path(candidate)
        if not path.is_absolute():
            path = REPO_ROOT / candidate
        if path.is_dir():
            return path
    return None


DEFAULT_TRAIN_ROOT = corpus_root("train_root")
DEFAULT_TEST_ROOT = corpus_root("test_root")
DEFAULT_CHALLENGE_ROOT = corpus_root("challenge_root")


def dataset_digest(files: list[tuple[str, str]]) -> str:
    """SHA-256 over sorted ``[name, sha256]`` pairs.

    Byte-for-byte the same formula as
    :func:`scripts.ml.train_pe_experiment.dataset_digest`, so the manifest's curated digest
    can be compared directly against the ``dataset_digest`` the training run records in its
    provenance. A mismatch means the run did not train on the corpus it claims to have.
    """
    payload = json.dumps(sorted(files, key=lambda row: row[0]), separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def date_key(value: Any) -> int:
    """Comparable integer for ``first_submission_date``.

    The field has shipped as both an epoch integer and an ISO-8601 string depending on
    extraction vintage, so both are accepted. Anything unparseable becomes
    :data:`DATE_UNKNOWN`.
    """
    if isinstance(value, bool):
        return DATE_UNKNOWN
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return DATE_UNKNOWN
        try:
            return int(text)
        except ValueError:
            pass
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return DATE_UNKNOWN
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return int(parsed.timestamp())
    return DATE_UNKNOWN


def _hex32(value: Any) -> bytes | None:
    """32 raw bytes from a hex digest, or ``None`` if absent or malformed."""
    if not isinstance(value, str) or len(value) != 64:
        return None
    try:
        return bytes.fromhex(value)
    except ValueError:
        return None


def _general(row: dict[str, Any], key: str) -> Any:
    general = row.get("general")
    return general.get(key) if isinstance(general, dict) else None


def _label(row: dict[str, Any]) -> int:
    value = row.get("label")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return LABEL_INVALID
    as_int = int(value)
    return as_int if as_int in (0, 1) else LABEL_INVALID


def _detected_subtype(row: dict[str, Any]) -> int:
    """Detected subtype ordinal, or :data:`scripts.ml.scan_ember_source.UNREADABLE`.

    A row whose header cannot be read reports as *unreadable*, not "unknown": "the detector
    found an architecture it does not support" and "the detector had nothing to read" are
    different findings, and collapsing them would hide malformed PE inputs.
    """
    try:
        ordinal, _reason = classify_subtype(row)
    except Exception:  # noqa: BLE001 - a row that breaks the detector is a measurement, not a crash
        return UNREADABLE
    return int(ordinal)


def subtype_name(ordinal: int) -> str:
    if ordinal == UNREADABLE:
        return UNREADABLE_TEXT
    if 0 <= ordinal < len(ORD_SUBTYPE):
        # `.value`, not `str()`: PESubtype is a str-mixin enum, so str(PESubtype.WIN32)
        # renders as "PESubtype.WIN32". Prior reports and the routing rules both key on
        # "win32", and a manifest that says "PESubtype.WIN32" would not match either.
        return ORD_SUBTYPE[ordinal].value
    return f"unknown_{ordinal}"


def partition_name(code: int) -> str:
    return PARTITION_NAMES.get(code, str(code))


def _log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


class Collector:
    """Row-aligned arrays plus the counters the manifest is built from."""

    def __init__(self) -> None:
        self.identity: list[bytes] = []
        self.md5: list[bytes] = []
        self.tlsh: list[bytes] = []
        self.label: list[int] = []
        self.partition: list[int] = []
        self.subtype: list[int] = []
        self.week: list[int] = []
        self.size: list[int] = []
        self.entropy: list[float] = []

    def add(self, **fields: Any) -> None:
        for key, value in fields.items():
            getattr(self, key).append(value)

    def __len__(self) -> int:
        return len(self.identity)

    def arrays(self) -> dict[str, np.ndarray]:
        out: dict[str, np.ndarray] = {}
        for key, dtype in INDEX_DTYPES.items():
            out[key] = np.asarray(getattr(self, key), dtype=dtype)
        return out


class PassState:
    """Streaming counters for one source root."""

    def __init__(self) -> None:
        self.files = 0
        self.rows = 0
        self.unparseable = 0
        self.kept = 0
        self.rejected_subtype = 0
        self.rejected_identity = 0
        self.duplicate_identity = 0
        self.reordering_violations = 0
        self.malformed_identity = 0
        self.detected: Counter[str] = Counter()
        self.bytes_read = 0
        #: ``(root, name, sha256)`` per source file, so digests can be re-checked later
        #: without knowing which corpus a name came from.
        self.source_files: list[tuple[str, str, str]] = []


def read_source(
    path: Path,
    out_path: Path,
    *,
    partition: int,
    filter_win32: bool,
    seen: dict[bytes, int],
    collector: Collector,
    state: PassState,
    pool_path: Path | None = None,
    pool_seen: dict[bytes, int] | None = None,
) -> tuple[str, str, str | None]:
    """Stream one JSONL file, write kept rows verbatim, harvest the sidecar fields.

    Returns ``(source_sha256, curated_sha256, pool_sha256)``. Both digests are computed as
    the bytes stream past, so the manifest never needs a second read of tens of gigabytes.

    Kept rows are written as the **original bytes** rather than re-serialised. Re-emitting a
    parsed dict would change key order, number formatting and escaping, so the curated digest
    would differ from the source bytes for reasons that have nothing to do with curation --
    and it would cost a full ``json.dumps`` of a 17 KB row for every kept row.
    """
    week = _week_from_name(path.name)
    week_ord = int(week) if week is not None else -1
    # Bound once, at the top: `x = x or {}` further down would silently replace a caller's
    # *empty* dict with a fresh one and lose every dedup decision made so far.
    pool_index: dict[bytes, int] = pool_seen if pool_seen is not None else {}

    source_hash = hashlib.sha256()
    out_hash = hashlib.sha256()
    pool_hash = hashlib.sha256() if pool_path is not None else None
    pool_handle = pool_path.open("wb") if pool_path is not None else None

    def emit(raw: bytes, handle: Any, digest: Any) -> None:
        payload = raw if raw.endswith(b"\n") else raw + b"\n"
        handle.write(payload)
        digest.update(payload)

    try:
        with path.open("rb") as src, out_path.open("wb") as dst:
            for raw in src:
                state.rows += 1
                source_hash.update(raw)
                state.bytes_read += len(raw)

                try:
                    row = json.loads(raw)
                except (ValueError, UnicodeDecodeError):
                    state.unparseable += 1
                    continue
                if not isinstance(row, dict):
                    state.unparseable += 1
                    continue

                subtype = _detected_subtype(row)
                state.detected[subtype_name(subtype)] += 1

                identity = _hex32(row.get("sha256"))
                if identity is None:
                    state.malformed_identity += 1
                    if pool_hash is not None:
                        emit(raw, pool_handle, pool_hash)
                    continue

                if filter_win32 and subtype != WIN32_ORD:
                    state.rejected_subtype += 1
                    if pool_hash is not None:
                        stamp = date_key(row.get("first_submission_date"))
                        previous = pool_index.get(identity)
                        if previous is None:
                            pool_index[identity] = stamp
                            emit(raw, pool_handle, pool_hash)
                        elif stamp < previous:
                            state.reordering_violations += 1
                    continue

                stamp = date_key(row.get("first_submission_date"))
                previous = seen.get(identity)
                if previous is not None:
                    state.duplicate_identity += 1
                    if stamp < previous:
                        state.reordering_violations += 1
                    continue
                seen[identity] = stamp

                emit(raw, dst, out_hash)
                state.kept += 1

                size = _general(row, "size")
                entropy = _general(row, "entropy")
                tlsh_value = row.get("tlsh")
                tlsh_bytes = (
                    tlsh_value.encode("ascii", "replace")
                    if isinstance(tlsh_value, str)
                    else b""
                )
                collector.add(
                    identity=identity,
                    md5=_hex32(row.get("md5")) or b"\x00" * 32,
                    tlsh=tlsh_bytes[:72].ljust(72, b"\x00"),
                    label=_label(row),
                    partition=partition,
                    subtype=subtype,
                    week=week_ord,
                    size=(
                        int(size)
                        if isinstance(size, (int, float)) and not isinstance(size, bool)
                        else -1
                    ),
                    entropy=(
                        float(entropy)
                        if isinstance(entropy, (int, float)) and not isinstance(entropy, bool)
                        else float("nan")
                    ),
                )
    finally:
        if pool_handle is not None:
            pool_handle.close()

    state.files += 1
    return source_hash.hexdigest(), out_hash.hexdigest(), (
        pool_hash.hexdigest() if pool_hash is not None else None
    )


def curate_partition(
    root: Path,
    out_raw: Path,
    *,
    partition: int,
    collector: Collector,
    pool_raw: Path | None = None,
) -> tuple[PassState, dict[bytes, int], list[tuple[str, str, str]], list[tuple[str, str]]]:
    """Curate every ``*.jsonl`` under ``root`` in sorted-name order.

    Sorted-name order is part of the duplicate policy: it is what makes "first occurrence"
    a deterministic function of the corpus rather than of directory enumeration order.
    """
    state = PassState()
    seen: dict[bytes, int] = {}
    pool_seen: dict[bytes, int] = {}
    source_files: list[tuple[str, str, str]] = []
    curated_files: list[tuple[str, str]] = []

    paths = sorted(p for p in root.glob("*.jsonl") if p.is_file())
    if not paths:
        raise SystemExit(f"no *.jsonl under {root}")

    for index, path in enumerate(paths, 1):
        started = time.time()
        before = len(collector)
        source_digest, out_digest, _pool_digest = read_source(
            path,
            out_raw / path.name,
            partition=partition,
            filter_win32=True,
            seen=seen,
            collector=collector,
            state=state,
            pool_path=(pool_raw / path.name) if pool_raw is not None else None,
            pool_seen=pool_seen,
        )
        source_files.append((str(root), path.name, source_digest))
        curated_files.append((path.name, out_digest))
        _log(
            f"  [{partition_name(partition)} {index}/{len(paths)}] {path.name} "
            f"+{len(collector) - before:,} rows ({time.time() - started:.1f}s)"
        )
    return state, seen, source_files, curated_files


def challenge_partition(
    root: Path, out_raw: Path, collector: Collector
) -> tuple[PassState, list[tuple[str, str, str]], list[tuple[str, str]]]:
    """Copy the challenge files byte for byte and index every row, with no filter."""
    state = PassState()
    seen: dict[bytes, int] = {}
    source_files: list[tuple[str, str, str]] = []
    curated_files: list[tuple[str, str]] = []

    paths = sorted(p for p in root.glob("*.jsonl") if "_challenge_" in p.name)
    if not paths:
        raise SystemExit(f"no *_challenge_*.jsonl under {root}")

    for path in paths:
        source_digest, out_digest, _ = read_source(
            path,
            out_raw / path.name,
            partition=PARTITION_CHALLENGE,
            filter_win32=False,
            seen=seen,
            collector=collector,
            state=state,
        )
        source_files.append((str(root), path.name, source_digest))
        curated_files.append((path.name, out_digest))
    _log(f"  [challenge] {len(paths)} files, {state.kept:,} rows")
    return state, source_files, curated_files


def build_temporal_split(
    arrays: dict[str, np.ndarray], validation_fraction: float
) -> dict[str, Any]:
    """Replicate :func:`malguard.ml.training.selection.make_temporal_split` on the index.

    The training entrypoint derives ``week_ids`` from each source filename's leading date, so
    the audit must use the same values or it would disagree with the run about which rows are
    validation. The rule is re-implemented here rather than imported because this runs
    *before* training: a disagreement is then a finding, not a circular confirmation.
    """
    mask = arrays["partition"] == PARTITION_TRAIN
    weeks = np.unique(arrays["week"][mask & (arrays["week"] >= 0)])
    if weeks.size == 0:
        return {"error": "no train weeks"}

    n_val_weeks = max(1, int(round(weeks.size * validation_fraction)))
    if n_val_weeks >= weeks.size:
        raise SystemExit(
            f"validation_fraction={validation_fraction} leaves 0 of {weeks.size} weeks for train"
        )
    train_weeks = weeks[: weeks.size - n_val_weeks]
    val_weeks = weeks[weeks.size - n_val_weeks :]

    def counts(sel: np.ndarray) -> dict[str, int]:
        labels = arrays["label"][sel]
        valid = labels != LABEL_INVALID
        return {
            "rows": int(sel.sum()),
            "benign": int(((labels == 0) & valid).sum()),
            "malicious": int(((labels == 1) & valid).sum()),
            "invalid_label": int((~valid).sum()),
        }

    is_train = mask & np.isin(arrays["week"], train_weeks)
    is_val = mask & np.isin(arrays["week"], val_weeks)

    per_week = []
    for week in np.concatenate([train_weeks, val_weeks]):
        sel = mask & (arrays["week"] == week)
        per_week.append({"week": int(week), **counts(sel)})

    return {
        "rule": "temporal",
        "description": (
            "earliest (1 - validation_fraction) of observed weeks -> TRAIN, latest "
            "validation_fraction -> VALIDATION. No random draw: the seed is not an input. "
            "A row whose week is unknown goes to TRAIN, never validation."
        ),
        "validation_fraction_of_weeks": validation_fraction,
        "weeks_observed": int(weeks.size),
        "train_weeks": [int(w) for w in train_weeks],
        "validation_weeks": [int(w) for w in val_weeks],
        "n_train_weeks": int(train_weeks.size),
        "n_validation_weeks": int(val_weeks.size),
        "cut_week_start": int(val_weeks[0]),
        "train": counts(is_train),
        "validation": counts(is_val),
        "rows_without_week": int((mask & (arrays["week"] < 0)).sum()),
        "per_week": per_week,
    }


def label_counts(labels: np.ndarray) -> dict[str, int]:
    valid = labels != LABEL_INVALID
    return {
        "rows": int(labels.size),
        "benign": int(((labels == 0) & valid).sum()),
        "malicious": int(((labels == 1) & valid).sum()),
        "invalid_label": int((~valid).sum()),
    }


def file_records(entries: list[tuple[str, str, str]]) -> list[dict[str, Any]]:
    """``(root, name, sha256)`` -> records, stat-ing the file it was actually hashed from."""
    records = []
    for root, name, digest in sorted(entries, key=lambda e: (e[1], e[0])):
        path = Path(root) / name
        records.append(
            {"name": name, "root": root, "sha256": digest, "bytes": path.stat().st_size}
        )
    return records


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.ml.curate_win32_dataset",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--train-root",
        type=Path,
        default=DEFAULT_TRAIN_ROOT,
        help="JSONL dir holding the Win32 *train* weeks. Usually on the data drive, "
        "not in the repo; auto-detected when left unset.",
    )
    parser.add_argument("--test-root", type=Path, default=DEFAULT_TEST_ROOT)
    parser.add_argument("--challenge-root", type=Path, default=DEFAULT_CHALLENGE_ROOT)
    parser.add_argument("--out", type=Path, required=True, help="Curated dataset root.")
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Second destination for the manifest, normally inside experiments/.",
    )
    parser.add_argument(
        "--validation-fraction",
        type=float,
        default=0.15,
        help="Week fraction reserved for validation, recorded in the manifest.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing curated root. Without it a non-empty root is refused: a "
        "frozen dataset must not be silently rewritten.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on any measured invariant that should hold.",
    )
    args = parser.parse_args()

    for name in ("train_root", "test_root", "challenge_root"):
        if getattr(args, name) is None:
            raise SystemExit(
                f"could not locate --{name.replace('_', '-')}; pass it explicitly"
            )

    out_raw = args.out / "raw"
    pool_raw = args.out / "eval_pool" / "raw"
    index_dir = args.out / "index"

    if out_raw.exists() and any(out_raw.glob("*.jsonl")) and not args.force:
        raise SystemExit(
            f"{out_raw} already holds JSONL; pass --force to rewrite a frozen dataset."
        )
    out_raw.mkdir(parents=True, exist_ok=True)
    pool_raw.mkdir(parents=True, exist_ok=True)
    index_dir.mkdir(parents=True, exist_ok=True)

    collector = Collector()
    failures: list[str] = []

    _log(f"[1/4] curated train <- {args.train_root}")
    train_state, _train_seen, train_sources, train_curated = curate_partition(
        args.train_root, out_raw, partition=PARTITION_TRAIN, collector=collector
    )

    _log(f"[2/4] curated test <- {args.test_root} (non-Win32 -> eval_pool)")
    test_state, _test_seen, test_sources, test_curated = curate_partition(
        args.test_root,
        out_raw,
        partition=PARTITION_TEST,
        collector=collector,
        pool_raw=pool_raw,
    )

    _log(f"[3/4] challenge (byte-identical) <- {args.challenge_root}")
    challenge_state, challenge_sources, challenge_curated = challenge_partition(
        args.challenge_root, out_raw, collector
    )

    arrays = collector.arrays()
    index_path = index_dir / "curated_index.npz"
    np.savez(index_path, **arrays)

    _log("[4/4] cross-partition identity + temporal split")

    parts = arrays["partition"]
    train_ids = set(map(bytes, arrays["identity"][parts == PARTITION_TRAIN]))
    test_ids = set(map(bytes, arrays["identity"][parts == PARTITION_TEST]))
    challenge_ids = set(map(bytes, arrays["identity"][parts == PARTITION_CHALLENGE]))

    overlap = {
        "train_test": len(train_ids & test_ids),
        "train_challenge": len(train_ids & challenge_ids),
        "test_challenge": len(test_ids & challenge_ids),
    }
    for key, value in overlap.items():
        if value:
            failures.append(f"cross-partition identity: {key} shares {value} samples")

    for state, name in (
        (train_state, "train"),
        (test_state, "test"),
        (challenge_state, "challenge"),
    ):
        if state.unparseable:
            failures.append(f"{name}: {state.unparseable} unparseable rows")
        if state.malformed_identity:
            failures.append(f"{name}: {state.malformed_identity} rows with a malformed sha256")
        if state.reordering_violations:
            failures.append(
                f"{name}: {state.reordering_violations} rows where a later occurrence had an "
                "earlier first_submission_date (the kept row may not be the earliest)"
            )

    source_entries = train_sources + test_sources + challenge_sources
    curated_entries = train_curated + test_curated + challenge_curated

    split = build_temporal_split(arrays, args.validation_fraction)
    if split.get("rows_without_week"):
        failures.append(f"{split['rows_without_week']} train rows carry no week")

    pool_files = sorted(p for p in pool_raw.glob("*.jsonl") if p.stat().st_size > 0)
    pool_rows = 0
    pool_by_subtype: Counter[str] = Counter()
    pool_ids: set[bytes] = set()
    for path in pool_files:
        with path.open("rb") as handle:
            for raw in handle:
                try:
                    row = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(row, dict):
                    continue
                pool_rows += 1
                pool_by_subtype[subtype_name(_detected_subtype(row))] += 1
                digest = _hex32(row.get("sha256"))
                if digest is not None:
                    pool_ids.add(digest)

    # A fixed-width bytes array is 1-D with itemsize 72, so `[:, :2]` would index the wrong
    # axis entirely. Viewing it as bytes per character gives (rows, 72) without copying.
    tlsh_field = arrays["tlsh"]
    tlsh_view = tlsh_field.view(np.uint8).reshape(len(tlsh_field), 72)
    tlsh_present = int(np.count_nonzero((tlsh_view[:, 0] == 84) & (tlsh_view[:, 1] == 49)))
    # "Did it fill the width" is the only way to tell a full digest from one padded after
    # being absent or truncated upstream.
    tlsh_full_width = int(np.count_nonzero(tlsh_view[:, 71] != 0))

    manifest: dict[str, Any] = {
        "schema": "malguard.win32_curated_dataset/1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "sprint": "CORE PE SPRINT 5",
        "command": ["python", "-m", "scripts.ml.curate_win32_dataset", *sys.argv[1:]],
        "source": {
            "upstream": "https://huggingface.co/datasets/joyce8/EMBER2024",
            "revision": "3d23efef7c0f0b702c5024400cfff4c3744a3832",
            "archives": {
                "Win32_train.zip": (
                    "6cf9dea847960115f65d405d38b6b09d38c87225c8288dafedf00fed2512b1d4"
                ),
                "Win32_test.zip": (
                    "see datasets/ember2024/pe_win32_test/raw/win32_test_manifest.json"
                ),
            },
            "roots": {
                "train": str(args.train_root),
                "test": str(args.test_root),
                "challenge": str(args.challenge_root),
            },
            "file_count": len(source_entries),
            "digest_sha256": dataset_digest(
                [(name, digest) for _root, name, digest in source_entries]
            ),
            "digest_formula": "sha256(json.dumps(sorted([[name, sha256]]), separators=(',',':')))",
            "files": file_records(source_entries),
        },
        "curated": {
            "root": str(args.out),
            "raw_dir": str(out_raw),
            "file_count": len(curated_entries),
            "digest_sha256": dataset_digest(
                [(name, digest) for name, digest in curated_entries]
            ),
            "files": [
                {"name": name, "sha256": digest, "bytes": (out_raw / name).stat().st_size}
                for name, digest in sorted(curated_entries)
            ],
            "train_digest_sha256": dataset_digest(
                [(n, d) for n, d in curated_entries if "_train" in n]
            ),
            "test_digest_sha256": dataset_digest(
                [(n, d) for n, d in curated_entries if "_test" in n]
            ),
            "challenge_digest_sha256": dataset_digest(
                [(n, d) for n, d in curated_entries if "_challenge_" in n]
            ),
            "rows": {
                "train": int((parts == PARTITION_TRAIN).sum()),
                "test": int((parts == PARTITION_TEST).sum()),
                "challenge": int((parts == PARTITION_CHALLENGE).sum()),
                "total": len(collector),
            },
            "distinct_samples": {
                "train": len(train_ids),
                "test": len(test_ids),
                "challenge": len(challenge_ids),
            },
            "labels": {
                "train": label_counts(arrays["label"][parts == PARTITION_TRAIN]),
                "test": label_counts(arrays["label"][parts == PARTITION_TEST]),
            },
        },
        "duplicate_policy": {
            "rule": "one row per distinct sha256; keep the first occurrence by "
                    "(first_submission_date, sha256) over files in sorted-name order",
            "applies_to": ["train", "test"],
            "excluded_from": ["challenge (copied verbatim; the publisher's duplicates stay)"],
            "physical_rows": {
                "train": train_state.rows,
                "test": test_state.rows,
                "challenge": challenge_state.rows,
            },
            "kept_rows": {
                "train": train_state.kept,
                "test": test_state.kept,
                "challenge": challenge_state.kept,
            },
            "duplicate_rows_removed": {
                "train": train_state.duplicate_identity,
                "test": test_state.duplicate_identity,
            },
            "reordering_violations": {
                "train": train_state.reordering_violations,
                "test": test_state.reordering_violations,
                "kind": "measured; must be 0 for 'first by date' to be a fact",
            },
            "challenge_rows_over_distinct_identities": int(
                (parts == PARTITION_CHALLENGE).sum()
            )
            - len(challenge_ids),
            "unparseable_rows": {
                "train": train_state.unparseable,
                "test": test_state.unparseable,
                "challenge": challenge_state.unparseable,
            },
            "malformed_sha256_rows": {
                "train": train_state.malformed_identity,
                "test": test_state.malformed_identity,
                "challenge": challenge_state.malformed_identity,
            },
            "bytes_read": (
                train_state.bytes_read + test_state.bytes_read + challenge_state.bytes_read
            ),
        },
        "subtype_filter": {
            "rule": "malguard.ml.pe_subtypes.detect_pe_subtype via "
                    "scripts.ml.scan_ember_source.classify_subtype, called with the same two "
                    "signals (machine code, dd_15 size) the production router supplies",
            "declared_label_field": "file_type (publisher assertion, not a measurement)",
            "kept": PESubtype.WIN32.value,
            "applies_to": ["train", "test"],
            "excluded_from": ["challenge (classified per subtype at evaluation time)"],
            "train_physical_by_detected_subtype": dict(sorted(train_state.detected.items())),
            "test_physical_by_detected_subtype": dict(sorted(test_state.detected.items())),
            "rejected_rows": {
                "train": train_state.rejected_subtype,
                "test": test_state.rejected_subtype,
            },
            "kind": "measured",
        },
        "temporal_split": split,
        "cross_partition_identity": {
            **overlap,
            "distinct": {
                "train": len(train_ids),
                "test": len(test_ids),
                "challenge": len(challenge_ids),
            },
            "kind": "measured on the frozen artifact",
        },
        "eval_pool": {
            "root": str(pool_raw),
            "files": len(pool_files),
            "physical_rows": pool_rows,
            "distinct_samples": len(pool_ids),
            "by_detected_subtype": dict(sorted(pool_by_subtype.items())),
            "purpose": "item 7 per-subtype evaluation only; never trained on and never used "
                       "for model, feature, hyperparameter or threshold selection",
        },
        "challenge": {
            "files": len(challenge_curated),
            "rows": int((parts == PARTITION_CHALLENGE).sum()),
            "distinct_identities": len(challenge_ids),
            "expected_distinct_from_sprint4": 6315,
            "note": "copied byte for byte; untouched by curation",
        },
        "near_duplicate_audit": {
            "index": str(index_path),
            "rows_indexed": len(collector),
            "tlsh_present": tlsh_present,
            "tlsh_present_full_width": tlsh_full_width,
            "tlsh_coverage": round(tlsh_present / max(len(collector), 1), 6),
            "note": "fingerprints harvested in the same pass as curation, so the audit reads "
                    "this instead of re-parsing the corpus",
        },
        "checks": {"failures": failures, "ok": not failures},
    }

    text = json.dumps(manifest, indent=2, sort_keys=False)
    (args.out / "manifest.json").write_text(text, encoding="utf-8")
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text, encoding="utf-8")

    _log("")
    _log(
        f"curated train   : {train_state.kept:,} rows "
        f"(from {train_state.rows:,} physical; {train_state.rejected_subtype:,} non-Win32 "
        f"rejected; {train_state.duplicate_identity:,} duplicates removed)"
    )
    _log(
        f"curated test    : {test_state.kept:,} rows "
        f"(from {test_state.rows:,} physical; {test_state.rejected_subtype:,} non-Win32 -> "
        f"eval_pool; {test_state.duplicate_identity:,} duplicates removed)"
    )
    _log(f"challenge       : {challenge_state.kept:,} rows copied verbatim")
    _log(
        f"eval_pool       : {pool_rows:,} physical / {len(pool_ids):,} distinct | "
        + ", ".join(f"{k}={v}" for k, v in sorted(pool_by_subtype.items()))
    )
    _log(f"curated digest  : sha256:{manifest['curated']['digest_sha256']}")
    _log(f"source digest   : sha256:{manifest['source']['digest_sha256']}")
    _log(f"cross-partition : {overlap}")
    _log(
        f"temporal split  : {split.get('n_train_weeks')} train weeks -> "
        f"{split.get('n_validation_weeks')} validation weeks "
        f"(first validation week {split.get('cut_week_start')})"
    )
    _log(f"manifest        : {args.out / 'manifest.json'}")

    if failures:
        _log("")
        for failure in failures:
            _log(f"FAIL: {failure}")
        if args.strict:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
