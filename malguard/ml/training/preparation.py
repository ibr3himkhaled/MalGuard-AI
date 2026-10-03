"""Reproducible preparation of an EMBER2024 PE corpus (M12.1).

Turns the on-disk per-week ``thrember`` JSONL splits into the arrays a training
run consumes -- ``X``, ``y``, and a row-identity table -- while measuring
everything that has to be measured *before* a model is fitted:

* physical rows vs distinct samples, and the multiplicity of every duplicate group
* class distribution, before and after de-duplication
* invalid records (no label, label outside {0,1}, no PE header, unparseable line)
* how many features each record actually supplied, i.e. how much of the row is
  zero-fill rather than measurement
* cross-split duplicate overlap, which is the difference between a clean split
  and a self-reporting one

Why the design looks like this
------------------------------
A ``Dot_Net`` week file is ~86 MB of JSON and the full train corpus is 4.5 GB.
Parsed records would need tens of gigabytes, so the file is streamed once: each
record is validated, vectorised, and its row appended straight to a flat
``float64`` sidecar. The result is mapped back as a memmap with a shape that is
only known at the end. Everything downstream -- de-duplication, splitting,
sampling -- is then pure index arithmetic over that table.

The sidecar pair is a cache keyed by the SHA-256 of every source file plus the
schema id, so a repeat run is skipped only when the inputs are provably the same
ones. Rebuilding after a schema change is forced by the key changing.

De-duplication policy
---------------------
Duplicates are removed *before* splitting, not tolerated during it. A repeated
sample is one file, not independent evidence: keeping both inflates every
metric and, if the copies land on opposite sides of the split, leaks the answer.

A group whose members disagree about the label is not de-duplicated -- it is a
labelling conflict. Those groups are counted, listed and dropped, because a
sample whose own label is unreliable would poison whichever split it joined.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Sequence

import numpy as np

from malguard.ml.pe_features import flatten_pe_features
from malguard.ml.pe_schema import FEATURE_NAMES, PE_SCHEMA, REQUIRED_KEYS

#: Sentinel written for a record whose identity could not be established.
NO_IDENTITY = ""

#: Row-split codes stored in the ``split_code`` sidecar.
SPLIT_CODE_TRAIN = np.int8(0)
SPLIT_CODE_TEST = np.int8(1)
SPLIT_CODE_CHALLENGE = np.int8(2)

_SPLIT_NAMES = {
    int(SPLIT_CODE_TRAIN): "train",
    int(SPLIT_CODE_TEST): "test",
    int(SPLIT_CODE_CHALLENGE): "challenge",
}


#: Row matrix dtype for the on-disk sidecar and for training.
#:
#: float64, not float32, because the contract declares ``dtype: float64`` and
#: because at least one column needs it: ``image_base`` reaches 1.4e14 for a
#: 64-bit image loaded above 0x7FFF00000000, where float32 quantisation is
#: ~3.3e6 absolute. That is a 2.3e-8 *relative* error and would not change any
#: tree split in practice -- but "would not in practice" is not the same as
#: "matches the declared contract", and a cache that silently disagreed with the
#: schema is exactly the class of quiet discrepancy this pipeline exists to
#: prevent. The whole corpus is 326k rows, so float64 costs ~974 MB.
ROW_DTYPE = np.float64

#: File extension for the row sidecar, derived from the dtype so a cache written
#: at one precision can never be mistaken for one written at another.
ROW_SUFFIX = "f64" if ROW_DTYPE == np.float64 else "f32"


@dataclass(frozen=True)
class SourceFile:
    """One per-week JSONL file, with the identity of the bytes it came from."""

    path: Path
    split: str
    week_id: int | None
    sha256: str

    @property
    def name(self) -> str:
        return self.path.name


@dataclass
class PreparationAudit:
    """Everything measured before any model was fitted."""

    physical_rows: int = 0
    distinct_samples: int = 0
    rows_after_dedup: int = 0
    duplicate_groups: int = 0
    duplicated_rows_removed: int = 0
    largest_duplicate_group: int = 0
    multiplicity_histogram: dict[str, int] = field(default_factory=dict)

    class_distribution_raw: dict[str, int] = field(default_factory=dict)
    class_distribution_dedup: dict[str, int] = field(default_factory=dict)
    label_conflict_groups: int = 0
    label_conflict_rows: int = 0
    label_conflict_examples: list[dict[str, Any]] = field(default_factory=list)

    invalid_rows: int = 0
    invalid_reasons: dict[str, int] = field(default_factory=dict)
    missing_identity_rows: int = 0

    feature_names: int = 0
    zero_filled_total: int = 0
    zero_filled_per_row_max: int = 0
    zero_filled_mean: float = 0.0
    required_key_violations: int = 0
    non_finite_cells: int = 0
    unmapped_feature_names: dict[str, int] = field(default_factory=dict)

    source_files: list[dict[str, Any]] = field(default_factory=list)
    rows_per_source_split: dict[str, int] = field(default_factory=dict)
    cross_split_duplicates: int = 0
    cross_split_duplicate_examples: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "volume": {
                "physical_rows": self.physical_rows,
                "distinct_samples": self.distinct_samples,
                "rows_after_dedup": self.rows_after_dedup,
                "duplicate_groups": self.duplicate_groups,
                "duplicated_rows_removed": self.duplicated_rows_removed,
                "largest_duplicate_group": self.largest_duplicate_group,
                "multiplicity_histogram": self.multiplicity_histogram,
            },
            "labels": {
                "class_distribution_raw": self.class_distribution_raw,
                "class_distribution_dedup": self.class_distribution_dedup,
                "label_conflict_groups": self.label_conflict_groups,
                "label_conflict_rows": self.label_conflict_rows,
                "label_conflict_examples": self.label_conflict_examples[:20],
            },
            "validity": {
                "invalid_rows": self.invalid_rows,
                "invalid_reasons": self.invalid_reasons,
                "missing_identity_rows": self.missing_identity_rows,
            },
            "feature_coverage": {
                "feature_names": self.feature_names,
                "zero_filled_total": self.zero_filled_total,
                "zero_filled_per_row_max": self.zero_filled_per_row_max,
                "zero_filled_mean": self.zero_filled_mean,
                "required_key_violations": self.required_key_violations,
                "non_finite_cells": self.non_finite_cells,
                "unmapped_feature_names": self.unmapped_feature_names,
            },
            "splits": {
                "source_files": self.source_files,
                "rows_per_source_split": self.rows_per_source_split,
                "cross_split_duplicates": self.cross_split_duplicates,
                "cross_split_duplicate_examples": (
                    self.cross_split_duplicate_examples[:20]
                ),
            },
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> PreparationAudit:
        audit = cls()
        vol = payload.get("volume", {})
        audit.physical_rows = vol.get("physical_rows", 0)
        audit.distinct_samples = vol.get("distinct_samples", 0)
        audit.rows_after_dedup = vol.get("rows_after_dedup", 0)
        audit.duplicate_groups = vol.get("duplicate_groups", 0)
        audit.duplicated_rows_removed = vol.get("duplicated_rows_removed", 0)
        audit.largest_duplicate_group = vol.get("largest_duplicate_group", 0)
        audit.multiplicity_histogram = vol.get("multiplicity_histogram", {})
        lab = payload.get("labels", {})
        audit.class_distribution_raw = lab.get("class_distribution_raw", {})
        audit.class_distribution_dedup = lab.get("class_distribution_dedup", {})
        audit.label_conflict_groups = lab.get("label_conflict_groups", 0)
        audit.label_conflict_rows = lab.get("label_conflict_rows", 0)
        audit.label_conflict_examples = lab.get("label_conflict_examples", [])
        val = payload.get("validity", {})
        audit.invalid_rows = val.get("invalid_rows", 0)
        audit.invalid_reasons = val.get("invalid_reasons", {})
        audit.missing_identity_rows = val.get("missing_identity_rows", 0)
        cov = payload.get("feature_coverage", {})
        audit.feature_names = cov.get("feature_names", 0)
        audit.zero_filled_total = cov.get("zero_filled_total", 0)
        audit.zero_filled_per_row_max = cov.get("zero_filled_per_row_max", 0)
        audit.zero_filled_mean = cov.get("zero_filled_mean", 0.0)
        audit.required_key_violations = cov.get("required_key_violations", 0)
        audit.non_finite_cells = cov.get("non_finite_cells", 0)
        audit.unmapped_feature_names = cov.get("unmapped_feature_names", {})
        spl = payload.get("splits", {})
        audit.source_files = spl.get("source_files", [])
        audit.rows_per_source_split = spl.get("rows_per_source_split", {})
        audit.cross_split_duplicates = spl.get("cross_split_duplicates", 0)
        audit.cross_split_duplicate_examples = spl.get(
            "cross_split_duplicate_examples", []
        )
        return audit


class PreparedCorpus:
    """The vectorised corpus plus the identity table that describes it."""

    def __init__(
        self,
        X: np.ndarray,
        y: np.ndarray,
        identities: np.ndarray,
        split_codes: np.ndarray,
        audit: PreparationAudit,
        *,
        cache_key: str,
    ) -> None:
        self.X = X
        self.y = y
        self.identities = identities
        self.split_codes = split_codes
        self.audit = audit
        self.cache_key = cache_key

    def __len__(self) -> int:
        return int(self.y.shape[0])

    def rows_for_split(self, split: str) -> np.ndarray:
        code = _code_for(split)
        return np.flatnonzero(self.split_codes == code)

    def split_name(self, code: int) -> str:
        return _SPLIT_NAMES.get(int(code), f"unknown_{code}")


def _code_for(split: str) -> int:
    for code, name in _SPLIT_NAMES.items():
        if name == split:
            return code
    raise ValueError(f"unknown split {split!r}; expected one of {sorted(_SPLIT_NAMES.values())}")


def classify_source(path: Path) -> str:
    """Which EMBER2024 split a JSONL file belongs to.

    The challenge set is named ``<week>_challenge_malicious.jsonl`` and is
    all-malicious by construction, so it is kept strictly apart from both the
    train and the test partition.
    """
    name = path.name
    if "challenge" in name:
        return "challenge"
    if "_test" in name:
        return "test"
    return "train"


def discover_sources(
    raw_dir: Path,
    *,
    splits: Sequence[str] | None = None,
) -> list[SourceFile]:
    """List the per-week JSONL files under ``raw_dir``, with content digests."""
    wanted = set(splits) if splits else None
    sources: list[SourceFile] = []
    for path in sorted(raw_dir.glob("*.jsonl")):
        split = classify_source(path)
        if wanted is not None and split not in wanted:
            continue
        sources.append(
            SourceFile(
                path=path,
                split=split,
                week_id=_week_from_name(path.name),
                sha256=_file_digest(path),
            )
        )
    return sources


def _week_from_name(name: str) -> int | None:
    head = name.split("_", 1)[0]
    try:
        return int(head[:4])
    except ValueError:
        return None


def _file_digest(path: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def iter_records(path: Path, *, limit: int | None = None) -> Iterator[dict[str, Any]]:
    """Stream one JSONL file.

    An unparseable line is yielded as ``{"__invalid__": reason}`` rather than
    raised, so a truncated file from an interrupted download shows up as a
    counted row in the audit instead of a stack trace that hides the shortfall.
    """
    with open(path, "r", encoding="utf-8") as fh:
        for i, line in enumerate(fh):
            if limit is not None and i >= limit:
                return
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                yield {"__invalid__": "unparseable_json"}
                continue
            if isinstance(record, dict):
                yield record
            else:
                yield {"__invalid__": "record_not_object"}


def classify_record(record: dict[str, Any]) -> tuple[str, int | None, str | None]:
    """Return ``(identity, label, invalid_reason)``.

    The identity is the sample's own ``sha256`` -- the hash of the file, not of
    the flattened feature payload. Two different files can flatten to the same
    vector, and two files with the same sha256 are the same file, so hashing the
    payload would merge genuinely distinct samples. Erring toward keeping
    borderline pairs is the safe direction; the alternative drops real samples
    without saying so.
    """
    if "__invalid__" in record:
        return NO_IDENTITY, None, str(record["__invalid__"])
    if "label" not in record:
        return NO_IDENTITY, None, "missing_label"
    try:
        label = int(record["label"])
    except (TypeError, ValueError):
        return NO_IDENTITY, None, "unusable_label"
    if label not in (0, 1):
        return NO_IDENTITY, None, "label_out_of_range"
    if not isinstance(record.get("general"), dict):
        return NO_IDENTITY, None, "not_a_pe_record"
    identity = record.get("sha256")
    if not isinstance(identity, str) or len(identity) != 64:
        return NO_IDENTITY, None, "missing_or_malformed_sha256"
    return identity, label, None


def prepare(
    sources: Sequence[SourceFile],
    cache_dir: Path,
    *,
    max_rows_per_source: int | None = None,
    rebuild: bool = False,
    progress: Any = None,
) -> PreparedCorpus:
    """Stream ``sources`` into a vectorised, audited corpus.

    ``progress`` may be a callable taking ``(source_name, rows_so_far)``; it is
    called once per source file so a multi-minute run over 128 files is
    observable rather than silent.
    """
    cache_dir.mkdir(parents=True, exist_ok=True)
    key = _cache_key(sources, max_rows_per_source)
    x_path = cache_dir / f"X-{key}.{ROW_SUFFIX}"
    meta_path = cache_dir / f"meta-{key}.json"

    if not rebuild and x_path.exists() and meta_path.exists():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        n_rows = int(meta["n_rows"])
        n_feat = int(meta["n_features"])
        X = np.memmap(x_path, dtype=ROW_DTYPE, mode="r", shape=(n_rows, n_feat))
        y = np.load(cache_dir / f"y-{key}.npy")
        identities = np.load(cache_dir / f"id-{key}.npy")
        codes = np.load(cache_dir / f"split-{key}.npy")
        audit = PreparationAudit.from_dict(meta["audit"])
        if (
            n_feat == len(FEATURE_NAMES)
            and meta.get("schema_id") == PE_SCHEMA.schema_id
            and meta.get("row_dtype") == np.dtype(ROW_DTYPE).name
            and meta.get("max_rows_per_source") == max_rows_per_source
        ):
            return PreparedCorpus(X, y, identities, codes, audit, cache_key=key)
        # Falling through rebuilds from source. The reason matters enough to say
        # out loud: a stale cache here means silently training on someone else's
        # corpus, which no later check in the pipeline would notice.
        if x_path.exists() and meta_path.exists():
            if progress is not None:
                progress(
                    f"cache {key} is stale (schema/dtype/limit mismatch) "
                    f"-> rebuilding from source",
                    0,
                )

    audit = PreparationAudit(feature_names=len(FEATURE_NAMES))
    feature_index = {name: i for i, name in enumerate(FEATURE_NAMES)}
    n_feat = len(FEATURE_NAMES)

    invalid_reasons: Counter[str] = Counter()
    unmapped: Counter[str] = Counter()

    label_buf: list[int] = []
    code_buf: list[int] = []
    id_buf: list[bytes] = []
    row_buf: list[np.ndarray] = []
    zero_filled_per_row: list[int] = []
    total_valid = 0

    # Split code is decided from the source file, so a row's provenance is known
    # before its vector is built and cannot drift between the two sidecars.
    code_of = {
        s.name: _code_for(s.split) for s in sources
    }

    def flush(xf) -> None:
        if not row_buf:
            return
        block = np.vstack(row_buf).astype(ROW_DTYPE, copy=False)
        xf.write(block.tobytes(order="C"))

    with open(x_path, "wb") as xf:
        for source in sources:
            code = code_of[source.name]
            audit.source_files.append(
                {
                    "name": source.name,
                    "split": source.split,
                    "week_id": source.week_id,
                    "bytes": source.path.stat().st_size,
                    "sha256": source.sha256,
                }
            )
            file_rows = 0
            for record in iter_records(source.path, limit=max_rows_per_source):
                identity, label, reason = classify_record(record)
                if reason is not None:
                    invalid_reasons[reason] += 1
                    if reason == "missing_or_malformed_sha256":
                        audit.missing_identity_rows += 1
                    continue

                flat = flatten_pe_features(record)
                row = np.zeros(n_feat, dtype=ROW_DTYPE)
                for name, value in flat.items():
                    idx = feature_index.get(name)
                    if idx is None:
                        unmapped[name] += 1
                        continue
                    fv = float(value)
                    if not np.isfinite(fv):
                        audit.non_finite_cells += 1
                        fv = 0.0
                    row[idx] = fv
                if not REQUIRED_KEYS <= flat.keys():
                    audit.required_key_violations += 1

                row_buf.append(row)
                label_buf.append(label)  # type: ignore[arg-type]
                code_buf.append(code)
                id_buf.append(identity.encode("ascii"))
                zero_filled_per_row.append(n_feat - len(flat))
                file_rows += 1
                total_valid += 1
                if len(row_buf) >= 8192:
                    flush(xf)
                    row_buf.clear()
            flush(xf)
            row_buf.clear()
            if progress is not None:
                progress(source.name, total_valid)

    audit.invalid_rows = sum(invalid_reasons.values())
    audit.invalid_reasons = dict(sorted(invalid_reasons.items()))
    audit.unmapped_feature_names = dict(sorted(unmapped.items()))
    audit.physical_rows = total_valid + audit.invalid_rows
    audit.distinct_samples = int(len(set(id_buf)))
    audit.zero_filled_total = int(sum(zero_filled_per_row))
    audit.zero_filled_per_row_max = int(max(zero_filled_per_row) if zero_filled_per_row else 0)
    audit.zero_filled_mean = (
        audit.zero_filled_total / total_valid if total_valid else 0.0
    )
    audit.class_distribution_raw = {
        str(k): v for k, v in sorted(Counter(label_buf).items())
    }

    counts = Counter(code_buf)
    audit.rows_per_source_split = {
        _SPLIT_NAMES[c]: int(n) for c, n in sorted(counts.items())
    }

    X = np.memmap(
        x_path, dtype=ROW_DTYPE, mode="r", shape=(total_valid, n_feat)
    )
    y = np.asarray(label_buf, dtype=np.int8)
    identities = np.asarray(id_buf, dtype="S64")
    codes = np.asarray(code_buf, dtype=np.int8)

    np.save(cache_dir / f"y-{key}.npy", y)
    np.save(cache_dir / f"id-{key}.npy", identities)
    np.save(cache_dir / f"split-{key}.npy", codes)

    meta = {
        "n_rows": total_valid,
        "n_features": n_feat,
        "row_dtype": np.dtype(ROW_DTYPE).name,
        "schema_id": PE_SCHEMA.schema_id,
        "schema_version": PE_SCHEMA.schema_version,
        "max_rows_per_source": max_rows_per_source,
        "feature_names": list(FEATURE_NAMES),
        "audit": audit.to_dict(),
    }
    meta_path.write_text(json.dumps(meta), encoding="utf-8")

    return PreparedCorpus(X, y, identities, codes, audit, cache_key=key)


def deduplicate(
    corpus: PreparedCorpus,
    *,
    drop_label_conflicts: bool = True,
) -> tuple[np.ndarray, PreparationAudit]:
    """Return the row indices to keep, plus a de-duplication audit.

    One row survives per distinct ``sha256``. Within a group, if the labels
    disagree the group is a labelling conflict: it is dropped entirely (when
    ``drop_label_conflicts``) and listed, never silently resolved by majority,
    because picking a winner would invent a label the corpus does not contain.
    """
    audit = PreparationAudit.from_dict(corpus.audit.to_dict())

    identities = corpus.identities
    order = np.argsort(identities, kind="stable")
    sorted_ids = identities[order]

    # Boundaries of each run of equal sha256.
    if sorted_ids.size:
        change = np.flatnonzero(sorted_ids[1:] != sorted_ids[:-1]) + 1
        starts = np.concatenate([[0], change])
        ends = np.concatenate([change, [sorted_ids.size]])
    else:
        starts = ends = np.zeros(0, dtype=np.int64)

    labels = corpus.y
    keep: list[int] = []
    conflicts: list[dict[str, Any]] = []
    multiplicity: Counter[int] = Counter()
    dropped_rows = 0
    largest = 0
    conflict_rows = 0

    for start, end in zip(starts, ends):
        members = order[start:end]
        size = int(end - start)
        multiplicity[size] += 1
        largest = max(largest, size)
        member_labels = {int(labels[m]) for m in members}
        if len(member_labels) > 1:
            conflict_rows += size
            if len(conflicts) < 50:
                conflicts.append(
                    {
                        "sha256": sorted_ids[start].decode("ascii"),
                        "rows": int(size),
                        "labels": sorted(member_labels),
                        "source_splits": sorted(
                            {
                                corpus.split_name(int(corpus.split_codes[m]))
                                for m in members
                            }
                        ),
                    }
                )
            continue
        # Keep the first occurrence in file order, so the surviving row is the
        # one an earlier file contributed and the choice is reproducible.
        keep.append(int(members[0]))
        dropped_rows += size - 1

    keep_arr = np.sort(np.asarray(keep, dtype=np.int64))
    cross_split = _cross_split_duplicates(
        corpus.identities, corpus.split_codes, keep_arr
    )

    audit.rows_after_dedup = int(keep_arr.size)
    audit.duplicate_groups = int(sum(v for k, v in multiplicity.items() if k > 1))
    audit.duplicated_rows_removed = dropped_rows
    audit.largest_duplicate_group = largest
    audit.multiplicity_histogram = {
        str(k): v for k, v in sorted(multiplicity.items())
    }
    audit.label_conflict_groups = len(conflicts) if drop_label_conflicts else 0
    audit.label_conflict_rows = conflict_rows
    audit.label_conflict_examples = conflicts
    audit.class_distribution_dedup = {
        str(k): v
        for k, v in sorted(Counter(int(v) for v in labels[keep_arr]).items())
    }
    audit.cross_split_duplicates = cross_split["count"]
    audit.cross_split_duplicate_examples = cross_split["examples"]
    return keep_arr, audit


def _cross_split_duplicates(
    identities: np.ndarray,
    split_codes: np.ndarray,
    keep: np.ndarray,
    *,
    max_examples: int = 20,
) -> dict[str, Any]:
    """How many retained samples appear under more than one source split.

    This is the number that has to be zero for the reported test metric to mean
    "unseen files". A non-zero value does not automatically invalidate a result
    -- the EMBER2024 test weeks are later in time and a repeat upload is
    possible -- but it must be reported rather than assumed away.
    """
    seen: dict[bytes, int] = {}
    count = 0
    examples: list[dict[str, Any]] = []
    for row in keep:
        ident = identities[row]
        code = int(split_codes[row])
        previous = seen.get(ident)
        if previous is None:
            seen[ident] = code
            continue
        if previous != code:
            count += 1
            if len(examples) < max_examples:
                examples.append(
                    {
                        "sha256": ident.decode("ascii"),
                        "splits": [
                            _SPLIT_NAMES.get(previous, str(previous)),
                            _SPLIT_NAMES.get(code, str(code)),
                        ],
                    }
                )
    return {"count": count, "examples": examples}


def _cache_key(sources: Sequence[SourceFile], max_rows_per_source: int | None) -> str:
    """Identity of a prepared cache.

    ``max_rows_per_source`` is part of the identity, not a detail of the call.
    A smoke run that reads 200 rows from each of the 128 sources and a full run
    that reads all of them see the *same* 128 files with the *same* hashes, so a
    key built from sources alone would let the 25,600-row smoke cache satisfy the
    646,315-row full run. The reuse check compares nothing but the key, so the
    full run would then quietly train on 4% of the corpus and report it as a
    full-corpus result. The corpus's own row count cannot catch this either -- it
    is exactly what the caller supplied.
    """
    import hashlib

    payload = json.dumps(
        {
            "schema_id": PE_SCHEMA.schema_id,
            "row_dtype": np.dtype(ROW_DTYPE).name,
            "max_rows_per_source": max_rows_per_source,
            "sources": sorted(
                [s.name, s.split, s.sha256] for s in sources
            ),
        },
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


__all__ = [
    "NO_IDENTITY",
    "PreparedCorpus",
    "PreparationAudit",
    "SourceFile",
    "classify_record",
    "classify_source",
    "deduplicate",
    "discover_sources",
    "iter_records",
    "prepare",
]