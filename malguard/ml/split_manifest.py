"""Corpus-level split manifest: binds each training row's identity to a split.

Why this module exists next to :mod:`malguard.ml.dataset_manifest`
------------------------------------------------------------------
``dataset_manifest.DatasetManifest`` keeps one ``SampleRecord`` object per
sample and looks duplicates up with a linear scan, which is the right shape for
a hand-curated list of a few thousand samples and the wrong shape for a
1.86-million-row corpus (the lookup is O(n^2), and the JSON representation would
be hundreds of megabytes). This module records the same facts at corpus scale:

* which source files, identified by SHA-256, produced the rows;
* which feature contract the rows were vectorised under;
* for every split, the number of rows, the number of *distinct* identities, the
  class distribution, the collection-week range and the subtype mix;
* a digest that binds identity **to label** for every row in the split, so a
  later reader can recompute it from the corpus and prove the split they hold
  is the split the manifest describes;
* the duplicate and label-conflict accounting measured over the whole corpus;
* the cross-split identity overlap, which must be zero.

The identities themselves are not embedded here: they are the
``id-<cache_key>.npy`` column of the prepared corpus, and the digest is a
fingerprint of that column. Embedding 1.86M x 64 bytes of hex would be a 119 MB
manifest that no one can read, and it would not add a check the digest does not
already provide.

What this manifest can and cannot claim
--------------------------------------
It **can** say: "the corpus that produced this model had this exact identity
set in each split, and those sets are disjoint". That is a statement about the
identity column of the corpus that was actually read.

It **cannot**, on its own, say that the underlying *binaries* were disjoint:
the identity here is the dataset's ``sha256`` field, i.e. binary-level identity
where the upstream provider supplied it. For EMBER2024 that field is the file
SHA-256, so the claim is binary-level. For any source that supplies only a
feature-record digest, the split would be identity-level only and the manifest
records ``identity_kind`` so the distinction is not lost.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

import numpy as np

SCHEMA = "malguard.corpus_split_manifest/1"

#: Split vocabulary. ``train``/``validation`` are carved from the train
#: partition; ``test`` and ``challenge`` are the dataset's own partitions.
SPLITS: tuple[str, ...] = ("train", "validation", "test", "challenge")

#: Fields excluded from :meth:`CorpusSplitManifest.canonical_content` because
#: they record when/who wrote the file rather than what it contains.
VOLATILE_FIELDS: frozenset[str] = frozenset({"created_utc", "created_by"})


def _as_bytes(identities: Any) -> np.ndarray:
    """Identity column as a fixed-width byte array.

    The prepared corpus stores identities as ``S64``. Accepting ``U`` as well
    keeps the helpers usable from tests, but the width is recorded in the
    manifest so a digest computed over a different width cannot be mistaken for
    the same digest.
    """
    arr = np.asarray(identities)
    if arr.dtype.kind == "S":
        return arr
    if arr.dtype.kind == "U":
        return arr.astype("S")
    raise TypeError(
        f"identities must be a byte or unicode string array, got dtype {arr.dtype}"
    )


def _sorted_members(identities: Any, labels: Any) -> tuple[np.ndarray, np.ndarray]:
    ids = _as_bytes(identities)
    y = np.asarray(labels, dtype=np.int8).ravel()
    if ids.shape[0] != y.shape[0]:
        raise ValueError(
            f"identity/label length mismatch: {ids.shape[0]} identities, {y.shape[0]} labels"
        )
    order = np.argsort(ids, kind="stable")
    return ids[order], y[order]


def members_digest(identities: Any, labels: Any) -> str:
    """Digest binding every (identity, label) pair in a set, order-independent.

    Both columns are sorted by identity first, so the digest depends on the
    membership and the labels, not on the row order of the file. Two splits with
    the same samples but a different label assignment hash differently, which is
    the property a split fingerprint alone does not have.
    """
    ids, y = _sorted_members(identities, labels)
    digest = hashlib.sha256()
    digest.update(b"malguard.members/1\x00")
    digest.update(bytes([int(ids.dtype.itemsize)]))
    digest.update(ids.tobytes())
    digest.update(b"\x00labels\x00")
    digest.update(y.tobytes())
    return digest.hexdigest()


def identity_digest(identities: Any) -> str:
    """Digest over the identity set only (no labels), order-independent."""
    ids = np.sort(_as_bytes(identities), kind="stable")
    return hashlib.sha256(b"malguard.ids/1\x00" + ids.tobytes()).hexdigest()


def duplicate_accounting(identities: Any, labels: Any) -> dict[str, Any]:
    """Duplicate multiplicity and label-conflict counts over a set of rows.

    A duplicate *group* is a set of rows sharing one identity. A label
    *conflict* is a group whose rows do not all carry the same label; those rows
    cannot be assigned to a split honestly, so the count is reported rather than
    resolved silently.
    """
    ids, y = _sorted_members(identities, labels)
    if ids.size == 0:
        return {
            "rows": 0,
            "distinct_identities": 0,
            "duplicate_groups": 0,
            "duplicated_rows_removed": 0,
            "largest_group": 0,
            "label_conflict_groups": 0,
            "label_conflict_rows": 0,
            "multiplicity_histogram": {},
        }
    _, start, counts = np.unique(ids, return_index=True, return_counts=True)
    dup_mask = counts > 1
    group_max = np.maximum.reduceat(y, start)
    group_min = np.minimum.reduceat(y, start)
    conflict_mask = group_max != group_min
    histogram: dict[str, int] = {}
    for value, count in zip(*np.unique(counts, return_counts=True)):
        histogram[str(int(value))] = int(count)
    return {
        "rows": int(ids.size),
        "distinct_identities": int(start.size),
        "duplicate_groups": int(dup_mask.sum()),
        "duplicated_rows_removed": int(counts[dup_mask].sum() - dup_mask.sum()),
        "largest_group": int(counts.max()),
        "label_conflict_groups": int(conflict_mask.sum()),
        "label_conflict_rows": int(counts[conflict_mask].sum()),
        "multiplicity_histogram": histogram,
    }


def cross_split_overlap(splits: Mapping[str, Any]) -> dict[str, int]:
    """Distinct identities shared between every pair of splits."""
    unique = {name: np.unique(_as_bytes(ids)) for name, ids in splits.items()}
    names = sorted(unique)
    overlap: dict[str, int] = {}
    for i, left in enumerate(names):
        for right in names[i + 1 :]:
            both = np.intersect1d(unique[left], unique[right], assume_unique=True)
            overlap[f"{left}__{right}"] = int(both.size)
    return overlap


def _label_counts(labels: Any) -> dict[str, int]:
    values, counts = np.unique(np.asarray(labels, dtype=np.int8), return_counts=True)
    return {str(int(v)): int(c) for v, c in zip(values, counts)}


def _subtype_counts(subtypes: Any | None) -> dict[str, int]:
    if subtypes is None:
        return {}
    values, counts = np.unique(_as_bytes(subtypes), return_counts=True)
    return {
        v.decode("ascii", "replace"): int(c) for v, c in zip(values, counts)
    }


@dataclass(frozen=True)
class SplitSummary:
    """What one split contained, in a form a reader can check."""

    name: str
    rows: int
    distinct_identities: int
    label_counts: dict[str, int]
    week_min: int | None
    week_max: int | None
    members_digest: str
    identity_digest: str
    subtype_counts: dict[str, int] = field(default_factory=dict)
    week_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "SplitSummary":
        return cls(**payload)  # type: ignore[arg-type]


@dataclass(frozen=True)
class CorpusSplitManifest:
    """The manifest a training run is judged against."""

    dataset_name: str
    dataset_version: str
    dataset_digest: str
    dataset_file_count: int
    source_files: tuple[dict[str, Any], ...]
    feature_schema_id: str
    feature_schema_version: str
    feature_count: int
    feature_names_digest: str
    identity_kind: str
    identity_dtype: str
    identity_width: int
    label_definitions: dict[str, str]
    split_algorithm: dict[str, Any]
    salt: str
    splits: dict[str, SplitSummary]
    rows_total: int
    duplicate_accounting: dict[str, Any]
    cross_split_overlap: dict[str, int]
    exclusions: dict[str, int]
    created_utc: str
    created_by: str
    schema: str = SCHEMA
    canonical_digest: str = ""

    def __post_init__(self) -> None:
        # A JSON round-trip yields a list of dicts; normalising here means a
        # loaded manifest compares equal to the one that was saved, instead of
        # differing on a container type nobody cares about.
        if not isinstance(self.source_files, tuple):
            object.__setattr__(
                self, "source_files", tuple(dict(item) for item in self.source_files)
            )

    # -- serialisation -----------------------------------------------------
    def to_dict(self, *, include_digest: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema": self.schema,
            "created_utc": self.created_utc,
            "created_by": self.created_by,
            "dataset_name": self.dataset_name,
            "dataset_version": self.dataset_version,
            "dataset_digest": self.dataset_digest,
            "dataset_file_count": self.dataset_file_count,
            "source_files": list(self.source_files),
            "feature_schema_id": self.feature_schema_id,
            "feature_schema_version": self.feature_schema_version,
            "feature_count": self.feature_count,
            "feature_names_digest": self.feature_names_digest,
            "identity_kind": self.identity_kind,
            "identity_dtype": self.identity_dtype,
            "identity_width": self.identity_width,
            "label_definitions": self.label_definitions,
            "split_algorithm": self.split_algorithm,
            "salt": self.salt,
            "splits": {name: summary.to_dict() for name, summary in self.splits.items()},
            "rows_total": self.rows_total,
            "duplicate_accounting": self.duplicate_accounting,
            "cross_split_overlap": self.cross_split_overlap,
            "exclusions": self.exclusions,
        }
        if include_digest:
            payload["canonical_digest"] = self.canonical_digest
        return payload

    def canonical_content(self) -> str:
        """Canonical JSON the digest is taken over.

        ``created_utc``/``created_by`` are excluded: they describe the act of
        writing the file, not the evidence in it. Including them would make two
        runs over the same corpus produce different digests, so a re-run could
        never be compared against a frozen manifest -- the one comparison the
        manifest exists for. Every field that describes the data *is* included.
        """
        payload = self.to_dict(include_digest=False)
        for volatile in VOLATILE_FIELDS:
            payload.pop(volatile, None)
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )

    def compute_digest(self) -> str:
        return hashlib.sha256(self.canonical_content().encode("utf-8")).hexdigest()

    def with_digest(self) -> "CorpusSplitManifest":
        return CorpusSplitManifest(
            **{**self.__dict__, "canonical_digest": self.compute_digest()}
        )

    # -- verification ------------------------------------------------------
    def verify_digest(self) -> tuple[bool, list[str]]:
        issues: list[str] = []
        if not self.canonical_digest:
            issues.append("canonical_digest is empty")
        elif self.compute_digest() != self.canonical_digest:
            issues.append(
                "canonical_digest mismatch: file has been edited since it was written"
            )
        return (not issues), issues

    def verify_against(
        self,
        identities: Any,
        labels: Any,
        split_rows: Mapping[str, Any],
        *,
        weeks: Any | None = None,
        subtypes: Any | None = None,
    ) -> tuple[bool, list[str]]:
        """Recompute every split digest from the live corpus and compare.

        ``identities`` and ``labels`` are the full corpus columns; ``split_rows``
        maps a split name to the corpus indices it owns. Passing the columns is
        what makes the check independent of the manifest: the digests are
        recomputed from the arrays the run actually used, not re-read from the
        file being verified.
        """
        issues: list[str] = []
        ok, digest_issues = self.verify_digest()
        issues.extend(digest_issues)

        ids_all = _as_bytes(identities)
        y_all = np.asarray(labels)
        if ids_all.shape[0] != y_all.shape[0]:
            issues.append(
                f"identity/label length mismatch: {ids_all.shape[0]} vs {y_all.shape[0]}"
            )
            return (False, issues)

        missing = set(SPLITS) - set(split_rows)
        if missing:
            issues.append(f"missing splits: {sorted(missing)}")
        unexpected = set(split_rows) - set(self.splits)
        if unexpected:
            issues.append(f"unexpected splits: {sorted(unexpected)}")

        observed_ids: dict[str, np.ndarray] = {}
        for name, summary in self.splits.items():
            if name not in split_rows:
                continue
            rows = np.asarray(split_rows[name], dtype=np.int64)
            ids = ids_all[rows]
            y = y_all[rows]
            observed_ids[name] = ids
            observed = SplitSummary(
                name=name,
                rows=int(rows.size),
                distinct_identities=int(np.unique(ids).size),
                label_counts=_label_counts(y),
                week_min=None,
                week_max=None,
                members_digest=members_digest(ids, y),
                identity_digest=identity_digest(ids),
                subtype_counts=_subtype_counts(
                    None if subtypes is None else np.asarray(subtypes)[rows]
                ),
            )
            if rows.size != summary.rows:
                issues.append(f"{name}: rows {rows.size} != manifest {summary.rows}")
            if observed.distinct_identities != summary.distinct_identities:
                issues.append(
                    f"{name}: distinct identities {observed.distinct_identities} "
                    f"!= manifest {summary.distinct_identities}"
                )
            if observed.members_digest != summary.members_digest:
                issues.append(f"{name}: members_digest does not match the manifest")
            if observed.label_counts != summary.label_counts:
                issues.append(
                    f"{name}: label_counts {observed.label_counts} "
                    f"!= manifest {summary.label_counts}"
                )
            if weeks is not None:
                w = np.asarray(weeks)[rows]
                w = w[w >= 0]
                if w.size:
                    if summary.week_min != int(w.min()) or summary.week_max != int(w.max()):
                        issues.append(
                            f"{name}: week range ({int(w.min())}, {int(w.max())}) "
                            f"!= manifest ({summary.week_min}, {summary.week_max})"
                        )
            if subtypes is not None and observed.subtype_counts != summary.subtype_counts:
                issues.append(
                    f"{name}: subtype_counts {observed.subtype_counts} "
                    f"!= manifest {summary.subtype_counts}"
                )

        overlap = cross_split_overlap(observed_ids)
        if overlap != self.cross_split_overlap:
            issues.append(
                f"cross-split overlap {overlap} != manifest {self.cross_split_overlap}"
            )
        nonzero = {k: v for k, v in overlap.items() if v}
        if nonzero:
            issues.append(f"cross-split identity overlap is non-zero: {nonzero}")
        return (not issues), issues

    def contaminated_splits(self) -> dict[str, int]:
        """Indices (0=TRAIN, 1=VALIDATION, 2=TEST, 3=CHALLENGE) of the training-free splits."""
        return {"validation": 1, "test": 2, "challenge": 3}


def build_manifest(
    *,
    identities: Any,
    labels: Any,
    weeks: Any | None,
    subtypes: Any | None,
    split_rows: Mapping[str, np.ndarray],
    dataset_name: str,
    dataset_version: str,
    dataset_digest: str,
    dataset_file_count: int,
    source_files: Sequence[Mapping[str, Any]],
    feature_schema_id: str,
    feature_schema_version: str,
    feature_names: Sequence[str],
    split_algorithm: Mapping[str, Any],
    salt: str = "",
    identity_kind: str = "binary_sha256",
    label_definitions: Mapping[str, str] | None = None,
    exclusions: Mapping[str, int] | None = None,
    created_by: str = "",
) -> CorpusSplitManifest:
    """Summarise a set of row index arrays into a manifest.

    ``split_rows`` maps split name to *corpus indices*. Overlapping indices
    between splits are rejected here rather than recorded, because a row cannot
    honestly belong to two splits.
    """
    if set(split_rows) - set(SPLITS):
        raise ValueError(f"unknown split names: {sorted(set(split_rows) - set(SPLITS))}")

    flat = np.concatenate([np.asarray(v) for v in split_rows.values()])
    if flat.size and np.unique(flat).size != flat.size:
        # Build a per-split membership map so the error can name the offender.
        seen: dict[int, str] = {}
        for name, rows in split_rows.items():
            for row in np.asarray(rows).tolist():
                if row in seen:
                    raise ValueError(
                        f"corpus row {row} is assigned to both {seen[row]!r} and {name!r}"
                    )
                seen[row] = name

    ids_all = _as_bytes(identities)
    y_all = np.asarray(labels, dtype=np.int8).ravel()
    specs: dict[str, SplitSummary] = {}
    id_sets: dict[str, np.ndarray] = {}
    for name in SPLITS:
        if name not in split_rows:
            continue
        rows = np.asarray(split_rows[name], dtype=np.int64)
        y = y_all[rows]
        week_arr = None if weeks is None else np.asarray(weeks)[rows]
        if week_arr is not None:
            valid_weeks = week_arr[week_arr >= 0]
            week_min = int(valid_weeks.min()) if valid_weeks.size else None
            week_max = int(valid_weeks.max()) if valid_weeks.size else None
            week_counts = {
                str(int(w)): int(c)
                for w, c in zip(*np.unique(valid_weeks, return_counts=True))
            }
        else:
            week_min = week_max = None
            week_counts = {}
        ids = ids_all[rows]
        specs[name] = SplitSummary(
            name=name,
            rows=int(rows.size),
            distinct_identities=int(np.unique(ids).size),
            label_counts=_label_counts(y),
            week_min=week_min,
            week_max=week_max,
            members_digest=members_digest(ids, y),
            identity_digest=identity_digest(ids),
            subtype_counts=_subtype_counts(
                None if subtypes is None else np.asarray(subtypes)[rows]
            ),
            week_counts=week_counts,
        )
        id_sets[name] = ids

    overlap = cross_split_overlap(id_sets)
    duplicate = duplicate_accounting(ids_all, y_all)

    manifest = CorpusSplitManifest(
        dataset_name=dataset_name,
        dataset_version=dataset_version,
        dataset_digest=dataset_digest,
        dataset_file_count=int(dataset_file_count),
        source_files=tuple(dict(item) for item in source_files),
        feature_schema_id=feature_schema_id,
        feature_schema_version=feature_schema_version,
        feature_count=len(feature_names),
        feature_names_digest=hashlib.sha256(
            "\n".join(feature_names).encode("utf-8")
        ).hexdigest(),
        identity_kind=identity_kind,
        identity_dtype=str(ids_all.dtype),
        identity_width=int(ids_all.dtype.itemsize),
        label_definitions=dict(label_definitions or {"0": "benign", "1": "malicious"}),
        split_algorithm=dict(split_algorithm),
        salt=salt,
        splits=specs,
        rows_total=int(ids_all.size),
        duplicate_accounting=duplicate,
        cross_split_overlap=overlap,
        exclusions=dict(exclusions or {}),
        created_utc=datetime.now(timezone.utc).isoformat(),
        created_by=created_by,
    )
    admitted = manifest.with_digest()
    ok, issues = admitted.verify_against(
        ids_all, y_all, split_rows, weeks=weeks, subtypes=subtypes
    )
    if not ok:  # pragma: no cover - a bug in this module, not caller input
        raise RuntimeError(f"freshly built manifest failed self-verification: {issues}")
    return admitted


def save_manifest(manifest: CorpusSplitManifest, path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(manifest.to_dict(), indent=2, sort_keys=False, default=str)
    path.write_text(text + "\n", encoding="utf-8")
    return manifest.canonical_digest


def load_manifest(path: Path) -> CorpusSplitManifest:
    payload = json.loads(path.read_text(encoding="utf-8"))
    splits = {
        name: SplitSummary.from_dict(summary)
        for name, summary in payload.pop("splits").items()
    }
    schema = payload.pop("schema", SCHEMA)
    return CorpusSplitManifest(schema=schema, splits=splits, **payload)


def compare_manifests(
    recorded: CorpusSplitManifest, observed: CorpusSplitManifest
) -> dict[str, Any]:
    """Side-by-side comparison used to bind a run to its frozen manifest."""
    rows: dict[str, Any] = {}
    ok = True
    for name in sorted(set(recorded.splits) | set(observed.splits)):
        left = recorded.splits.get(name)
        right = observed.splits.get(name)
        matches = (
            left is not None
            and right is not None
            and left.members_digest == right.members_digest
            and left.rows == right.rows
        )
        ok = ok and matches
        rows[name] = {
            "recorded_members_digest": None if left is None else left.members_digest,
            "observed_members_digest": None if right is None else right.members_digest,
            "recorded_rows": None if left is None else left.rows,
            "observed_rows": None if right is None else right.rows,
            "match": bool(matches),
        }
    return {
        "match": bool(ok),
        "recorded_canonical_digest": recorded.canonical_digest,
        "observed_canonical_digest": observed.canonical_digest,
        "splits": rows,
    }
