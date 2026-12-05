"""Versioned dataset manifest and split integrity workflow.

This module provides a reproducible way to:
1. Create dataset manifests with full provenance
2. Assign samples to splits deterministically by identity
3. Verify split integrity (no cross-split duplicates, no label conflicts)
4. Export/import manifests for audit trail

All identities are SHA-256 hashes of the canonical record (or raw bytes where
canonical record is unavailable). Splits are assigned by hashing the identity
with a split salt, ensuring deterministic, reproducible assignments that cannot
be gamed by reordering.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Set, Tuple

from malguard.common.utils.file_utils import safe_ensure_dir

logger = logging.getLogger(__name__)

# Split names (fixed vocabulary)
SplitName = Literal["train", "validation", "test", "external_holdout", "challenge", "independent_holdout"]
SPLIT_NAMES: Tuple[SplitName, ...] = ("train", "validation", "test", "external_holdout", "challenge", "independent_holdout")

# Default split proportions (can be overridden)
DEFAULT_SPLIT_PROPORTIONS: Dict[SplitName, float] = {
    "train": 0.60,
    "validation": 0.20,
    "test": 0.15,
    "external_holdout": 0.05,
    "challenge": 0.0,
    "independent_holdout": 0.0,
}


@dataclass(frozen=True)
class SampleRecord:
    """One sample in a dataset manifest.

    Identity is the primary key. All other fields are metadata.
    """
    identity: str  # SHA-256 of canonical record or raw bytes
    label: int  # 0 = benign, 1 = malicious
    format: str  # e.g., "Win32", "Win64", "Dot_Net", "APK", "PDF"
    split: SplitName
    source: str  # Dataset source identifier (e.g., "EMBER2024", "DikeDataset")
    raw_sha256: Optional[str] = None  # SHA-256 of raw file bytes (if available)
    feature_vector_sha256: Optional[str] = None  # SHA-256 of extracted feature vector
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "SampleRecord":
        return cls(**d)


@dataclass
class DatasetManifest:
    """Complete dataset manifest with provenance and split assignments.

    This is the authoritative record of what data was used for training,
    validation, and testing. It is versioned and digest-tracked.
    """
    # Manifest identity
    manifest_version: str = "1.0"
    manifest_id: str = ""  # Filled on creation
    created_utc: str = ""
    created_by: str = ""  # Script/command that created it

    # Dataset provenance
    dataset_name: str = ""
    dataset_version: str = ""
    dataset_description: str = ""
    source_root: str = ""
    source_uris: List[str] = field(default_factory=list)
    license: str = ""
    usage_restrictions: str = ""

    # Feature contract
    feature_schema_id: str = ""
    feature_schema_version: str = ""
    feature_names: List[str] = field(default_factory=list)
    feature_dtype: str = "float64"

    # Label definitions
    label_definitions: Dict[int, str] = field(default_factory=lambda: {0: "benign", 1: "malicious"})

    # Samples
    samples: List[SampleRecord] = field(default_factory=list)

    # Split integrity
    split_counts: Dict[SplitName, int] = field(default_factory=dict)
    class_distribution: Dict[SplitName, Dict[int, int]] = field(default_factory=dict)
    duplicate_identities: List[str] = field(default_factory=list)
    label_conflicts: List[str] = field(default_factory=list)
    excluded_samples: List[Dict[str, Any]] = field(default_factory=list)

    # Digests
    sample_identities_digest: str = ""  # SHA-256 of sorted identities
    manifest_digest: str = ""  # SHA-256 of entire manifest (excluding this field)

    def __post_init__(self):
        if not self.created_utc:
            self.created_utc = datetime.now(timezone.utc).isoformat()
        self._recompute_counts()

    def _recompute_counts(self) -> None:
        """Recompute split counts and class distributions from samples."""
        self.split_counts = {s: 0 for s in SPLIT_NAMES}
        self.class_distribution = {s: {0: 0, 1: 0} for s in SPLIT_NAMES}
        for sample in self.samples:
            self.split_counts[sample.split] = self.split_counts.get(sample.split, 0) + 1
            self.class_distribution[sample.split][sample.label] = \
                self.class_distribution[sample.split].get(sample.label, 0) + 1

    def add_sample(self, sample: SampleRecord) -> None:
        """Add a sample, checking for duplicates and conflicts."""
        # Check for duplicate identity
        existing = next((s for s in self.samples if s.identity == sample.identity), None)
        if existing:
            if existing.label != sample.label:
                self.label_conflicts.append(sample.identity)
                logger.warning(f"Label conflict for identity {sample.identity[:16]}: "
                               f"existing={existing.label}, new={sample.label}")
            else:
                self.duplicate_identities.append(sample.identity)
            return  # Don't add duplicate

        self.samples.append(sample)
        self.split_counts[sample.split] = self.split_counts.get(sample.split, 0) + 1
        self.class_distribution[sample.split][sample.label] = \
            self.class_distribution[sample.split].get(sample.label, 0) + 1

    def finalize(self, manifest_id: Optional[str] = None) -> str:
        """Finalize manifest: compute digests and manifest_id.

        Returns the manifest_id (SHA-256 of canonical manifest content).
        """
        if manifest_id:
            self.manifest_id = manifest_id
        else:
            # Generate from content
            content = self._canonical_content()
            self.manifest_id = hashlib.sha256(content.encode("utf-8")).hexdigest()

        # Compute sample identities digest
        identities = sorted(s.identity for s in self.samples)
        self.sample_identities_digest = hashlib.sha256(
            "\n".join(identities).encode("utf-8")
        ).hexdigest()

        # Compute manifest digest (excluding manifest_digest field)
        self.manifest_digest = hashlib.sha256(
            self._canonical_content().encode("utf-8")
        ).hexdigest()

        return self.manifest_id

    def _canonical_content(self) -> str:
        """Canonical JSON representation for digest computation."""
        # Exclude manifest_digest from the digest computation
        data = self.to_dict()
        data.pop("manifest_digest", None)
        return json.dumps(data, sort_keys=True, separators=(",", ":"))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "manifest_version": self.manifest_version,
            "manifest_id": self.manifest_id,
            "created_utc": self.created_utc,
            "created_by": self.created_by,
            "dataset_name": self.dataset_name,
            "dataset_version": self.dataset_version,
            "dataset_description": self.dataset_description,
            "source_root": self.source_root,
            "source_uris": self.source_uris,
            "license": self.license,
            "usage_restrictions": self.usage_restrictions,
            "feature_schema_id": self.feature_schema_id,
            "feature_schema_version": self.feature_schema_version,
            "feature_names": self.feature_names,
            "feature_dtype": self.feature_dtype,
            "label_definitions": self.label_definitions,
            "samples": [s.to_dict() for s in self.samples],
            "split_counts": self.split_counts,
            "class_distribution": self.class_distribution,
            "duplicate_identities": self.duplicate_identities,
            "label_conflicts": self.label_conflicts,
            "excluded_samples": self.excluded_samples,
            "sample_identities_digest": self.sample_identities_digest,
            "manifest_digest": self.manifest_digest,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "DatasetManifest":
        manifest = cls(
            manifest_version=d.get("manifest_version", "1.0"),
            manifest_id=d.get("manifest_id", ""),
            created_utc=d.get("created_utc", ""),
            created_by=d.get("created_by", ""),
            dataset_name=d.get("dataset_name", ""),
            dataset_version=d.get("dataset_version", ""),
            dataset_description=d.get("dataset_description", ""),
            source_root=d.get("source_root", ""),
            source_uris=d.get("source_uris", []),
            license=d.get("license", ""),
            usage_restrictions=d.get("usage_restrictions", ""),
            feature_schema_id=d.get("feature_schema_id", ""),
            feature_schema_version=d.get("feature_schema_version", ""),
            feature_names=d.get("feature_names", []),
            feature_dtype=d.get("feature_dtype", "float64"),
            label_definitions=d.get("label_definitions", {0: "benign", 1: "malicious"}),
            samples=[SampleRecord.from_dict(s) for s in d.get("samples", [])],
            split_counts=d.get("split_counts", {}),
            class_distribution=d.get("class_distribution", {}),
            duplicate_identities=d.get("duplicate_identities", []),
            label_conflicts=d.get("label_conflicts", []),
            excluded_samples=d.get("excluded_samples", []),
            sample_identities_digest=d.get("sample_identities_digest", ""),
            manifest_digest=d.get("manifest_digest", ""),
        )
        manifest._recompute_counts()
        return manifest

    def verify_integrity(self) -> Tuple[bool, List[str]]:
        """Verify manifest integrity.

        Returns (is_valid, list_of_issues).
        """
        issues: List[str] = []

        # Check manifest digest
        expected_digest = hashlib.sha256(self._canonical_content().encode("utf-8")).hexdigest()
        if self.manifest_digest and self.manifest_digest != expected_digest:
            issues.append(f"Manifest digest mismatch: recorded={self.manifest_digest[:16]}..., "
                          f"computed={expected_digest[:16]}...")

        # Check sample identities digest
        identities = sorted(s.identity for s in self.samples)
        expected_identities_digest = hashlib.sha256(
            "\n".join(identities).encode("utf-8")
        ).hexdigest()
        if self.sample_identities_digest and self.sample_identities_digest != expected_identities_digest:
            issues.append("Sample identities digest mismatch")

        # Check for label conflicts
        if self.label_conflicts:
            issues.append(f"Label conflicts detected: {len(self.label_conflicts)} identities")

        # Check split counts match
        for split_name in SPLIT_NAMES:
            actual = sum(1 for s in self.samples if s.split == split_name)
            recorded = self.split_counts.get(split_name, 0)
            if actual != recorded:
                issues.append(f"Split count mismatch for {split_name}: "
                              f"actual={actual}, recorded={recorded}")

        # Check class distributions match
        for split_name in SPLIT_NAMES:
            for label in (0, 1):
                actual = sum(1 for s in self.samples if s.split == split_name and s.label == label)
                recorded = self.class_distribution.get(split_name, {}).get(label, 0)
                if actual != recorded:
                    issues.append(f"Class distribution mismatch for {split_name} label={label}: "
                                  f"actual={actual}, recorded={recorded}")

        return len(issues) == 0, issues

    def get_split_identities(self, split: SplitName) -> Set[str]:
        """Get all sample identities in a split."""
        return {s.identity for s in self.samples if s.split == split}

    def check_split_overlap(self) -> Dict[str, Set[str]]:
        """Check for identities appearing in multiple splits.

        Returns dict of split_pair -> intersecting identities.
        """
        split_identities = {s: self.get_split_identities(s) for s in SPLIT_NAMES}
        overlaps: Dict[str, Set[str]] = {}
        splits = list(SPLIT_NAMES)
        for i, s1 in enumerate(splits):
            for s2 in splits[i+1:]:
                intersection = split_identities[s1] & split_identities[s2]
                if intersection:
                    overlaps[f"{s1}\u2229{s2}"] = intersection
        return overlaps


def assign_split_deterministic(
    identity: str,
    proportions: Dict[SplitName, float],
    salt: str = "malguard_split_v1",
) -> SplitName:
    """Deterministically assign a sample to a split based on its identity.

    Uses SHA-256(identity + salt) to produce a uniform value in [0, 1),
    then assigns based on cumulative proportions.

    This ensures:
    - Same identity always gets same split (deterministic)
    - Distribution matches proportions (uniform hash)
    - Cannot be gamed by reordering or adding samples
    """
    # Normalize proportions to sum to 1.0
    total = sum(proportions.values())
    if total <= 0:
        raise ValueError("Split proportions must sum to positive value")
    norm_props = {k: v / total for k, v in proportions.items()}

    # Deterministic hash
    h = hashlib.sha256(f"{salt}:{identity}".encode("utf-8")).digest()
    # Convert first 8 bytes to float in [0, 1)
    val = int.from_bytes(h[:8], "big") / (2**64)

    # Assign based on cumulative proportions
    cumulative = 0.0
    for split_name in SPLIT_NAMES:
        cumulative += norm_props.get(split_name, 0.0)
        if val < cumulative:
            return split_name

    # Fallback (should not happen with proper proportions)
    return "train"


def create_manifest_from_records(
    records: List[Dict[str, Any]],
    *,
    dataset_name: str,
    dataset_version: str,
    dataset_description: str,
    source_root: str,
    feature_schema_id: str,
    feature_schema_version: str,
    feature_names: List[str],
    created_by: str,
    split_proportions: Optional[Dict[SplitName, float]] = None,
    split_salt: str = "malguard_split_v1",
    label_field: str = "label",
    format_field: str = "format",
    identity_field: str = "identity",
    source_field: str = "source",
) -> DatasetManifest:
    """Create a manifest from a list of record dictionaries.

    Each record must contain at minimum: identity, label, format.
    Optional: raw_sha256, feature_vector_sha256, source, metadata.
    """
    manifest = DatasetManifest(
        dataset_name=dataset_name,
        dataset_version=dataset_version,
        dataset_description=dataset_description,
        source_root=source_root,
        feature_schema_id=feature_schema_id,
        feature_schema_version=feature_schema_version,
        feature_names=feature_names,
        created_by=created_by,
    )

    proportions = split_proportions or DEFAULT_SPLIT_PROPORTIONS

    for rec in records:
        identity = rec.get(identity_field)
        if not identity:
            manifest.excluded_samples.append({
                "record": rec,
                "reason": f"Missing {identity_field}"
            })
            continue

        label = rec.get(label_field)
        if label not in (0, 1):
            manifest.excluded_samples.append({
                "identity": identity,
                "reason": f"Invalid label: {label}"
            })
            continue

        fmt = rec.get(format_field, "unknown")
        source = rec.get(source_field, "unknown")

        # Assign split deterministically
        split = assign_split_deterministic(identity, proportions, split_salt)

        sample = SampleRecord(
            identity=identity,
            label=int(label),
            format=fmt,
            split=split,
            source=source,
            raw_sha256=rec.get("raw_sha256"),
            feature_vector_sha256=rec.get("feature_vector_sha256"),
            metadata={k: v for k, v in rec.items()
                      if k not in (identity_field, label_field, format_field, source_field,
                                   "raw_sha256", "feature_vector_sha256")},
        )
        manifest.add_sample(sample)

    manifest.finalize()
    return manifest


def load_manifest(path: Path) -> DatasetManifest:
    """Load manifest from JSON file."""
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return DatasetManifest.from_dict(data)


def save_manifest(manifest: DatasetManifest, path: Path) -> None:
    """Save manifest to JSON file."""
    safe_ensure_dir(path.parent)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(manifest.to_dict(), f, indent=2, sort_keys=True)


def verify_manifest_file(path: Path) -> Tuple[bool, List[str]]:
    """Verify a manifest file on disk."""
    manifest = load_manifest(path)
    return manifest.verify_integrity()


__all__ = [
    "SampleRecord",
    "DatasetManifest",
    "SplitName",
    "SPLIT_NAMES",
    "DEFAULT_SPLIT_PROPORTIONS",
    "assign_split_deterministic",
    "create_manifest_from_records",
    "load_manifest",
    "save_manifest",
    "verify_manifest_file",
]
