from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pandas as pd

from malguard.common.types import DatasetHealthReport, DatasetMetadata
from malguard.datasets.validation import (
    ValidationReport,
    ValidationState,
    ValidationTier,
    probe_dataset,
    public_report,
    validate_full,
    validate_integrity,
    validate_labels,
    validate_schema,
    validate_structure,
)


@dataclass(frozen=True)
class DatasetContract:
    """What a dataset is *declared* to contain.

    This is the difference between "configured" and "verified". A contract is a
    claim; :mod:`malguard.datasets.validation` checks it. Keeping the claim in
    one declarative object is what stops an adapter from quietly inventing its
    own numbers.
    """

    #: Feature names the dataset is expected to expose, in model-input order.
    expected_features: list[str] | None = None
    #: Subset of ``expected_features`` that must be present. Absent optional keys
    #: are zero-filled per the documented policy, so they are not violations.
    required_features: list[str] | None = None
    #: Expected label key, when the format names it explicitly.
    label_column: str | None = None
    #: Reference flattener, used to derive the model-facing feature set.
    flatten: Callable[[dict[str, Any]], dict[str, float]] | None = None
    #: Row-shape adapter for datasets that nest their features, e.g. EMBER v2
    #: stores ``{"features": [2381 floats], "label": 0}`` rather than a flat dict.
    row_features: Callable[[dict[str, Any]], dict[str, float]] | None = None
    #: Human-facing format name, e.g. ``"EMBER2024 APK (thrember JSONL)"``.
    format: str = ""
    #: Upstream source, recorded for the inventory.
    source: str = ""
    notes: list[str] = field(default_factory=list)


class BaseDatasetAdapter(ABC):
    """Adapter contract for M8.

    Deliberate design change: :meth:`metadata` and :meth:`validate` are now
    **concrete**. They are derived from the shared validation tiers, so an
    adapter physically cannot report ``0`` samples or
    ``status="healthy"`` without something on disk having actually been
    measured. Adapters declare *what* their data is (:class:`DatasetContract`)
    and *how to load* it; they no longer hand-author verdicts.
    """

    name: str
    version: str
    target_analyzer: str
    contract: DatasetContract = DatasetContract()
    description: str = ""

    # -- to be provided by adapters -------------------------------------
    @property
    @abstractmethod
    def data_dir(self) -> Path:
        """Directory holding this dataset's files."""

    @abstractmethod
    def download(self, dest: Path) -> Path:
        ...

    @abstractmethod
    def load(self) -> tuple[pd.DataFrame, pd.Series]:
        ...

    # -- shared, truthful implementations -------------------------------
    def describe(self) -> str:
        bits = [self.description] if self.description else []
        if self.contract.format:
            bits.append(f"format: {self.contract.format}")
        if self.contract.source:
            bits.append(f"source: {self.contract.source}")
        if self.contract.expected_features:
            bits.append(f"{len(self.contract.expected_features)} declared features")
        bits.extend(self.contract.notes)
        return " | ".join(b for b in bits if b)

    def probe(self, *, max_files: int = 5_000) -> ValidationReport:
        """Stat-only presence check. Safe inside a request handler."""
        return probe_dataset(self.name, self.data_dir, max_files=max_files)

    def validate_tier(
        self, tier: ValidationTier = ValidationTier.STRUCTURE, **kwargs: Any
    ) -> ValidationReport:
        """Run one named tier with this adapter's contract attached.

        The per-tier keyword arguments are forwarded *explicitly* rather than
        splatting a merged dict. With a splat, a caller passing a key the chosen
        tier does not accept (``required_features`` to ``structure``, say) is
        either silently ignored or explodes with an opaque ``TypeError`` deep
        inside the call. Naming them here means the mismatch is visible in the
        signature, and mypy can check the call.
        """
        contract = self.contract
        if tier is ValidationTier.PROBE:
            return self.probe()

        if tier is ValidationTier.STRUCTURE:
            return validate_structure(self.name, self.data_dir, **kwargs)

        if tier is ValidationTier.INTEGRITY:
            return validate_integrity(self.name, self.data_dir, **kwargs)

        common: dict[str, Any] = {
            "expected_features": contract.expected_features,
            "required_features": contract.required_features,
            "flatten": contract.flatten,
            "row_features": contract.row_features,
        }
        if tier is ValidationTier.SCHEMA:
            return validate_schema(self.name, self.data_dir, **{**common, **kwargs})
        if tier is ValidationTier.LABELS:
            return validate_labels(self.name, self.data_dir, **{**common, **kwargs})
        if tier is ValidationTier.FULL:
            return validate_full(self.name, self.data_dir, **{**common, **kwargs})
        raise ValueError(f"unknown tier: {tier!r}")

    def metadata(
        self, *, max_files: int = 5_000, include_counts: bool = False
    ) -> DatasetMetadata:
        """Truthful metadata derived from a real probe.

        By default this performs a *stat-only* probe, so it is cheap enough for
        a list endpoint. Counts stay ``None`` because presence probing genuinely
        does not know them — it knows the file count and total bytes, and it says
        so. Pass ``include_counts=True`` to run the label tier as well.
        """
        rep = self.probe(max_files=max_files)

        num_samples: int | None = None
        num_rows: int | None = None
        multiplicity: float | None = None
        sample_note: str | None = None
        malware: int | None = None
        benign: int | None = None

        if include_counts:
            lab = self.validate_tier(ValidationTier.LABELS, max_rows=200_000)
            if lab.row_count is not None and not lab.truncated:
                # Only a *complete* scan yields counts. A bounded scan that hit
                # its row budget would otherwise publish a partial malware/benign
                # split as if it were the whole dataset.
                num_rows = lab.row_count
                malware = lab.positives
                benign = lab.negatives
                # M9.1: "samples" means distinct samples. The row count is
                # published too, but never through this field.
                num_samples = (
                    lab.distinct_count if lab.distinct_count is not None else lab.row_count
                )
                multiplicity = lab.duplicate_multiplicity
                if multiplicity is not None and multiplicity > 1.0:
                    sample_note = (
                        f"{num_rows:,} physical rows are {num_samples:,} distinct "
                        f"samples ({multiplicity:g}x). Point estimates are "
                        "unaffected by uniform repetition; counts, confidence "
                        "intervals and power figures must use the distinct total."
                    )

        return DatasetMetadata(
            name=self.name,
            version=self.version,
            target_analyzer=self.target_analyzer,
            source_url=self.contract.source or None,
            file_count=rep.file_count,
            malware_count=malware if malware is not None else 0,
            benign_count=benign if benign is not None else 0,
            feature_names=list(self.contract.expected_features or []),
            description=self.describe(),
            num_samples=num_samples,
            num_rows=num_rows,
            duplicate_multiplicity=multiplicity,
            sample_count_note=sample_note,
            file_count_known=rep.file_count > 0 or rep.state is not ValidationState.MISSING,
            malware_count_known=malware is not None,
            benign_count_known=benign is not None,
            validation_state=rep.state.value,
            validation_tier=rep.tier_reached.value,
            schema_id=rep.schema_id,
            total_bytes=rep.total_bytes,
            truncated=rep.truncated,
        )

    def validate(self, *, max_rows: int = 200_000) -> DatasetHealthReport:
        """Bounded label + integrity validation, reported honestly.

        Replaces the previous contract, under which six of eight adapters
        returned ``status="healthy"`` and ``duplicate_percent=0.0``
        unconditionally without reading anything.
        """
        lab = self.validate_tier(ValidationTier.LABELS, max_rows=max_rows)
        integ = self.validate_tier(
            ValidationTier.INTEGRITY, max_files=5_000, max_bytes=512 * 1024**2
        )

        dup_pct = 0.0
        dup_check = integ.check("integrity")
        if dup_check is not None:
            dup_pct = float(dup_check.data.get("duplicate_percent", 0.0))

        total = lab.row_count or 0
        pos = lab.positives or 0
        neg = lab.negatives or 0
        balance = round(min(pos, neg) / max(pos, neg), 4) if max(pos, neg) else 0.0

        # M9.1: "samples" means distinct samples. `duplicate_percent` above is
        # file-level and reads 0.0 on a corpus whose rows are all duplicated
        # twice, so the row-level figure is derived here rather than trusted
        # from the integrity tier.
        distinct = lab.distinct_count if lab.distinct_count is not None else total
        d_pos = lab.distinct_positives if lab.distinct_positives is not None else pos
        d_neg = lab.distinct_negatives if lab.distinct_negatives is not None else neg
        row_dup_pct = round((total - distinct) / total * 100.0, 2) if total else 0.0

        warnings = list(lab.warnings)
        errors = list(lab.errors)
        if row_dup_pct > 0.0:
            warnings.append(
                f"{row_dup_pct:g}% of rows are repeats: {total:,} physical rows "
                f"are {distinct:,} distinct samples. Counts, confidence intervals "
                "and power figures must use the distinct total."
            )
        if integ.truncated:
            warnings.append(
                "integrity check was bounded; duplicate percentage is a lower bound"
            )

        state = lab.state
        if state in (ValidationState.MISSING, ValidationState.FAILED):
            status = "unhealthy"
        elif state is ValidationState.UNSUPPORTED:
            status = "unsupported"
        elif state is ValidationState.VALIDATED:
            status = "healthy"
        else:
            status = "degraded"

        return DatasetHealthReport(
            status=status,
            total_samples=distinct,
            malware_count=d_pos,
            benign_count=d_neg,
            duplicate_percent=dup_pct,
            class_balance=balance,
            missing_values_pct=lab.missing_values_pct,
            warnings=warnings,
            errors=errors,
            total_rows=total,
            row_duplicate_percent=row_dup_pct,
            distinct_malware_count=d_pos,
            distinct_benign_count=d_neg,
            validation_state=state.value,
            validation_tier=lab.tier_reached.value,
            schema_id=lab.schema_id,
            label_column=lab.label_column,
            counts_exhaustive=not lab.truncated and not integ.truncated,
            truncated=lab.truncated or integ.truncated,
        )

    def inventory_entry(self, *, max_files: int = 5_000) -> dict[str, Any]:
        """Path-free inventory record for the DATASET_INVENTORY document."""
        rep = self.probe(max_files=max_files)
        return {
            "name": self.name,
            "version": self.version,
            "target_analyzer": self.target_analyzer,
            "format": self.contract.format,
            "source": self.contract.source,
            "state": rep.state.value,
            "tier_reached": rep.tier_reached.value,
            "file_count": rep.file_count,
            "total_bytes": rep.total_bytes,
            "detected_layouts": rep.detected_layouts,
            "truncated": rep.truncated,
            "declared_features": len(self.contract.expected_features or []),
            "declared_required": len(self.contract.required_features or []),
            "notes": list(self.contract.notes),
        }

    def public_report(self, *, max_files: int = 5_000) -> dict[str, Any]:
        """Probe report with no absolute paths. Safe for API responses."""
        return public_report(self.probe(max_files=max_files))
