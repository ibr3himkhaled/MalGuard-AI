"""Versioned training reproducibility contract (M9, gate G9 item 2).

A :class:`TrainingConfig` is the complete, hashable description of *how* a model
was produced. It is written next to every artifact so a reader can tell, from
the artifact alone, whether a rerun would be expected to match.

Design rules, in priority order:

1. **A missing fact is ``None``, never a default.** A contract that fills in
   ``random_state=42`` for a run that never set it is worse than no contract,
   because it reads as evidence. Unrecorded provenance stays visibly unrecorded.
2. **Canonical digest over canonical JSON.** ``config_digest`` is stable across
   key ordering, whitespace, and dict insertion order, so two equal contracts
   always produce the same digest.
3. **Refuse to build a contract that claims more than it knows.**
   :meth:`TrainingConfig.validate` rejects a config whose recorded evidence and
   completeness flags disagree, so a run cannot be published as reproducible
   while missing the inputs that make it reproducible.
"""

from __future__ import annotations

import hashlib
import json
import platform
import sys
from dataclasses import asdict, dataclass, field
from typing import Any

from .splits import selection_is_clean as selection_is_clean  # re-export

#: Bumped when the *shape* of the contract changes incompatibly. A consumer that
#: understands ``contract_version`` 1 can read a v1 record; v2 must be handled
#: explicitly rather than silently misread.
CONTRACT_VERSION = 1

#: The 231-key universal contract, in model-input order. Recorded as a digest in
#: the contract so a schema change invalidates every config that cites the old one.
FEATURE_SCHEMA_ID = "d0382dd831d6348a"


class ContractError(ValueError):
    """Raised when a config asserts something its own fields contradict."""


def canonical_json(obj: Any) -> str:
    """Deterministic JSON: sorted keys, no incidental whitespace.

    ``ensure_ascii`` is pinned so the same logical config cannot hash two ways
    depending on how a non-ASCII string happened to be escaped on write.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest_of(obj: Any) -> str:
    """SHA-256 over :func:`canonical_json`."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class SplitIdentity:
    """Exactly which rows a split contains, in a way that can be re-verified.

    ``digest`` is the aggregate that matters. Per-file digests let a reader
    confirm *which* files, not just how many.
    """

    name: str
    #: Per-file SHA-256, keyed by dataset-relative POSIX path.
    file_digests: dict[str, str]
    row_count: int | None = None
    positive_count: int | None = None
    negative_count: int | None = None
    #: How the rows were divided. ``"provider_split"`` means the dataset
    #: publisher defined the split; ``"seeded_stratified"`` means we did, from
    #: ``seed``; ``"unknown"`` means nobody recorded it and the split is not
    #: reproducible.
    derivation: str = "unknown"
    seed: int | None = None

    @property
    def digest(self) -> str:
        return digest_of(
            {
                "name": self.name,
                "file_digests": dict(sorted(self.file_digests.items())),
                "row_count": self.row_count,
                "derivation": self.derivation,
                "seed": self.seed,
            }
        )


@dataclass(frozen=True)
class PreprocessingConfig:
    """Everything that turns a raw record into a model input vector."""

    #: Name of the flattening function actually used, not its file.
    flattener: str
    #: Zero-fill for schema keys absent from a record. APK/PDF omit 38 optional
    #: keys; silently dropping them would change the vector width.
    missing_key_policy: str = "zero_fill"
    #: Column order handed to the estimator.
    feature_order: str = "universal_schema_sorted"
    normalization: str = "none"
    clip_outliers: bool = False

    def validate(self) -> None:
        if self.feature_order != "universal_schema_sorted":
            raise ContractError(
                f"feature_order {self.feature_order!r} is not a recorded ordering; "
                "the only ordering this project has verified is the sorted "
                "universal schema"
            )
        if self.missing_key_policy not in ("zero_fill", "error"):
            raise ContractError(
                f"missing_key_policy {self.missing_key_policy!r} is unknown"
            )


@dataclass(frozen=True)
class LabelMapping:
    """Explicit label encoding, so "1" cannot silently mean two things."""

    positive_label: int | None
    negative_label: int | None
    #: The raw column the label came from.
    source_column: str | None = "label"
    #: What the class actually means, in words.
    positive_meaning: str | None = None
    negative_meaning: str | None = None

    def validate(self) -> None:
        if (
            self.positive_label is not None
            and self.negative_label is not None
            and self.positive_label == self.negative_label
        ):
            raise ContractError(
                f"positive_label and negative_label are both {self.positive_label}"
            )


@dataclass(frozen=True)
class TrainingConfig:
    """The complete description of one training run."""

    run_id: str
    contract_version: int = CONTRACT_VERSION

    # --- data identity -------------------------------------------------
    dataset_manifest_digest: str | None = None
    source_datasets: tuple[str, ...] = ()
    train_split: SplitIdentity | None = None
    val_split: SplitIdentity | None = None
    test_split: SplitIdentity | None = None

    # --- feature contract ----------------------------------------------
    feature_schema_id: str = FEATURE_SCHEMA_ID
    feature_extractor_version: str | None = None
    preprocessing: PreprocessingConfig = field(
        default_factory=lambda: PreprocessingConfig(flattener="unrecorded")
    )
    label_mapping: LabelMapping = field(
        default_factory=lambda: LabelMapping(
            positive_label=None, negative_label=None
        )
    )

    # --- estimator ------------------------------------------------------
    algorithm: str | None = None
    hyperparameters: dict[str, Any] = field(default_factory=dict)
    seed: int | None = None
    #: The metric the winner was chosen on, and the split it was chosen on.
    #: These are separate fields on purpose: choosing on the test set is a
    #: leakage defect, and it has to be visible in the contract rather than
    #: inferable from a comment.
    selection_metric: str | None = None
    selection_split: str | None = None

    # --- environment ----------------------------------------------------
    library_versions: dict[str, str] = field(default_factory=dict)
    python_version: str = field(default_factory=lambda: platform.python_version())
    hardware: dict[str, Any] = field(default_factory=dict)

    # --- self-assessment -------------------------------------------------
    #: Did this run actually record everything needed to repeat it? The
    #: publisher sets this honestly; :meth:`validate` cross-checks it.
    fully_reproducible: bool = False
    notes: tuple[str, ...] = ()

    # ------------------------------------------------------------------
    def _digest_payload(self) -> dict[str, Any]:
        """The self-assessment fields are excluded on purpose.

        ``fully_reproducible`` and ``notes`` describe how we judge this run;
        they do not affect the artifact. Including them would make the digest
        change when a comment is added, which defeats the point of a content
        digest. ``config_digest`` itself is never part of its own payload.
        """
        data = asdict(self)
        data["source_datasets"] = list(self.source_datasets)
        data["notes"] = list(self.notes)
        data.pop("fully_reproducible", None)
        data.pop("notes", None)
        return data

    @property
    def config_digest(self) -> str:
        """Stable digest of everything that affects the produced artifact."""
        return digest_of(self._digest_payload())

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["source_datasets"] = list(self.source_datasets)
        data["notes"] = list(self.notes)
        data["config_digest"] = self.config_digest
        return data

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)

    # ------------------------------------------------------------------
    def gaps(self) -> list[str]:
        """What is missing, phrased as a checklist item rather than a verdict."""
        out: list[str] = []
        if self.dataset_manifest_digest is None:
            out.append("dataset_manifest_digest not recorded")
        if not self.source_datasets:
            out.append("source_datasets not recorded")
        if self.train_split is None:
            out.append("train_split identity not recorded")
        if self.test_split is None:
            out.append("test_split identity not recorded")
        if self.train_split is not None and self.train_split.derivation == "unknown":
            out.append("train_split derivation not recorded")
        if self.feature_extractor_version is None:
            out.append("feature_extractor_version not recorded")
        if self.preprocessing.flattener in ("unrecorded", "", None):
            out.append("preprocessing flattener not recorded")
        if self.label_mapping.positive_label is None:
            out.append("label mapping not recorded")
        if self.label_mapping.positive_meaning is None:
            out.append("label semantics not recorded")
        if not self.algorithm:
            out.append("algorithm not recorded")
        if self.seed is None:
            out.append("random seed not recorded")
        if not self.library_versions:
            out.append("library versions not recorded")
        if not self.hardware:
            out.append("training hardware not recorded")
        if self.selection_split and not selection_is_clean(self.selection_split):
            out.append(
                f"model was selected on the {self.selection_split!r} split: the "
                "reported test metric is optimistic and is not a clean held-out "
                "estimate"
            )
        return out

    def validate(self) -> None:
        """Raise :class:`ContractError` if the config is incoherent."""
        if self.contract_version != CONTRACT_VERSION:
            raise ContractError(
                f"contract_version {self.contract_version} != {CONTRACT_VERSION}"
            )
        self.preprocessing.validate()
        self.label_mapping.validate()

        for label, split in (("train", self.train_split),
                             ("val", self.val_split),
                             ("test", self.test_split)):
            if split is None:
                continue
            if not split.file_digests:
                raise ContractError(f"{label}_split has no file digests")
            if not split.name:
                raise ContractError(f"{label}_split has no name")

        if self.fully_reproducible and self.gaps():
            raise ContractError(
                "fully_reproducible is set but the config is missing: "
                + "; ".join(self.gaps())
            )

        if self.train_split and self.test_split:
            # Compare *paths*, not (path, digest) pairs. Two splits naming the
            # same file are a defect whether or not the bytes agree; comparing
            # pairs would let a shared path through whenever the content
            # differed, which is exactly the case worth stopping on.
            shared_paths = set(self.train_split.file_digests) & set(
                self.test_split.file_digests
            )
            if shared_paths:
                raise ContractError(
                    f"train and test splits share {len(shared_paths)} file(s): "
                    + ", ".join(sorted(shared_paths)[:5])
                )
            # A path unique to each split can still be the same bytes under two
            # names, so compare content too.
            train_content = set(self.train_split.file_digests.values())
            test_content = set(self.test_split.file_digests.values())
            shared_content = train_content & test_content
            if shared_content:
                raise ContractError(
                    f"train and test splits contain {len(shared_content)} "
                    "identical file(s) under different names"
                )


def capture_environment(include_hardware: bool = True) -> tuple[dict[str, str], dict[str, Any]]:
    """Library versions and hardware metadata for the contract.

    Library versions are recorded from the *imported* modules, not from
    ``pip freeze``: a lockfile can disagree with what is actually loaded, and
    the loaded version is what shaped the artifact.
    """
    versions: dict[str, str] = {"python": platform.python_version()}
    for mod in ("numpy", "scipy", "sklearn", "xgboost", "lightgbm", "joblib",
                "pandas", "thrember"):
        try:
            m = __import__(mod)
            versions[mod] = str(getattr(m, "__version__", "unknown"))
        except Exception:  # noqa: BLE001 - absence is itself the fact
            versions[mod] = "not_installed"

    hardware: dict[str, Any] = {}
    if include_hardware:
        hardware = {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor() or "unknown",
            "python_implementation": platform.python_implementation(),
            "byte_order": sys.byteorder,
        }
        try:
            cpu = __import__("os").cpu_count()
            hardware["logical_cpus"] = cpu
        except Exception:  # noqa: BLE001
            hardware["logical_cpus"] = None
        try:
            import psutil  # type: ignore

            hardware["total_ram_bytes"] = int(psutil.virtual_memory().total)
            hardware["physical_cpus"] = psutil.cpu_count(logical=False)
        except Exception:  # noqa: BLE001
            hardware["total_ram_bytes"] = None
            hardware["physical_cpus"] = None
    return versions, hardware
