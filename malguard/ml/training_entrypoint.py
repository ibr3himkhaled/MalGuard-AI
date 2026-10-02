"""Schema-safe training support (M9.1).

The historical ``train_universal.py`` inferred the feature schema from a single
record::

    sample_file = train_files[0]
    feature_names = sorted(first_flat.keys())

That is not a schema. It was correct only because ``train_files[0]`` happened to
be a PE record carrying all 231 contract keys. With only APK and PDF present,
that record carries 193 keys, so the same script now builds a *193-feature*
model that cannot load through the shipped inference path (see
``docs/ml/TRAINING_ENTRYPOINT_SAFETY.md``, P-1).

This module makes the schema an explicit input instead of an inference:

* :class:`TrainingSchemaContract` is the single versioned source of feature
  order, taken from :data:`malguard.ml.universal_schema.UNIVERSAL_SCHEMA`.
* :func:`resolve_feature_schema` validates a candidate feature list against it
  and **rejects** missing, extra, reordered or renamed features instead of
  quietly building a matrix.
* :func:`resolve_output_dir` refuses the production model directory unless the
  caller passes an explicit, deliberate override, and defaults to a separate
  experimental tree.

Nothing here trains anything. The point is that a training entry point built on
these helpers cannot reproduce the P-1 failure mode, and cannot write over a
registered model by accident.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from malguard.ml.schema import FeatureSchema, contract_schema_id, feature_schema_id
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA

#: Name of the versioned contract every supported training run must declare.
CONTRACT_VERSION = UNIVERSAL_SCHEMA.schema_version

#: Env var holding the contract version a run is allowed to use. Absent means
#: "the current one"; a mismatch is a hard failure, never a silent downgrade.
CONTRACT_VERSION_ENV = "MALGUARD_TRAINING_CONTRACT"

#: Env var naming the output root. Must be outside the production model dir.
OUTPUT_ROOT_ENV = "MALGUARD_TRAINING_OUTPUT"


def _pe_structural_optional() -> frozenset[str]:
    """Contract features that only exist for PE-format records.

    ``dd_*`` are data-directory statistics and the ``sec_*``/``vc_*`` families
    are section table entries. APK and PDF records have none of these, so they
    are legitimately absent and are zero-filled under the contract's
    missing-value policy. Measured against the local corpus, APK and PDF records
    each cover 193 of 231 contract features and miss exactly these 38.

    Everything else in the contract must be present on every record. A record
    missing any of it is a *malformed* record, not a sparse one, and
    :func:`check_record_coverage` refuses it.
    """
    names = set()
    for i in range(16):
        names.add(f"dd_{i}_size")
        names.add(f"dd_{i}_virtual")
    for i in range(2):
        names.add(f"sec_{i}_size")
        names.add(f"sec_{i}_entropy")
        names.add(f"vc_{i}_size")
    return frozenset(names)


#: Contract features allowed to be absent from a non-PE record.
PE_STRUCTURAL_OPTIONAL: frozenset[str] = _pe_structural_optional()


class TrainingSchemaError(ValueError):
    """A candidate feature list does not satisfy the versioned contract.

    Deliberately a hard error. The alternative — dropping or inventing features
    to make a mismatch go away — is what produced a 193-feature model that
    cannot be served.
    """

    def __init__(self, message: str, *, problems: Sequence[str] = ()) -> None:
        super().__init__(message)
        self.problems = list(problems)


class UnsafeOutputPathError(RuntimeError):
    """A training run was pointed at the production model directory."""


@dataclass(frozen=True)
class TrainingSchemaContract:
    """The versioned schema a training run is bound to.

    ``feature_names`` is the *ordered* contract. Order is part of the contract:
    a matrix assembled in a different order is silently wrong, not loudly
    broken, which is the worst failure mode available.
    """

    version: str
    label: str
    feature_names: tuple[str, ...]
    required_keys: frozenset[str]
    optional_keys: frozenset[str]
    missing_value_policy: str

    @property
    def schema_id(self) -> str:
        """Order-sensitive id of the **full** contract.

        Covers feature order plus dtype, extractor, preprocessing and the
        missing-value policy, so reordering changes it. Currently
        ``9e8169dd826762ec``.

        This is *not* the id stored in the model sidecars. Those carry the
        names-only ``provenance.schema_id`` (``d0382dd831d6348a``), which is
        order-insensitive and therefore cannot detect a reordering. Use this
        property to prove a training run was bound to a particular ordered
        contract; use :attr:`names_id` to compare against a sidecar.
        """
        return contract_schema_id(
            schema_version=self.version,
            feature_names=list(self.feature_names),
            dtype=UNIVERSAL_SCHEMA.dtype,
            extractor=UNIVERSAL_SCHEMA.extractor,
            extractor_version=UNIVERSAL_SCHEMA.extractor_version,
            missing_value_policy=self.missing_value_policy,
            preprocessing=UNIVERSAL_SCHEMA.preprocessing,
        )

    @property
    def names_id(self) -> str:
        """Order-**insensitive** id of the feature-name set: ``d0382dd831d6348a``.

        Matches ``provenance.schema_id`` in the shipped sidecars. Two models with
        the same names in a different order share this id, which is precisely
        why it is not sufficient on its own — see :attr:`schema_id`.
        """
        return feature_schema_id(list(self.feature_names))

    @property
    def n_features(self) -> int:
        return len(self.feature_names)

    @classmethod
    def current(cls) -> TrainingSchemaContract:
        return cls(
            version=CONTRACT_VERSION,
            label=UNIVERSAL_SCHEMA.label,
            feature_names=tuple(UNIVERSAL_SCHEMA.feature_names),
            required_keys=frozenset(UNIVERSAL_SCHEMA.required_keys),
            optional_keys=frozenset(UNIVERSAL_SCHEMA.optional_keys),
            missing_value_policy=UNIVERSAL_SCHEMA.missing_value_policy,
        )


def resolve_contract(requested_version: str | None = None) -> TrainingSchemaContract:
    """Return the contract, checking any requested/env-declared version.

    A caller asking for ``"0.9.0"`` gets an error rather than the current
    contract: training against a schema you did not get is exactly the silent
    mismatch this module exists to prevent.
    """
    contract = TrainingSchemaContract.current()
    declared = requested_version or os.environ.get(CONTRACT_VERSION_ENV)
    if declared is not None and declared != contract.version:
        raise TrainingSchemaError(
            f"training contract version {declared!r} does not match the "
            f"implemented contract {contract.version!r}; set "
            f"{CONTRACT_VERSION_ENV} to {contract.version!r} or update the code",
            problems=[f"version mismatch: requested {declared!r}"],
        )
    return contract


def _abbrev(names: Sequence[str], limit: int = 5, width: int = 48) -> str:
    """Render feature names for an error message without flooding the console.

    A mistyped flag (``--check-features "a b c"`` instead of three arguments)
    arrives as one very long string, and echoing it verbatim buries the actual
    problem under a page of text.
    """
    shown = []
    for n in list(names)[:limit]:
        s = n if len(n) <= width else n[: width - 1] + "…"
        shown.append(repr(s))
    tail = f", +{len(names) - limit} more" if len(names) > limit else ""
    return ", ".join(shown) + tail


def check_feature_names(
    candidate: Sequence[str],
    contract: TrainingSchemaContract | None = None,
) -> None:
    """Raise :class:`TrainingSchemaError` unless *candidate* is exactly the contract.

    Checks four distinct failures, because they need four distinct fixes:

    * **missing** — a contract feature absent from the candidate. Usually means
      the flattener or dataset changed.
    * **extra** — a candidate feature the contract does not define. Usually means
      the flattener emits something the model was never trained on; dropping it
      silently would make the two disagree about the vector.
    * **reordered** — the same names in a different order. Detected only by
      comparing sequences, never sets, because a set comparison reports this
      case as fine and the resulting matrix is silently misaligned.
    * **renamed** — one feature removed and another added, which is a *rename*
      rather than a plain missing/extra pair. Reported so the fix is to correct
      the name, not to add a key back.
    """
    contract = contract or TrainingSchemaContract.current()
    expected = list(contract.feature_names)
    got = list(candidate)

    problems: list[str] = []
    expected_set, got_set = set(expected), set(got)

    missing = [f for f in expected if f not in got_set]
    extra = [f for f in got if f not in expected_set]
    if missing:
        problems.append(
            f"{len(missing)} contract feature(s) absent, first: {_abbrev(missing)}"
        )
    if extra:
        problems.append(f"{len(extra)} undeclared feature(s) present, first: {_abbrev(extra)}")

    if not missing and not extra and got != expected:
        # Same names, different order: silent misalignment if not caught.
        first = next(i for i, (a, b) in enumerate(zip(got, expected)) if a != b)
        problems.append(
            f"features are reordered: first divergence at index {first} "
            f"(got {got[first]!r}, contract {expected[first]!r})"
        )
    elif len(missing) == 1 and len(extra) == 1:
        problems.append(
            f"looks like a rename: {missing[0]!r} -> {extra[0]!r}"
        )

    if len(got) != len(expected):
        problems.append(f"width {len(got)} != contract width {contract.n_features}")

    if problems:
        raise TrainingSchemaError(
            "feature names do not satisfy training contract "
            f"{contract.version!r} (schema {contract.schema_id}): "
            + "; ".join(problems),
            problems=problems,
        )


def resolve_feature_schema(
    candidate: Sequence[str] | None = None,
    contract: TrainingSchemaContract | None = None,
) -> FeatureSchema:
    """Validate *candidate* and return the authoritative :class:`FeatureSchema`.

    Passing ``None`` means "use the contract", which is the correct behaviour for
    a supported run: the schema is declared, not discovered.
    """
    contract = contract or TrainingSchemaContract.current()
    if candidate is not None:
        check_feature_names(candidate, contract)
        names = tuple(candidate)
    else:
        names = tuple(contract.feature_names)
    return FeatureSchema(
        schema_version=contract.version,
        label=contract.label,
        feature_names=names,
        required_keys=contract.required_keys,
        optional_keys=contract.optional_keys,
        dtype=UNIVERSAL_SCHEMA.dtype,
        extractor=UNIVERSAL_SCHEMA.extractor,
        extractor_version=UNIVERSAL_SCHEMA.extractor_version,
        preprocessing=UNIVERSAL_SCHEMA.preprocessing,
        missing_value_policy=contract.missing_value_policy,
    )


def check_record_coverage(
    record: dict[str, object],
    contract: TrainingSchemaContract | None = None,
) -> set[str]:
    """Check one record can actually fill the contract. Return the names it covers.

    :func:`check_feature_names` proves the *declared* schema is right. This proves
    the *data* can fill it, which is the other half of P-1 and the half that
    fails silently.

    The historical loader assembled every row with ``flat.get(k, 0.0)``. That
    ``.get`` default turns any missing key into a hard zero with no signal, so a
    record with no ``histogram`` yields 68 all-zero columns and trains anyway.
    A model can be built entirely on such columns, score well on the same
    malformed data, and be worthless in production.

    So coverage is checked against the record instead of assumed. Only the
    PE-structural features of :data:`PE_STRUCTURAL_OPTIONAL` may be absent, and
    a PE record may not be missing even those.
    """
    from malguard.ml.universal_features import flatten_features

    contract = contract or TrainingSchemaContract.current()
    available = set(flatten_features(record))
    expected = set(contract.feature_names)
    missing = expected - available

    if not missing:
        return available

    general = record.get("general")
    is_pe = bool(general.get("is_pe")) if isinstance(general, dict) else False

    unexpected = missing - PE_STRUCTURAL_OPTIONAL
    if unexpected:
        raise TrainingSchemaError(
            f"record is missing {len(unexpected)} contract feature(s) that no "
            "format is allowed to omit; the flattener or the dataset changed and "
            f"this row would train on silent zeros. First: {_abbrev(sorted(unexpected))}",
            problems=[f"unfillable contract feature(s): {_abbrev(sorted(unexpected))}"],
        )

    if is_pe:
        raise TrainingSchemaError(
            f"record is flagged is_pe but is missing {len(missing)} PE-structural "
            f"feature(s) ({_abbrev(sorted(missing))}); a PE record with no section "
            "or data-directory table is malformed, not sparse",
            problems=[f"PE record missing structural features: {_abbrev(sorted(missing))}"],
        )

    return available


def build_feature_row(
    record: dict[str, object],
    contract: TrainingSchemaContract | None = None,
) -> list[float]:
    """Flatten *record* into one contract-ordered row, refusing silent zero-fill.

    This is the supported way to assemble a training matrix. It is deliberately
    not ``[flat.get(k, 0.0) for k in feature_names]``: that comprehension cannot
    distinguish "legitimately absent" from "never extracted", and the difference
    is invisible in the resulting model.
    """
    from malguard.ml.universal_features import flatten_features

    contract = contract or TrainingSchemaContract.current()
    check_record_coverage(record, contract)
    flat = flatten_features(record)
    return [float(flat.get(name, 0.0)) for name in contract.feature_names]


def resolve_output_dir(
    *,
    production_dir: Path,
    run_name: str,
    allow_production: bool = False,
    output_root: Path | None = None,
) -> Path:
    """Pick a safe output directory, refusing the production model dir.

    The historical script hardcoded ``D:/MalGuard/models`` and wrote there with
    ``joblib.dump``. A training run writing into the directory the serving path
    reads is how a candidate silently replaces a live model, so this refuses it
    unless the caller states plainly that it is doing that on purpose.
    """
    production_dir = production_dir.resolve()

    root = output_root
    env_root = os.environ.get(OUTPUT_ROOT_ENV)
    if root is None and env_root:
        root = Path(env_root)
    if root is None:
        root = production_dir.parent / "experiments"

    try:
        resolved_root = root.resolve()
    except OSError:  # pragma: no cover - unresolvable path
        resolved_root = root

    if resolved_root == production_dir or production_dir in resolved_root.parents:
        if not allow_production:
            raise UnsafeOutputPathError(
                f"refusing to write training output into the production model "
                f"directory {production_dir}: a candidate would replace a served "
                f"model. Set {OUTPUT_ROOT_ENV} to a separate directory, or pass "
                "allow_production=True if replacing a registered model is "
                "genuinely intended."
            )

    if not run_name or any(c in run_name for c in '/\\:*?"<>|'):
        raise ValueError(f"unsafe run name: {run_name!r}")
    return resolved_root / run_name


@dataclass
class SafetyReport:
    """What a training run checked before it was allowed to proceed."""

    contract_version: str
    schema_id: str
    names_id: str
    n_features: int
    output_dir: str
    production_dir: str
    wrote_to_production: bool
    declared_format: str | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "contract_version": self.contract_version,
            "schema_id": self.schema_id,
            "names_id": self.names_id,
            "n_features": self.n_features,
            "output_dir": self.output_dir,
            "production_dir": self.production_dir,
            "wrote_to_production": self.wrote_to_production,
            "declared_format": self.declared_format,
            "notes": list(self.notes),
        }
