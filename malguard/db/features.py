"""Optional, versioned persistence of extracted feature vectors.

M7 does **not** make feature storage the default, and the reason is not caution
for its own sake. A feature vector is a large, derived artefact. Nothing in the
shipped application reads one: predictions are computed from the in-memory
vector and then discarded, and the only thing a stored vector would enable is a
SHAP background distribution. M6 deliberately ships a disclosed zero-feature
baseline instead, because a background distribution assembled from whatever files
happen to have been uploaded would carry selection bias, privacy exposure and
label noise, and would then silently change every explanation the system emits.

So this module is built and off by default. When an operator turns it on, a
stored vector is:

* **ordered, not a dict.** ``values`` is a JSON array in the exact order of the
  feature schema it references, because a dict would let the ordering drift from
  the schema that defines it.
* **anchored to a schema row.** The names live once, in
  :class:`~malguard.db.models.feature_schema.FeatureSchema`, together with the
  extractor version and a digest over the ordered names. Two vectors are
  comparable only when they point at the same schema.
* **refused rather than coerced.** A vector whose length or names disagree with
  the schema is not stored, and the reason is returned. Storing a misaligned
  vector would be worse than storing none, because it would later look
  comparable to a correct one.
* **bounded.** Retention is enforced by age and by count, oldest first.

No file contents are ever stored here, and no verdict is derived from a stored
vector.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any, cast

from sqlalchemy import delete, func, select
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload

from config.settings import settings
from malguard.common.utils.logger import get_logger
from malguard.db.models.analysis import Analysis
from malguard.db.models.feature_schema import (
    FeatureSchema,
    FeatureVector,
    names_digest,
    vector_digest,
)
from malguard.db.session import session_scope

logger = get_logger("db.features")


class FeatureStorageDisabled(RuntimeError):
    """Raised when a caller demands a write while storage is switched off."""


class SchemaIncompatible(ValueError):
    """The vector does not match the schema it was offered against."""


def is_enabled() -> bool:
    return bool(settings.feature_storage_enabled)


# --------------------------------------------------------------------- schema


def ensure_feature_schema(
    *,
    schema_id: str,
    extractor_version: str,
    feature_names: Sequence[str],
    description: str | None = None,
) -> FeatureSchema:
    """Register a feature schema, or return the row that already describes it.

    Idempotent on ``schema_id``: re-registering the same contract is a no-op
    rather than a duplicate, so a deployment that re-runs registration on every
    start does not accumulate rows.
    """
    names = [str(name) for name in feature_names]
    if not names:
        raise ValueError("cannot register a feature schema with no feature names")
    digest = names_digest(names)
    with session_scope() as db:
        existing = (
            db.execute(select(FeatureSchema).where(FeatureSchema.schema_id == schema_id))
            .scalars()
            .first()
        )
        if existing is not None:
            if existing.names_digest != digest:
                # The same schema id now describes a different ordered name list.
                # That is precisely what M3's order-sensitive id exists to make
                # impossible, so treat it as corruption rather than updating.
                raise SchemaIncompatible(
                    f"feature schema {schema_id} is already registered with a "
                    f"different feature order; refusing to redefine it"
                )
            return existing
        row = FeatureSchema.build(
            schema_id=schema_id,
            extractor_version=extractor_version,
            feature_names=names,
            description=description,
        )
        db.add(row)
        try:
            db.flush()
        except IntegrityError:
            # Another process registered the same schema concurrently. Its row is
            # as correct as ours, so adopt it.
            db.rollback()
            with session_scope() as retry:
                found = (
                    retry.execute(select(FeatureSchema).where(FeatureSchema.schema_id == schema_id))
                    .scalars()
                    .first()
                )
                if found is None:  # pragma: no cover - lost race twice
                    raise
                return found
        return row


def get_feature_schema(schema_id: str) -> FeatureSchema | None:
    with session_scope() as db:
        return (
            db.execute(select(FeatureSchema).where(FeatureSchema.schema_id == schema_id))
            .scalars()
            .first()
        )


# -------------------------------------------------------------------- writing


def store_feature_vector(
    *,
    analysis_id: str,
    features: Mapping[str, Any],
    model_name: str,
    model_version: str,
    schema_id: str,
    extractor_version: str,
    feature_names: Sequence[str],
) -> FeatureVector:
    """Persist one extracted vector, if storage is enabled.

    Raises :class:`FeatureStorageDisabled` when the setting is off, so a caller
    cannot believe a vector was saved when it was not. Callers that treat
    storage as best-effort should check :func:`is_enabled` first.
    """
    if not is_enabled():
        raise FeatureStorageDisabled(
            "feature storage is disabled; enable MALGUARD_FEATURE_STORAGE_ENABLED "
            "to persist vectors (see docs/ml/FEATURE_STORAGE.md)"
        )

    names = [str(name) for name in feature_names]
    if settings.feature_storage_require_schema_match:
        _require_exact_match(features, names)

    ordered = [_coerce(features[name], name) for name in names]
    digest = vector_digest(ordered)

    with session_scope() as db:
        analysis = (
            db.execute(select(Analysis).where(Analysis.external_id == analysis_id))
            .scalars()
            .first()
        )
        if analysis is None:
            raise KeyError(f"no such analysis: {analysis_id}")

        schema = (
            db.execute(select(FeatureSchema).where(FeatureSchema.schema_id == schema_id))
            .scalars()
            .first()
        )
        if schema is None:
            schema = FeatureSchema.build(
                schema_id=schema_id,
                extractor_version=extractor_version,
                feature_names=names,
                description="registered implicitly by feature storage",
            )
            db.add(schema)
            db.flush()
        elif schema.feature_count != len(ordered) or schema.extractor_version != extractor_version:
            raise SchemaIncompatible(
                f"vector has {len(ordered)} values from extractor "
                f"{extractor_version!r}, but schema {schema_id} describes "
                f"{schema.feature_count} values from {schema.extractor_version!r}"
            )

        row = FeatureVector(
            analysis_id=analysis.id,
            feature_schema_id=schema.id,
            model_name=model_name,
            model_version=model_version,
            extractor_version=extractor_version,
            feature_count=len(ordered),
            values=ordered,
            values_digest=digest,
        )
        db.add(row)
        db.flush()

    prune()
    return row


def _require_exact_match(features: Mapping[str, Any], names: list[str]) -> None:
    expected = set(names)
    provided = set(features)
    missing = [name for name in names if name not in provided]
    if missing:
        raise SchemaIncompatible(
            f"vector is missing {len(missing)} of {len(names)} schema features "
            f"(first: {missing[:3]}); refusing to store a padded vector"
        )
    extra = sorted(provided - expected)
    if extra:
        raise SchemaIncompatible(
            f"vector carries {len(extra)} feature(s) absent from the schema "
            f"(first: {extra[:3]}); refusing to store an unaligned vector"
        )


def _coerce(value: Any, name: str) -> float:
    """Coerce one feature to a float, refusing rather than guessing.

    A string that is not numeric, or a nested structure, raises. Writing
    ``0.0`` for an unparseable feature would make the stored vector look
    complete while silently discarding a real extraction problem.
    """
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        return float(value)
    raise SchemaIncompatible(
        f"feature {name!r} is {type(value).__name__}, not a number; "
        f"refusing to store a vector with a guessed value"
    )


# -------------------------------------------------------------------- reading


def get_feature_vector(analysis_id: str) -> FeatureVector | None:
    with session_scope() as db:
        return (
            db.execute(
                select(FeatureVector)
                .join(Analysis, Analysis.id == FeatureVector.analysis_id)
                .where(Analysis.external_id == analysis_id)
                .options(selectinload(FeatureVector.schema))
                .order_by(FeatureVector.created_at.desc())
            )
            .scalars()
            .first()
        )


def list_feature_vectors(analysis_id: str) -> list[FeatureVector]:
    with session_scope() as db:
        return list(
            db.execute(
                select(FeatureVector)
                .join(Analysis, Analysis.id == FeatureVector.analysis_id)
                .where(Analysis.external_id == analysis_id)
                # Eager, because these rows outlive the session that loaded them:
                # ``vector_as_mapping`` needs ``schema.feature_names``, and a lazy
                # load on a detached instance raises rather than returning it.
                .options(selectinload(FeatureVector.schema))
                .order_by(FeatureVector.created_at.asc())
            )
            .scalars()
            .all()
        )


def vector_as_mapping(vector: FeatureVector) -> dict[str, float]:
    """Rehydrate a stored vector against its schema's names.

    Raises if the stored length disagrees with the schema, which would mean the
    row and its reference have drifted apart.
    """
    names = list(vector.schema.feature_names)
    if len(names) != len(vector.values):
        raise SchemaIncompatible(
            f"stored vector has {len(vector.values)} values but its schema names "
            f"{len(names)} features"
        )
    return dict(zip(names, vector.values, strict=True))


def verify_round_trip(vector: FeatureVector) -> bool:
    """Whether a stored vector still hashes to the digest recorded with it.

    Used by the tests and by the recovery tooling to prove a restore was
    lossless.
    """
    return vector_digest(list(vector.values)) == vector.values_digest


# ------------------------------------------------------------------- retention


def prune() -> dict[str, int]:
    """Enforce the configured retention limits, oldest first.

    Two independent limits, because they answer different questions: the age cap
    is a retention policy, the count cap is a size bound. Either can be disabled
    with ``0``.
    """
    removed_age = 0
    removed_count = 0
    with session_scope() as db:
        cutoff: datetime | None = None
        days = settings.feature_retention_days
        if days and days > 0:
            cutoff = datetime.now(timezone.utc) - timedelta(days=days)
            aged = cast(
                CursorResult[Any],
                db.execute(delete(FeatureVector).where(FeatureVector.created_at < cutoff)),
            )
            removed_age = aged.rowcount or 0

        cap = settings.feature_storage_max_vectors
        if cap and cap > 0:
            total = int(db.execute(select(func.count()).select_from(FeatureVector)).scalar_one())
            surplus = total - cap
            if surplus > 0:
                oldest = (
                    db.execute(
                        select(FeatureVector.id)
                        .order_by(FeatureVector.created_at.asc())
                        .limit(surplus)
                    )
                    .scalars()
                    .all()
                )
                if oldest:
                    surplus_delete = cast(
                        CursorResult[Any],
                        db.execute(delete(FeatureVector).where(FeatureVector.id.in_(oldest))),
                    )
                    removed_count = surplus_delete.rowcount or 0

    if removed_age or removed_count:
        logger.info(
            "pruned %d feature vector(s) by age and %d by count cap",
            removed_age,
            removed_count,
        )
    return {"by_age": removed_age, "by_count": removed_count}


def stats() -> dict[str, Any]:
    with session_scope() as db:
        total = int(db.execute(select(func.count()).select_from(FeatureVector)).scalar_one())
        schemas = int(db.execute(select(func.count()).select_from(FeatureSchema)).scalar_one())
        oldest = db.execute(select(func.min(FeatureVector.created_at))).scalar()
    return {
        "enabled": is_enabled(),
        "vectors": total,
        "schemas": schemas,
        "oldest_vector_at": oldest.isoformat() if oldest else None,
        "max_vectors": settings.feature_storage_max_vectors,
        "retention_days": settings.feature_retention_days,
    }
