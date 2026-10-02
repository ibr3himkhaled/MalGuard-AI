"""Feature schemas and the optional feature vectors derived from them.

Three ideas are separated here that M6 had to conflate:

**FeatureSchema**
    An immutable, versioned list of feature names in a fixed order, plus the
    extractor version that produces it and a content hash over the names. The
    names are stored once here rather than repeated in every vector, so a vector
    is a list of numbers plus a reference, and two vectors are comparable only
    if they point at the same schema row.

**FeatureVector**
    An optional, derived artefact: the ordered values for one analysis. It is
    never a source of truth for a verdict, it never holds file contents, and
    storing it is off by default. Compatibility with
    :class:`FeatureSchema` is checked on write (length and, when known, the
    schema id), because a silently misaligned vector is worse than no vector.

**ShapBackgroundDataset**
    A *registry* for a future, validated background distribution. M7
    deliberately does not implement the sampling: a background distribution
    built from arbitrary production uploads would carry selection bias, privacy
    exposure and label noise, and would then silently change every explanation
    the system emits. The table exists so such a dataset is versioned and
    auditable when someone does build one properly, and so the current
    zero-feature baseline remains the documented, honest default.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, utcnow

#: Lifecycle of a background dataset. A dataset must reach ``validated``
#: before any explanation is allowed to reference it.
BACKGROUND_STATUSES = ("draft", "validated", "rejected", "superseded")

#: Statuses that make a dataset usable as a SHAP baseline. Anything else must
#: not be referenced by an explanation.
BACKGROUND_USABLE = frozenset({"validated"})


def names_digest(feature_names: list[str]) -> str:
    """Content hash over an ordered feature-name list.

    Order is part of the identity: the same names in a different order describe
    a different vector space, so the digest is taken over the sequence, not the
    set.
    """
    joined = "\n".join(feature_names)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


class FeatureSchema(Base, TimestampMixin):
    __tablename__ = "feature_schemas"
    __table_args__ = (
        CheckConstraint("feature_count > 0", name="feature_count_positive"),
        CheckConstraint(
            "status IN ('draft', 'validated', 'rejected', 'superseded')",
            name="status_is_known",
        ),
        UniqueConstraint("schema_id", name="uq_feature_schemas_schema_id"),
        Index("ix_feature_schemas_names_digest", "names_digest"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    #: The identifier quoted in a prediction's provenance, e.g. the M3 schema id.
    schema_id: Mapped[str] = mapped_column(String(128), nullable=False)
    extractor_version: Mapped[str] = mapped_column(String(64), nullable=False)
    feature_count: Mapped[int] = mapped_column(Integer, nullable=False)
    #: The authoritative, ordered names. This row is the immutable reference.
    feature_names: Mapped[list] = mapped_column(JSON, nullable=False)
    names_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="validated")
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    vectors = relationship("FeatureVector", back_populates="schema")
    background_datasets = relationship("ShapBackgroundDataset", back_populates="schema")

    @classmethod
    def build(
        cls,
        schema_id: str,
        extractor_version: str,
        feature_names: list[str],
        description: str | None = None,
    ) -> "FeatureSchema":
        """Create a schema row and its names digest from an ordered name list."""
        if not feature_names:
            raise ValueError("a feature schema needs at least one feature name")
        return cls(
            schema_id=schema_id,
            extractor_version=extractor_version,
            feature_count=len(feature_names),
            feature_names=list(feature_names),
            names_digest=names_digest(feature_names),
            description=description,
        )


class FeatureVector(Base, TimestampMixin):
    """One extracted feature vector, stored only when explicitly enabled.

    ``values`` is a JSON array, never a dict: a dict would lose the ordering
    that the schema defines and make the row self-describing in a way that
    disagrees with the schema it points at.
    """

    __tablename__ = "feature_vectors"
    __table_args__ = (
        CheckConstraint("feature_count > 0", name="feature_count_positive"),
        # The agreement between ``values`` and ``feature_count`` is enforced in
        # :func:`malguard.db.features.store_feature_vector`, not here. There is
        # no array-length expression that both SQLite and PostgreSQL support at
        # the versions this project targets (``json_array_length`` only landed
        # in SQLite 3.45), and a check constraint that silently fails to be
        # created on one engine is worse than a check in one tested place.
        Index("ix_feature_vectors_schema_created", "feature_schema_id", "created_at"),
        Index("ix_feature_vectors_created", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False, index=True
    )
    feature_schema_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("feature_schemas.id"), nullable=False
    )

    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    model_version: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Denormalised from the schema so a row is diagnosable without a join.
    extractor_version: Mapped[str] = mapped_column(String(64), nullable=False)
    feature_count: Mapped[int] = mapped_column(Integer, nullable=False)
    values: Mapped[list] = mapped_column(JSON, nullable=False)
    extracted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    #: Hash of the ordered values, so a round trip can be proven lossless.
    values_digest: Mapped[str] = mapped_column(String(64), nullable=False)

    analysis = relationship("Analysis", back_populates="feature_vectors")
    schema = relationship("FeatureSchema", back_populates="vectors")

    def compatible_with(self, schema: FeatureSchema) -> bool:
        """Whether these values can be compared against ``schema``."""
        return (
            schema.feature_count == self.feature_count
            and schema.extractor_version == self.extractor_version
        )


class ShapBackgroundDataset(Base, TimestampMixin):
    """Registry for a validated SHAP background distribution.

    Deliberately inert. M7 records the *contract* -- what must be true before a
    background distribution may influence an explanation -- and stores rows
    when such a dataset is produced, but no code path here builds one from
    uploads or serves one to the explainer. Explanations continue to use the
    disclosed zero-feature baseline that M6 shipped.
    """

    __tablename__ = "shap_background_datasets"
    __table_args__ = (
        CheckConstraint(
            "status IN ('draft', 'validated', 'rejected', 'superseded')",
            name="status_is_known",
        ),
        CheckConstraint("sample_count >= 0", name="sample_count_non_negative"),
        CheckConstraint(
            "status <> 'validated' OR (selection_rationale IS NOT NULL "
            "AND selection_rationale <> '')",
            name="validated_needs_rationale",
        ),
        UniqueConstraint("name", "version", name="uq_background_name"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    feature_schema_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("feature_schemas.id"), nullable=False
    )
    model_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("model_metadata.id"), nullable=True
    )
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    #: Where the samples came from. Required before a dataset may be validated:
    #: an unattributed sample set is not reviewable.
    source_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Why these samples and not others. Required for ``validated`` by a CHECK.
    selection_rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Known biases, e.g. "drawn from a single source; class balance unrepresentative".
    known_biases: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="draft"
    )
    validated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    validated_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    #: False until someone decides explanations may reference this. Nothing reads
    #: this flag today; it exists so enabling it is a deliberate, visible change.
    usable_for_explanations: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )

    schema = relationship("FeatureSchema", back_populates="background_datasets")
    model = relationship("ModelMetadata", back_populates="background_datasets")

    @property
    def is_usable(self) -> bool:
        return self.status in BACKGROUND_USABLE


def vector_digest(values: list[float]) -> str:
    """Stable digest over an ordered numeric vector.

    ``repr`` of a float round-trips exactly in Python 3, so this detects any
    reordering or precision loss without depending on a lossy text format.
    """
    joined = ",".join(repr(float(v)) for v in values)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()
