"""Dedicated feature contracts for the five archive-format AI/ML candidates.

Each archive format gets its own independent schema contract. Feature names are
prefixed with the format (``zip_``, ``rar_``, ``sevenzip_``, ``tar_``,
``gzip_``) so the engine binds a model to its contract by exact feature names --
a ZIP artifact can never silently bind to the RAR contract.

The schemas share the low-level bounded archive walk in
``malguard.analyzers.archive.features`` (a parser, not a model) while their
contracts remain independent. No format shares a model with another.

Values are always present, always finite, and always float64. Each extractor
emits a measured zero for an absent structure; it never emits a missing key.
"""

from __future__ import annotations

from typing import Any

from malguard.ml.schema import FeatureSchema

SCHEMA_VERSION = "1.0.0"
EXTRACTOR_VERSION = "1.0.0"
FEATURE_DTYPE = "float64"

PREPROCESSING = (
    "path -> bounded structural identification (magic bytes, never extension "
    "alone) -> bounded per-format archive header/metadata walk (no member "
    "executed, no unbounded extraction) -> normalized counts, booleans and "
    "log1p(count) for unbounded counts -> fixed-order float64 vector"
)
MISSING_VALUE_POLICY = (
    "every key in each contract is always present and finite; an unreadable or "
    "unsupported archive yields measured zeros and archive_readable=0, never an "
    "absent key"
)

# ---------------------------------------------------------------------------
# ZIP feature contract
# ---------------------------------------------------------------------------
ZIP_FEATURE_NAMES: tuple[str, ...] = (
    "zip_archive_readable",
    "zip_entry_count",
    "zip_directory_count",
    "zip_file_count",
    "zip_encrypted_entry_count",
    "zip_executable_entry_count",
    "zip_script_entry_count",
    "zip_nested_archive_count",
    "zip_max_compressed_size",
    "zip_max_declared_size",
    "zip_total_declared_size_log1p",
    "zip_total_compressed_size_log1p",
    "zip_compression_ratio",
    "zip_zip64_used",
    "zip_data_descriptor_count",
    "zip_duplicate_filename_count",
    "zip_absolute_path_count",
    "zip_path_traversal_count",
    "zip_suspicious_filename_score",
    "zip_has_executable",
    "zip_has_script",
    "zip_limits_truncated",
    "zip_file_size_log1p",
)

# ---------------------------------------------------------------------------
# RAR feature contract
# ---------------------------------------------------------------------------
RAR_FEATURE_NAMES: tuple[str, ...] = (
    "rar_archive_readable",
    "rar_version_rar5",
    "rar_entry_count",
    "rar_directory_count",
    "rar_file_count",
    "rar_encrypted_entry_count",
    "rar_solid_archive",
    "rar_header_encrypted",
    "rar_max_compressed_size",
    "rar_max_declared_size",
    "rar_total_declared_size_log1p",
    "rar_total_compressed_size_log1p",
    "rar_compression_ratio",
    "rar_recovery_record_present",
    "rar_duplicate_filename_count",
    "rar_absolute_path_count",
    "rar_path_traversal_count",
    "rar_suspicious_filename_score",
    "rar_has_executable",
    "rar_has_script",
    "rar_limits_truncated",
    "rar_file_size_log1p",
)

# ---------------------------------------------------------------------------
# 7-Zip feature contract
# ---------------------------------------------------------------------------
SEVENZIP_FEATURE_NAMES: tuple[str, ...] = (
    "sevenzip_archive_readable",
    "sevenzip_entry_count",
    "sevenzip_directory_count",
    "sevenzip_file_count",
    "sevenzip_encrypted_entry_count",
    "sevenzip_solid_archive",
    "sevenzip_max_compressed_size",
    "sevenzip_max_declared_size",
    "sevenzip_total_declared_size_log1p",
    "sevenzip_total_compressed_size_log1p",
    "sevenzip_compression_ratio",
    "sevenzip_coder_count",
    "sevenzip_folder_count",
    "sevenzip_stream_count",
    "sevenzip_duplicate_filename_count",
    "sevenzip_absolute_path_count",
    "sevenzip_path_traversal_count",
    "sevenzip_suspicious_filename_score",
    "sevenzip_has_executable",
    "sevenzip_has_script",
    "sevenzip_limits_truncated",
    "sevenzip_file_size_log1p",
)

# ---------------------------------------------------------------------------
# TAR feature contract
# ---------------------------------------------------------------------------
TAR_FEATURE_NAMES: tuple[str, ...] = (
    "tar_archive_readable",
    "tar_entry_count",
    "tar_directory_count",
    "tar_file_count",
    "tar_symlink_count",
    "tar_hardlink_count",
    "tar_pax_header_count",
    "tar_gnu_longname_count",
    "tar_sparse_file_count",
    "tar_duplicate_name_count",
    "tar_absolute_path_count",
    "tar_path_traversal_count",
    "tar_max_declared_size",
    "tar_total_declared_size_log1p",
    "tar_suspicious_filename_score",
    "tar_has_executable",
    "tar_has_script",
    "tar_limits_truncated",
    "tar_file_size_log1p",
)

# ---------------------------------------------------------------------------
# GZIP feature contract
# ---------------------------------------------------------------------------
GZIP_FEATURE_NAMES: tuple[str, ...] = (
    "gzip_archive_readable",
    "gzip_decompresses",
    "gzip_inner_is_tar",
    "gzip_concatenated_member_count",
    "gzip_header_flag_fname",
    "gzip_header_flag_comment",
    "gzip_header_flag_crc",
    "gzip_max_member_size",
    "gzip_total_declared_size_log1p",
    "gzip_compression_ratio",
    "gzip_suspicious_filename_score",
    "gzip_limits_truncated",
    "gzip_file_size_log1p",
)


def _schema(
    *,
    label: str,
    names: tuple[str, ...],
    extractor: str,
) -> FeatureSchema:
    return FeatureSchema(
        schema_version=SCHEMA_VERSION,
        label=label,
        feature_names=names,
        required_keys=frozenset(names),
        optional_keys=frozenset(),
        dtype=FEATURE_DTYPE,
        extractor=extractor,
        extractor_version=EXTRACTOR_VERSION,
        preprocessing=PREPROCESSING,
        missing_value_policy=MISSING_VALUE_POLICY,
        compatible_models=(f"{label}_candidate",),
    )


ZIP_SCHEMA = _schema(
    label="zip",
    names=ZIP_FEATURE_NAMES,
    extractor="malguard.ml.archive_zip_features.extract_zip_features",
)

RAR_SCHEMA = _schema(
    label="rar",
    names=RAR_FEATURE_NAMES,
    extractor="malguard.ml.archive_rar_features.extract_rar_features",
)

SEVENZIP_SCHEMA = _schema(
    label="sevenzip",
    names=SEVENZIP_FEATURE_NAMES,
    extractor="malguard.ml.archive_7z_features.extract_sevenzip_features",
)

TAR_SCHEMA = _schema(
    label="tar",
    names=TAR_FEATURE_NAMES,
    extractor="malguard.ml.archive_tar_features.extract_tar_features",
)

GZIP_SCHEMA = _schema(
    label="gzip",
    names=GZIP_FEATURE_NAMES,
    extractor="malguard.ml.archive_gzip_features.extract_gzip_features",
)

ARCHIVE_SCHEMAS: tuple[FeatureSchema, ...] = (
    ZIP_SCHEMA,
    RAR_SCHEMA,
    SEVENZIP_SCHEMA,
    TAR_SCHEMA,
    GZIP_SCHEMA,
)

#: Structural format label -> the single registry target allowed to answer it.
TARGET_BY_FORMAT: dict[str, str] = {
    "zip": "zip",
    "rar": "rar",
    "7z": "sevenzip",
    "tar": "tar",
    "gzip": "gzip",
}

#: Inverse map, used by routing to reject a format candidate for the wrong
#: structural format instead of letting it compete on the generic ``archive``
#: format label.
FORMAT_BY_TARGET: dict[str, str] = {
    target: fmt for fmt, target in TARGET_BY_FORMAT.items()
}


def archive_schema_for(label: str | None) -> FeatureSchema | None:
    """The dedicated archive contract for one structural format label."""
    if not label:
        return None
    key = str(label)
    return next((schema for schema in ARCHIVE_SCHEMAS if schema.label == key), None)


def build_archive_extraction_record(
    fmt: str,
    features: dict[str, Any] | None,
    *,
    readable: bool,
    truncated: bool,
    reason: str | None = None,
) -> dict[str, Any] | None:
    """Serialized extraction envelope for one dedicated archive model vector.

    Uses the repository's existing :class:`ExtractionRecord` contract so the
    archive model input has an explicit envelope whose status and observed
    names diagnostics, coverage and the API can derive from -- rather than
    borrowing the generic archive analyzer's envelope for a different vector.
    """
    schema = archive_schema_for(fmt)
    if schema is None or not isinstance(features, dict):
        return None
    from malguard.validation.extraction import build_extraction_record

    error = None
    if not readable or truncated:
        detail = reason or (
            "archive_structure_unreadable" if not readable else "archive_extraction_truncated"
        )
        error = f"{fmt} archive extraction incomplete: {detail}"
    return build_extraction_record(
        fmt,
        features,
        contract=schema,
        error=error,
    ).as_dict()
