"""Machine-readable feature-schema contract for PE models, version ``1.1.0``.

This is the contract form of ``docs/ml/CORE_FEATURE_ENGINEERING.md``. It pins the
exact PE feature names, their vector order, the dtype, the extractor, the
preprocessing step and the missing-value convention.

Relationship to v1.0.0
----------------------
``malguard.ml.universal_schema.UNIVERSAL_SCHEMA`` (v1.0.0, 231 features) is
**not** modified by this module and the three shipped models keep loading
against it unchanged. ``PE_SCHEMA`` (v1.1.0) is a second, independent contract.

The first 231 names of ``PE_FEATURE_NAMES`` are exactly ``UNIVERSAL_SCHEMA``'s
names in ``UNIVERSAL_SCHEMA``'s order, so column *i* < 231 refers to the same
underlying quantity under both contracts -- with two documented exceptions
(``timestamp`` and ``vc_0_size``/``vc_1_size``), where v1.1.0 repairs an
extractor bug that made the v1.0.0 column identically zero. Everything from
index 231 onward is new in v1.1.0.

Nothing in this module is derived from the training data. The name list is
computed from the same constant vocabularies
(:mod:`malguard.ml.pe_features`) that the flattener uses, so a flag added to a
vocabulary automatically appears in both and they cannot drift apart.
"""

from __future__ import annotations

from malguard.ml.pe_features import (
    API_CATEGORIES,
    COFF_CHARACTERISTIC_FLAGS,
    DLL_CATEGORIES,
    DLL_CHARACTERISTIC_FLAGS,
    DOS_HEADER_FIELDS,
    EXTRACTOR_NAME,
    EXTRACTOR_VERSION,
    FEATURE_DTYPE,
    OPTIONAL_HEADER_SCALARS,
    PE_SCHEMA_LABEL,
    PE_SCHEMA_VERSION,
    SECTION_PROPERTY_FLAGS,
    SECTION_SLOTS,
    required_pe_feature_keys,
    safe_float,
)
from malguard.ml.schema import FeatureSchema
from malguard.ml.universal_schema import FEATURE_NAMES as UNIVERSAL_FEATURE_NAMES

#: How a raw ``thrember`` record becomes a model input value under 1.1.0.
PREPROCESSING = (
    "thrember.PEFeatureExtractor.raw_features(bytes) -> "
    "malguard.ml.pe_features.flatten_pe_features() -> "
    "safe_float() coercion to float64 -> "
    "vector assembled in PE_FEATURE_NAMES order"
)

#: Exactly how absent values are handled.
MISSING_VALUE_POLICY = (
    "required keys must be present and numeric or the vector is rejected; "
    "documented optional keys are filled with 0.0, matching the zero-fill the "
    "training pipeline applied to the same keys"
)


def _new_feature_names() -> tuple[str, ...]:
    """Names introduced by v1.1.0, in contract order.

    Derived from the vocabularies rather than written out by hand: a flag added
    to :data:`~malguard.ml.pe_features.COFF_CHARACTERISTIC_FLAGS` shows up in the
    contract and in the flattener at the same time, so the two cannot disagree
    about what the schema contains.
    """
    names: list[str] = []

    # Group 1 -- COFF file characteristics. v1.0.0 dropped the whole list.
    names += [f"cc_{flag}" for flag in COFF_CHARACTERISTIC_FLAGS]

    # Group 2 -- DLL characteristics. v1.0.0 kept only len(list).
    names += [f"dc_{flag}" for flag in DLL_CHARACTERISTIC_FLAGS]

    # Group 3 -- COFF scalars v1.0.0 skipped.
    names += [
        "coff_number_of_symbols",
        "coff_sizeof_optional_header",
        "coff_pointer_to_symbol_table",
    ]

    # Group 4 -- the DOS header, ignored wholesale by v1.0.0.
    names += [f"dos_{field}" for field in DOS_HEADER_FIELDS]

    # Group 5 -- optional-header scalars v1.0.0 skipped.
    names += [f"pe_{field}" for field in OPTIONAL_HEADER_SCALARS]

    # Group 6 -- per-section detail.
    #
    # v1.0.0's contract declares only sec_0/sec_1 and vc_0/vc_1 even though its
    # own flattener emits five section slots, so slots 2..4 were silently
    # discarded before vectorisation. Declaring them here means the v1.1.0
    # flattener's output and the contract agree; columns 0..230 are unaffected.
    names += [
        name
        for i in range(2, SECTION_SLOTS)
        for name in (f"sec_{i}_size", f"sec_{i}_entropy", f"vc_{i}_size")
    ]
    names.append("pe_entry_section_is_standard")
    for i in range(SECTION_SLOTS):
        names += [
            f"sec_{i}_size_ratio",
            f"sec_{i}_vsize_ratio",
            f"sec_{i}_name_is_standard",
            f"sec_{i}_vsize_over_size",
        ]
        names += [f"sec_{i}_{flag.lower()}" for flag in SECTION_PROPERTY_FLAGS]

    # Group 7 -- overlay. v1.0.0 kept the size only.
    names += ["overlay_size_ratio", "overlay_entropy"]

    # Group 8 -- the Authenticode fields v1.0.0 did not read.
    names += [
        "ac_empty_program_name",
        "ac_no_countersigner",
        "ac_chain_max_depth",
        "ac_signing_time_diff",
        "ac_has_signature",
        "ac_latest_signing_time",
    ]

    # Group 9 -- Rich header content. v1.0.0 kept the list length only.
    names += ["rich_tool_variety", "rich_compid_min", "rich_compid_max"]

    # Group 10 -- warning identities rather than a bare count.
    names.append("num_distinct_pe_warnings")

    # Group 11 -- import-table shape and API capability categories. v1.0.0
    # reduced the whole import table to two counts.
    names += [
        "imports_max_dll_funcs",
        "imports_mean_dll_funcs",
        "imports_syscall_like_count",
        "dll_unusual_ratio",
    ]
    names += list(DLL_CATEGORIES)
    names += list(API_CATEGORIES)

    # Group 12 -- cross-field timestamp consistency.
    names += [
        "timestamp_is_zero",
        "timestamp_after_signing",
        "timestamp_in_future",
        "timestamp_before_2000",
    ]

    return tuple(names)


#: The v1.0.0 names, unchanged and in v1.0.0 order, followed by the v1.1.0
#: additions. Column indices 0..230 are positionally identical to
#: ``UNIVERSAL_SCHEMA.feature_names``; 231 onward are new.
NEW_FEATURE_NAMES: tuple[str, ...] = _new_feature_names()

#: The ordered model input for schema ``1.1.0``.
FEATURE_NAMES: tuple[str, ...] = tuple(UNIVERSAL_FEATURE_NAMES) + NEW_FEATURE_NAMES

#: Keys the extractor emits for any input at all, including ``{}``.
REQUIRED_KEYS: frozenset[str] = required_pe_feature_keys()

#: Documented optional keys -- present only when the backing sub-structure
#: exists in the record (e.g. ``sec_4_*`` only for a PE with 5+ sections).
OPTIONAL_KEYS: frozenset[str] = frozenset(FEATURE_NAMES) - REQUIRED_KEYS

#: Models written against this contract. Deliberately empty for now: the first
#: model fitted under 1.1.0 lives under ``experiments/`` and is not activated,
#: so nothing here claims compatibility with a production artifact.
COMPATIBLE_MODELS: tuple[str, ...] = ()

PE_SCHEMA = FeatureSchema(
    schema_version=PE_SCHEMA_VERSION,
    label=PE_SCHEMA_LABEL,
    feature_names=FEATURE_NAMES,
    required_keys=REQUIRED_KEYS,
    optional_keys=OPTIONAL_KEYS,
    dtype=FEATURE_DTYPE,
    extractor=EXTRACTOR_NAME,
    extractor_version=EXTRACTOR_VERSION,
    preprocessing=PREPROCESSING,
    missing_value_policy=MISSING_VALUE_POLICY,
    compatible_models=COMPATIBLE_MODELS,
)


def describe() -> str:
    """One-paragraph human summary, used by the training entrypoint banner."""
    return (
        f"schema {PE_SCHEMA.schema_version} (id {PE_SCHEMA.schema_id}) "
        f"for analyzer '{PE_SCHEMA.label}': {len(FEATURE_NAMES)} features "
        f"({len(UNIVERSAL_FEATURE_NAMES)} inherited from v1.0.0, "
        f"{len(NEW_FEATURE_NAMES)} new), {len(REQUIRED_KEYS)} required, "
        f"{len(OPTIONAL_KEYS)} optional, dtype {PE_SCHEMA.dtype}"
    )


def optional_group_table() -> list[tuple[str, int]]:
    """``(group label, number of optional keys)`` for documentation."""
    groups: dict[str, int] = {}
    for key in sorted(OPTIONAL_KEYS):
        if key.startswith(("hist_", "bent_", "pdist_", "dd_")):
            label = "density vectors"
        elif key.startswith(("sec_", "vc_")):
            label = "per-section"
        elif key.startswith("str_"):
            label = "string keywords"
        else:
            label = "record-dependent scalars"
        groups[label] = groups.get(label, 0) + 1
    return sorted(groups.items())


def feature_group(name: str) -> str:
    """Which provenance group a feature belongs to.

    Used to report *group* importance rather than a 373-row table, which is the
    only way to answer the question that matters about the new features: did the
    groups added in v1.1.0 carry signal, or did they pad the vector?
    """
    if name.startswith("cc_"):
        return "coff_characteristics"
    if name.startswith("dc_"):
        return "dll_characteristics"
    if name.startswith("dos_"):
        return "dos_header"
    if name.startswith("sec_") or name.startswith("vc_"):
        if name.endswith("_size_ratio") or name.endswith("_vsize_ratio"):
            return "section_ratios"
        if name.endswith("_name_is_standard"):
            return "section_naming"
        if name.endswith("_vsize_over_size"):
            return "section_ratios"
        if name.endswith(("_mem_execute", "_mem_write", "_cnt_uninitialized_data")):
            return "section_permissions"
        if name.endswith(("_size", "_entropy")):
            return "section_shape"
        return "section_other"
    if name.startswith("pe_"):
        return "optional_header"
    if name.startswith("coff_"):
        return "coff_scalars"
    if name.startswith("overlay_"):
        return "overlay"
    if name.startswith("ac_"):
        return "authenticode"
    if name.startswith("rich_"):
        return "rich_header"
    if name.startswith("api_"):
        return "import_api_categories"
    if name.startswith("dll_"):
        return "import_dll_categories"
    if name.startswith("imports_"):
        return "import_shape"
    if name.startswith("timestamp_"):
        return "timestamp_consistency"
    if name.startswith("hist_"):
        return "byte_histogram"
    if name.startswith("bent_"):
        return "byte_entropy"
    if name.startswith("pdist_"):
        return "printable_distribution"
    if name.startswith("str_"):
        return "string_keywords"
    if name.startswith("dd_"):
        return "data_directories"
    if name.startswith("dll_chars"):
        return "dll_characteristics"
    return "inherited_scalar"


#: Groups introduced by v1.1.0. Anything not listed here is inherited from
#: v1.0.0, which is what makes "did the new features help" answerable at all.
NEW_FEATURE_GROUPS: tuple[str, ...] = (
    "coff_characteristics",
    "dll_characteristics",
    "coff_scalars",
    "dos_header",
    "optional_header",
    "section_ratios",
    "section_permissions",
    "section_naming",
    "section_other",
    "overlay",
    "authenticode",
    "rich_header",
    "import_api_categories",
    "import_dll_categories",
    "import_shape",
    "timestamp_consistency",
)

#: Which of those groups are wholly new in v1.1.0 rather than repaired or
#: extended. ``section_shape`` and ``dll_characteristics`` both existed as a
#: single collapsed column in v1.0.0, so a share attributed to them is not new
#: information.
GROUP_CONTAINS_NEW_FEATURES: frozenset[str] = frozenset(NEW_FEATURE_GROUPS)


def group_feature_counts() -> dict[str, int]:
    """``group -> number of features``, for the whole contract."""
    counts: dict[str, int] = {}
    for name in FEATURE_NAMES:
        counts[feature_group(name)] = counts.get(feature_group(name), 0) + 1
    return dict(sorted(counts.items()))


__all__ = [
    "COMPATIBLE_MODELS",
    "EXTRACTOR_NAME",
    "EXTRACTOR_VERSION",
    "FEATURE_DTYPE",
    "FEATURE_NAMES",
    "GROUP_CONTAINS_NEW_FEATURES",
    "MISSING_VALUE_POLICY",
    "NEW_FEATURE_GROUPS",
    "NEW_FEATURE_NAMES",
    "OPTIONAL_KEYS",
    "PE_SCHEMA",
    "PREPROCESSING",
    "REQUIRED_KEYS",
    "describe",
    "feature_group",
    "group_feature_counts",
    "optional_group_table",
    "safe_float",
]
