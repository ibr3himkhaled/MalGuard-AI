"""Versioned feature-schema contract for the experimental script ML models.

This is a *dedicated* schema for scripts. It deliberately does not reuse the
231-key PE/APK contract: scripts have no sections, imports, entropy histograms
or API call tables, so borrowing those names would produce a vector whose every
element means something different from what a PE model was trained on.

The module owns the feature names, their order and the meaning of a value. The
extractor in :mod:`malguard.ml.script_features` produces exactly these keys; a
test asserts the extractor's output is this contract, key for key and in order.

Bump ``SCHEMA_VERSION`` whenever a feature is added, removed or redefined --
``contract_schema_id`` is order- and content-sensitive, so any such change
produces a new ``schema_id`` and a model trained against the old contract will
refuse the new vector rather than silently score a different meaning.
"""

from __future__ import annotations

from malguard.ml.schema import FeatureSchema

#: Bump when the contract itself changes (new feature, new convention).
SCHEMA_VERSION = "0.1.0"

#: The extractor that produced these values.
EXTRACTOR_NAME = "malguard.ml.script_features.extract_script_features"
EXTRACTOR_VERSION = "0.1.0"

#: Every model input is a float64.
FEATURE_DTYPE = "float64"

PREPROCESSING = (
    "raw file bytes -> utf-8 decode with errors='replace' -> static lexical, "
    "entropy and pattern extraction (never executing the sample) -> "
    "safe_float() coercion to float64 -> vector assembled in FEATURE_NAMES order"
)

#: Scripts have no absent-by-design fields the way PE does, so there is nothing
#: to zero-fill: the extractor always emits every key. An empty or unreadable
#: input still yields a full vector (all measurements evaluate to 0.0), which
#: means "we measured nothing", not "we failed to look".
MISSING_VALUE_POLICY = (
    "every key in FEATURE_NAMES is always present and finite; an empty or "
    "undecodable input yields 0.0 for every measurement rather than an absent "
    "key, so no downstream code needs a zero-fill path and a missing value can "
    "never be confused with a measured zero"
)

#: File and text statistics.
FILE_STATS: tuple[str, ...] = (
    "byte_size",
    "char_count",
    "line_count",
    "avg_line_length",
    "max_line_length",
    "whitespace_ratio",
    "printable_ratio",
    "non_ascii_ratio",
)

#: Lexical statistics.
LEXICAL: tuple[str, ...] = (
    "token_count",
    "identifier_count",
    "numeric_literal_count",
    "string_literal_count",
    "comment_count",
    "comment_ratio",
    "avg_token_length",
    "unique_identifier_ratio",
)

#: Entropy and encoding indicators.
ENCODING: tuple[str, ...] = (
    "byte_entropy",
    "char_diversity",
    "base64_like_count",
    "hex_like_count",
    "long_encoded_string_count",
    "max_encoded_run_length",
    "url_count",
    "ip_address_count",
)

#: Obfuscation indicators.
OBFUSCATION: tuple[str, ...] = (
    "max_string_length",
    "escape_density",
    "char_code_count",
    "concat_count",
    "replace_chain_count",
    "short_identifier_ratio",
    "format_operator_count",
    "obfuscation_score",
)

#: Language-specific static indicators for the script type this candidate is
#: trained on. These are lexical pattern counts: nothing is resolved, imported,
#: invoked or deobfuscated.
POWERSHELL: tuple[str, ...] = (
    "ps_invoke_expression_count",
    "ps_encoded_command_count",
    "ps_download_count",
    "ps_process_exec_count",
    "ps_registry_count",
    "ps_credential_count",
    "ps_amsi_count",
    "ps_hidden_window_count",
    "ps_add_type_count",
    "ps_bypass_count",
    "ps_from_base64_count",
    "ps_error_silence_count",
    "ps_wmi_count",
    "ps_com_count",
    "ps_distinct_cmdlets",
    "ps_dangerous_cmdlet_hits",
)

#: Content-based type evidence. Kept as scores rather than a hard one-hot so a
#: non-PowerShell file scored by a PowerShell-only candidate is visible as
#: "this input is not what the model was trained on" instead of being silently
#: scored as if it were.
DETECTION: tuple[str, ...] = (
    "detect_powershell_score",
    "detect_python_score",
    "detect_batch_score",
    "detect_javascript_score",
    "detect_shell_score",
)

#: Encoding-provenance signals.
PROVENANCE_SIGNALS: tuple[str, ...] = (
    "has_shebang",
    "utf8_replacement_ratio",
)

#: The complete contract, in vector order.
FEATURE_NAMES: tuple[str, ...] = (
    FILE_STATS
    + LEXICAL
    + ENCODING
    + OBFUSCATION
    + POWERSHELL
    + DETECTION
    + PROVENANCE_SIGNALS
)

#: Every feature is a measurement, so all of them must be supplied.
REQUIRED_KEYS: frozenset[str] = frozenset(FEATURE_NAMES)

#: Models this contract was written against.
COMPATIBLE_MODELS: tuple[str, ...] = (
    "xgboost:1.0",
    "lightgbm:1.0",
    "random_forest:1.0",
)

SCRIPT_SCHEMA = FeatureSchema(
    schema_version=SCHEMA_VERSION,
    label=f"script_static_{SCHEMA_VERSION}",
    feature_names=FEATURE_NAMES,
    required_keys=REQUIRED_KEYS,
    optional_keys=frozenset(),
    dtype=FEATURE_DTYPE,
    extractor=EXTRACTOR_NAME,
    extractor_version=EXTRACTOR_VERSION,
    preprocessing=PREPROCESSING,
    missing_value_policy=MISSING_VALUE_POLICY,
    compatible_models=COMPATIBLE_MODELS,
)

#: Short order-sensitive contract id, as written into every artifact sidecar.
SCHEMA_ID = SCRIPT_SCHEMA.schema_id

#: Feature count the contract pins; a model claiming this schema must consume
#: exactly this many inputs.
FEATURE_COUNT = len(FEATURE_NAMES)
