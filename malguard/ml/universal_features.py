"""EMBER2024 feature extraction shared by training and inference.

The universal models under ``models/`` were fitted on feature vectors produced
by ``flatten_features`` in ``train_universal.py`` from raw ``thrember`` PE
features. Inference has to apply the same transformation, otherwise the vector
the model scores is not the vector it was trained on (defect C1).

Structure
---------
``safe_float`` / ``flatten_features`` below mirror ``train_universal.py``
statement for statement. ``tests/unit/test_ml/test_universal_features.py``
extracts the training implementation straight out of ``train_universal.py``
and fails if the two ever drift apart.

Missing values
--------------
``train_universal.py`` builds every row as ``flat.get(k, 0.0)`` over the
alphabetically sorted keys of the first training sample. Zero filling is
therefore part of the *training* convention, but only for keys the extractor
does not always produce. The keys produced for an empty input are the
contract's required keys (``required_feature_keys()``); anything else in the
model's feature list is optional and is filled with ``0.0`` exactly as
training did. A feature that is absent from *both* sets means the extractor
broke, and the schema guard rejects the vector.

Known deviation from training
-----------------------------
``safe_float`` maps a non-numeric string through a stable SHA-256 digest
instead of CPython's salted ``hash()`` builtin. Only two features reach that
branch with a string value -- ``machine`` and ``subsystem`` -- because those
are the only two ``thrember`` header fields emitted as strings. ``hash()`` is
seeded per interpreter process, so the values used during training are not
recoverable and would change on every service restart. The digest preserves
the training value range (``0 .. 65535``). The impact is quantified in
``docs/ml/FEATURE_SCHEMA_SPECIFICATION.md``.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import cast

import numpy as np

from malguard.common.types import FeatureVector
from malguard.common.utils.logger import get_logger

logger = get_logger(__name__)

#: Identifier of the raw-feature extractor the models were trained on.
EXTRACTOR_NAME = "thrember.PEFeatureExtractor"

#: Version of the extractor. Part of the schema contract id.
EXTRACTOR_VERSION = "thrember-0.1.0"

#: Numeric type every feature is coerced to before it reaches a model.
FEATURE_DTYPE = "float64"

#: The ``strings.string_counts`` keywords ``train_universal.py`` flattens.
_STRING_KEYWORDS: tuple[str, ...] = (
    "http://",
    "https://",
    "download",
    "password",
    "clipboard",
    "debug",
    "install",
    "internet",
    "service",
    "system",
    "process",
    "file",
    "delete",
    "exit",
    "encode",
)

#: ``header.optional`` key -> flattened feature name, in training order.
_OPTIONAL_HEADER_KEYS: tuple[tuple[str, str], ...] = (
    ("magic", "pe_magic"),
    ("subsystem", "subsystem"),
    ("dll_characteristics", "dll_chars"),
    ("image_base", "image_base"),
    ("section_alignment", "section_align"),
    ("file_alignment", "file_align"),
    ("size_of_image", "size_of_image"),
    ("size_of_headers", "size_of_headers"),
    ("checksum", "checksum"),
)

#: Public alias of :data:`_STRING_KEYWORDS`. Re-exported under a public name so
#: the v1.1.0 PE contract (``malguard.ml.pe_features``) can inherit the exact
#: same vocabulary without importing a private name. The two must stay equal --
#: ``tests/unit/test_ml/test_pe_features.py`` asserts it.
STRING_KEYWORDS: tuple[str, ...] = _STRING_KEYWORDS

_extractor = None


def stable_string_key(value: str) -> float:
    """Deterministic replacement for ``hash(value) % 65536``.

    Returns an integer in ``[0, 65536)`` -- the exact range the salted
    ``hash()`` fallback produced -- so the model still sees values of the
    magnitude it was fitted on.
    """
    digest = hashlib.sha256(value.encode("utf-8")).digest()
    return float(int.from_bytes(digest[:2], "big"))


def safe_float(value: object, default: float = 0.0) -> float:
    """Coerce a raw extractor value to ``float`` exactly as training did.

    Identical to ``train_universal.safe_float`` except for the documented
    deterministic handling of non-numeric strings described in the module
    docstring.
    """
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except (ValueError, TypeError):
            return stable_string_key(value)
    if isinstance(value, list):
        return float(len(value))
    return default


def flatten_features(raw: dict) -> dict[str, float]:
    """Flatten raw ``thrember`` features into the training feature space."""
    flat: dict[str, float] = {}

    general = raw.get("general", {})
    flat["file_size"] = safe_float(general.get("size", 0))
    flat["entropy"] = safe_float(general.get("entropy", 0))
    flat["is_pe"] = safe_float(general.get("is_pe", 0))
    sb = general.get("start_bytes", [])
    flat["start_byte"] = safe_float(sb[0]) if isinstance(sb, list) and sb else 0.0

    histogram = raw.get("histogram", [])
    if isinstance(histogram, list):
        for i, v in enumerate(histogram[:64]):
            flat[f"hist_{i}"] = safe_float(v)
        flat["hist_mean"] = float(np.mean(histogram)) if histogram else 0.0
        flat["hist_std"] = float(np.std(histogram)) if histogram else 0.0
        flat["hist_max"] = float(max(histogram)) if histogram else 0.0
        flat["hist_min"] = float(min(histogram)) if histogram else 0.0

    bent = raw.get("byteentropy", [])
    if isinstance(bent, list):
        for i, v in enumerate(bent[:64]):
            flat[f"bent_{i}"] = safe_float(v)
        flat["bent_mean"] = float(np.mean(bent)) if bent else 0.0
        flat["bent_std"] = float(np.std(bent)) if bent else 0.0
        flat["bent_max"] = float(max(bent)) if bent else 0.0
        flat["bent_min"] = float(min(bent)) if bent else 0.0

    strings = raw.get("strings", {})
    flat["num_strings"] = safe_float(strings.get("numstrings", 0))
    flat["avg_string_length"] = safe_float(strings.get("avlength", 0))
    flat["printable_count"] = safe_float(strings.get("printables", 0))
    flat["string_entropy"] = safe_float(strings.get("entropy", 0))
    pdist = strings.get("printabledist", [])
    if isinstance(pdist, list):
        for i, v in enumerate(pdist[:10]):
            flat[f"pdist_{i}"] = safe_float(v)
    counts = strings.get("string_counts", {})
    if isinstance(counts, dict):
        for kw in _STRING_KEYWORDS:
            flat[f"str_{kw}"] = safe_float(counts.get(kw, 0))
        flat["unique_str_count"] = float(len(counts))

    datadirs = raw.get("datadirectories", [])
    if isinstance(datadirs, list):
        flat["num_datadirs"] = float(len(datadirs))
        for i, dd in enumerate(datadirs[:16]):
            if isinstance(dd, dict):
                flat[f"dd_{i}_size"] = safe_float(dd.get("size", 0))
                flat[f"dd_{i}_virtual"] = safe_float(dd.get("virtual_address", 0))

    header = raw.get("header", {})
    coff = header.get("coff", {}) if isinstance(header, dict) else {}
    if isinstance(coff, dict):
        flat["machine"] = safe_float(coff.get("machine", 0))
        flat["num_sections"] = safe_float(coff.get("number_of_sections", 0))
        flat["timestamp"] = safe_float(coff.get("time_date_stamp", 0))
    optional = header.get("optional", {}) if isinstance(header, dict) else {}
    if isinstance(optional, dict):
        for key, flat_key in _OPTIONAL_HEADER_KEYS:
            flat[flat_key] = safe_float(optional.get(key, 0))

    section = raw.get("section", {})
    if isinstance(section, dict):
        entries = section.get("sections", [])
        flat["num_sections_real"] = float(len(entries))
        if isinstance(entries, list):
            for i, s in enumerate(entries[:5]):
                if isinstance(s, dict):
                    flat[f"sec_{i}_size"] = safe_float(s.get("size", 0))
                    flat[f"sec_{i}_entropy"] = safe_float(s.get("entropy", 0))
                    flat[f"vc_{i}_size"] = safe_float(s.get("virtual_size", 0))
        overlay = section.get("overlay", {})
        if isinstance(overlay, dict):
            flat["overlay_size"] = safe_float(overlay.get("size", 0))

    imports = raw.get("imports", {})
    if isinstance(imports, dict):
        flat["num_imports"] = float(len(imports))
        total = sum(len(v) if isinstance(v, list) else 0 for v in imports.values())
        flat["num_import_functions"] = float(total)

    exports = raw.get("exports", [])
    flat["num_exports"] = float(len(exports)) if isinstance(exports, list) else 0.0

    auth = raw.get("authenticode", {})
    if isinstance(auth, dict):
        flat["ac_num_certs"] = safe_float(auth.get("num_certs", 0))
        flat["ac_self_signed"] = safe_float(auth.get("self_signed", 0))
        flat["ac_parse_error"] = safe_float(auth.get("parse_error", 0))

    rich = raw.get("richheader", [])
    flat["num_rich_entries"] = float(len(rich)) if isinstance(rich, list) else 0.0
    pf = raw.get("pefilewarnings", [])
    flat["num_pe_warnings"] = float(len(pf)) if isinstance(pf, list) else 0.0

    return flat


def required_feature_keys() -> frozenset[str]:
    """Keys ``flatten_features`` always produces, whatever the input is.

    These are the features the extractor must deliver. A vector missing any of
    them did not come from this extractor and is rejected rather than padded.
    """
    return frozenset(flatten_features({}))


def _get_extractor():
    """Return the process-wide ``thrember`` extractor (imported lazily)."""
    global _extractor
    if _extractor is None:
        from thrember import PEFeatureExtractor

        _extractor = PEFeatureExtractor()
    return _extractor


def extract_raw_features(bytez: bytes) -> dict:
    """Run the EMBER2024 raw-feature extractor over ``bytez``.

    Returns an empty dict when the extractor cannot process the input, which
    makes the downstream schema guard reject the vector instead of scoring a
    fabricated one.
    """
    if not bytez:
        return {}
    try:
        raw = _get_extractor().raw_features(bytez)
    except Exception as exc:
        logger.warning("raw feature extraction failed (%s): %s", type(exc).__name__, exc)
        return {}
    return raw if isinstance(raw, dict) else {}


def extract_universal_features(bytez: bytes) -> FeatureVector:
    """Produce the EMBER2024 feature space from raw file bytes."""
    raw = extract_raw_features(bytez)
    if not raw:
        return {}
    # flatten_features writes only floats (every value passes through safe_float
    # or float()), so this is a widening cast from dict[str, float] to the wider
    # FeatureVector union -- safe in the read direction, and a plain annotation
    # would not be accepted because dict is invariant in its value type.
    return cast("FeatureVector", flatten_features(raw))


def extract_universal_features_from_path(file_path: Path) -> FeatureVector:
    """Produce the EMBER2024 feature space from a file on disk."""
    try:
        bytez = file_path.read_bytes()
    except OSError as exc:
        logger.warning("could not read %s for feature extraction: %s", file_path, exc)
        return {}
    return extract_universal_features(bytez)
