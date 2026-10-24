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

M20 batched string regex scan
-----------------------------
``thrember``'s ``StringExtractor.raw_features`` searches *every* extracted
ASCII string with *all 57* keyword regexes -- one ``re.search`` per
(string, pattern) pair. For a typical 2 MB sample that is ~350k Python-level
regex invocations per analysis (~315 ms), even though a pattern's contribution
is only "how many strings contain a match". The subtraction cannot change the
*raw* values (M20 shows the flattening is separate and untouched), so the
module ships a batched, behaviourally identical implementation -- see
:class:`FastStringExtractor` at the bottom of this file.
"""

from __future__ import annotations

import hashlib
import math
import threading
from collections import Counter, OrderedDict
from pathlib import Path
from typing import Any, cast

import numpy as np

from malguard.analyzers.pe.context import (
    PEExtractionContext,
    _printable_runs,
)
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

# --- M21: per-analysis byte statistics handed to the extractor ------------
#
# ``extract_universal_features`` publishes the analysis's shared context on
# the thread executing the thrember call, and the substituted sub-extractors
# below consult (and donate to) it. It is thread-local, set just before the
# single synchronous ``raw_features`` call and cleared in ``finally``: there
# is no process-level or cross-request state, no other thread can observe
# another analysis's context, and nothing survives the call.
_CURRENT_ANALYSIS = threading.local()


def _current_context() -> PEExtractionContext | None:
    """The calling analysis's shared context, if the call runs inside one."""
    return getattr(_CURRENT_ANALYSIS, "context", None)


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


_MISSING = object()


def _scout(
    source: Any,
    key: str,
    name: str,
    defaults_out: set[str] | None,
    default: Any,
) -> Any:
    """Read ``source.get(key, default)`` and optionally record provenance.

    When ``defaults_out`` is ``None`` this is exactly ``source.get(key,
    default)`` and nothing else happens. When a set is supplied, a key that is
    *absent from the raw record* is recorded there under the feature ``name``
    it feeds: the value that lands in the feature dict for that name came
    from policy default, not from measurement. A key that is present but
    uncoercible still routes through :func:`safe_float`'s documented
    fallbacks and is *not* default-categorised key-wise (M13 WS-C).
    """
    if defaults_out is None:
        return source.get(key, default)
    value = source.get(key, _MISSING)
    if value is _MISSING:
        defaults_out.add(name)
        return default
    return value


def _scout_absent(
    source: Any,
    key: str,
    names: tuple[str, ...],
    defaults_out: set[str] | None,
) -> None:
    """Record ``names`` when ``key`` is absent from ``source``.

    Used for names *derived from a container's shape* (``len(...)``): when
    the container key is missing the whole counts are policy artifacts.
    Present-but-empty containers are genuine observations of emptiness and
    are not recorded. A no-op when ``defaults_out`` is ``None``.
    """
    if defaults_out is None:
        return
    if source.get(key, _MISSING) is _MISSING:
        defaults_out.update(names)


def flatten_features(
    raw: dict, *, defaults_out: set[str] | None = None
) -> dict[str, float]:
    """Flatten raw ``thrember`` features into the training feature space.

    ``defaults_out`` (optional, M13 WS-C): a set that receives the feature
    *name* of every value in the returned dict that came from a
    policy default (the raw record did not carry the source key) rather than
    from a measurement. The returned dict itself is identical either way --
    the vector handed to models is never touched. A collector only sees the
    names this flatten call itself policy-filled; names a caller merged in
    from another layer are that layer's story.
    """
    flat: dict[str, float] = {}

    general = raw.get("general", {})
    flat["file_size"] = safe_float(_scout(general, "size", "file_size", defaults_out, 0))
    flat["entropy"] = safe_float(_scout(general, "entropy", "entropy", defaults_out, 0))
    flat["is_pe"] = safe_float(_scout(general, "is_pe", "is_pe", defaults_out, 0))
    sb = general.get("start_bytes", [])
    if isinstance(sb, list) and sb:
        flat["start_byte"] = safe_float(sb[0])
    else:
        flat["start_byte"] = 0.0
        if not general or "start_bytes" not in general:
            if defaults_out is not None:
                defaults_out.add("start_byte")

    histogram = raw.get("histogram", [])
    if not isinstance(histogram, list) or not histogram:
        _scout_absent(
            raw,
            "histogram",
            ("hist_mean", "hist_std", "hist_max", "hist_min"),
            defaults_out,
        )
    if isinstance(histogram, list):
        for i, v in enumerate(histogram[:64]):
            flat[f"hist_{i}"] = safe_float(v)
        flat["hist_mean"] = float(np.mean(histogram)) if histogram else 0.0
        flat["hist_std"] = float(np.std(histogram)) if histogram else 0.0
        flat["hist_max"] = float(max(histogram)) if histogram else 0.0
        flat["hist_min"] = float(min(histogram)) if histogram else 0.0

    bent = raw.get("byteentropy", [])
    if not isinstance(bent, list) or not bent:
        _scout_absent(
            raw,
            "byteentropy",
            ("bent_mean", "bent_std", "bent_max", "bent_min"),
            defaults_out,
        )
    if isinstance(bent, list):
        for i, v in enumerate(bent[:64]):
            flat[f"bent_{i}"] = safe_float(v)
        flat["bent_mean"] = float(np.mean(bent)) if bent else 0.0
        flat["bent_std"] = float(np.std(bent)) if bent else 0.0
        flat["bent_max"] = float(max(bent)) if bent else 0.0
        flat["bent_min"] = float(min(bent)) if bent else 0.0

    strings = raw.get("strings", {})
    flat["num_strings"] = safe_float(_scout(strings, "numstrings", "num_strings", defaults_out, 0))
    flat["avg_string_length"] = safe_float(
        _scout(strings, "avlength", "avg_string_length", defaults_out, 0)
    )
    flat["printable_count"] = safe_float(
        _scout(strings, "printables", "printable_count", defaults_out, 0)
    )
    flat["string_entropy"] = safe_float(
        _scout(strings, "entropy", "string_entropy", defaults_out, 0)
    )
    pdist = strings.get("printabledist", [])
    if isinstance(pdist, list):
        for i, v in enumerate(pdist[:10]):
            flat[f"pdist_{i}"] = safe_float(v)
    counts = strings.get("string_counts", {})
    if isinstance(counts, dict):
        _scout_absent(
            strings, "string_counts", ("unique_str_count",), defaults_out
        )
        for kw in _STRING_KEYWORDS:
            flat[f"str_{kw}"] = safe_float(_scout(counts, kw, f"str_{kw}", defaults_out, 0))
        flat["unique_str_count"] = float(len(counts))

    datadirs = raw.get("datadirectories", [])
    if isinstance(datadirs, list):
        flat["num_datadirs"] = float(len(datadirs))
        if "datadirectories" not in raw and defaults_out is not None:
            defaults_out.add("num_datadirs")
        for i, dd in enumerate(datadirs[:16]):
            if isinstance(dd, dict):
                flat[f"dd_{i}_size"] = safe_float(
                    _scout(dd, "size", f"dd_{i}_size", defaults_out, 0)
                )
                flat[f"dd_{i}_virtual"] = safe_float(
                    _scout(dd, "virtual_address", f"dd_{i}_virtual", defaults_out, 0)
                )

    header = raw.get("header", {})
    coff = header.get("coff", {}) if isinstance(header, dict) else {}
    if isinstance(coff, dict):
        flat["machine"] = safe_float(_scout(coff, "machine", "machine", defaults_out, 0))
        flat["num_sections"] = safe_float(
            _scout(coff, "number_of_sections", "num_sections", defaults_out, 0)
        )
        flat["timestamp"] = safe_float(
            _scout(coff, "time_date_stamp", "timestamp", defaults_out, 0)
        )
    optional = header.get("optional", {}) if isinstance(header, dict) else {}
    if isinstance(optional, dict):
        for key, flat_key in _OPTIONAL_HEADER_KEYS:
            flat[flat_key] = safe_float(_scout(optional, key, flat_key, defaults_out, 0))

    section = raw.get("section", {})
    if isinstance(section, dict):
        entries = section.get("sections", [])
        flat["num_sections_real"] = float(len(entries))
        if "sections" not in section and defaults_out is not None:
            defaults_out.add("num_sections_real")
        if isinstance(entries, list):
            for i, s in enumerate(entries[:5]):
                if isinstance(s, dict):
                    flat[f"sec_{i}_size"] = safe_float(
                        _scout(s, "size", f"sec_{i}_size", defaults_out, 0)
                    )
                    flat[f"sec_{i}_entropy"] = safe_float(
                        _scout(s, "entropy", f"sec_{i}_entropy", defaults_out, 0)
                    )
                    flat[f"vc_{i}_size"] = safe_float(
                        _scout(s, "virtual_size", f"vc_{i}_size", defaults_out, 0)
                    )
        overlay = section.get("overlay", {})
        if isinstance(overlay, dict):
            flat["overlay_size"] = safe_float(
                _scout(overlay, "size", "overlay_size", defaults_out, 0)
            )

    imports = raw.get("imports", {})
    if not isinstance(imports, dict):
        _scout_absent(raw, "imports", ("num_imports", "num_import_functions"), defaults_out)
    if isinstance(imports, dict):
        flat["num_imports"] = float(len(imports))
        total = sum(len(v) if isinstance(v, list) else 0 for v in imports.values())
        flat["num_import_functions"] = float(total)
        if "imports" not in raw and defaults_out is not None:
            defaults_out.update(("num_imports", "num_import_functions"))

    exports = raw.get("exports", [])
    if not isinstance(exports, list):
        _scout_absent(raw, "exports", ("num_exports",), defaults_out)
    flat["num_exports"] = float(len(exports)) if isinstance(exports, list) else 0.0
    if "exports" not in raw and defaults_out is not None:
        defaults_out.add("num_exports")

    auth = raw.get("authenticode", {})
    if isinstance(auth, dict):
        flat["ac_num_certs"] = safe_float(
            _scout(auth, "num_certs", "ac_num_certs", defaults_out, 0)
        )
        flat["ac_self_signed"] = safe_float(
            _scout(auth, "self_signed", "ac_self_signed", defaults_out, 0)
        )
        flat["ac_parse_error"] = safe_float(
            _scout(auth, "parse_error", "ac_parse_error", defaults_out, 0)
        )

    rich = raw.get("richheader", [])
    if not isinstance(rich, list):
        _scout_absent(raw, "richheader", ("num_rich_entries",), defaults_out)
    flat["num_rich_entries"] = float(len(rich)) if isinstance(rich, list) else 0.0
    if "richheader" not in raw and defaults_out is not None:
        defaults_out.add("num_rich_entries")
    pf = raw.get("pefilewarnings", [])
    if not isinstance(pf, list):
        _scout_absent(raw, "pefilewarnings", ("num_pe_warnings",), defaults_out)
    flat["num_pe_warnings"] = float(len(pf)) if isinstance(pf, list) else 0.0
    if "pefilewarnings" not in raw and defaults_out is not None:
        defaults_out.add("num_pe_warnings")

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
        from thrember.features import (
            ByteHistogram as ThremberByteHistogram,
        )
        from thrember.features import (
            GeneralFileInfo as ThremberGeneralFileInfo,
        )
        from thrember.features import (
            SectionInfo as ThremberSectionInfo,
        )
        from thrember.features import StringExtractor as ThremberStringExtractor

        _extractor = _fast_pe_feature_extractor()
        _extractor.features = [
            _fast_byte_histogram()
            if type(feature) is ThremberByteHistogram
            else _fast_general_info()
            if type(feature) is ThremberGeneralFileInfo
            else _fast_section_info()
            if type(feature) is ThremberSectionInfo
            else _fast_string_extractor()
            if type(feature) is ThremberStringExtractor
            else feature
            for feature in _extractor.features
        ]
        _extractor.dim = sum(fe.dim for fe in _extractor.features)
    return _extractor


_fast_pe_feature_extractor_cls: type | None = None


def _fast_pe_feature_extractor():
    """The production extractor with a shared-parse ``raw_features`` (M23).

    thrember's ``PEFeatureExtractor.raw_features`` begins by constructing its
    own ``pefile.PE(data=bytez)`` and handing it to every feature -- a full
    parse (~44 ms on 2 MB) whose result then duplicates the parse the PE
    contract layer performs in the same analysis. M23's compatibility audit
    established (under the installed pefile 2024.8.26) that pefile's module
    default is ``fast_load=False`` (which runs ``full_load()``), so thrember's
    implicit parse configuration is byte-for-byte the contract layer's
    explicit ``fast_load=False`` one, and
    every thrember feature only ever *reads* the parsed object.

    This application-owned subclass (installed by :func:`_get_extractor`,
    the same substitution point M20–M22 used) copies thrember's
    ``raw_features`` body verbatim and replaces only the parse construction:
    inside a shared analysis it asks the context for the at-most-once
    ``pefile_binary()`` parse, falling back to the exact historical
    ``pe=None`` behaviour on the same exceptions thrember catches. Without a
    suitable context the original method runs unchanged, so standalone
    callers and independent training extractors keep their own parses.
    """
    global _fast_pe_feature_extractor_cls
    if _fast_pe_feature_extractor_cls is None:
        import pefile
        from thrember import PEFeatureExtractor as Base

        class FastPEFeatureExtractor(Base):
            def raw_features(self, bytez):
                context = _current_context()
                if context is None or bytez is not context.data:
                    # thrember's own implementation, verbatim
                    return super().raw_features(bytez)

                # thrember's body with only its internal parse replaced by
                # the analysis's shared parse (same construction config
                # verified above); thrember's failure classification is
                # preserved exactly: the same exceptions it catches become
                # pe=None, anything else still propagates to this module's
                # extract_raw_features fallback.
                try:
                    pe = context.pefile_binary()
                except (pefile.PEFormatError, AttributeError):
                    pe = None
                features: dict[str, object] = {
                    "sha256": hashlib.sha256(bytez).hexdigest()
                }
                features.update(
                    {fe.name: fe.raw_features(bytez, pe) for fe in self.features}
                )
                return features

        _fast_pe_feature_extractor_cls = FastPEFeatureExtractor
    return _fast_pe_feature_extractor_cls()


_fast_string_extractor_cls: type | None = None
_fast_byte_histogram_cls: type | None = None
_fast_general_info_cls: type | None = None
_fast_section_info_cls: type | None = None


def _fast_section_info():
    """thrember's ``section`` feature fed from the analysis's overlay counts.

    thrember's ``SectionInfo`` derives its overlay entropy with a pure-Python
    ``Counter`` pass over ``pe.get_overlay()`` -- a full copy of the overlay
    bytes plus the expensive Counter iteration (~44 ms for a 2 MB overlay,
    measured in M22). The PE contract layer's ``_section_block`` computes its
    overlay histogram over the very same ``data[offset:]`` tail with a cheap
    ``np.bincount``. Both layers already derive the degenerate boundary with
    pefile's ``get_overlay_data_start_offset`` over their own parse (verified
    identical on the M22 fixtures: the algorithm is deterministic in the
    section table / optional-header size / data directories and unaffected by
    ``fast_load``), so the context shares the offset-keyed byte counts: this
    subclass replaces *only* the overlay statistics block with the context's
    counts plus a first-seen-order walk reproducing the ``Counter`` iteration
    bit-exactly, avoiding both the ``get_overlay()`` copy and the Counter.

    The boundary stays where it always was: this code calls
    ``get_overlay_data_start_offset`` on its own ``pe`` parse and the memo is
    keyed by that offset, so a hypothetical disagreement between the two
    parses would mean each computes its own statistics rather than either
    silently consuming the other's range. Everything except the overlay block
    is thrember's own code verbatim, and the whole method falls back to
    thrember's original implementation when no shared context applies.
    """
    global _fast_section_info_cls
    if _fast_section_info_cls is None:
        import pefile
        from thrember.features import SectionInfo as Base

        class FastSectionInfo(Base):
            def raw_features(self, bytez, pe=None):
                if pe is None:
                    return {}
                context = _current_context()
                if context is None or bytez is not context.data:
                    # thrember's own implementation, verbatim
                    return super().raw_features(bytez, pe)

                # ---- shared path: thrember's code with only the overlay
                # statistics block replaced (pinned equal to thrember's by
                # the regression tests, including bit-exact floats).
                entry_section = ""
                aoep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
                for section in pe.sections:
                    if section.contains_rva(aoep):
                        entry_section = (
                            section.Name.strip(b"\x00")
                            .decode(errors="ignore")
                            .lower()
                        )

                isection = 0
                while entry_section == "" and isection < len(pe.sections):
                    if pe.sections[isection].Characteristics & 0x20000000 > 0:
                        entry_section = (
                            pe.sections[isection]
                            .Name.strip(b"\x00")
                            .decode(errors="ignore")
                            .lower()
                        )
                    isection += 1

                raw_obj = {"entry": entry_section}
                raw_obj["sections"] = [
                    {
                        "name": section.Name.strip(b"\x00")
                        .decode(errors="ignore")
                        .lower(),
                        "size": section.SizeOfRawData,
                        "entropy": section.get_entropy(),
                        "vsize": section.Misc_VirtualSize,
                        "size_ratio": section.SizeOfRawData / len(bytez),
                        "vsize_ratio": section.SizeOfRawData
                        / max(section.Misc_VirtualSize, 1),
                        "props": [
                            sc[10:]
                            for sc, _ in pefile.section_characteristics
                            if section.__dict__[sc]
                        ],
                    }
                    for section in pe.sections
                ]
                raw_obj["overlay"] = {
                    "size": 0,
                    "size_ratio": 0,
                    "entropy": 0,
                }

                # From pefile entropy_H(), fed by the analysis's shared
                # overlay counts instead of ``Counter(bytearray(overlay))``.
                overlay_start = pe.get_overlay_data_start_offset()
                if overlay_start is not None:
                    # pefile only returns an offset strictly inside the file,
                    # so the tail is non-empty exactly as ``get_overlay()``
                    # would be.
                    counts = context.overlay_counts(overlay_start)
                    overlay_size = int(counts.sum())
                    entropy = 0
                    for value in context.overlay_first_seen_order(overlay_start):
                        p_x = float(counts[value]) / overlay_size
                        entropy -= p_x * math.log(p_x, 2)

                    raw_obj["overlay"] = {
                        "size": overlay_size,
                        "size_ratio": overlay_size / len(bytez),
                        "entropy": entropy,
                    }

                return raw_obj

        _fast_section_info_cls = FastSectionInfo
    return _fast_section_info_cls()


def _fast_byte_histogram():
    """thrember's ``histogram`` feature fed from the analysis's shared counts.

    thrember already used ``np.bincount`` for this feature, so replacing the
    full-buffer pass with the context's once-computed counts cannot change
    the values (identical array, identical ``.tolist()``). Without a shared
    context the original implementation text runs unchanged.
    """
    global _fast_byte_histogram_cls
    if _fast_byte_histogram_cls is None:
        from thrember.features import ByteHistogram as Base

        class FastByteHistogram(Base):
            def raw_features(self, bytez, pe=None):
                context = _current_context()
                if context is None:
                    return super().raw_features(bytez, pe=None)
                return context.byte_counts().tolist()

        _fast_byte_histogram_cls = FastByteHistogram
    return _fast_byte_histogram_cls()


def _fast_general_info():
    """thrember's ``general`` feature fed from the shared counts + order.

    thrember's implementation builds ``Counter(bytez)`` -- a pure-Python
    full-buffer pass (~47 ms on 2 MB) -- and derives its entropy float by
    iterating ``Counter.values()`` in first-seen value order with sequential
    ``p * log2(p)`` subtraction. This subclass reproduces that computation
    bit exactly from shared integer counts plus the context's first-seen
    order (same counts, same iteration order, same ops), without the
    Counter pass. Everything else (``size``, ``is_pe``, ``start_bytes``) is
    thrember's own code. Without a shared context the original code path
    runs unchanged.
    """
    global _fast_general_info_cls
    if _fast_general_info_cls is None:
        from thrember.features import GeneralFileInfo as Base

        class FastGeneralFileInfo(Base):
            def raw_features(self, bytez, pe=None):
                size = len(bytez)
                context = _current_context()
                if context is None:
                    # thrember's own code, verbatim (including the unguarded
                    # start_bytes[0] index: an empty buffer raises exactly as
                    # thrember's always has, and extract_raw_features turns
                    # that into the same empty-raw fallback as before).
                    occurences = Counter(bytez)
                    entropy = 0
                    for x in occurences.values():
                        p_x = float(x) / size
                        entropy -= p_x * math.log(p_x, 2)
                    start_bytes = [
                        int(bytez[0]),
                        int(bytez[1]) if size >= 2 else 0,
                        int(bytez[2]) if size >= 3 else 0,
                        int(bytez[3]) if size >= 4 else 0,
                    ]
                else:
                    counts = context.byte_counts()
                    entropy = 0
                    for value in context.first_seen_order():
                        x = int(counts[value])
                        p_x = float(x) / size
                        entropy -= p_x * math.log(p_x, 2)
                    start_bytes = [
                        int(bytez[0]),
                        int(bytez[1]) if size >= 2 else 0,
                        int(bytez[2]) if size >= 3 else 0,
                        int(bytez[3]) if size >= 4 else 0,
                    ]
                return {
                    "size": size,
                    "entropy": entropy,
                    "is_pe": 0 if pe is None else 1,
                    "start_bytes": start_bytes,
                }

        _fast_general_info_cls = FastGeneralFileInfo
    return _fast_general_info_cls()


def _fast_string_extractor():
    """A batched-run subclass of thrember's ``StringExtractor`` (lazily built).

    Subclassing (not replacing) keeps ``name``, ``dim``, ``regex_idxs`` and
    ``process_raw_features`` exactly thrember's, so the extractor treats the
    instance as a first-class feature and only the hot method is overridden.
    """
    global _fast_string_extractor_cls
    if _fast_string_extractor_cls is None:
        from thrember.features import StringExtractor as Base

        class FastStringExtractor(Base):
            """thrember's ``strings`` feature with a batched keyword-regex scan.

            thrember's implementation runs all 57 keyword regexes against
            every extracted ASCII string -- one ``re.search`` per
            (string, pattern) pair, purely to learn *how many strings contain
            a match for each pattern*. At production scale (a 2 MB sample
            yields ~6k strings) that is ~350k Python-level regex calls
            (~315 ms) per analysis, for one boolean-contribution statistic.

            This subclass produces the **identical** ``raw_features`` dict
            from the same compiled patterns, but runs each pattern once over
            the joined string corpus and attributes matches back to their
            owning strings.

            Equivalence proof (test-enforced, not assumed):

            - the scanned strings are confined to ``[\\x20-\\x7f]{5,}`` bytes
              (thrember's own ``_allstrings`` regex, reused here) and are
              joined with ``\\n`` separators, so every corpus offset lies
              inside exactly one string;
            - **no thrember pattern can match a ``\\n`` separator**: none use
              ``DOTALL``, none contain negated character classes or
              ``\\s``-family shorthand, and the only bare ``.`` (``.click``)
              is the non-DOTALL kind, which by definition does not match
              newline. A match therefore can never observe, consume, or span
              a separator, so per-string containment is preserved exactly;
            - ``re``'s word-boundary anchors treat a ``\\n`` edge and a
              string edge identically (newline is a non-word character), so
              ``\\b``-anchored patterns behave the same for the first and
              last string of the corpus as they did standalone;
            - the string-count statistic is iteration-order independent (a
              count of *distinct owning strings* per pattern), so replacing
              thrember's string-major ``re.search`` pairing with the
              pattern-major ``finditer`` mapping cannot change it;
            - everything outside the keyword scan (per-string lengths,
              printable histogram, entropy) is thrember's own code path,
              unchanged bit for bit. The byte-level run pass equals
              thrember's ``_allstrings.findall`` bit for bit in output:
              standalone it *is* that call; under a shared context it comes
              from the M26 vectorized ``_printable_runs`` engine over the
              same bytes, which test-pinned equivalence protects.
            """

            def raw_features(self, bytez, pe=None):
                # Byte-level pass: identical to thrember (same compiled
                # regex, same numpy ops -- bit-identical floats).
                context = _current_context()
                if context is None:
                    # Standalone: thrember's byte-level pass verbatim.
                    allstrings = self._allstrings.findall(bytez)
                else:
                    # M26: with a shared context the runs come from the
                    # vectorized run-boundary engine instead of the byte
                    # regex ``findall``. ``_printable_runs`` implements the
                    # byte-for-byte identical ``[\x20-\x7f]{5,}`` predicate
                    # (test-pinned against both this class's and the
                    # contract layer's compiled regexes), so the run list --
                    # and every downstream float -- is equal bit for bit
                    # while the scan itself drops ~2.5x. The runs are still
                    # donated so the contract layer reuses them too.
                    allstrings = _printable_runs(bytez)
                    # Donate the runs to this analysis's context: the PE
                    # contract layer's ``_strings`` needs exactly these
                    # segments, and re-runs an equivalent full-buffer regex
                    # for them otherwise.
                    context.share_printable_runs(allstrings)
                allstrings_ascii = [s.decode() for s in allstrings]
                if allstrings:
                    string_lengths = [len(s) for s in allstrings]
                    avlength = sum(string_lengths) / len(allstrings)
                    # M27: the printable distribution over the concatenated
                    # runs. thrember's preparation built one Python int per
                    # byte (``[b - 0x20 for b in b"".join(allstrings)]``)
                    # before ``np.bincount``; here the joined buffer is read
                    # as a zero-copy ``uint8`` view and shifted vectorized.
                    # Since every run byte lies in 0x20..0x7F, the uint8
                    # subtract cannot wrap and yields exactly 0..95 -- the
                    # identical 96 bins, so ``c`` (int64 counts), ``csum``,
                    # the float32 normalization and the entropy float are
                    # bit for bit thrember's (test-pinned).
                    joined = b"".join(allstrings)
                    shifted = np.frombuffer(joined, dtype=np.uint8) - 0x20
                    c = np.bincount(shifted, minlength=96)
                    csum = c.sum()
                    p = c.astype(np.float32) / csum
                    wh = np.where(c)[0]
                    H = np.sum(-p[wh] * np.log2(p[wh]))
                else:  # pragma: no cover - thrember's own values, kept verbatim
                    avlength = 0
                    c = np.zeros((96,), dtype=np.float32)
                    H = 0
                    csum = 0

                # Keyword scan, batched: one ``finditer`` per pattern over
                # the joined corpus instead of one ``re.search`` per
                # (string, pattern) pair.
                string_counts = {}
                if allstrings_ascii:
                    corpus = "\n".join(allstrings_ascii)
                    # ``corpus[starts[i] : starts[i] + len(s_i)]`` is string
                    # ``i``; the byte at ``starts[i] + len(s_i)`` is the
                    # separator. ``searchsorted(side="right") - 1`` maps a
                    # match offset to its owning string.
                    starts = np.empty(len(allstrings_ascii), dtype=np.int64)
                    starts[0] = 0
                    for i in range(1, len(allstrings_ascii)):
                        starts[i] = (
                            starts[i - 1] + len(allstrings_ascii[i - 1]) + 1
                        )
                    for key, pattern in self._regexes.items():
                        owners = set()
                        for match in pattern.finditer(corpus):
                            owners.add(
                                int(np.searchsorted(starts, match.start(), "right") - 1)
                            )
                        if owners:
                            string_counts[key] = len(owners)
                string_counts = OrderedDict(sorted(string_counts.items()))

                return {
                    "numstrings": len(allstrings),
                    "avlength": avlength,
                    "printabledist": c.tolist(),  # non-normalized histogram
                    "printables": int(csum),
                    "entropy": float(H),
                    "string_counts": string_counts,
                }

        _fast_string_extractor_cls = FastStringExtractor
    return _fast_string_extractor_cls()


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


def extract_universal_features(
    bytez: bytes,
    *,
    defaults_out: set[str] | None = None,
    context: PEExtractionContext | None = None,
) -> FeatureVector:
    """Produce the EMBER2024 feature space from raw file bytes.

    ``defaults_out`` (optional, M13 WS-C) collects the feature names whose
    values in the returned vector are policy defaults instead of
    measurements. The vector is bit-identical with or without a collector.

    M21: ``context`` (optional) publishes the analysis's shared byte
    statistics for the duration of the single extraction call, so the
    substituted features reuse the context's once-computed counts instead of
    re-deriving them, and the string stage donates its printable runs to the
    context for the contract layer. Without a context every sub-extractor
    runs thrember's original implementation unchanged.
    """
    if context is not None:
        _CURRENT_ANALYSIS.context = context
    try:
        raw = extract_raw_features(bytez)
    finally:
        _CURRENT_ANALYSIS.context = None
    if not raw:
        return {}
    # flatten_features writes only floats (every value passes through safe_float
    # or float()), so this is a widening cast from dict[str, float] to the wider
    # FeatureVector union -- safe in the read direction, and a plain annotation
    # would not be accepted because dict is invariant in its value type.
    return cast("FeatureVector", flatten_features(raw, defaults_out=defaults_out))


def extract_universal_features_from_path(
    file_path: Path, *, defaults_out: set[str] | None = None
) -> FeatureVector:
    """Produce the EMBER2024 feature space from a file on disk."""
    try:
        bytez = file_path.read_bytes()
    except OSError as exc:
        logger.warning("could not read %s for feature extraction: %s", file_path, exc)
        return {}
    return extract_universal_features(bytez, defaults_out=defaults_out)
