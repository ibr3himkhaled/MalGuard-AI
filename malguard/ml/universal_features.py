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
ASCII string with *all 77* keyword regexes -- one ``re.search`` per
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
import re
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


#: Raw-record groups that describe a PE image and cannot exist for any other
#: format: the COFF/optional headers, the section table, the data directories,
#: the import and export tables, the Authenticode certificate table, the rich
#: header and the parser's own warnings. When a whole group is absent from a
#: non-PE record, every name it feeds is not applicable rather than unmeasured.
PE_ONLY_GROUPS: tuple[str, ...] = (
    "header",
    "section",
    "datadirectories",
    "imports",
    "exports",
    "authenticode",
    "richheader",
    "pefilewarnings",
)


def _pe_group_collector(
    raw: dict,
    group: str,
    defaults_out: set[str] | None,
    not_applicable_out: set[str] | None,
    pe_structure_applicable: bool,
) -> set[str] | None:
    """Which collector the names of one raw group belong in.

    A PE-only group that is entirely absent from a record that is not a PE
    image describes features the file cannot have. Recording those as policy
    defaults made a fully analysed APK read "extraction partial" with a reason
    naming pe_magic, num_sections and the rest -- true of the contract, false of
    the file. A group that is present but missing one key inside it is still a
    genuine gap, and keeps going to ``defaults_out``.
    """
    if not pe_structure_applicable and not raw.get(group):
        # Absent, or present but empty: either way this record carries no PE
        # structure, so the names the group feeds cannot be measured for it.
        return not_applicable_out
    return defaults_out


def flatten_features(
    raw: dict,
    *,
    defaults_out: set[str] | None = None,
    not_applicable_out: set[str] | None = None,
    pe_structure_applicable: bool = True,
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
        # A counter that was produced and does not carry a keyword means that
        # keyword occurred zero times in the strings this run extracted. That is
        # a measured zero, not a policy fill: recording it as a default made an
        # APK read "extraction partial" for str_download, str_http://, str_process
        # and friends, which the strings stage had genuinely counted as absent.
        counted = "string_counts" in strings
        for kw in _STRING_KEYWORDS:
            name = f"str_{kw}"
            if counted:
                flat[name] = safe_float(counts.get(kw, 0))
            else:
                flat[name] = safe_float(_scout(counts, kw, name, defaults_out, 0))
        flat["unique_str_count"] = float(len(counts))

    datadirs = raw.get("datadirectories", [])
    _dd_out = _pe_group_collector(
        raw, "datadirectories", defaults_out, not_applicable_out, pe_structure_applicable
    )
    if isinstance(datadirs, list):
        flat["num_datadirs"] = float(len(datadirs))
        if "datadirectories" not in raw and _dd_out is not None:
            _dd_out.add("num_datadirs")
        for i, dd in enumerate(datadirs[:16]):
            if isinstance(dd, dict):
                flat[f"dd_{i}_size"] = safe_float(
                    _scout(dd, "size", f"dd_{i}_size", _dd_out, 0)
                )
                flat[f"dd_{i}_virtual"] = safe_float(
                    _scout(dd, "virtual_address", f"dd_{i}_virtual", _dd_out, 0)
                )

    header = raw.get("header", {})
    _hdr_out = _pe_group_collector(
        raw, "header", defaults_out, not_applicable_out, pe_structure_applicable
    )
    coff = header.get("coff", {}) if isinstance(header, dict) else {}
    if isinstance(coff, dict):
        flat["machine"] = safe_float(_scout(coff, "machine", "machine", _hdr_out, 0))
        flat["num_sections"] = safe_float(
            _scout(coff, "number_of_sections", "num_sections", _hdr_out, 0)
        )
        flat["timestamp"] = safe_float(
            _scout(coff, "time_date_stamp", "timestamp", _hdr_out, 0)
        )
    optional = header.get("optional", {}) if isinstance(header, dict) else {}
    if isinstance(optional, dict):
        for key, flat_key in _OPTIONAL_HEADER_KEYS:
            flat[flat_key] = safe_float(_scout(optional, key, flat_key, _hdr_out, 0))

    section = raw.get("section", {})
    _sec_out = _pe_group_collector(
        raw, "section", defaults_out, not_applicable_out, pe_structure_applicable
    )
    if isinstance(section, dict):
        entries = section.get("sections", [])
        flat["num_sections_real"] = float(len(entries))
        if "sections" not in section and _sec_out is not None:
            _sec_out.add("num_sections_real")
        if isinstance(entries, list):
            for i, s in enumerate(entries[:5]):
                if isinstance(s, dict):
                    flat[f"sec_{i}_size"] = safe_float(
                        _scout(s, "size", f"sec_{i}_size", _sec_out, 0)
                    )
                    flat[f"sec_{i}_entropy"] = safe_float(
                        _scout(s, "entropy", f"sec_{i}_entropy", _sec_out, 0)
                    )
                    flat[f"vc_{i}_size"] = safe_float(
                        _scout(s, "virtual_size", f"vc_{i}_size", _sec_out, 0)
                    )
        overlay = section.get("overlay", {})
        if isinstance(overlay, dict):
            flat["overlay_size"] = safe_float(
                _scout(overlay, "size", "overlay_size", _sec_out, 0)
            )

    _imp_out = _pe_group_collector(
        raw, "imports", defaults_out, not_applicable_out, pe_structure_applicable
    )
    imports = raw.get("imports", {})
    if not isinstance(imports, dict):
        _scout_absent(raw, "imports", ("num_imports", "num_import_functions"), _imp_out)
    if isinstance(imports, dict):
        flat["num_imports"] = float(len(imports))
        total = sum(len(v) if isinstance(v, list) else 0 for v in imports.values())
        flat["num_import_functions"] = float(total)
        if "imports" not in raw and _imp_out is not None:
            _imp_out.update(("num_imports", "num_import_functions"))

    _exp_out = _pe_group_collector(
        raw, "exports", defaults_out, not_applicable_out, pe_structure_applicable
    )
    exports = raw.get("exports", [])
    if not isinstance(exports, list):
        _scout_absent(raw, "exports", ("num_exports",), _exp_out)
    flat["num_exports"] = float(len(exports)) if isinstance(exports, list) else 0.0
    if "exports" not in raw and _exp_out is not None:
        _exp_out.add("num_exports")

    _auth_out = _pe_group_collector(
        raw, "authenticode", defaults_out, not_applicable_out, pe_structure_applicable
    )
    auth = raw.get("authenticode", {})
    if isinstance(auth, dict):
        flat["ac_num_certs"] = safe_float(
            _scout(auth, "num_certs", "ac_num_certs", _auth_out, 0)
        )
        flat["ac_self_signed"] = safe_float(
            _scout(auth, "self_signed", "ac_self_signed", _auth_out, 0)
        )
        flat["ac_parse_error"] = safe_float(
            _scout(auth, "parse_error", "ac_parse_error", _auth_out, 0)
        )

    _rich_out = _pe_group_collector(
        raw, "richheader", defaults_out, not_applicable_out, pe_structure_applicable
    )
    rich = raw.get("richheader", [])
    if not isinstance(rich, list):
        _scout_absent(raw, "richheader", ("num_rich_entries",), _rich_out)
    flat["num_rich_entries"] = float(len(rich)) if isinstance(rich, list) else 0.0
    if "richheader" not in raw and _rich_out is not None:
        _rich_out.add("num_rich_entries")
    _pf_out = _pe_group_collector(
        raw, "pefilewarnings", defaults_out, not_applicable_out, pe_structure_applicable
    )
    pf = raw.get("pefilewarnings", [])
    if not isinstance(pf, list):
        _scout_absent(raw, "pefilewarnings", ("num_pe_warnings",), _pf_out)
    flat["num_pe_warnings"] = float(len(pf)) if isinstance(pf, list) else 0.0
    if "pefilewarnings" not in raw and _pf_out is not None:
        _pf_out.add("num_pe_warnings")

    return flat


def required_feature_keys() -> frozenset[str]:
    """Keys ``flatten_features`` always produces, whatever the input is.

    These are the features the extractor must deliver. A vector missing any of
    them did not come from this extractor and is rejected rather than padded.
    """
    return frozenset(flatten_features({}))


def _ensure_thrember_signify_compatibility() -> None:
    """Bridge the legacy Signify names used by the frozen thrember wheel.

    The vendored thrember 0.1.0 wheel imports SignedPEFile from
    signify.authenticode and calls iter_signed_datas(). Current Signify
    releases moved the class to signify.authenticode.signed_file and renamed
    that iterator to iter_embedded_signatures(). Keep the wheel byte-for-byte
    unchanged while restoring only those missing legacy names.
    """
    import signify.authenticode as authenticode

    signed_pe_file = getattr(authenticode, "SignedPEFile", None)
    if signed_pe_file is None:
        from signify.authenticode.signed_file import SignedPEFile

        signed_pe_file = SignedPEFile
        setattr(authenticode, "SignedPEFile", signed_pe_file)

    if not hasattr(signed_pe_file, "iter_signed_datas"):
        iterator = getattr(signed_pe_file, "iter_embedded_signatures", None)
        if iterator is None:
            raise RuntimeError(
                "Installed Signify exposes neither iter_signed_datas nor "
                "iter_embedded_signatures; Authenticode feature extraction "
                "cannot run safely."
            )
        setattr(signed_pe_file, "iter_signed_datas", iterator)

    # Signify 0.9.x returns an iterable, len()-able ``CertificateStore`` from
    # ``SignedData.certificates``; the frozen thrember wheel slices it
    # (``certs[:-1]``), which the older list-returning API allowed. Add
    # indexing over the same underlying certificate list so the Authenticode
    # stage runs. Certificate identity, order, and the resulting feature values
    # are unchanged -- only the missing operation is restored.
    from signify.authenticode.signed_data import CertificateStore

    if "__getitem__" not in CertificateStore.__dict__:

        def _certificate_store_getitem(self, index):
            return self.data[index]

        # ``setattr`` (not attribute assignment) so static type-checkers do not
        # treat the class as subscriptable.
        setattr(CertificateStore, "__getitem__", _certificate_store_getitem)


def _get_extractor():
    """Return the process-wide ``thrember`` extractor (imported lazily)."""
    global _extractor
    if _extractor is None:
        _ensure_thrember_signify_compatibility()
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
        _ensure_thrember_signify_compatibility()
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
        _ensure_thrember_signify_compatibility()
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
        _ensure_thrember_signify_compatibility()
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
        _ensure_thrember_signify_compatibility()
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


#: Lazy-built M28 keyword-scan engine state, populated exactly once by
#: :func:`_keyword_engine` and immutable afterwards (thread-safety mirrors
#: :func:`_fast_string_extractor`'s existing build-once convention).
_keyword_scan_lowered: dict[str, Any] | None = None
_keyword_scan_direct: dict[str, Any] | None = None
_keyword_scan_filtered: tuple[tuple[str, Any, bool, tuple[str, ...]], ...] | None = None

#: Exact thrember pattern text -> ``(kind, trigger_chars)``. A character is
#: *necessary* for a pattern when every possible match contains it; since no
#: keyword pattern can match across the ``\n`` string separator (see the
#: :class:`FastStringExtractor` proof), every owning string must contain at
#: least one trigger character, so strings without any of them are cut from
#: that pattern's scan corpus. ``kind`` selects the scanned corpus: ``"raw"``
#: matches the corpus as decoded, ``"lowered"`` the once-lowered corpus
#: (M28 lower-scan parity, only valid for ASCII ``IGNORECASE`` patterns --
#: verified against the live flags at build time, otherwise the pattern is
#: left on the unfiltered path). Unknown pattern text never reaches this
#: table and always scans the full corpus. ``mac_addr`` and ``email_addr``
#: are byte-identical patterns; thrember keeps both keys and so does this
#: table.
_KEYWORD_TRIGGER_TABLE: dict[str, tuple[str, tuple[str, ...]]] = {
    r"\b(?:http|https|ftp):\/\/[a-zA-Z0-9-._~:?#[\]@!$&'()*+,;=]+": (
        "raw",
        (":",),
    ),
    r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b": (
        "raw",
        (".",),
    ),
    r"\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b"
    r"|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\b"
    r"|\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\b": (
        "raw",
        (":",),
    ),
    r"\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b": (
        "raw",
        (":", "-"),
    ),
    r"[13][a-km-zA-HJ-NP-Z1-9]{25,34}": (
        "raw",
        ("1", "3"),
    ),
    r"\bC:/": (
        "raw",
        ("C",),
    ),
    "!This program ": (
        "raw",
        ("!",),
    ),
    r"\b(?:KHEY_|KHLM|HKCU)": (
        "raw",
        ("H", "K"),
    ),
    ".click": (
        "lowered",
        ("c",),
    ),
}


def _eligible_strings(
    flat: np.ndarray, sep: np.ndarray, triggers: tuple[str, ...]
) -> np.ndarray:
    """Global string indices containing any of ``triggers`` (vectorized).

    ``flat`` is the joined corpus as a ``uint8`` view and ``sep`` the flat
    positions of the ``\n`` separators. ``searchsorted(side="right")`` maps
    a corpus position to its owning string; trigger characters are printable
    bytes, so their positions can never coincide with a separator.
    """
    found = None
    for char in triggers:
        positions = np.flatnonzero(flat == ord(char))
        if positions.size:
            owners = np.searchsorted(sep, positions, "right")
            found = owners if found is None else np.concatenate((found, owners))
    if found is None:
        return np.empty(0, dtype=np.int64)
    return np.unique(found)


def _keyword_engine():
    """Build the M28 keyword-scan engine once from thrember's pattern set.

    thrember's ``StringExtractor`` defines 77 keyword patterns. M20 scanned
    each of them with one ``finditer`` over the joined corpus, which is
    already batched but still pays per-pattern scan costs. M28 classifies
    the live pattern list into three scan kinds (classification is derived
    from the *installed* patterns, so a thrember change re-classifies
    itself; unknown patterns always keep verbatim full-corpus semantics):

    - **lowered scans** -- ``IGNORECASE`` patterns whose text is pure ASCII.
      The corpus is ASCII by construction (runs are ``0x20..0x7F``), the
      pattern is lowered once at build time, and for ASCII text
      ``IGNORECASE`` over ``text`` is exactly case-sensitive matching over
      ``text.lower()`` with the lowercased pattern. ``str.lower()`` maps
      ASCII 1:1, so match positions are unchanged and ownership mapping is
      unaffected. This restores ``re``'s literal-prefix prefilter, which
      ``IGNORECASE`` compilation suppresses (measured 0.2-0.4 ms per CI
      pattern vs ~0.01 ms lowered).
    - **direct scans** -- every other pattern, verbatim (already prefilters
      when case-sensitive).
    - **filtered scans** -- patterns in :data:`_KEYWORD_TRIGGER_TABLE`,
      scanned over a sub-corpus of only the strings that pass the vectorized
      trigger test of :func:`_eligible_strings`; sub-corpus members are
      re-mapped to their global string indices, so ownership is independent
      of the filtering.
    """
    global _keyword_scan_lowered
    global _keyword_scan_direct
    global _keyword_scan_filtered
    if _keyword_scan_filtered is not None:
        return (
            _keyword_scan_lowered,
            _keyword_scan_direct,
            _keyword_scan_filtered,
        )
    _ensure_thrember_signify_compatibility()
    from thrember.features import StringExtractor

    lowered_scans: dict[str, Any] = {}
    direct_scans: dict[str, Any] = {}
    filtered: list[tuple[str, Any, bool, tuple[str, ...]]] = []
    raw = StringExtractor()
    for key, rx in raw._regexes.items():
        ci = bool(rx.flags & re.IGNORECASE)
        entry = _KEYWORD_TRIGGER_TABLE.get(rx.pattern)
        if entry is not None:
            kind, triggers = entry
            if kind == "lowered":
                if ci and rx.pattern.isascii():
                    filtered.append(
                        (
                            key,
                            re.compile(
                                rx.pattern.lower(), rx.flags & ~re.IGNORECASE
                            ),
                            True,
                            triggers,
                        )
                    )
                    continue
                # Flag drift vs the table: keep the pattern unfiltered.
            elif not ci:
                filtered.append((key, rx, False, triggers))
                continue
            # CI pattern pinned as "raw": keep it unfiltered (correctness
            # first -- the plain lowered scan below is always valid).
        if ci and rx.pattern.isascii():
            lowered_scans[key] = re.compile(
                rx.pattern.lower(), rx.flags & ~re.IGNORECASE
            )
        else:
            direct_scans[key] = rx
    _keyword_scan_lowered = lowered_scans
    _keyword_scan_direct = direct_scans
    _keyword_scan_filtered = tuple(filtered)
    return _keyword_scan_lowered, _keyword_scan_direct, _keyword_scan_filtered


def _fast_string_extractor():

    """A batched-run subclass of thrember's ``StringExtractor`` (lazily built).

    Subclassing (not replacing) keeps ``name``, ``dim``, ``regex_idxs`` and
    ``process_raw_features`` exactly thrember's, so the extractor treats the
    instance as a first-class feature and only the hot method is overridden.
    """
    global _fast_string_extractor_cls
    if _fast_string_extractor_cls is None:
        _ensure_thrember_signify_compatibility()
        from thrember.features import StringExtractor as Base

        class FastStringExtractor(Base):
            """thrember's ``strings`` feature with a batched keyword-regex scan.

            thrember's implementation runs all 77 keyword regexes against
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

            M28 refines the same contract further while keeping it exact:

            - the corpus is decoded *once*: the runs are pure ASCII bytes
              (``0x20..0x7F``) and ``\n`` (``0x0A``) is below the printable
              range, so ``b"\n".join(allstrings)`` is an unambiguous
              self-delimiting corpus -- one decode replaces the per-string
              decode loop, the same buffer vectorizes the string boundaries
              and the printable histogram, and ``avlength`` divides the
              *same* length sum thrember sums per string;
            - every ``IGNORECASE`` pattern with pure-ASCII text is re-added
              case-sensitively and scanned over the once-lowered corpus
              (``str.lower()`` maps ASCII 1:1, so positions and semantics
              are unchanged -- see :func:`_keyword_engine`);
            - patterns in ``_KEYWORD_TRIGGER_TABLE`` scan a trigger-filtered
              sub-corpus; the trigger characters are *necessary* for any
              match (and matches never span a separator), so cutting the
              trigger-free strings cannot lose a match or change an owner.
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
                if allstrings:
                    # M28: decode once. The runs are pure ASCII bytes
                    # (0x20..0x7F) and \n (0x0A) is below the printable
                    # range, so ``b"\n".join(allstrings)`` is an unambiguous
                    # self-delimiting corpus: one ``decode`` replaces the
                    # per-string decode loop, and the same buffer vectorizes
                    # the string boundaries (separator offsets) and feeds
                    # the printable histogram below.
                    joined_line = b"\n".join(allstrings)
                    corpus = joined_line.decode()
                    flat = np.frombuffer(joined_line, dtype=np.uint8)
                    sep = np.flatnonzero(flat == 0x0A)
                    # ``starts[i]``/``ends[i]`` bound string ``i``; the byte
                    # at ``ends[i]`` is the separator. ``searchsorted(
                    # side="right") - 1`` maps a match offset to its owner.
                    starts = np.empty(len(allstrings), dtype=np.int64)
                    starts[0] = 0
                    starts[1:] = sep + 1
                    ends = np.empty(len(allstrings), dtype=np.int64)
                    ends[:-1] = sep
                    ends[-1] = flat.size
                    lens = ends - starts
                    avlength = int(lens.sum()) / len(allstrings)
                    # M27: the printable distribution over the concatenated
                    # runs. thrember's preparation built one Python int per
                    # byte (``[b - 0x20 for b in b"".join(allstrings)]``)
                    # before ``np.bincount``. The separators are dropped
                    # first (they carry no printable byte), so the stream is
                    # exactly thrember's per-string bytes; every remaining
                    # byte lies in 0x20..0x7F and the uint8 subtract cannot
                    # wrap, yielding thrember's identical 96 bins (``c``
                    # int64 counts, ``csum``, float32 normalization, entropy:
                    # bit for bit, test-pinned).
                    # Chunked so neither the separator-stripped view nor
                    # bincount's intp widening allocates a full-file array.
                    # Bits are unchanged: every kept byte lies in 0x20..0x7F.
                    c = np.zeros(96, dtype=np.intp)
                    for start in range(0, flat.size, 1 << 20):
                        chunk = flat[start : start + (1 << 20)]
                        chunk = chunk[chunk != 0x0A]
                        if chunk.size:
                            c += np.bincount(chunk - 0x20, minlength=96)[:96]
                    csum = c.sum()
                    p = c.astype(np.float32) / csum
                    wh = np.where(c)[0]
                    H = np.sum(-p[wh] * np.log2(p[wh]))

                    # M28 keyword scan (replaces M20's per-pattern full-pass
                    # loop): ``IGNORECASE`` patterns scan the once-lowered
                    # corpus case-sensitively, other patterns scan verbatim,
                    # and trigger-filtered patterns scan only their
                    # sub-corpus. All three produce thrember's identical
                    # per-pattern distinct-owning-string counts.
                    lowered = corpus.lower()
                    lowered_flat = np.frombuffer(
                        joined_line.lower(), dtype=np.uint8
                    )
                    lowered_engine, direct_engine, filtered_engine = (
                        _keyword_engine()
                    )
                    trigger_cache: dict[tuple[bool, tuple[str, ...]], Any] = {}
                    string_counts: dict[str, int] = {}

                    def _owners(positions, owner_starts):
                        if not positions:
                            return None
                        arr = np.fromiter(positions, np.int64, len(positions))
                        return np.searchsorted(owner_starts, arr, "right") - 1

                    for key, pattern in lowered_engine.items():
                        rel = _owners(
                            [m.start() for m in pattern.finditer(lowered)], starts
                        )
                        if rel is not None:
                            string_counts[key] = int(np.unique(rel).size)
                    for key, pattern in direct_engine.items():
                        rel = _owners(
                            [m.start() for m in pattern.finditer(corpus)], starts
                        )
                        if rel is not None:
                            string_counts[key] = int(np.unique(rel).size)
                    for key, pattern, scan_lower, triggers in filtered_engine:
                        if scan_lower:
                            scan_corpus = lowered
                            trigger_flat = lowered_flat
                        else:
                            scan_corpus = corpus
                            trigger_flat = flat
                        cache_key = (scan_lower, triggers)
                        if cache_key in trigger_cache:
                            eligible = trigger_cache[cache_key]
                        else:
                            eligible = _eligible_strings(
                                trigger_flat, sep, triggers
                            )
                            if eligible.size == len(allstrings):
                                # Nothing to cut: scan the full corpus.
                                eligible = None
                            trigger_cache[cache_key] = eligible
                        if eligible is None:
                            rel = _owners(
                                [m.start() for m in pattern.finditer(scan_corpus)],
                                starts,
                            )
                            if rel is not None:
                                string_counts[key] = int(np.unique(rel).size)
                            continue
                        sub_lens = lens[eligible]
                        sub_starts = (
                            np.cumsum(sub_lens)
                            - sub_lens
                            + np.arange(eligible.size, dtype=np.int64)
                        )
                        subcorpus = "\n".join(
                            [
                                scan_corpus[s : s + e]
                                for s, e in zip(starts[eligible], lens[eligible])
                            ]
                        )
                        rel = _owners(
                            [m.start() for m in pattern.finditer(subcorpus)],
                            sub_starts,
                        )
                        if rel is not None:
                            owners = eligible[rel]
                            string_counts[key] = int(np.unique(owners).size)
                else:  # pragma: no cover - thrember's own values, kept verbatim
                    avlength = 0
                    c = np.zeros((96,), dtype=np.float32)
                    H = 0
                    csum = 0
                    string_counts = {}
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
    not_applicable_out: set[str] | None = None,
    pe_structure_applicable: bool = True,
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
    return cast(
        "FeatureVector",
        flatten_features(
            raw,
            defaults_out=defaults_out,
            not_applicable_out=not_applicable_out,
            pe_structure_applicable=pe_structure_applicable,
        ),
    )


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


def extract_universal_features_complete(
    file_path: Path,
    *,
    defaults_out: set[str] | None = None,
    contract_defaults_out: set[str] | None = None,
    not_applicable_out: set[str] | None = None,
    pe_structure_applicable: bool = True,
) -> FeatureVector:
    """Produce the complete 231-feature EMBER2024 vector from a file on disk.

    This mirrors the training path's :func:`build_feature_row`: it extracts
    raw features, flattens them, then fills in all contract features with 0.0
    for any that are missing. The contract's required/optional split is
    honoured: only features outside
    :data:`malguard.ml.universal_schema.UNIVERSAL_SCHEMA.required_keys`
    are zero-filled; missing required features raise via
    :func:`malguard.ml.training_entrypoint.check_record_coverage` (which
    permits the 38 PE-structural features to be absent for non-PE inputs).

    ``defaults_out`` collects feature names whose values came from extractor
    fallbacks rather than measurement. ``contract_defaults_out`` collects the
    names that were zero-filled specifically due to the contract's missing-value
    policy (i.e. the 38 PE-structural features for non-PE inputs).
    """
    from malguard.ml.training_entrypoint import (
        TrainingSchemaContract,
        check_record_coverage,
    )

    try:
        bytez = file_path.read_bytes()
    except OSError as exc:
        logger.warning("could not read %s for feature extraction: %s", file_path, exc)
        return {}

    raw = extract_raw_features(bytez)
    if not raw:
        return {}

    contract = TrainingSchemaContract.current()
    check_record_coverage(raw, contract)

    flat = flatten_features(
        raw,
        defaults_out=defaults_out,
        not_applicable_out=not_applicable_out,
        pe_structure_applicable=pe_structure_applicable,
    )

    # Fill in all contract features; zero-fill those the contract permits to be missing.
    complete: dict[str, float] = {}
    for name in contract.feature_names:
        if name in flat:
            complete[name] = flat[name]
        else:
            # Feature absent from flattened raw record. If it's a required key,
            # check_record_coverage would have raised. So it must be optional.
            complete[name] = 0.0
            # The contract's own zero-fills follow the same rule: a column a
            # non-PE input cannot carry is not applicable, not unmeasured.
            target = (
                not_applicable_out
                if (not pe_structure_applicable and not_applicable_out is not None)
                else contract_defaults_out
            )
            if target is not None:
                target.add(name)

    return cast(FeatureVector, complete)
