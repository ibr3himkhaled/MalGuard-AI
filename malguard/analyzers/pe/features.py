from __future__ import annotations

import math
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING

from malguard.analyzers.pe.context import PEExtractionContext
from malguard.common.types import FeatureVector
from malguard.common.utils.logger import get_logger

if TYPE_CHECKING:
    import numpy as np

logger = get_logger("pe_features")

#: Static PE analyzer outputs that sit outside the PE/hybrid model contract.
#: They are deliberate measurements (histogram, header/signature indicators,
#: entropy aggregates, suspicious-API count), never model inputs, so feature
#: diagnostics must report them as declared extensions rather than as
#: "unexpected" schema violations.
PE_ANALYZER_EXTENSION_NAMES: tuple[str, ...] = (
    *(f"byte_histogram_{i}" for i in range(16)),
    "has_debug",
    "has_relocation",
    "has_signature",
    "has_tls_callbacks",
    "section_max_entropy",
    "section_min_entropy",
    "suspicious_api_count",
)

SUSPICIOUS_APIS: set[str] = {
    "CreateRemoteThread", "WriteProcessMemory", "ReadProcessMemory",
    "VirtualAllocEx", "VirtualProtectEx", "CreateProcess",
    "WinExec", "ShellExecute", "ShellExecuteEx",
    "URLDownloadToFile", "URLDownloadToCacheFile",
    "CreateService", "StartService", "RegCreateKey",
    "RegSetValue", "CryptDecrypt", "CryptEncrypt",
    "CreateNamedPipe", "ConnectNamedPipe", "Socket",
    "connect", "send", "recv", "bind", "listen",
    "LoadLibrary", "GetProcAddress", "LdrLoadDll",
    "WriteFile", "DeleteFile", "MoveFile",
    "GetTempPath", "GetTempFileNameA",
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    "NtSetInformationProcess", "NtQueryInformationProcess",
    "OutputDebugString", "DebugBreak",
}

SUSPICIOUS_DLLS: set[str] = {
    "ws2_32.dll", "wininet.dll", "urlmon.dll",
    "ntdll.dll", "advapi32.dll", "crypt32.dll",
}

HIGH_ENTROPY_THRESHOLD = 6.0
SECTION_ENTROPY_THRESHOLD = 7.0


def _as_text(value: object) -> str:
    """Decode a pefile name to ``str``.

    pefile yields ``str | bytes | Any`` depending on how the binary was parsed:
    an ASCII field arrives as ``str``, a field it decoded as UTF-16 arrives as
    ``bytes``. Feature extraction keys on names, so normalising here keeps one
    code path instead of making every consumer handle both.
    """
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, str):
        return value
    return str(value)


def _shannon_entropy(data: bytes) -> float:
    """Shannon entropy over the whole buffer, in one counting pass.

    M16: the previous implementation called ``data.count(x)`` for every byte
    value, scanning the buffer 256 times. One ``Counter`` pass produces the
    same counts, and the arithmetic below runs over byte values in the same
    ascending order with the same operations as before, so the returned float
    is bit-identical to the old implementation's.
    """
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    entropy = 0.0
    for x in range(256):
        p_x = counts[x] / total
        if p_x > 0:
            entropy += -p_x * math.log2(p_x)
    return entropy


def _compute_byte_histogram(data: bytes, buckets: int = 16) -> list[float]:
    """16-bucket byte histogram (percent, 4 dp), from one counting pass.

    M16: the previous implementation looped over every byte in Python, one
    interpreted iteration per byte in addition to the entropy pass. The bucket
    totals are integer sums of exactly the same per-byte bucket assignments,
    so the emitted percentages are identical to the loop's.
    """
    if not data:
        return [0.0] * buckets
    counts = Counter(data)
    bucket_size = 256 // buckets
    hist = [0.0] * buckets
    for byte_value, count in counts.items():
        idx = byte_value // bucket_size
        if idx >= buckets:
            idx = buckets - 1
        hist[idx] += count
    total = len(data)
    return [round((count / total) * 100, 4) for count in hist]


def _entropy_and_histogram(
    data: bytes, counts: "np.ndarray | None" = None
) -> tuple[float, list[float]]:
    """Entropy and 16-bucket histogram from one count source over ``data``.

    ``extract_pe_features`` needs both statistics for the raw file; computing
    them from one count source guarantees the two features can never disagree
    about the byte counts. The arithmetic matches :func:`_shannon_entropy` /
    :func:`_compute_byte_histogram` exactly.

    M16: the counts came from a single ``Counter`` pass (the previous code
    scanned the buffer 256 extra times and then iterated every byte again in
    Python). Values unchanged.

    M24: inside a shared analysis the counts come from
    ``PEExtractionContext.byte_counts()`` instead of a second full-buffer
    Python pass -- the identical 256-bin integer counts thrember's
    byte-histogram and the contract layer already consume, computed once per
    analysis with one ``np.bincount``. The entropy loop below is unchanged
    (same ascending byte order, same float operations), so the returned
    values are bit-identical to the ``Counter`` path for every possible
    count vector. Standalone callers keep the ``Counter`` pass.
    """
    if not data:
        return 0.0, [0.0] * 16
    if counts is None:
        counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for x in range(256):
        p_x = int(counts[x]) / total
        if p_x > 0:
            entropy += -p_x * math.log2(p_x)
    bucket_size = 256 // 16
    hist = [0.0] * 16
    for byte_value in range(256):
        count = int(counts[byte_value])
        if count:
            idx = byte_value // bucket_size
            if idx >= 16:
                idx = 15
            hist[idx] += count
    return entropy, [round((count / total) * 100, 4) for count in hist]


def _suspicious_api_matches(imports: dict[str, list[str]]) -> list[dict[str, object]]:
    """Every exact import-table match behind ``suspicious_api_count``.

    One entry per matched DLL and one per matched API name, each carrying the
    fixed keyword list that matched it and how many times the name occurred.
    The count is the length of this list, so a reader can reproduce the score
    from the evidence instead of seeing a number that includes an unexplained
    DLL bonus. Duplicate import entries are recorded in ``occurrences`` but
    counted once. Generic names such as ``GetProcAddress``/``WriteFile`` are
    keyword hits, not proof of malice.
    """
    found: dict[tuple[str, str, str], dict[str, object]] = {}

    def add(kind: str, dll: str, name: str, rule: str, occurrences: int) -> None:
        key = (kind, dll, name)
        entry = found.get(key)
        if entry is None:
            found[key] = {
                "kind": kind,
                "dll": dll,
                "name": name,
                "rule": rule,
                "pattern": name,
                "occurrences": occurrences,
            }
        else:
            entry["occurrences"] = int(entry["occurrences"]) + occurrences

    for dll, apis in imports.items():
        dll_lower = dll.lower()
        if dll_lower in SUSPICIOUS_DLLS:
            add("dll", dll_lower, dll_lower, "SUSPICIOUS_DLLS", 1)
        for api in apis:
            if api in SUSPICIOUS_APIS:
                add("api", dll_lower, api, "SUSPICIOUS_APIS", 1)
    # A DLL match is the module itself; when the same module also has an
    # API-level match, the DLL record adds no new observation. Keep the more
    # specific evidence so one module cannot contribute twice.
    dlls_with_api = {
        str(entry["dll"]) for entry in found.values() if entry["kind"] == "api"
    }
    return [
        entry
        for entry in (found[key] for key in sorted(found))
        if not (entry["kind"] == "dll" and str(entry["dll"]) in dlls_with_api)
    ]


def _get_suspicious_api_count(imports: dict[str, list[str]]) -> int:
    return len(_suspicious_api_matches(imports))


def _suspicious_api_evidence(
    imports: dict[str, list[str]],
) -> tuple[list[str], list[str], list[dict[str, object]]]:
    """Names and exact matches behind ``suspicious_api_count``.

    The count equals ``len(matches)``; the DLL and API name lists are
    presentation conveniences derived from the same records.
    """
    matches = _suspicious_api_matches(imports)
    dlls = sorted({m["dll"] for m in matches if m["kind"] == "dll"})
    apis = sorted(
        f"{m['dll']}!{m['name']}" for m in matches if m["kind"] == "api"
    )
    return dlls, apis, matches


def _basic_pe_features(*, file_size: int) -> FeatureVector:
    """The indicator set emitted whenever a PE cannot be deep-parsed.

    Same keys, same types, same zero values as every historical fallback in
    this module (M17 extracted them from the four duplicated dict literals so
    the shared-context branch cannot drift from the legacy one).
    """
    defaults: FeatureVector = {
        "file_size": file_size,
        "entropy": 0.0,
        "num_sections": 0,
        "suspicious_api_count": 0,
        "has_tls_callbacks": False,
        "has_relocation": False,
        "subsystem": 0,
        "image_base": 0.0,
        "section_max_entropy": 0.0,
        "section_min_entropy": 0.0,
        "num_imports": 0,
        "num_exports": 0,
        "has_debug": False,
        "has_signature": False,
    }
    defaults.update({f"byte_histogram_{i}": 0.0 for i in range(16)})
    return defaults


def extract_pe_features(
    file_path: Path,
    *,
    context: "PEExtractionContext | None" = None,
    evidence_out: dict | None = None,
) -> FeatureVector:
    """Static analyzer indicators for one PE file (M16 single-pass statistics).

    Without ``context`` this is the historical path: LIEF parses the path
    itself and one ``read_bytes()`` feeds the byte statistics. With an M17
    shared context, both the LIEF parse (``lief.PE.parse`` over the snapshot)
    and the statistics consume the once-read bytes, so the file is neither
    re-read nor re-opened here. Failure behaviour -- the default indicator set
    exactly as before, keyed to the file's actual size -- is unchanged in both
    branches. M24: the byte counts behind the file entropy and 16-bucket
    histogram come from the shared context inside an analysis (bit-identical
    values; the raw-byte ``Counter`` pass remains the standalone path).
    """
    if not file_path.exists():
        logger.warning(f"File not found: {file_path}")
        return _basic_pe_features(file_size=0)

    try:
        import lief
    except ImportError:
        logger.warning("LIEF not installed; returning basic PE features")
        return _basic_pe_features(file_size=file_path.stat().st_size)

    basic = _basic_pe_features(file_size=file_path.stat().st_size)
    if context is None:
        try:
            binary = lief.parse(str(file_path))
        except Exception as e:
            logger.warning(f"LIEF failed to parse {file_path}: {e}")
            return basic
        if binary is None:
            logger.warning(f"LIEF returned None for {file_path}")
            return basic
        raw_data = file_path.read_bytes()
    else:
        # M19: the context owns the one LIEF parse; the first caller pays it,
        # this and the structural validator share the outcome (or a cached
        # failure, re-raised verbatim -- classification text is unchanged).
        try:
            binary = context.parsed_binary()
        except Exception as e:
            logger.warning(f"LIEF failed to parse the snapshot for {file_path}: {e}")
            return basic
        if binary is None:
            logger.warning(f"LIEF could not parse the snapshot for {file_path}")
            return basic
        raw_data = context.data

    features: FeatureVector = basic
    # M16: one counting pass serves both the file entropy and its 16-bucket
    # histogram (the previous code scanned the buffer 256 extra times and then
    # iterated every byte again in Python). Values unchanged.
    # M24: in a shared analysis the counts were already computed once per
    # analysis (``byte_counts``); the 47 ms full-file ``Counter`` pass this
    # function used to run over the 2 MB fixture becomes a lookup. The
    # arithmetic inside is unchanged, so every emitted value is bit-identical.
    if context is None:
        features["entropy"], byte_hist = _entropy_and_histogram(raw_data)
    else:
        features["entropy"], byte_hist = _entropy_and_histogram(
            raw_data, context.byte_counts()
        )
    features["entropy"] = round(features["entropy"], 4)
    for i, val in enumerate(byte_hist):
        features[f"byte_histogram_{i}"] = val

    if hasattr(binary, "sections") and binary.sections:
        features["num_sections"] = len(binary.sections)
        entropies = []
        section_entropy: list[dict] = []
        for section in binary.sections:
            section_data = section.content
            if section_data:
                section_value = round(_shannon_entropy(bytes(section_data)), 4)
                entropies.append(section_value)
                section_entropy.append(
                    {
                        "name": _as_text(getattr(section, "name", "")).strip("\x00"),
                        "entropy": section_value,
                    }
                )
        if entropies:
            features["section_max_entropy"] = round(max(entropies), 4)
            features["section_min_entropy"] = round(min(entropies), 4)
        if evidence_out is not None and section_entropy:
            evidence_out.setdefault("pe_indicators", {})["section_entropy"] = sorted(
                section_entropy, key=lambda item: item["entropy"], reverse=True
            )

    if hasattr(binary, "imports") and binary.imports:
        imports_dict: dict[str, list[str]] = {}
        for imp in binary.imports:
            # pefile types imp.name as str | bytes | Any. Normalise to str here
            # rather than letting bytes keys reach the dict: the suspicious-API
            # lookup below is keyed on lowercase names, and a bytes key would
            # never match a str name, silently zeroing the feature for a
            # perfectly ordinary import table.
            dll_name = _as_text(imp.name).lower()
            imports_dict[dll_name] = [
                name for name in (_as_text(e.name) for e in imp.entries) if name
            ]
        features["num_imports"] = len(imports_dict)
        features["suspicious_api_count"] = _get_suspicious_api_count(imports_dict)
        if evidence_out is not None:
            dlls, matches, records = _suspicious_api_evidence(imports_dict)
            indicators = evidence_out.setdefault("pe_indicators", {})
            indicators["suspicious_dlls"] = dlls
            indicators["suspicious_apis"] = matches
            indicators["suspicious_api_matches"] = records

    if hasattr(binary, "exported_functions") and binary.exported_functions:
        features["num_exports"] = len(binary.exported_functions)

    if hasattr(binary, "has_tls") and binary.has_tls:
        features["has_tls_callbacks"] = True

    if hasattr(binary, "data_directories"):
        for dd in binary.data_directories:
            if dd.type == lief.PE.DataDirectory.TYPES.BASE_RELOCATION_TABLE and dd.size > 0:
                features["has_relocation"] = True
                break

    if hasattr(binary, "optional_header"):
        oh = binary.optional_header
        if hasattr(oh, "subsystem"):
            features["subsystem"] = int(getattr(oh.subsystem, "value", 0))
        features["image_base"] = float(oh.imagebase)

    if hasattr(binary, "debug"):
        features["has_debug"] = len(binary.debug) > 0

    if hasattr(binary, "signatures"):
        features["has_signature"] = binary.signatures is not None and len(binary.signatures) > 0

    return features
