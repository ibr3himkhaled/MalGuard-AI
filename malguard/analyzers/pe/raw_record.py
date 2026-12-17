"""Rebuild an EMBER2024/``thrember`` PE record from a file on disk.

The PE schema 1.2.0 contract (:data:`malguard.ml.pe_schema.PE_FEATURE_NAMES` --
373 names, 158 required) is produced by
:func:`malguard.ml.pe_features.flatten_pe_features` from a *raw* record: the
nested ``thrember`` structure carrying ``general``, ``histogram``,
``byteentropy``, ``strings``, ``header``, ``section``, ``imports``,
``exports``, ``datadirectories``, ``richheader``, ``authenticode`` and
``pefilewarnings``.

Training had those records because the corpus *is* EMBER2024. Nothing in the
shipped analyzer produced them. :func:`extract_pe_features` emits ~30 static
keys and :func:`extract_universal_features_from_path` emits the 231 universal
names -- 263 of the 373 contract names, so **114 of the 158 required keys were
absent**. A PE-scoped model could therefore be registered and routed but could
not be scored on an upload. This module closes that gap.

Every convention here was measured from the corpus, not assumed:

============================  ============================================
``histogram``                 256 raw byte counts; sums to ``general.size``
``byteentropy``               thrember's 16x16 windowed byte/entropy histogram
``strings.printabledist``     96-bin histogram of printable bytes 0x20-0x7F
``strings.entropy``           Shannon entropy of ``printabledist`` (exact)
``strings.avlength``          ``printables / numstrings`` (exact)
``section.size_ratio``        ``section.size / general.size`` (exact)
``section.vsize_ratio``       ``section.size / section.vsize`` (exact)
``overlay.size_ratio``        ``overlay.size / general.size`` (exact)
``datadirectories``           17 entries; index 0 is reloc metadata
``header.coff.machine``       canonical ``IMAGE_FILE_MACHINE_*`` string
``header.optional.subsystem`` canonical ``IMAGE_SUBSYSTEM_*`` string
``*_characteristics``         flag *name* lists, never bitmasks
``richheader``                4 header dwords then ``(compid, count)`` pairs
``authenticode``              8 fields, parsed with :mod:`signify`
============================  ============================================

Nothing here fabricates a value. When a section cannot be derived,
:class:`PEFeatureExtractionError` is raised and the caller withholds the
prediction; a missing ML verdict is recoverable, a vector with invented columns
is not.
"""

from __future__ import annotations

import io
import re
import struct
import zlib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import numpy as np
import pefile
from signify.authenticode.signed_file import SignedPEFile
from signify.exceptions import (
    AuthenticodeCounterSignerError,
    AuthenticodeInconsistentDigestAlgorithmError,
    AuthenticodeInvalidDigestError,
    AuthenticodeNotSignedError,
    AuthenticodeParseError,
    AuthenticodeVerificationError,
)

from malguard.analyzers.pe.context import PEExtractionContext
from malguard.common.utils.logger import get_logger
from malguard.ml.pe_features import (
    DOS_HEADER_FIELDS,
)

logger = get_logger("pe_raw_record")


def _ensure_signify_compatibility() -> None:
    """Restore the legacy iterator name used by the frozen thrember wheel.

    The PE contract's Authenticode stage runs before the universal/thrember
    extractor is initialized. It must therefore establish this compatibility
    itself rather than relying on a later call to
    ``universal_features._ensure_thrember_signify_compatibility()``.
    """
    if callable(getattr(SignedPEFile, "iter_signed_datas", None)):
        return
    iterator = getattr(SignedPEFile, "iter_embedded_signatures", None)
    if not callable(iterator):
        raise RuntimeError(
            "Installed Signify exposes neither iter_signed_datas nor "
            "iter_embedded_signatures; Authenticode feature extraction "
            "cannot run safely."
        )
    setattr(SignedPEFile, "iter_signed_datas", iterator)


# --------------------------------------------------------------------------
# Conventions
# --------------------------------------------------------------------------

#: Shortest run of printable bytes counted as a string. Matches EMBER's
#: ``min=5`` default and reproduces ``avlength``/``printables`` exactly on every
#: corpus record checked.
MIN_STRING_LENGTH = 5

#: Lowest byte code counted as printable, and how many codes are binned.
#: 0x20..0x7F inclusive is 96 bins, which is what thrember emits; a 0x20..0x7E
#: range would leave the last bin permanently zero, and it is not.
PRINTABLE_LOW = 0x20
PRINTABLE_HIGH = 0x7F
PRINTABLE_BINS = PRINTABLE_HIGH - PRINTABLE_LOW + 1

_STRING_RE = re.compile(rb"[\x20-\x7f]{%d,}" % MIN_STRING_LENGTH)

#: The 16 PE data-directory names, in specification order. The corpus record
#: prefixes this table with one reloc-metadata entry at index 0, so
#: ``datadirectories[5]`` is ``SECURITY`` and the schema's ``dd_15_*`` is
#: ``RESERVED``.
DATA_DIRECTORY_NAMES: tuple[str, ...] = (
    "EXPORT",
    "IMPORT",
    "RESOURCE",
    "EXCEPTION",
    "SECURITY",
    "BASERELOC",
    "DEBUG",
    "COPYRIGHT",
    "GLOBALPTR",
    "TLS",
    "LOAD_CONFIG",
    "BOUND_IMPORT",
    "IAT",
    "DELAY_IMPORT",
    "COM_DESCRIPTOR",
    "RESERVED",
)

#: The ``DanS`` marker, little-endian, that opens a decoded Rich header.
_DANS = 0x536E6144

#: Keyword dictionary used for the ``str_*`` and ``unique_str_count`` features.
#:
#: Recovered from the corpus, which carries 76 distinct keys. Seven of them
#: (``ipv4_addr``, ``ipv6_addr``, ``mac_addr``, ``email_addr``, ``btc_wallet``,
#: ``file_path``, ``registry_key``) name *patterns*, not literal text, and their
#: regular expressions are not recoverable from the corpus; they are omitted and
#: the omission is declared in :data:`PARITY_NOTES`.
#:
#: The corpus shows thrember matching bare words on word boundaries -- the key
#: ``http`` appears in far fewer records than ``https://``, which contains it as
#: a substring -- so a word made only of word characters is matched with
#: ``\\b`` and anything containing punctuation is matched as a substring.
_PLAIN_STRING_KEYWORDS: tuple[str, ...] = (
    ".click(",
    "/EmbeddedFile",
    "/FlateDecode",
    "/URI",
    "/bin/",
    "/dev/",
    "/proc/",
    "/tmp/",
    "/usr/",
    "<script",
    "Invoke-Command",
    "Invoke-Expression",
    "base64",
    "base64string",
    "cache",
    "certificate",
    "clipboard",
    "command",
    "connect",
    "cookie",
    "create",
    "crypt",
    "debug",
    "decode",
    "delete",
    "desktop",
    "directory",
    "disk",
    "download",
    "encode",
    "enum",
    "environment",
    "exit",
    "file",
    "ftp",
    "get",
    "hidden",
    "hostname",
    "html",
    "http",
    "http://",
    "https://",
    "install",
    "internet",
    "javascript",
    "keyboard",
    "memory",
    "module",
    "mutex",
    "onlick",
    "password",
    "post",
    "powershell",
    "privilege",
    "process",
    "remote",
    "resource",
    "security",
    "service",
    "shell",
    "snapshot",
    "system",
    "thread",
    "token",
    "url",
    "useragent",
    "wallet",
    "window",
)

_WORD_ONLY = re.compile(r"^[A-Za-z0-9_]+$")

#: ``IMAGE_FILE_*`` bit -> the bare name the corpus and the schema both use.
COFF_FLAG_BITS: dict[str, int] = {
    "RELOCS_STRIPPED": 0x0001,
    "EXECUTABLE_IMAGE": 0x0002,
    "LINE_NUMS_STRIPPED": 0x0004,
    "LOCAL_SYMS_STRIPPED": 0x0008,
    "AGGRESIVE_WS_TRIM": 0x0010,
    "LARGE_ADDRESS_AWARE": 0x0020,
    "BYTES_REVERSED_LO": 0x0080,
    "32BIT_MACHINE": 0x0100,
    "DEBUG_STRIPPED": 0x0200,
    "REMOVABLE_RUN_FROM_SWAP": 0x0400,
    "NET_RUN_FROM_SWAP": 0x0800,
    "SYSTEM": 0x1000,
    "DLL": 0x2000,
    "UP_SYSTEM_ONLY": 0x4000,
    "BYTES_REVERSED_HI": 0x8000,
}

#: ``IMAGE_DLLCHARACTERISTICS_*`` bit -> bare name.
DLL_CHARACTERISTIC_BITS: dict[str, int] = {
    "HIGH_ENTROPY_VA": 0x0020,
    "DYNAMIC_BASE": 0x0040,
    "FORCE_INTEGRITY": 0x0080,
    "NX_COMPAT": 0x0100,
    "NO_ISOLATION": 0x0200,
    "NO_SEH": 0x0400,
    "NO_BIND": 0x0800,
    "APPCONTAINER": 0x1000,
    "WDM_DRIVER": 0x2000,
    "GUARD_CF": 0x4000,
    "TERMINAL_SERVER_AWARE": 0x8000,
}

#: ``IMAGE_SCN_*`` bit -> bare name.
SECTION_PROPERTY_BITS: dict[str, int] = {
    "CNT_UNINITIALIZED_DATA": 0x00000080,
    "CNT_CODE": 0x00000020,
    "CNT_INITIALIZED_DATA": 0x00000040,
    "MEM_EXECUTE": 0x20000000,
    "MEM_READ": 0x40000000,
    "MEM_WRITE": 0x80000000,
}

#: Declared, measured limits of this extractor. Anything listed here is a
#: *known* difference from the training-time record, not an accident. Each entry
#: names the affected contract features and what was measured about them.
PARITY_NOTES: tuple[dict[str, Any], ...] = (
    {
        "section": "strings.string_counts",
        "contract_features": 16,
        "example_features": ("unique_str_count", "str_file", "str_process"),
        "status": "partial",
        "note": (
            "The corpus keyword dictionary has 76 entries; 7 name patterns "
            "rather than literal text and are omitted here. The 15 keywords the "
            "schema actually reads for str_* are all present."
        ),
        "measured_effect": (
            "unique_str_count carries importance 0.000322 and ranks outside the "
            "model's top 50 features."
        ),
    },
    {
        "section": "richheader",
        "contract_features": 3,
        "example_features": ("num_rich_entries", "rich_tool_variety"),
        "status": "partial",
        "note": (
            "The 4 header dwords thrember writes before the (compid, count) "
            "pairs are not reproduced byte-for-byte. flatten_pe_features reads "
            "the pairs starting at index 4, so no contract feature depends on "
            "the header dwords; a unit test pins that."
        ),
        "measured_effect": "Dropping the section moved 0.24% of test verdicts.",
    },
    {
        "section": "pefilewarnings",
        "contract_features": 2,
        "example_features": ("num_pe_warnings", "num_distinct_pe_warnings"),
        "status": "version_dependent",
        "note": (
            "Read from the installed pefile, so the exact warning set depends on "
            "the pefile version. thrember also used pefile but at an unknown "
            "version, and these two columns are the model's 3rd and 6th most "
            "important features."
        ),
        "measured_effect": (
            "Not independently measurable here: no corpus sample bytes are "
            "available to compare warning sets against."
        ),
    },
)


class PEFeatureExtractionError(RuntimeError):
    """A required PE feature section could not be derived from the file.

    Raised instead of returning a partially-filled record. The caller must
    withhold the ML verdict; it must not score a vector whose missing columns
    would be indistinguishable from measured zeros.
    """


# --------------------------------------------------------------------------
# Byte-level sections
# --------------------------------------------------------------------------


def _shannon(counts: np.ndarray | list[int]) -> float:
    """Shannon entropy in bits of a count vector. 0.0 for an empty vector."""
    arr = np.asarray(counts, dtype=np.float64)
    total = float(arr.sum())
    if total <= 0.0:
        return 0.0
    p = arr[arr > 0] / total
    return float(-(p * np.log2(p)).sum())


def _general(data: bytes, *, counts: np.ndarray | None = None) -> dict[str, Any]:
    """Whole-file facts. ``start_bytes`` is the first four bytes, as ints.

    M21: ``counts`` (optional) is the analysis's shared 256-bin byte
    frequency histogram; when it is given, the whole-buffer bincount pass is
    skipped and the existing ``_shannon`` arithmetic runs on the identical
    values (bit-identical entropy). Without it the original local pass runs,
    so standalone callers are unchanged.
    """
    if counts is None:
        counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    return {
        "size": len(data),
        "entropy": _shannon(counts),
        "is_pe": 1 if data[:2] == b"MZ" else 0,
        "start_bytes": [int(b) for b in data[:4]],
    }


def _histogram(data: bytes, *, counts: np.ndarray | None = None) -> list[int]:
    """256 raw byte counts. Verified to sum to ``general.size`` on the corpus.

    M21: ``counts`` (optional) is the shared 256-bin histogram -- the same
    array ``_general`` consumes once per analysis; ``data`` is still needed
    for the legacy no-counts path (and the type documents the parameters).
    """
    if counts is None:
        counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    return [int(v) for v in counts]


#: Window and stride of thrember's ``ByteEntropyHistogram``.
_BYTEENTROPY_WINDOW = 2048
_BYTEENTROPY_STEP = 1024


def _byteentropy(data: bytes) -> list[int]:
    """The 256-count byte/entropy histogram flattened as thrember emits it.

    Mirrors ``thrember.features.ByteEntropyHistogram.raw_features``: 2048-byte
    windows at a 1024-byte step (one whole-buffer window below 2048 bytes),
    each accumulating its 16-bin high-nibble counts into the row selected by
    the window's entropy bin. Counts are int32; the result is a plain list.
    """
    output = np.zeros((16, 16), dtype=np.int32)
    a = np.frombuffer(data, dtype=np.uint8)
    if a.shape[0] < _BYTEENTROPY_WINDOW:
        blocks: Any = (a,)
    else:
        shape = a.shape[:-1] + (a.shape[-1] - _BYTEENTROPY_WINDOW + 1, _BYTEENTROPY_WINDOW)
        strides = a.strides + (a.strides[-1],)
        blocks = np.lib.stride_tricks.as_strided(
            a, shape=shape, strides=strides
        )[::_BYTEENTROPY_STEP, :]
    for block in blocks:
        counts = np.bincount(block >> 4, minlength=16)
        probabilities = counts.astype(np.float32) / _BYTEENTROPY_WINDOW
        present = np.where(counts)[0]
        entropy = np.sum(-probabilities[present] * np.log2(probabilities[present])) * 2
        entropy_bin = int(entropy * 2)
        if entropy_bin == 16:
            entropy_bin = 15
        output[entropy_bin, :] += counts
    return output.flatten().tolist()


def _keyword_counts(joined: bytes) -> dict[str, int]:
    """Occurrence counts for the recoverable keyword dictionary."""
    low = joined.lower()
    counts: dict[str, int] = {}
    for keyword in _PLAIN_STRING_KEYWORDS:
        if _WORD_ONLY.match(keyword):
            pattern = re.compile(rb"\b" + re.escape(keyword.encode()) + rb"\b")
            found = len(pattern.findall(low))
        else:
            found = low.count(keyword.encode())
        if found:
            counts[keyword] = found
    return counts


def _strings(
    data: bytes, *, runs: Sequence[bytes] | None = None
) -> dict[str, Any]:
    """Printable-run statistics.

    ``printabledist`` is a 96-bin histogram over byte codes 0x20-0x7F, so it
    sums to ``printables``; ``entropy`` is the Shannon entropy of that
    histogram, which reproduces the stored value exactly on every corpus record
    checked.

    M21: ``runs`` (optional) carries printable-run segments already extracted
    over the same snapshot by the shared analysis context (the EMBER string
    stage donates its matches; the context's regex is per-byte-equivalent).
    The downstream summarisation -- join, 96-bin counts, keyword counts,
    ``avlength = printables / numstrings`` -- is exactly this function's own
    arithmetic, unchanged. Without ``runs`` the original local pass runs.
    """
    segments: Sequence[bytes]
    if runs is None:
        segments = [m.group() for m in _STRING_RE.finditer(data)]
    else:
        # ``PrintableRuns`` is a lazy list[bytes]-compatible view; iterating it
        # yields the same ``bytes`` slices without holding them all at once.
        segments = runs
    if segments:
        joined = b"".join(segments)
        # Chunked accumulation: the historical ``astype(np.int64)`` made an
        # 8-byte-per-byte copy of the whole printable corpus before counting.
        printable = np.zeros(PRINTABLE_BINS, dtype=np.int64)
        flat = np.frombuffer(joined, dtype=np.uint8)
        for start in range(0, flat.size, 1 << 20):
            chunk = flat[start : start + (1 << 20)]
            printable += np.bincount(
                chunk - PRINTABLE_LOW, minlength=PRINTABLE_BINS
            )[:PRINTABLE_BINS]
    else:
        joined = b""
        printable = np.zeros(PRINTABLE_BINS, dtype=np.int64)

    numstrings = len(segments)
    printables = int(printable.sum())
    return {
        "numstrings": numstrings,
        "avlength": (printables / numstrings) if numstrings else 0.0,
        "printabledist": [int(v) for v in printable],
        "printables": printables,
        "entropy": _shannon(printable),
        "string_counts": _keyword_counts(joined),
    }


# --------------------------------------------------------------------------
# Header sections
# --------------------------------------------------------------------------


def _flag_names(value: int, table: dict[str, int]) -> list[str]:
    """Names of every set bit in ``value``, in ascending bit order.

    The tables below are the contract's own flag vocabularies, not
    ``pefile``'s. ``pefile``'s ``DLL_CHARACTERISTICS`` merges the current
    ``IMAGE_DLLCHARACTERISTICS_*`` bits with the obsolete ``IMAGE_LIBRARY_*``
    table, whose bits collide with real characteristics -- 0x0001 is both
    ``HIGH_ENTROPY_VA``'s neighbour ``IMAGE_LIBRARY_PROCESS_INIT`` and
    ``NO_SEH``'s neighbour -- so reading it would report flags the PE does not
    carry.
    """
    return [name for name, bit in sorted(table.items(), key=lambda kv: kv[1])
            if value & bit]


#: Contract name -> ``pefile.OPTIONAL_HEADER`` attribute. pefile exposes the
#: PascalCase specification names while the contract uses thrember's lowercase
#: keys. Reading the contract names off the pefile object returned the ``0``
#: default for every one of them, so every optional-header scalar (linker/OS/
#: subsystem version, code and image sizes, entry point) was reported as zero --
#: a PE that cannot exist, and not the vector the model was trained on.
_OPTIONAL_HEADER_ATTRS: dict[str, str] = {
    "sizeof_code": "SizeOfCode",
    "sizeof_initialized_data": "SizeOfInitializedData",
    "sizeof_uninitialized_data": "SizeOfUninitializedData",
    "sizeof_stack_reserve": "SizeOfStackReserve",
    "sizeof_stack_commit": "SizeOfStackCommit",
    "sizeof_heap_reserve": "SizeOfHeapReserve",
    "sizeof_heap_commit": "SizeOfHeapCommit",
    "address_of_entrypoint": "AddressOfEntryPoint",
    "base_of_code": "BaseOfCode",
    "number_of_rvas_and_sizes": "NumberOfRvaAndSizes",
    "major_linker_version": "MajorLinkerVersion",
    "minor_linker_version": "MinorLinkerVersion",
    "major_operating_system_version": "MajorOperatingSystemVersion",
    "minor_operating_system_version": "MinorOperatingSystemVersion",
    "major_subsystem_version": "MajorSubsystemVersion",
    "minor_subsystem_version": "MinorSubsystemVersion",
    "major_image_version": "MajorImageVersion",
    "minor_image_version": "MinorImageVersion",
}


def _header(pe: pefile.PE) -> dict[str, Any]:
    """``dos``/``coff``/``optional`` blocks with thrember's value conventions."""
    dos = pe.DOS_HEADER
    coff = pe.FILE_HEADER
    opt = pe.OPTIONAL_HEADER

    dos_block: dict[str, Any] = {}
    for field in DOS_HEADER_FIELDS:
        dos_block[field] = getattr(dos, field, 0)

    return {
        "dos": dos_block,
        "coff": {
            "machine": pefile.MACHINE_TYPE.get(coff.Machine, "IMAGE_FILE_MACHINE_UNKNOWN"),
            "number_of_sections": int(coff.NumberOfSections),
            "timestamp": int(coff.TimeDateStamp),
            "pointer_to_symbol_table": int(coff.PointerToSymbolTable),
            "number_of_symbols": int(coff.NumberOfSymbols),
            "sizeof_optional_header": int(coff.SizeOfOptionalHeader),
            "characteristics": _flag_names(int(coff.Characteristics), COFF_FLAG_BITS),
        },
        "optional": {
            "magic": int(opt.Magic),
            "subsystem": pefile.SUBSYSTEM_TYPE.get(
                opt.Subsystem, "IMAGE_SUBSYSTEM_UNKNOWN"
            ),
            "image_base": int(opt.ImageBase),
            "section_alignment": int(opt.SectionAlignment),
            "file_alignment": int(opt.FileAlignment),
            # thrember's key names: flatten_pe_features reads ``sizeof_image``
            # and ``sizeof_headers``, not ``size_of_*``.
            "sizeof_image": int(opt.SizeOfImage),
            "sizeof_headers": int(opt.SizeOfHeaders),
            "checksum": int(opt.CheckSum),
            "dll_characteristics": _flag_names(
                int(opt.DllCharacteristics), DLL_CHARACTERISTIC_BITS
            ),
            **{
                # ``getattr(..., 0)`` for odd optional headers; the attribute
                # names themselves are fixed by the map above.
                field: int(getattr(opt, attr, 0))
                for field, attr in _OPTIONAL_HEADER_ATTRS.items()
            },
        },
    }


def _data_directories(pe: pefile.PE) -> list[dict[str, Any]]:
    """The 17-entry table thrember writes: reloc metadata, then the 16 dirs."""
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    reloc = getattr(pe, "DIRECTORY_ENTRY_BASERELOC", None)
    entries: list[dict[str, Any]] = [
        {
            "has_relocs": 1 if reloc else 0,
            "has_dynamic_relocs": 1 if getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", None) else 0,
        }
    ]
    for i, name in enumerate(DATA_DIRECTORY_NAMES):
        entry = directories[i] if i < len(directories) else None
        entries.append(
            {
                "name": name,
                "size": int(entry.Size) if entry is not None else 0,
                "virtual_address": int(entry.VirtualAddress) if entry is not None else 0,
            }
        )
    return entries


def _rich_header(pe: pefile.PE) -> list[int]:
    """Flat Rich-header dwords: a 4-dword header then ``(compid, count)`` pairs.

    ``pefile`` hands back only the pairs, and the corpus carries four extra
    dwords ahead of them. The pairs are reproduced exactly; the header is the
    decoded ``DanS`` marker and padding, and
    :func:`flatten_pe_features` starts reading at index 4, so no contract
    feature reads those four values.
    """
    header = pe.RICH_HEADER
    values = list(getattr(header, "values", []) or []) if header is not None else []
    return [_DANS, 0, 0, 0, *(int(v) for v in values)]


# --------------------------------------------------------------------------
# Section / import / export sections
# --------------------------------------------------------------------------


#: Inno Setup SetupLdr offset table (resource ID 11111, RT_RCDATA). The
#: structural chain is verified by CRC and cross-references to the embedded
#: SetupID and compressed setup.e32 block, never by a vendor string alone.
_INNO_OFFSET_TABLE_MAGIC = b"rDlPtS\xcd\xe6\xd7{\x0b*"
_INNO_OFFSET_TABLE_RESOURCE_TYPE = 10  # RT_RCDATA
_INNO_OFFSET_TABLE_RESOURCE_ID = 11111
_INNO_ZLIB_ID = b"zlb\x1a"
_INNO_SETUP_ID_PREFIX = b"Inno Setup Setup Data ("
_INNO_SETUP_ID_SIZE = 64


def _container_signature(tail: bytes) -> str | None:
    """Recognizable archive/installer container at the start of an overlay.

    Signature bytes only: this names a packaging format, never a vendor or a
    trust decision. An overlay that matches nothing stays unexplained. Inno
    Setup is deliberately not matched here: its modern overlay starts with
    ``zlb\\x1a`` compressed-chunk data, so it is identified by the structural
    parser below instead of a loose ``Inno Setup`` string.
    """
    head = tail[:64]
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if head.startswith(b"MSCF"):
        return "cab"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "msi"
    if b"NullsoftInst" in head:
        return "nsis"
    if b"InstallShield" in head:
        return "installshield"
    return None


def _inno_table_from_resources(
    pe: pefile.PE, data: bytes
) -> tuple[bytes, int] | None:
    """Read the validated-shape RCDATA 11111 resource without recursive walks."""
    try:
        type_entries = pe.DIRECTORY_ENTRY_RESOURCE.entries
    except (AttributeError, pefile.PEFormatError):
        return None
    for type_entry in type_entries:
        if getattr(type_entry, "id", None) != _INNO_OFFSET_TABLE_RESOURCE_TYPE:
            continue
        try:
            name_entries = type_entry.directory.entries
        except (AttributeError, pefile.PEFormatError):
            continue
        for name_entry in name_entries:
            if getattr(name_entry, "id", None) != _INNO_OFFSET_TABLE_RESOURCE_ID:
                continue
            try:
                lang_entries = name_entry.directory.entries
            except (AttributeError, pefile.PEFormatError):
                continue
            for lang_entry in lang_entries:
                data_entry = getattr(lang_entry, "data", None)
                if data_entry is None:
                    continue
                try:
                    rva = int(data_entry.struct.OffsetToData)
                    declared_size = int(data_entry.struct.Size)
                    offset = int(pe.get_offset_from_rva(rva))
                except (AttributeError, TypeError, ValueError, pefile.PEFormatError):
                    continue
                if not (44 <= declared_size <= 64):
                    continue
                if offset < 0 or offset + declared_size > len(data):
                    continue
                blob = data[offset : offset + declared_size]
                if blob.startswith(_INNO_OFFSET_TABLE_MAGIC):
                    return blob, offset
    return None


def _scan_inno_offset_table(
    data: bytes, overlay_offset: int
) -> tuple[bytes, int] | None:
    """Bounded fallback search inside the PE image before the overlay."""
    limit = overlay_offset if 0 < overlay_offset <= len(data) else len(data)
    start = 0
    while True:
        position = data.find(_INNO_OFFSET_TABLE_MAGIC, start, limit)
        if position < 0:
            return None
        if position + 16 <= limit:
            version = int.from_bytes(data[position + 12 : position + 16], "little")
            needed = 64 if version == 2 else 44 if version == 1 else 0
            if needed and position + needed <= len(data):
                return data[position : position + needed], position
        start = position + 1


def _parse_inno_offset_table(blob: bytes) -> dict[str, Any] | None:
    if len(blob) < 16 or not blob.startswith(_INNO_OFFSET_TABLE_MAGIC):
        return None
    version = int.from_bytes(blob[12:16], "little")
    if version == 1:
        if len(blob) < 44:
            return None
        (
            _magic,
            version,
            total_size,
            offset_exe,
            uncompressed_exe_size,
            crc_exe,
            offset0,
            offset1,
            table_crc,
        ) = struct.unpack_from("<12sIIIIIIII", blob)
        crc_offset = 40
    elif version == 2:
        if len(blob) < 64:
            return None
        (
            _magic,
            version,
            total_size,
            offset_exe,
            uncompressed_exe_size,
            crc_exe,
            offset0,
            offset1,
            _padding,
            table_crc,
        ) = struct.unpack_from("<12sIqqIIqqII", blob)
        crc_offset = 60
    else:
        return None
    crc_valid = (
        zlib.crc32(blob[:crc_offset]) & 0xFFFFFFFF
    ) == (table_crc & 0xFFFFFFFF)
    return {
        "version": int(version),
        "total_size": int(total_size),
        "offset_exe": int(offset_exe),
        "uncompressed_exe_size": int(uncompressed_exe_size),
        "crc_exe": int(crc_exe) & 0xFFFFFFFF,
        "offset0": int(offset0),
        "offset1": int(offset1),
        "table_crc_valid": crc_valid,
    }


def _inno_setup_data_version(data: bytes, offset: int) -> str | None:
    if offset <= 0 or offset + _INNO_SETUP_ID_SIZE > len(data):
        return None
    raw = data[offset : offset + _INNO_SETUP_ID_SIZE]
    if not raw.startswith(_INNO_SETUP_ID_PREFIX):
        return None
    end = raw.find(b"\x00")
    if end < 0 or any(raw[end:]):
        return None
    try:
        text = raw[:end].decode("ascii")
    except UnicodeDecodeError:
        return None
    match = re.fullmatch(
        r"Inno Setup Setup Data \(([0-9][0-9A-Za-z._-]{0,31})\)(?: \(u\))?",
        text,
    )
    return match.group(1) if match else None


def _inno_compressed_exe_header(data: bytes, offset: int) -> dict[str, Any] | None:
    if offset <= 0:
        return None
    header_crc = struct.unpack_from("<I", data, offset)[0] if offset + 4 <= len(data) else None
    if header_crc is None:
        return None
    # Inno Setup 6.7 widened StoredSize from LongWord to Int64. Both layouts
    # carry an HdrCRC over the stored-size/compressed-flag header.
    for header_format, header_size in (("<qB", 13), ("<IB", 9)):
        if offset + header_size > len(data):
            continue
        header = data[offset + 4 : offset + header_size]
        if (zlib.crc32(header) & 0xFFFFFFFF) != header_crc:
            continue
        stored_size, compressed = struct.unpack(header_format, header)
        if stored_size <= 0 or compressed not in (0, 1):
            continue
        if offset + header_size + stored_size > len(data):
            continue
        return {
            "stored_size": int(stored_size),
            "compressed": bool(compressed),
            "header_layout": "int64" if header_size == 13 else "uint32",
        }
    return None


def _inno_setup_overlay(
    pe: pefile.PE,
    data: bytes,
    overlay_offset: int,
    tail: bytes,
) -> dict[str, Any] | None:
    overlay_zlib = tail.startswith(_INNO_ZLIB_ID)
    overlay_setup_version = _inno_setup_data_version(tail, 0)
    table_match: tuple[bytes, int] | None
    try:
        table_match = _inno_table_from_resources(pe, data)
    except Exception:  # noqa: BLE001 - malformed resource trees must stay unrecognized
        table_match = None
    if table_match is None and overlay_zlib:
        table_match = _scan_inno_offset_table(data, overlay_offset)
    if table_match is None:
        if overlay_setup_version is None:
            return None
        return {
            "container": "inno",
            "container_confidence": "probable",
            "container_evidence": {
                "method": "inno_setup_data_marker",
                "table_version": None,
                "table_offset": None,
                "table_crc_valid": False,
                "bounds_valid": False,
                "setup_data_offset": overlay_offset,
                "setup_data_version": overlay_setup_version,
                "setup_data_id_valid": True,
                "compressed_exe_offset": None,
                "compressed_exe_header_valid": False,
                "overlay_offset_matches": False,
                "overlay_starts_with_zlib_id": overlay_zlib,
                "reasons": ["loader_offset_table_missing"],
            },
        }

    table_blob, table_offset = table_match
    parsed = _parse_inno_offset_table(table_blob)
    if parsed is None:
        if not overlay_zlib:
            return None
        raw_version = int.from_bytes(table_blob[12:16], "little") if len(table_blob) >= 16 else None
        return {
            "container": "inno",
            "container_confidence": "probable",
            "container_evidence": {
                "method": "inno_setup_loader_offset_table",
                "table_version": raw_version,
                "table_offset": table_offset,
                "table_crc_valid": False,
                "bounds_valid": False,
                "setup_data_offset": None,
                "setup_data_version": None,
                "setup_data_id_valid": False,
                "compressed_exe_offset": None,
                "compressed_exe_header_valid": False,
                "overlay_offset_matches": False,
                "overlay_starts_with_zlib_id": True,
                "reasons": ["table_metadata_unparseable"],
            },
        }

    size = len(data)
    offset_exe = parsed["offset_exe"]
    offset0 = parsed["offset0"]
    offset1 = parsed["offset1"]
    bounds_valid = bool(
        0 < parsed["total_size"] <= size
        and 0 < offset_exe < size
        and 0 < offset0 < size
        and 0 <= offset1 <= size
    )
    setup_version = (
        _inno_setup_data_version(data, offset0) if bounds_valid else None
    )
    exe_header = (
        _inno_compressed_exe_header(data, offset_exe) if bounds_valid else None
    )
    matches_offset1 = bool(offset1 > 0 and offset1 == overlay_offset)
    matches_offset0 = bool(offset0 == overlay_offset)
    overlay_offset_matches = matches_offset1 or matches_offset0
    confirmed = bool(
        parsed["table_crc_valid"]
        and bounds_valid
        and setup_version is not None
        and exe_header is not None
        and (
            (matches_offset1 and overlay_zlib)
            or (matches_offset0 and overlay_setup_version is not None)
        )
    )
    reasons: list[str] = []
    if not parsed["table_crc_valid"]:
        reasons.append("table_crc_invalid")
    if not bounds_valid:
        reasons.append("offsets_out_of_bounds")
    if setup_version is None:
        reasons.append("setup_data_id_missing")
    if exe_header is None:
        reasons.append("compressed_exe_header_invalid")
    if not overlay_offset_matches:
        reasons.append("overlay_offset_mismatch")
    if matches_offset1 and not overlay_zlib:
        reasons.append("overlay_chunk_id_missing")
    if confirmed:
        reasons = []
    if not confirmed:
        probable = bool(
            parsed["table_crc_valid"]
            or overlay_zlib
            or setup_version is not None
            or overlay_setup_version is not None
        )
        if not probable:
            return None
    return {
        "container": "inno",
        "container_confidence": "confirmed" if confirmed else "probable",
        "container_evidence": {
            "method": "inno_setup_loader_offset_table",
            "table_version": parsed["version"],
            "table_offset": table_offset,
            "table_crc_valid": parsed["table_crc_valid"],
            "bounds_valid": bounds_valid,
            "setup_data_offset": offset0 if 0 <= offset0 <= size else None,
            "setup_data_version": setup_version,
            "setup_data_id_valid": setup_version is not None,
            "compressed_exe_offset": (
                offset_exe if 0 <= offset_exe <= size else None
            ),
            "compressed_exe_header_valid": exe_header is not None,
            "overlay_offset_matches": overlay_offset_matches,
            "overlay_starts_with_zlib_id": overlay_zlib,
            "reasons": reasons,
        },
    }


def _identify_overlay_container(
    pe: pefile.PE,
    data: bytes,
    overlay_offset: int,
    tail: bytes,
) -> dict[str, Any]:
    signature = _container_signature(tail)
    if signature is not None:
        return {"container": signature}
    inno = _inno_setup_overlay(pe, data, overlay_offset, tail)
    if inno is not None:
        return inno
    return {"container": None}


def _section_block(
    pe: pefile.PE,
    data: bytes,
    *,
    context: PEExtractionContext | None = None,
) -> dict[str, Any]:
    """Section table, entry-section name and overlay.

    ``size_ratio`` is ``section.size / general.size`` and ``vsize_ratio`` is
    ``section.size / section.vsize``; both reproduce the corpus values exactly,
    including a ``vsize_ratio`` above 1 for a section whose virtual size is
    smaller than its raw size.

    M22: ``context`` (optional) provides the analysis's shared overlay byte
    counts. The overlay tail boundary is still derived right here from
    this function's own ``pe`` parse (the boundary logic does not move); the
    context memo is keyed by that offset, so shared statistics are only ever
    consumed at exactly the offset this parse derives. Without a context the
    local ``np.bincount`` pass runs unchanged.
    """
    size = len(data)
    entries: list[dict[str, Any]] = []
    for sec in pe.sections:
        raw_size = int(sec.SizeOfRawData)
        vsize = int(sec.Misc_VirtualSize)
        entries.append(
            {
                "name": sec.Name.rstrip(b"\x00").decode("latin-1"),
                "offset": int(sec.PointerToRawData),
                "size": raw_size,
                "vsize": vsize,
                "entropy": float(sec.get_entropy()),
                "props": _flag_names(
                    int(sec.Characteristics), SECTION_PROPERTY_BITS
                ),
                "size_ratio": (raw_size / size) if size else 0.0,
                "vsize_ratio": (raw_size / vsize) if vsize else 0.0,
            }
        )

    entry_name: str | None = None
    try:
        offset = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        for sec in pe.sections:
            span = int(sec.SizeOfRawData)
            start = int(sec.PointerToRawData)
            if start <= offset < start + span:
                entry_name = sec.Name.rstrip(b"\x00").decode("latin-1")
                break
    except (AttributeError, TypeError, ValueError):
        entry_name = None

    overlay_offset = pe.get_overlay_data_start_offset()
    overlay: dict[str, Any] | None = None
    if overlay_offset is not None and overlay_offset < size:
        tail = data[overlay_offset:]
        if tail:
            counts: np.ndarray | None = None
            if context is not None:
                counts = context.overlay_counts(overlay_offset)
            if counts is None:
                counts = np.bincount(
                    np.frombuffer(tail, dtype=np.uint8), minlength=256
                )
            overlay = {
                "offset": overlay_offset,
                "size": len(tail),
                "size_ratio": len(tail) / size if size else 0.0,
                "entropy": _shannon(counts),
                **_identify_overlay_container(pe, data, overlay_offset, tail),
            }

    return {"entry": entry_name, "sections": entries, "overlay": overlay}


def _import_block(pe: pefile.PE) -> dict[str, list[str]]:
    """``{dll: [function, ...]}``.

    A named import is recorded bare (``"Sleep"``); an import that carries only an
    ordinal is recorded as ``"KERNEL32.dll:ordinal123"``, which is the form the
    corpus uses and which also keeps ordinal imports out of
    ``imports_syscall_like_count`` -- that feature flags names with no letters
    at all, and the ``dll:ordinalN`` prefix supplies some.
    """
    table: dict[str, list[str]] = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = (entry.dll or b"").decode("latin-1")
        names: list[str] = []
        for imp in entry.imports:
            if imp.name:
                names.append(imp.name.decode("latin-1"))
            elif imp.ordinal is not None:
                names.append(f"{dll}:ordinal{imp.ordinal}")
        if names:
            table[dll] = names
    return table


def _export_block(pe: pefile.PE) -> list[str]:
    """Flat list of exported names; only its length reaches the contract."""
    directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if directory is None:
        return []
    names: list[str] = []
    for symbol in directory.symbols:
        if symbol.name:
            names.append(symbol.name.decode("latin-1"))
        elif symbol.ordinal is not None:
            names.append(f"ordinal{symbol.ordinal}")
    return names


# --------------------------------------------------------------------------
# Authenticode
# --------------------------------------------------------------------------


def _attr(obj: Any, name: str) -> Any:
    """Read ``name`` off ``obj``, calling it when signify exposes a method.

    signify's ``SignerInfo`` mixes properties and methods across versions
    (``countersigner`` is a property, ``potential_chains`` a method), so the
    extractor asks for the value rather than for a particular shape.
    """
    value = getattr(obj, name, None)
    if callable(value):
        try:
            return value()
        except Exception:  # noqa: BLE001 - a broken accessor is an absent value
            return None
    return value


def _chain_depth(certificates: list[Any]) -> int:
    """Longest issuer -> subject chain among the *embedded* certificates.

    ``signify`` only materialises ``potential_chains`` while verifying, so the
    depth is walked from the certificates themselves: a certificate whose issuer
    is another embedded certificate's subject extends that chain. A root that
    is not embedded terminates the chain rather than extending it, which is the
    only depth this extractor can actually attest to.
    """
    by_subject: dict[str, Any] = {}
    for cert in certificates:
        subject = str(getattr(cert, "subject", ""))
        if subject:
            by_subject.setdefault(subject, cert)

    def depth(cert: Any, hops: int = 0) -> int:
        subject = str(getattr(cert, "subject", ""))
        issuer = str(getattr(cert, "issuer", ""))
        if not issuer or issuer == subject or hops > 32:
            return 1
        parent = by_subject.get(issuer)
        if parent is None or parent is cert:
            return 1
        return 1 + depth(parent, hops + 1)

    if not certificates:
        return 0
    return max(depth(cert) for cert in certificates)


def _authenticode(
    file_path: Path, coff_timestamp: int, data: bytes | None = None
) -> dict[str, Any]:
    """The 8 contract Authenticode fields, parsed with :mod:`signify`.

    ``signature_integrity``, ``signature_reason``, ``signer_name`` and
    ``program_name`` are display-only evidence added beside the contract
    fields; the model's 8-field ``authenticode`` group is flattened from the
    original keys and is unchanged.

    A file with no embedded signature yields an all-zero block, which is a
    *measured* absence -- the corpus carries exactly such records -- and not a
    failure. A file that claims a signature but will not parse raises, because
    writing zeros there would report "unsigned" for a signed binary.

    ``signing_time_diff`` is emitted rather than left to the flattener because
    the flattener *reads* it from the record; the corpus stores it as
    ``latest_signing_time - coff.timestamp``, verified on every record checked.

    M17: when the caller carries a bytes snapshot of the file (shared context),
    parsing reads from it in memory instead of reopening the file; the parse
    semantics of :class:`~signify.authenticode.SignedPEFile` are unchanged.

    In addition to certificate metadata, this function verifies the
    Authenticode signature against the file contents via
    :meth:`signify.authenticode.SignedPEFile.verify`. Signature *presence*
    (certificates embedded) and signature *integrity* (cryptographic digest
    matches) are reported separately: a file may carry embedded certificates
    yet have an invalid signature.

    Verification results:

    * ``valid`` -- ``SignedPEFile.verify()`` succeeded; every embedded
      signature verifies against the file contents.
    * ``invalid`` -- verification failed; the signature does not match the
      file contents. ``signature_reason`` carries the specific reason
      (e.g. ``invalid_digest``, ``certificate_error``).
    * ``unverifiable`` -- verification could not complete due to an
      unexpected error; ``signature_reason`` names the exception class.
    * ``not_applicable`` -- no embedded signature was found.
    """
    unsigned = {
        "num_certs": 0,
        "self_signed": 0,
        "empty_program_name": 0,
        "no_countersigner": 0,
        "parse_error": 0,
        "chain_max_depth": 0,
        "latest_signing_time": 0,
        "signing_time_diff": 0,
        "signature_integrity": "not_applicable",
        "signature_reason": "not_applicable",
        "signer_name": None,
        "program_name": None,
        # Context fields are measurements, never trust shortcuts. Chain trust
        # and certificate validity are NOT evaluated here, so they stay
        # explicitly unevaluated rather than being guessed from the digest.
        "signature_verified": None,
        "verified_publisher": None,
        "chain_validation": "not_applicable",
        "timestamp_present": None,
        "timestamp_verification": "not_applicable",
        "certificate_validity": "not_applicable",
    }

    _ensure_signify_compatibility()
    try:
        if data is None:
            handle: io.BytesIO | io.BufferedReader
            handle = open(file_path, "rb")
        else:
            handle = io.BytesIO(data)
        with handle:
            signed = SignedPEFile(handle)
            signed_datas = list(signed.iter_signed_datas())

            # Verify signature integrity against the file contents while the
            # file handle is still open: SignedPEFile.verify() re-reads from
            # the handle, so it must be called before the `with` block exits.
            signature_integrity = "not_applicable"
            signature_reason = "not_applicable"

            try:
                verified = signed.verify()
                if verified:
                    signature_integrity = "valid"
                    signature_reason = "successful"
            except AuthenticodeInvalidDigestError:
                signature_integrity = "invalid"
                signature_reason = "invalid_digest"
            except AuthenticodeVerificationError:
                signature_integrity = "invalid"
                signature_reason = "certificate_error"
            except AuthenticodeCounterSignerError:
                signature_integrity = "invalid"
                signature_reason = "countersigner_error"
            except AuthenticodeInconsistentDigestAlgorithmError:
                signature_integrity = "invalid"
                signature_reason = "inconsistent_digest_algorithm"
            except AuthenticodeParseError:
                signature_integrity = "unverifiable"
                signature_reason = "parse_error"
            except Exception as exc:  # noqa: BLE001 - unexpected signify errors
                signature_integrity = "unverifiable"
                signature_reason = type(exc).__name__

    except Exception as exc:  # noqa: BLE001 - signify raises a wide range
        raise PEFeatureExtractionError(
            f"Authenticode could not be parsed for {file_path.name}: "
            f"{type(exc).__name__}: {exc}"
        ) from exc

    if not signed_datas:
        return unsigned

    num_certs = 0
    self_signed = 0
    empty_program_name = 0
    no_countersigner = 0
    any_countersigner = False
    max_depth = 0
    latest = 0.0
    program_names: list[str] = []
    signer_names: list[str] = []

    for signed_data in signed_datas:
        certificates = list(getattr(signed_data, "certificates", []) or [])
        num_certs += len(certificates)

        for cert in certificates:
            subject = str(getattr(cert, "subject", ""))
            issuer = str(getattr(cert, "issuer", ""))
            if subject and subject == issuer:
                self_signed = 1

        for signer in getattr(signed_data, "signer_infos", []) or []:
            program_name = str(getattr(signer, "program_name", "") or "")
            if not program_name:
                empty_program_name = 1
            else:
                program_names.append(program_name)
            if not _attr(signer, "countersigner"):
                no_countersigner = 1
            else:
                any_countersigner = True

            # The signer identity comes from the certificate named by the
            # SignerInfo, never from the program name or chain position.
            signer_cn = _common_name(_signer_subject(signed_data, signer) or "")
            if signer_cn:
                signer_names.append(signer_cn)

            for stamp in _signing_times(signer):
                latest = max(latest, stamp)

        max_depth = max(max_depth, _chain_depth(certificates))

    return {
        "num_certs": num_certs,
        "self_signed": self_signed,
        "empty_program_name": empty_program_name,
        "no_countersigner": no_countersigner,
        "parse_error": 0,
        "chain_max_depth": max_depth,
        "latest_signing_time": latest,
        "signing_time_diff": (latest - coff_timestamp) if latest else 0,
        "signature_integrity": signature_integrity,
        "signature_reason": signature_reason,
        # Display-only metadata, never model features, and never a guess:
        # ``signer_name`` is the certificate CN of the actual signer,
        # ``program_name`` is SpcSpOpusInfo's program description.
        "signer_name": signer_names[0] if signer_names else None,
        "program_name": program_names[0] if program_names else None,
        # Only a digest-verified signature may name a verified publisher. A
        # parsed-but-invalid signer name stays in ``signer_name`` as metadata.
        "signature_verified": {
            "valid": True, "invalid": False
        }.get(signature_integrity),
        "verified_publisher": (
            signer_names[0]
            if signature_integrity == "valid" and signer_names
            else None
        ),
        # signify verifies the file digest, not the certificate trust chain or
        # the signer's current validity window; say so instead of implying a
        # pass. Timestamp presence is measured from the countersignature.
        "chain_validation": "not_evaluated",
        "timestamp_present": any_countersigner,
        "timestamp_verification": "not_evaluated",
        "certificate_validity": "not_evaluated",
    }


def _signer_subject(signed_data: Any, signer: Any) -> str | None:
    """Subject DN of the certificate that signed ``signer``'s data.

    PKCS#7 ``SignerInfo`` names its certificate by issuer + serial number, so
    that pair is matched against the embedded certificates. Position in the
    chain is never assumed: the first embedded certificate is usually the root
    CA, not the signer.
    """
    issuer = getattr(signer, "issuer", None)
    serial = getattr(signer, "serial_number", None)
    if issuer is None or serial is None:
        return None
    for cert in getattr(signed_data, "certificates", []) or []:
        if (
            getattr(cert, "serial_number", None) == serial
            and getattr(cert, "issuer", None) == issuer
        ):
            subject = str(getattr(cert, "subject", "") or "")
            return subject or None
    return None


def _common_name(subject: str) -> str | None:
    """The ``CN=`` value of a formatted certificate subject, if any."""
    match = re.search(r"(?:^|,\s*)CN=([^,]+)", subject)
    return match.group(1).strip() if match else None


def _signing_times(signer: Any) -> list[float]:
    """POSIX timestamps of the signer's signing time and any countersignature.

    The countersignature (RFC 3161 timestamp token) is preferred: it is the time
    a trusted third party witnessed, which is what makes
    ``timestamp_after_signing`` -- "a signature that predates the build it
    certifies is a forgery" -- mean anything. The corpus's
    ``latest_signing_time`` values carry sub-second precision, which a
    certificate's ``notBefore`` does not.
    """
    stamps: list[float] = []
    for holder in (_attr(signer, "countersigner"), signer):
        if holder is None:
            continue
        moment = _attr(holder, "signing_time")
        if moment is None:
            continue
        try:
            stamps.append(float(moment.timestamp()))
        except (AttributeError, OSError, OverflowError, ValueError):
            continue
    return stamps


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def build_pe_raw_record(
    file_path: Path,
    *,
    data: bytes | None = None,
    context: PEExtractionContext | None = None,
) -> dict[str, Any]:
    """Assemble the raw ``thrember`` record for ``file_path``.

    :raises PEFeatureExtractionError: when the file cannot be parsed as a PE or
        a required section cannot be derived. Never returns a partial record.

    M17: ``data`` (optional) is the once-read bytes of the same file handed
    down by the shared analysis context. When it is given, nothing here
    touches the filesystem; when it is absent, the record is built from a
    fresh read exactly as before.

    M21: ``context`` (optional) additionally hands over the analysis's
    shared byte statistics -- the 256-bin frequency counts (consumed by
    ``_general`` and ``_histogram`` instead of two extra whole-buffer passes)
    and the printable runs (consumed by ``_strings`` instead of a second
    full-buffer regex pass). When ``context`` deduplicates with ``data``,
    ``data=context.data`` is derived here. Both layers keep their own
    arithmetic: only the runs and the counts are shared. Standalone callers
    (``data=`` or neither) compute all statistics locally, exactly as
    before.

    M23: when a shared context is supplied, the record is assembled from the
    context's ``pefile_binary()`` parse -- the *same configuration*, verified
    under the installed pefile 2024.8.26 (its module default
    ``fast_load=False``, which performs the ``full_load()`` this function
    used to request explicitly), at most once per analysis, shared with the
    EMBER feature path. Failure semantics are unchanged: a parse failure
    (fresh or re-raised from the cached attempt) goes through the same two
    ``except`` branches below, so ``PEFeatureExtractionError`` classification
    is untouched. The shared object is context-owned (both consumers use it
    observationally), so this function only closes a parse it constructed
    itself; a ``data=bytes`` ``close()`` is a no-op beyond ``gc.collect()``,
    and the object is released with the context.
    """
    if data is None and context is not None:
        data = context.data
    if data is None:
        try:
            data = file_path.read_bytes()
        except OSError as exc:
            raise PEFeatureExtractionError(
                f"{file_path.name} could not be read: {exc}"
            ) from exc

    counts: np.ndarray | None = None
    runs: Sequence[bytes] | None = None
    # Shared only when the snapshot matches the context's own bytes: shared
    # statistics and the shared pefile parse are context-owned and must never
    # mix with a different explicit snapshot.
    shared_ownership = context is not None and data is context.data
    if shared_ownership and context is not None:
        counts = context.byte_counts()
        runs = context.printable_runs()

    try:
        if shared_ownership and context is not None:
            pe = context.pefile_binary()
        else:
            pe = pefile.PE(data=data, fast_load=False)
    except pefile.PEFormatError as exc:
        raise PEFeatureExtractionError(
            f"{file_path.name} is not a parseable PE: {exc}"
        ) from exc
    except Exception as exc:  # noqa: BLE001 - pefile raises broadly on fuzzed input
        raise PEFeatureExtractionError(
            f"{file_path.name} could not be parsed as a PE: "
            f"{type(exc).__name__}: {exc}"
        ) from exc

    try:
        return {
            "general": _general(data, counts=counts),
            "histogram": _histogram(data, counts=counts),
            "byteentropy": _byteentropy(data),
            "strings": _strings(data, runs=runs),
            "header": _header(pe),
            "section": _section_block(pe, data, context=context),
            "imports": _import_block(pe),
            "exports": _export_block(pe),
            "datadirectories": _data_directories(pe),
            "richheader": _rich_header(pe),
            "authenticode": _authenticode(
                file_path,
                int(pe.FILE_HEADER.TimeDateStamp),
                data=data,
            ),
            "pefilewarnings": list(pe.get_warnings()),
        }
    finally:
        if not shared_ownership:
            pe.close()


def extract_pe_contract_features(
    file_path: Path,
    feature_names: tuple[str, ...] | list[str],
    *,
    data: bytes | None = None,
    context: PEExtractionContext | None = None,
) -> tuple[list[float], list[str], dict[str, Any]]:
    """Return ``(row, zero_filled, raw)`` for ``file_path``.

    Thin wrapper over :func:`build_pe_raw_record` and
    :func:`malguard.ml.pe_features.vectorize_pe_record` so the analyzer and the
    ML path share one extraction and one definition of "could not be derived".

    M17: ``data`` is the shared analysis snapshot; without it the record is
    built from a fresh file read, unchanged.

    M21: ``context`` (optional) carries the analysis's shared byte statistics
    through to :func:`build_pe_raw_record` as described there.
    """
    from malguard.ml.pe_features import vectorize_pe_record

    if data is not None:
        # explicit snapshot wins: legacy byte-for-byte behaviour
        raw = build_pe_raw_record(file_path, data=data)
    else:
        raw = build_pe_raw_record(file_path, context=context)
    row, zero_filled = vectorize_pe_record(raw, list(feature_names))
    return row, zero_filled, raw


__all__ = [
    "DATA_DIRECTORY_NAMES",
    "MIN_STRING_LENGTH",
    "PARITY_NOTES",
    "PRINTABLE_BINS",
    "PEFeatureExtractionError",
    "build_pe_raw_record",
    "extract_pe_contract_features",
]
