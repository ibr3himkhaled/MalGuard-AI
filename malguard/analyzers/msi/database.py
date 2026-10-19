"""Bounded, read-only decoding of an MSI database's Property and File tables.

The directory inventory (``malguard.analyzers.msi.package``) proves that a
package *is* an installer database without reading one stream body. This
module goes exactly one step further, reading the database streams the
allowlisted metadata and the file inventory need — ``_StringPool``,
``_StringData``, ``_Columns``, ``Property``, ``File`` and ``Component`` —
and decoding only the five allowlisted properties (``ProductName``,
``Manufacturer``, ``ProductVersion``, ``ProductCode``, ``UpgradeCode``)
plus a bounded inventory of the ``File`` table rows (display filename,
extension, declared size) cross-checked against ``Component`` names, and a
bounded ``Media`` table decoder mapping ``File.Sequence`` values to
validated ``LastSequence`` boundaries with cabinet-reference
classification (``#``-prefix embedded declarations compared against the
CFB directory as a structural observation). This
is deliberately *not* a general Windows Installer database engine: no other
table's rows are ever decoded (``CustomAction`` targets, ``Directory``,
embedded cabinets), file payloads are not read, nothing is written,
executed, installed or followed, and every read is bounds-checked inside
the family's inspection window.

Format notes (validated against three genuine packages in real-file
acceptance and against the rust-msi / Wine / msitools references):

* stream names: table streams are prefixed with the ``0x4840`` marker;
  name payloads pack two 6-bit alphabet characters per UTF-16 unit at
  ``0x3800 + (second << 6) + first``, one at ``0x4800 + first``
  (alphabet ``0-9A-Za-z._``, values 0–63).
* ``_StringPool``: a uint16 codepage (``0x80000000`` = "long refs" flag)
  plus ``(length, refcount)`` uint16 entries; a zero length with a
  non-zero refcount continues with a uint32 length. ``_StringData`` is the
  flat concatenation of the pooled strings; row refs are 1-based indices
  (id 0 = the empty first entry).
* ``_Columns``: column-major ``(Table, Number, Name, Type)`` uint16 rows.
  ``Type`` carries the bitfield the format uses for column attributes
  (``0x800`` = string-typed); a numeric column's low byte is its cell byte
  width (``0x02`` → 2 bytes, ``0x04`` → 4 bytes, observed as
  ``0x8104`` FileSize/Sequence and ``0x9502`` Attributes).
* ``Property``: column-major ``(Property, Value)`` string-ref rows.
* ``File`` (8 columns) / ``Component`` (6 columns): column-major cells of
  the *validated* per-column widths — string cells hold 2-byte 1-based
  pool refs (0 = null), integer cells hold the width-sized raw value
  XOR-masked with ``0x8000``/``0x80000000`` (raw 0 = null). Verified on
  three genuine packages during acceptance (WiX / Node.js / Mercurial),
  e.g. Node's ``node.exe`` row decoding as 86,973,768 declared bytes.
* Streams below the 4 KiB mini-stream cutoff live in the root entry's
  mini stream (64-byte mini sectors chained through the mini FAT);
  larger streams are chained through the FAT.

Dishonesty is impossible here: when anything is missing, malformed, wider
than supported (long refs) or over budget, the status below says so and
*no* value is reported. A decoded ``Manufacturer`` is package text or a
filename is inert data — neither is evidence of publisher identity or of
malice (that is what Authenticode and content inspection are for) and
none of these values ever contributes to a risk score.
"""

from __future__ import annotations

import bisect
import codecs
import struct
from dataclasses import dataclass, field

__all__ = [
    "COMPONENT_STATUSES",
    "FILE_TABLE_STATUSES",
    "PROPERTIES_COLUMN_NAMES",
    "PROPERTIES_STATUSES",
    "DatabaseInventory",
    "FileTableInventory",
    "MediaInventory",
    "MEDIA_STATUSES",
    "MAPPING_STATUSES",
    "PackageProperties",
    "decode_database_inventory",
    "decode_package_properties",
    "decode_stream_name",
    "encode_stream_name",
]

#: The only property rows this module ever decodes or reports. Deliberately
#: narrow: other installer properties can hold licence keys, credentials and
#: unrelated configuration, so they are never surfaced.
PROPERTIES_COLUMN_NAMES: tuple[str, ...] = (
    "ProductName",
    "Manufacturer",
    "ProductVersion",
    "ProductCode",
    "UpgradeCode",
)

#: Honest, mutually exclusive outcomes of one Property decode attempt.
PROPERTIES_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "streams_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one File-table decode attempt.
FILE_TABLE_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "streams_absent",
    "file_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest states of the optional Component-table cross-check.
COMPONENT_STATUSES: tuple[str, ...] = (
    "unchecked",
    "decoded",
    "absent",
    "unreadable",
    "schema_unsupported",
    "limit_exceeded",
)

#: Honest, mutually exclusive outcomes of one Media-table decode attempt.
MEDIA_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "streams_absent",
    "media_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Sequence-mapping states: the Media boundaries and File.Sequence values
#: either validated into an assignment ("mapped"), covered only a
#: truncated File table ("partial"), or could not validate at all
#: ("unavailable" — never guessed).
MAPPING_STATUSES: tuple[str, ...] = ("unavailable", "mapped", "partial")

#: Honest states of the optional directory comparison for embedded cabinet
#: declarations — a structural observation, never a payload validation.
CABINET_ENTRY_STATES: tuple[str, ...] = ("present", "absent", "unknown", None)

_FREESECT = 0xFFFFFFFF
_ENDOFCHAIN = 0xFFFFFFFE
#: MS-CFB: streams smaller than this live in the root entry's mini stream.
_MINI_STREAM_CUTOFF = 0x1000
#: Fixed MS-CFB mini sector size.
_MINI_SECTOR_SIZE = 64

#: Per-stream resource caps for the *only* streams this module reads. Real
#: packages decoded during acceptance stay far below each cap (mercurial
#: ~65 KiB, Node ~456 KiB of string data), so these are generous, never
#: load-bearing for detection or risk.
_MAX_STRING_DATA_BYTES = 8 * 1024 * 1024
_MAX_STRING_POOL_BYTES = 4 * 1024 * 1024
_MAX_COLUMNS_BYTES = 1024 * 1024
_MAX_PROPERTY_BYTES = 256 * 1024

#: Sanity caps on decoded row counts and returned value sizes.
_MAX_STRING_REFS = 0x10000
_MAX_PROPERTY_ROWS = 4096
_MAX_PROPERTY_VALUE_LENGTH = 512

#: File/Component/Media table caps: real packages decoded during acceptance
#: stay far below each (Node: 2030 file rows / 40 KiB of File stream), so
#: these are generous, never load-bearing for detection or risk. A table
#: beyond a cap is either refused or decoded as a reported *partial*
#: inventory.
_MAX_FILE_TABLE_BYTES = 8 * 1024 * 1024
_MAX_COMPONENT_TABLE_BYTES = 4 * 1024 * 1024
_MAX_MEDIA_TABLE_BYTES = 1024 * 1024
_MAX_FILE_ROWS = 20000
_MAX_FILE_INVENTORY_ENTRIES = 128
_MAX_COMPONENT_ROWS = 60000
_MAX_MEDIA_ROWS = 4096
_MAX_MEDIA_ENTRIES = 128
_MAX_FILENAME_LENGTH = 256
_MAX_EXTENSION_LENGTH = 16
_MAX_CABINET_NAME_LENGTH = 128
_MAX_DISTINCT_EXTENSIONS = 64
#: Overflow-safe aggregate bound: declared sizes saturate here and say so
#: instead of growing without bound.
_MAX_DECLARED_SIZE_TOTAL = 1 << 48
_MAX_SCHEMA_COLUMNS = 64

#: ``_Columns``/``Property`` bits this validation relies on.
_COL_STRING_BIT = 0x0800
_COL_NUMBER_MASK = 0x7FFF

#: Logical database streams the Property decode needs. Matched
#: case-insensitively against decoded physical stream names.
_REQUIRED_STREAMS: tuple[str, ...] = (
    "_stringpool",
    "_stringdata",
    "_columns",
    "property",
)

_READ_CAP_STREAMS: tuple[str, ...] = (
    "_stringpool",
    "_stringdata",
    "_columns",
    "property",
    "file",
    "component",
)

_READER_CAPS: dict[str, int] = {
    "_stringdata": _MAX_STRING_DATA_BYTES,
    "_stringpool": _MAX_STRING_POOL_BYTES,
    "_columns": _MAX_COLUMNS_BYTES,
    "property": _MAX_PROPERTY_BYTES,
    "file": _MAX_FILE_TABLE_BYTES,
    "component": _MAX_COMPONENT_TABLE_BYTES,
    "media": _MAX_MEDIA_TABLE_BYTES,
}

_TABLE_MARKER = "\u4840"
_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
_ALPHABET_VALUES = {char: index for index, char in enumerate(_ALPHABET)}


def _alphabet_value(value: int) -> str:
    """The alphabet character of a 6-bit value (``_`` for junk)."""
    if value < 10:
        return chr(0x30 + value)
    if value < 36:
        return chr(0x41 + value - 10)
    if value < 62:
        return chr(0x61 + value - 36)
    if value == 62:
        return "."
    return "_"


def decode_stream_name(raw: str) -> tuple[bool, str]:
    """Decode one physical CFB stream name into ``(is_table, payload)``.

    Implements the installer's name packing (Wine ``DecodeStreamName`` /
    rust-msi): ``0x3800..0x47FF`` units carry two alphabet characters,
    ``0x4800..0x483F`` one, ``0x4840`` marks a table stream's payload and
    every other unit (real Unicode, ``\\x05``...) stands for itself. The
    payload of a table stream is the table's own name.
    """
    units = [ord(ch) for ch in raw]
    is_table = bool(units) and units[0] == 0x4840
    out: list[str] = []
    for unit in units[1:] if is_table else units:
        if 0x3800 <= unit < 0x4800:
            value = unit - 0x3800
            out.append(_alphabet_value(value & 0x3F))
            out.append(_alphabet_value(value >> 6))
        elif 0x4800 <= unit < 0x4840:
            out.append(_alphabet_value(unit - 0x4800))
        else:
            out.append(chr(unit))
    return is_table, "".join(out)


def encode_stream_name(name: str, *, is_table: bool) -> str:
    """The authoring-tool inverse of :func:`decode_stream_name`.

    Provided for fixture parity: synthetic database builders need stream
    names exactly as these databases store them, so the decoder is
    exercised round-trip rather than trusted on faith.
    """
    units: list[str] = []
    if is_table:
        units.append(_TABLE_MARKER)
    index = 0
    while index < len(name):
        first = _ALPHABET_VALUES.get(name[index])
        if first is None:
            units.append(name[index])
            index += 1
            continue
        second = (
            _ALPHABET_VALUES.get(name[index + 1])
            if index + 1 < len(name)
            else None
        )
        if second is not None:
            units.append(chr(0x3800 + (second << 6) + first))
            index += 2
        else:
            units.append(chr(0x4800 + first))
            index += 1
    return "".join(units)


@dataclass
class PackageProperties:
    """One bounded, honest attempt at the allowlisted Property metadata."""

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    properties: dict[str, str] = field(default_factory=dict)
    #: Logical database streams actually read, in the order read.
    read_streams: list[str] = field(default_factory=list)


@dataclass
class FileTableInventory:
    """One bounded, honest attempt at the File-table inventory.

    ``decoded`` is ``True`` only when File-table *rows* were actually read
    from the validated ``File`` stream — never merely because a stream
    name exists in the directory. ``entries`` is capped sample metadata
    (display filename, extension, declared size, component-reference
    status); aggregates cover every row processed. Row-by-row fields are
    declared-by-the-database facts, not measured payloads and not verdicts.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    #: Rows present in the validated stream vs rows fully decoded vs rows
    #: skipped as malformed (out-of-range refs). Deciders of "partial".
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    complete: bool = False
    #: Capped per-row allowlist; aggregates cover the processed rows.
    entries: list[dict[str, object]] = field(default_factory=list)
    entries_truncated: bool = False
    extension_counts: dict[str, int] = field(default_factory=dict)
    extension_count_overflow: bool = False
    declared_size_total: int = 0
    declared_size_capped: bool = False
    # ---- Component relationship (optional secondary capability) ----
    component_status: str = "unchecked"
    component_detail: str | None = None
    component_rows_read: int = 0
    component_rows_decoded: int = 0
    component_rows_truncated: bool = False
    components_known: int = 0
    references_resolved: int = 0
    references_missing: int = 0

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "complete": self.complete,
            "entries": list(self.entries),
            "entries_truncated": self.entries_truncated,
            "extension_counts": dict(self.extension_counts),
            "extension_count_overflow": self.extension_count_overflow,
            "declared_size_total": self.declared_size_total,
            "declared_size_capped": self.declared_size_capped,
            "component_status": self.component_status,
            "component_detail": self.component_detail,
            "component_rows_read": self.component_rows_read,
            "component_rows_decoded": self.component_rows_decoded,
            "component_rows_truncated": self.component_rows_truncated,
            "components_known": self.components_known,
            "references_resolved": self.references_resolved,
            "references_missing": self.references_missing,
        }


@dataclass
class MediaInventory:
    """One bounded, honest attempt at the Media table and cabinet mapping.

    ``decoded`` is ``True`` only when Media *rows* were read from a
    validated ``Media`` stream. Cabinet references are package-declared
    names classified by the database's own convention (``#`` prefix =
    embedded declaration) — never proof that a cabinet payload exists or
    is valid, and embedded names are only compared, encoded, against the
    CFB directory as a structural observation. Sequence mapping works
    only from validated boundaries (unique non-null DiskIds, strictly
    increasing non-null LastSequence by DiskId) and validated integer
    ``File.Sequence`` cells; anything else reports ``unavailable``
    instead of a guess.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    entries: list[dict[str, object]] = field(default_factory=list)
    entries_truncated: bool = False
    #: embedded / external / absent / unknown counts over the decoded rows.
    cabinet_types: dict[str, int] = field(default_factory=dict)
    embedded_stream_present: int = 0
    embedded_stream_absent: int = 0
    embedded_stream_unknown: int = 0
    # ---- File.Sequence -> Media.LastSequence mapping ----
    mapping_status: str = "unavailable"
    mapping_detail: str | None = None
    mapping_complete: bool = False
    mapped_file_count: int = 0
    unmapped_file_count: int = 0
    # ---- mapping internals: never serialized ----
    boundaries: list[tuple[int, int, int]] = field(
        default_factory=list, repr=False
    )
    boundaries_valid: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "entries": list(self.entries),
            "entries_truncated": self.entries_truncated,
            "cabinet_types": dict(self.cabinet_types),
            "embedded_stream_present": self.embedded_stream_present,
            "embedded_stream_absent": self.embedded_stream_absent,
            "embedded_stream_unknown": self.embedded_stream_unknown,
            "mapping_status": self.mapping_status,
            "mapping_detail": self.mapping_detail,
            "mapping_complete": self.mapping_complete,
            "mapped_file_count": self.mapped_file_count,
            "unmapped_file_count": self.unmapped_file_count,
        }


@dataclass
class DatabaseInventory:
    """Everything one bounded database decode reports."""

    properties: PackageProperties
    files: FileTableInventory
    media: MediaInventory


def _sanitize_text(value: str, limit: int) -> str:
    """Strip control characters, cap the length, keep legitimate Unicode.

    Control characters carry no product meaning and are removed; accented
    or non-Latin text passes through untouched; one pathological string
    can never dominate a response. HTML- or script-like text stays *inert
    data* — serialization and the UI own escaping, exactly like every
    other text field.
    """
    cleaned = "".join(
        ch
        for ch in value
        if ord(ch) >= 0x20 and ord(ch) != 0x7F and not 0x80 <= ord(ch) <= 0x9F
    )
    return cleaned.strip()[:limit]


def _sanitize(value: str) -> str:
    return _sanitize_text(value, _MAX_PROPERTY_VALUE_LENGTH)


class _BoundedCfbReader:
    """Bounds-checked FAT/mini-FAT stream reads inside one analysis window.

    A narrowly scoped sibling of the shared directory walker — identical
    header/DIFAT/FAT interpretation (sector ``N`` at ``(N+1) * sector_size``
    per MS-CFB section 2.1) plus the pieces reading a stream *body* needs:
    mini FAT, the root entry's mini stream, and per-entry sizes. Every
    chain step is loop-checked, length-guarded and offset-validated, and
    nothing larger than the caller's cap is ever materialised.
    """

    def __init__(self, window: bytes):
        self.window = window
        self.sector_size = 1 << int.from_bytes(window[30:32], "little")
        self.per_sector = self.sector_size // 4
        self.chain_limit = len(window) // self.sector_size + 1
        num_fat = int.from_bytes(window[44:48], "little")
        directory_start = int.from_bytes(window[48:52], "little")
        first_minifat = int.from_bytes(window[60:64], "little")

        self.fat: list[int] = []
        fat_ids: list[int] = []
        for index in range(min(109, self.per_sector - 1)):
            sector_id = int.from_bytes(
                window[76 + 4 * index : 80 + 4 * index], "little"
            )
            if sector_id >= _ENDOFCHAIN:
                break
            fat_ids.append(sector_id)
            if len(fat_ids) >= num_fat:
                break
        for sector_id in fat_ids:
            offset = self._sector_offset(sector_id)
            if offset < 0:
                return
            self.fat.extend(
                int.from_bytes(
                    window[offset + 4 * i : offset + 4 * i + 4],
                    "little",
                )
                for i in range(self.per_sector)
            )

        self.root: tuple[str, int, int, int] | None = None
        self.mini_data = b""
        self.minifat: list[int] = []
        for name, object_type, start_sector, size in self._read_entries(
            directory_start
        ):
            if object_type == 5:
                self.root = (name, object_type, start_sector, size)
                break
        if self.root is not None:
            self.minifat = self._read_minifat(first_minifat)
            # The root entry's regular stream is the pool of mini sectors
            # (MS-CFB: the root always lives on the FAT chain, whatever its
            # size), read whole so a partial final mini block still has its
            # full 64 bytes.
            self.mini_data = self._root_mini_pool(self.root[2], self.root[3])

    # ------------------------------------------------------------ directory

    def _sector_offset(self, sector_id: int) -> int:
        # MS-CFB section 2.1, identical to the shared walker's formula.
        offset = (sector_id + 1) * self.sector_size
        if offset < 0 or offset + self.sector_size > len(self.window):
            return -1
        return offset

    def _read_entries(
        self, directory_start: int
    ) -> list[tuple[str, int, int, int]]:
        """``(raw_name, object_type, start_sector, size)`` per live entry."""
        entries: list[tuple[str, int, int, int]] = []
        seen: set[int] = set()
        sector_id = directory_start
        while sector_id not in (_FREESECT, _ENDOFCHAIN) and len(seen) <= self.chain_limit:
            if sector_id in seen or sector_id >= self.chain_limit:
                break
            seen.add(sector_id)
            offset = self._sector_offset(sector_id)
            if offset < 0:
                break
            for slot in range(self.sector_size // 128):
                base = offset + slot * 128
                name_len = int.from_bytes(
                    self.window[base + 64 : base + 66], "little"
                )
                object_type = self.window[base + 66]
                if object_type not in (1, 2, 5) or not (2 <= name_len <= 64):
                    continue
                try:
                    name = self.window[base : base + name_len - 2].decode(
                        "utf-16-le"
                    )
                except UnicodeDecodeError:
                    continue
                start_sector = int.from_bytes(
                    self.window[base + 116 : base + 120], "little"
                )
                size = int.from_bytes(self.window[base + 120 : base + 128], "little")
                returnable = (name, object_type, start_sector, size)
                entries.append(returnable)
            sector_id = (
                self.fat[sector_id] if sector_id < len(self.fat) else _ENDOFCHAIN
            )
        return entries

    # ---------------------------------------------------------- chains/FAT

    def _unique_chain(self, start: int, step, cap: int | None = None) -> list[int]:
        """Follow one allocation chain, refusing cycles and overruns.

        ``cap`` defaults to the sector count of the window; mini-block
        chains pass their own (much larger) block count.
        """
        limit = self.chain_limit if cap is None else cap
        sectors: list[int] = []
        seen: set[int] = set()
        sector_id = start
        while sector_id not in (_FREESECT, _ENDOFCHAIN):
            if sector_id in seen or len(sectors) > limit:
                raise ValueError("cfb_chain_loop_or_overrun")
            seen.add(sector_id)
            sectors.append(sector_id)
            sector_id = step(sector_id)
        return sectors

    def _root_mini_pool(self, start_sector: int, size: int) -> bytes:
        """The root entry's own regular-FAT stream = the pool of mini sectors."""
        def fat_step(sector_id: int) -> int:
            if sector_id < len(self.fat):
                return self.fat[sector_id]
            return _ENDOFCHAIN

        need = ((size + self.sector_size - 1) // self.sector_size) * self.sector_size
        pieces: list[bytes] = []
        have = 0
        seen: set[int] = set()
        sector_id = start_sector
        while sector_id not in (_FREESECT, _ENDOFCHAIN):
            if sector_id in seen or len(pieces) > self.chain_limit:
                raise ValueError("cfb_chain_loop_or_overrun")
            seen.add(sector_id)
            offset = self._sector_offset(sector_id)
            if offset < 0:
                raise ValueError("sector_out_of_window")
            pieces.append(self.window[offset : offset + self.sector_size])
            have += self.sector_size
            if have >= need:
                break
            sector_id = fat_step(sector_id)
        return b"".join(pieces)[:need]

    def _read_minifat(self, first_minifat: int) -> list[int]:
        values: list[int] = []
        seen: set[int] = set()
        sector_id = first_minifat
        while sector_id not in (_FREESECT, _ENDOFCHAIN) and len(seen) <= self.chain_limit:
            if sector_id in seen or sector_id >= self.chain_limit:
                break
            seen.add(sector_id)
            offset = self._sector_offset(sector_id)
            if offset < 0:
                break
            values.extend(
                int.from_bytes(
                    self.window[offset + 4 * i : offset + 4 * i + 4], "little"
                )
                for i in range(self.per_sector)
            )
            sector_id = (
                self.fat[sector_id] if sector_id < len(self.fat) else _ENDOFCHAIN
            )
        return values

    # ---------------------------------------------------------------- read

    def _stream_entry(self, logical: str) -> tuple[str, int, int, int] | None:
        for entry in self._read_cached():
            name, object_type, _start, _size = entry
            if object_type != 2:
                continue
            if decode_stream_name(name)[1].lower() == logical:
                return entry
        return None

    def _read_cached(self) -> list[tuple[str, int, int, int]]:
        if not hasattr(self, "_entries_cache"):
            self._entries_cache = self._read_entries(
                int.from_bytes(self.window[48:52], "little")
            )
        return self._entries_cache

    def _read_body(
        self, start_sector: int, size: int, *, cap: int, padded: bool = False
    ) -> bytes:
        """Materialise one stream body, mini-stream or FAT chain.

        ``padded`` keeps the full sector/mini-block extent (used for the
        root mini-stream pool) instead of clamping at the declared size.
        """
        budget = size if size <= cap else cap + 1
        if size < _MINI_STREAM_CUTOFF:

            def mini_step(mini_id: int) -> int:
                if mini_id < len(self.minifat):
                    return self.minifat[mini_id]
                return _ENDOFCHAIN

            pieces: list[bytes] = []
            have = 0
            mini_cap = len(self.mini_data) // _MINI_SECTOR_SIZE + 1
            for mini_id in self._unique_chain(start_sector, mini_step, cap=mini_cap):
                offset = mini_id * _MINI_SECTOR_SIZE
                if offset + _MINI_SECTOR_SIZE > len(self.mini_data):
                    raise ValueError("mini_stream_overrun")
                piece = self.mini_data[offset : offset + _MINI_SECTOR_SIZE]
                pieces.append(piece)
                have += len(piece)
                if have >= budget:
                    break
            extent = len(pieces) * _MINI_SECTOR_SIZE if padded else size
            return b"".join(pieces)[:extent]

        def fat_step(sector_id: int) -> int:
            if sector_id < len(self.fat):
                return self.fat[sector_id]
            return _ENDOFCHAIN

        pieces: list[bytes] = []
        have = 0
        for sector_id in self._unique_chain(start_sector, fat_step):
            offset = self._sector_offset(sector_id)
            if offset < 0:
                raise ValueError("sector_out_of_window")
            piece = self.window[offset : offset + self.sector_size]
            pieces.append(piece)
            have += len(piece)
            if have >= budget:
                break
        extent = len(pieces) * self.sector_size if padded else size
        return b"".join(pieces)[:extent]

    def read(self, logical: str) -> bytes | None:
        """Read one logical database stream, bounded and loop-checked.

        A missing entry — or one the directory declares with a zero size,
        i.e. no body at all — is ``None``: absent, never "present and
        empty", so callers report honest absence.
        """
        entry = self._stream_entry(logical)
        if entry is None:
            return None
        _name, _otype, start_sector, size = entry
        if size == 0:
            return None
        cap = _READER_CAPS.get(logical)
        if cap is None or size > cap:
            raise ValueError(f"{logical}_over_budget")
        if size > len(self.window):
            raise ValueError(f"{logical}_over_budget")
        return self._read_body(start_sector, size, cap=cap)


def _decode_pool(pool: bytes, data: bytes) -> tuple[list[bytes], int]:
    """Parse ``_StringPool``/``_StringData`` into raw indexed byte strings.

    Returns ``(raw bytes by 1-based index, codepage)``; the long-refs flag
    (``0x80000000``) is honestly refused rather than mis-parsed.
    """
    if len(pool) < 4:
        raise ValueError("string_pool_too_short")
    codepage_field = struct.unpack_from("<I", pool, 0)[0]
    if codepage_field & 0x80000000:
        raise LookupError("long_string_refs")
    codepage = codepage_field & 0x7FFFFFFF
    refs: list[bytes] = []
    poff, doff = 4, 0
    while poff + 4 <= len(pool):
        length, refcount = struct.unpack_from("<HH", pool, poff)
        poff += 4
        if length == 0 and refcount != 0:
            if poff + 4 > len(pool):
                raise ValueError("string_pool_entry_truncated")
            length = struct.unpack_from("<I", pool, poff)[0]
            poff += 4
        if doff + length > len(data):
            raise ValueError("string_data_exhausted")
        refs.append(data[doff : doff + length])
        doff += length
        if len(refs) >= _MAX_STRING_REFS:
            raise ValueError("string_refs_over_budget")
    return refs, codepage


def _decoder_for(codepage: int):
    """Strict byte decoder for the database's declared codepage, or ``None``."""
    if codepage == 65001:
        return lambda raw: raw.decode("utf-8")
    try:
        codecs.lookup(f"cp{codepage}")
    except LookupError:
        return None

    def decode(raw: bytes) -> str:
        return raw.decode(f"cp{codepage}")

    return decode


def _property_schema(strings: list[str], blocks: list[list[int]]) -> list[str]:
    """Validate the ``Property`` table's schema from real ``_Columns`` rows.

    The metadata's own column order is ``(Table, Number, Name, Type)``.
    Exactly two string-typed columns (``0x800``) named ``Property`` and
    ``Value`` must appear, in numeric order ``(1, 2)`` — otherwise refuse
    instead of improvising.
    """
    property_rows: list[tuple[int, int, int]] = []
    for row_tuple in zip(*blocks):
        table_id, number, name_id, col_type = row_tuple
        if not (1 <= table_id <= len(strings)):
            continue
        if strings[table_id - 1].lower() != "property":
            continue
        if not (1 <= name_id <= len(strings)):
            continue
        property_rows.append((number, name_id, col_type))
    if len(property_rows) != 2:
        raise ValueError("property_table_column_count")
    ordered = sorted(property_rows, key=lambda row: row[0] & _COL_NUMBER_MASK)
    names: list[str] = []
    for expected, (number, name_id, col_type) in enumerate(ordered, start=1):
        if (number & _COL_NUMBER_MASK) != expected:
            raise ValueError("property_table_column_numbers")
        if not (col_type & _COL_STRING_BIT):
            raise ValueError("property_table_column_type")
        names.append(strings[name_id - 1].lower())
    return names


def _open_database(
    window: bytes,
) -> tuple[
    _BoundedCfbReader | None,
    dict[str, bytes] | None,
    list[str] | None,
    PackageProperties | None,
]:
    """Read the shared streams and pooled strings for one decode attempt.

    Every failure mode here is shared by both decoders, so the error is
    reported as the same honest ``PackageProperties`` the Property path
    always gave — and the File-table result mirrors its status.
    """
    payloads: dict[str, bytes] = {}
    try:
        reader = _BoundedCfbReader(window)
        for logical in _REQUIRED_STREAMS:
            payload = reader.read(logical)
            if payload is None:
                return None, None, None, PackageProperties(
                    attempted=True,
                    decoded=False,
                    status="streams_absent",
                    detail=f"missing:{logical}",
                )
            payloads[logical] = payload
    except ValueError as exc:
        detail = str(exc) or exc.__class__.__name__
        return None, None, None, PackageProperties(
            attempted=True,
            decoded=False,
            status="limit_exceeded" if "over_budget" in detail else "unreadable",
            detail=detail,
        )

    try:
        refs, codepage = _decode_pool(payloads["_stringpool"], payloads["_stringdata"])
    except LookupError:
        return None, None, None, PackageProperties(
            attempted=True,
            decoded=False,
            status="refs_too_wide",
            detail="long_string_refs",
        )
    except ValueError as exc:
        return None, None, None, PackageProperties(
            attempted=True, decoded=False, status="unreadable", detail=str(exc)
        )
    decoder = _decoder_for(codepage)
    if decoder is None:
        return None, None, None, PackageProperties(
            attempted=True,
            decoded=False,
            status="codepage_unsupported",
            detail=hex(codepage),
        )
    strings: list[str] = []
    for raw in refs:
        try:
            strings.append(decoder(raw))
        except UnicodeDecodeError:
            return None, None, None, PackageProperties(
                attempted=True,
                decoded=False,
                status="unreadable",
                detail="string_decode_failed",
            )
    return reader, payloads, strings, None


def _decode_properties(payloads: dict[str, bytes], strings: list[str]) -> PackageProperties:
    """Decode the allowlisted product properties from opened database streams."""
    columns_payload = payloads["_columns"]
    rows = len(columns_payload) // 8
    if len(columns_payload) % 8 or rows == 0:
        return PackageProperties(
            attempted=True,
            decoded=False,
            status="unreadable",
            detail="column_rows_misaligned",
        )
    blocks = [
        list(struct.unpack_from(f"<{rows}H", columns_payload, index * 2 * rows))
        for index in range(4)
    ]
    try:
        names = _property_schema(strings, blocks)
    except ValueError as exc:
        return PackageProperties(
            attempted=True,
            decoded=False,
            status="schema_unsupported" if "property_table" in str(exc) else "unreadable",
            detail=str(exc),
        )
    if names != ["property", "value"]:
        return PackageProperties(
            attempted=True,
            decoded=False,
            status="schema_unsupported",
            detail="+".join(names),
        )

    property_payload = payloads["property"]
    if len(property_payload) % 4:
        return PackageProperties(
            attempted=True,
            decoded=False,
            status="unreadable",
            detail="property_rows_misaligned",
        )
    row_count = len(property_payload) // 4
    if row_count > _MAX_PROPERTY_ROWS:
        return PackageProperties(
            attempted=True,
            decoded=False,
            status="limit_exceeded",
            detail=f"property_rows:{row_count}>{_MAX_PROPERTY_ROWS}",
        )
    key_ids = list(struct.unpack_from(f"<{row_count}H", property_payload, 0))
    value_ids = list(
        struct.unpack_from(f"<{row_count}H", property_payload, 2 * row_count)
    )
    wanted = {name.lower(): name for name in PROPERTIES_COLUMN_NAMES}
    decoded: list[tuple[str, str]] = []
    for key_id, value_id in zip(key_ids, value_ids):
        if not (1 <= key_id <= len(strings) and 1 <= value_id <= len(strings)):
            return PackageProperties(
                attempted=True,
                decoded=False,
                status="unreadable",
                detail="property_refs_out_of_range",
            )
        key = strings[key_id - 1]
        logical = wanted.get(key.lower())
        if logical and all(existing != logical for existing, _v in decoded):
            decoded.append((logical, _sanitize(strings[value_id - 1])))
    order_of = {name: index for index, name in enumerate(wanted.values())}
    properties = {
        name: value
        for name, value in sorted(decoded, key=lambda pair: order_of[pair[0]])
    }
    return PackageProperties(
        attempted=True,
        decoded=True,
        status="decoded",
        properties=properties,
        read_streams=list(_REQUIRED_STREAMS),
    )


def _table_schema(
    strings: list[str], blocks: list[list[int]], table_name: str
) -> list[tuple[str, int, bool]]:
    """Validated ``(name, byte width, is_string)`` columns in number order.

    The real ``_Columns`` metadata is the only authority for table layouts:
    a table is never decoded at a hard-coded position. A numeric column's
    type low byte is its cell byte width (2 or 4); string cells are always
    2-byte pool refs in the ref-width mode this decoder supports.
    """
    collected: list[tuple[int, str, int]] = []
    for row_tuple in zip(*blocks):
        table_id, number, name_id, col_type = row_tuple
        if not (1 <= table_id <= len(strings)):
            continue
        if strings[table_id - 1].lower() != table_name:
            continue
        if not (1 <= name_id <= len(strings)):
            continue
        collected.append(
            (number & _COL_NUMBER_MASK, strings[name_id - 1].lower(), col_type)
        )
    if not collected:
        raise ValueError(f"{table_name}:no_columns")
    if len(collected) > _MAX_SCHEMA_COLUMNS:
        raise ValueError(f"{table_name}:too_many_columns")
    collected.sort(key=lambda row: row[0])
    columns: list[tuple[str, int, bool]] = []
    for expected, (number, col_name, col_type) in enumerate(collected, start=1):
        if number != expected:
            raise ValueError(f"{table_name}:column_numbers")
        if not col_name:
            raise ValueError(f"{table_name}:{expected}:no_column_name")
        if col_type & _COL_STRING_BIT:
            columns.append((col_name, 2, True))
        else:
            width = col_type & 0xFF
            if width not in (2, 4):
                raise ValueError(f"{table_name}:column_type:{col_type:#x}")
            columns.append((col_name, width, False))
    if len({name for name, _w, _s in columns}) != len(columns):
        raise ValueError(f"{table_name}:duplicate_columns")
    return columns


def _decode_table_cells(
    payload: bytes, columns: list[tuple[str, int, bool]]
) -> tuple[int, dict[str, list[int]]]:
    """Aligned per-column integer cells of one column-major table stream.

    Returns ``(row count, cells by column name)``; anything not an exact
    multiple of the validated row width is ``table_rows_misaligned`` — a
    truncated stream is refused, never half-guessed.
    """
    row_width = sum(width for _name, width, _is in columns)
    rows = len(payload) // row_width
    if len(payload) % row_width:
        raise ValueError("table_rows_misaligned")
    cells: dict[str, list[int]] = {}
    offset = 0
    for name, width, _is in columns:
        fmt = f"<{rows}{'I' if width == 4 else 'H'}"
        cells[name] = list(struct.unpack_from(fmt, payload, offset * rows))
        offset += width
    return rows, cells


def _int_cell(raw: int, width: int) -> int | None:
    """One integer cell: XOR-debiased by the format, raw ``0`` is null."""
    if raw == 0:
        return None
    return raw ^ (0x80000000 if width == 4 else 0x8000)


def _string_cell(raw: int, strings: list[str]) -> str | None:
    """One string cell: pool reference, raw ``0`` is null."""
    if raw == 0:
        return None
    if not 1 <= raw <= len(strings):
        raise ValueError("cell_ref_out_of_range")
    return strings[raw - 1]


def _decode_component_table(
    reader: _BoundedCfbReader, strings: list[str], blocks: list[list[int]]
) -> tuple[set[str], tuple[str, str | None, int, int, bool]]:
    """Decode the Component names the File rows cross-check against.

    Returns ``(name set, (status, detail, rows_read, rows_decoded,
    rows_truncated))``. Never friendly-named for reporting: names are
    relationship-only data and are never exposed in any payload.
    """
    try:
        payload = reader.read("component")
    except ValueError as exc:
        detail = str(exc) or exc.__class__.__name__
        status = "limit_exceeded" if "over_budget" in detail else "unreadable"
        return set(), (status, detail, 0, 0, False)
    if payload is None:
        return set(), ("absent", None, 0, 0, False)
    try:
        columns = _table_schema(strings, blocks, "component")
    except ValueError as exc:
        return set(), ("schema_unsupported", str(exc), 0, 0, False)
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "component" not in widths or not widths["component"][1]:
        return set(), (
            "schema_unsupported",
            "component:component_column_missing_or_not_string",
            0,
            0,
            False,
        )
    try:
        rows, cells = _decode_table_cells(payload, columns)
    except ValueError as exc:
        return set(), ("unreadable", str(exc), 0, 0, False)
    truncated = rows > _MAX_COMPONENT_ROWS
    retained: set[str] = set()
    decoded_rows = 0
    for ref in cells["component"][: _MAX_COMPONENT_ROWS if truncated else None]:
        try:
            name = _string_cell(ref, strings)
        except ValueError:
            continue
        if name is not None:
            retained.add(name)
            decoded_rows += 1
    return retained, ("decoded", None, rows, decoded_rows, truncated)


def _directory_stream_names(reader: _BoundedCfbReader) -> set[str]:
    """Casefolded names of every stream entry in the CFB directory.

    One pass over the already-cached directory entries; used only for the
    bounded structural comparison of declared embedded-cabinet names —
    an observation, never proof of payload validity or existence of content.
    """
    return {
        decode_stream_name(name)[1].casefold()
        for name, object_type, _start, _size in reader._read_cached()
        if object_type == 2
    }


def _decode_media_table(
    reader: _BoundedCfbReader, strings: list[str], blocks: list[list[int]]
) -> MediaInventory:
    """Decode the bounded Media table and its cabinet references.

    Only ``DiskId``, ``LastSequence`` and ``Cabinet`` are decoded —
    ``DiskPrompt``, ``VolumeLabel`` and ``Source`` are deliberately never
    exposed. Sequence boundaries are validated (unique non-null DiskIds,
    strictly increasing non-null LastSequence by DiskId) before any
    mapping: contradictions are reported, never sorted away.
    """
    media = MediaInventory(attempted=True, decoded=False, status="decoded")
    try:
        payload = reader.read("media")
    except ValueError as exc:
        detail = str(exc) or exc.__class__.__name__
        media.status = "limit_exceeded" if "over_budget" in detail else "unreadable"
        media.detail = detail
        return media
    if payload is None:
        media.status = "media_table_absent"
        return media
    try:
        columns = _table_schema(strings, blocks, "media")
    except ValueError as exc:
        media.status = "schema_unsupported"
        media.detail = str(exc)
        return media
    widths = {name: (width, is_str) for name, width, is_str in columns}
    for required, is_string in (
        ("diskid", False),
        ("lastsequence", False),
        ("cabinet", True),
    ):
        if required not in widths or widths[required][1] is not is_string:
            media.status = "schema_unsupported"
            media.detail = f"media:{required}_column_missing_or_not_type"
            return media

    try:
        rows, cells = _decode_table_cells(payload, columns)
    except ValueError as exc:
        media.status = "unreadable"
        media.detail = str(exc)
        return media
    media.rows_read = rows
    if rows > _MAX_MEDIA_ROWS:
        media.rows_truncated = True
    processed = min(rows, _MAX_MEDIA_ROWS)

    disk_cells = cells["diskid"]
    sequence_cells = cells["lastsequence"]
    cabinet_cells = cells["cabinet"]
    directory_names = _directory_stream_names(reader)
    boundaries: list[tuple[int, int, int]] = []
    counts: dict[str, int] = {}
    entries: list[dict[str, object]] = []
    for row_index in range(processed):
        disk_id = _int_cell(disk_cells[row_index], widths["diskid"][0])
        if disk_id is None:
            # DiskId is the Media table's primary key: unusable row.
            media.rows_invalid += 1
            continue
        last_sequence = _int_cell(sequence_cells[row_index], widths["lastsequence"][0])
        cabinet_ok = True
        try:
            cabinet_raw: str | None = _string_cell(
                cabinet_cells[row_index], strings
            )
        except ValueError:
            cabinet_ok = False
            cabinet_raw = None
        cabinet_state = "absent"
        reference: object = None
        stream_state: str | None = None
        if cabinet_ok and cabinet_raw is not None:
            if cabinet_raw.startswith("#"):
                # The database's own embedded-cabinet declaration marker.
                cabinet_state = "embedded"
                reference = _sanitize_text(
                    cabinet_raw[1:], _MAX_CABINET_NAME_LENGTH
                )
                if not reference:
                    stream_state = "unknown"
                    media.embedded_stream_unknown += 1
                elif reference.casefold() in directory_names:
                    stream_state = "present"
                    media.embedded_stream_present += 1
                else:
                    stream_state = "absent"
                    media.embedded_stream_absent += 1
            else:
                cabinet_state = "external"
                reference = _sanitize_text(cabinet_raw, _MAX_CABINET_NAME_LENGTH)
        elif not cabinet_ok:
            cabinet_state = "unknown"
        counts[cabinet_state] = counts.get(cabinet_state, 0) + 1
        entry: dict[str, object] = {
            "disk_id": disk_id,
            "last_sequence": last_sequence,
            "sequence_start": None,  # patched when the mapping validates
            "cabinet_reference_type": cabinet_state,
            "cabinet_reference": reference,
            "cabinet_stream_entry": stream_state,
        }
        media.rows_decoded += 1
        if len(entries) < _MAX_MEDIA_ENTRIES:
            entries.append(entry)
        else:
            media.entries_truncated = True
        boundaries.append((row_index, disk_id, last_sequence))

    media.entries = entries
    media.cabinet_types = counts
    media.decoded = True

    # ---- boundary validation: contradictions reported, not sorted away ----
    detail = None
    disk_ids = [disk_id for _i, disk_id, _last in boundaries]
    if len(set(disk_ids)) != len(disk_ids):
        detail = "media_diskid_duplicate"
    elif any(last is None for _i, _d, last in boundaries):
        detail = "media_lastsequence_null"
    ordered_by_disk = sorted(boundaries, key=lambda boundary: boundary[1])
    sequence_list = [last for _i, _d, last in ordered_by_disk]
    if any(last is not None and last <= 0 for _i, _d, last in boundaries):
        detail = detail or "media_lastsequence_not_positive"
    for previous, current in zip(sequence_list, sequence_list[1:]):
        if current is None or previous is None:
            continue
        if current < previous:
            detail = detail or "media_sequence_not_increasing"
            break
        if current == previous:
            detail = detail or "media_sequence_duplicate"
            break
    if detail:
        media.boundaries = []
        media.boundaries_valid = False
        media.mapping_detail = detail
        return media
    media.boundaries = [
        boundary for boundary in boundaries if boundary[2] is not None
    ]
    media.boundaries_valid = bool(media.boundaries)
    return media


def _apply_media_mapping(
    media: MediaInventory,
    decoded_sequences: list[int | None],
    rows_truncated: bool,
    sequences_available: bool = True,
) -> None:
    """Assign validated ``File.Sequence`` values to media boundaries.

    MSI media semantics: a file belongs to the first DiskId (in validated
    ascending-boundary order) whose ``LastSequence`` >= the file's
    ``Sequence``; ranges are ``(previous boundary, this boundary]``. Any
    unusable data leaves the mapping honestly ``unavailable`` — files are
    then all reported unassigned, not guessed onto a cabinet.
    """
    if not media.boundaries_valid or not sequences_available:
        media.mapping_status = "unavailable"
        media.unmapped_file_count = len(decoded_sequences)
        return
    ordered = sorted(media.boundaries, key=lambda boundary: boundary[1])
    last_sequences = [last for _i, _d, last in ordered]
    per_boundary = [0] * len(ordered)
    # first usable boundary starts at sequence 1 (files with sequence
    # <= the first boundary belong to the first media record)
    starts = [1] + [last + 1 for last in last_sequences[:-1]]
    mapped = 0
    unassigned = 0
    for sequence in decoded_sequences:
        if sequence is None or sequence <= 0:
            unassigned += 1
            continue
        index = bisect.bisect_left(last_sequences, sequence)
        if index == len(ordered):
            unassigned += 1
            continue
        per_boundary[index] += 1
        mapped += 1
    media.mapped_file_count = mapped
    media.unmapped_file_count = unassigned
    truncated = rows_truncated or media.rows_truncated
    media.mapping_status = "partial" if truncated else "mapped"
    media.mapping_complete = not truncated
    for position, (row_index, _disk_id, _last) in enumerate(ordered):
        entry = media.entries[row_index] if row_index < len(media.entries) else None
        if entry is not None:
            entry["sequence_start"] = starts[position]
            entry["mapped_file_count"] = per_boundary[position]


def _decode_file_inventory(
    reader: _BoundedCfbReader, payloads: dict[str, bytes], strings: list[str]
) -> tuple[FileTableInventory, MediaInventory]:
    """Decode the bounded File-table inventory and the Media mapping."""

    def refuse(
        status: str, detail: str | None = None
    ) -> tuple[FileTableInventory, MediaInventory]:
        return (
            FileTableInventory(
                attempted=True, decoded=False, status=status, detail=detail
            ),
            MediaInventory(
                attempted=True, decoded=False, status=status, detail=detail
            ),
        )

    columns_payload = payloads["_columns"]
    rows = len(columns_payload) // 8
    if len(columns_payload) % 8 or rows == 0:
        return refuse("unreadable", "column_rows_misaligned")
    blocks = [
        list(struct.unpack_from(f"<{rows}H", columns_payload, index * 2 * rows))
        for index in range(4)
    ]
    # Media decoding is independent of the File table's fate: attempt it
    # first so every outcome below still reports the media status honestly.
    media = _decode_media_table(reader, strings, blocks)
    payload = None
    try:
        payload = reader.read("file")
    except ValueError as exc:
        detail = str(exc) or exc.__class__.__name__
        status = "limit_exceeded" if "over_budget" in detail else "unreadable"
        files, _ = refuse(status, detail)
        media.mapping_detail = "file_rows_unavailable"
        return files, media
    if payload is None:
        files, _ = refuse("file_table_absent")
        media.mapping_detail = "file_table_absent"
        return files, media
    try:
        columns = _table_schema(strings, blocks, "file")
    except ValueError as exc:
        return refuse("schema_unsupported", str(exc))
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "filename" not in widths or not widths["filename"][1]:
        return refuse(
            "schema_unsupported", "file:filename_column_missing_or_not_string"
        )
    if "filesize" in widths and widths["filesize"][1]:
        return refuse("schema_unsupported", "file:filesize_column_not_integer")

    component_ids, component_report = _decode_component_table(reader, strings, blocks)
    inventory = FileTableInventory(
        attempted=True,
        decoded=False,
        status="decoded",
        component_status=component_report[0],
        component_detail=component_report[1],
        component_rows_read=component_report[2],
        component_rows_decoded=component_report[3],
        component_rows_truncated=component_report[4],
        components_known=len(component_ids),
    )

    if "component_" not in widths or not widths["component_"][1]:
        inventory.component_status = "unchecked"
        inventory.component_detail = "file:component_column_missing_or_not_string"
        component_ref_known = False
    else:
        component_ref_known = component_report[0] == "decoded"

    try:
        rows, cells = _decode_table_cells(payload, columns)
    except ValueError as exc:
        inventory.status = "unreadable"
        inventory.detail = str(exc)
        media.mapping_detail = "file_rows_unavailable"
        return inventory, media
    inventory.rows_read = rows
    if rows > _MAX_FILE_ROWS:
        inventory.rows_truncated = True
    processed = min(rows, _MAX_FILE_ROWS)

    filename_refs = cells["filename"]
    component_refs = cells.get("component_")
    size_cells = cells.get("filesize")
    size_width = widths["filesize"][0] if size_cells is not None else None
    # Sequence cells feed the Media mapping but are never exposed.
    sequence_ok = "sequence" in widths and not widths["sequence"][1]
    sequence_cells = cells["sequence"] if sequence_ok else None
    sequence_width = widths["sequence"][0] if sequence_ok else None
    if not sequence_ok:
        media.mapping_detail = "file:sequence_column_missing_or_not_integer"

    entries: list[dict[str, object]] = []
    counts: dict[str, int] = {}
    decoded_sequences: list[int | None] = []
    size_total = 0
    for row_index in range(processed):
        try:
            display_raw = _string_cell(filename_refs[row_index], strings)
        except ValueError:
            inventory.rows_invalid += 1
            continue
        if display_raw is None:
            inventory.rows_invalid += 1
            continue
        short_name: str | None = None
        if "|" in display_raw:
            short_first, long_part = display_raw.split("|", 1)
            display = long_part or short_first
            short_name = _sanitize_text(short_first, _MAX_FILENAME_LENGTH)
            if short_name == "":
                short_name = None
        else:
            display = display_raw
        name = _sanitize_text(display, _MAX_FILENAME_LENGTH)
        extension = name.rsplit(".", 1)[1].lower() if "." in name else ""
        if len(extension) > _MAX_EXTENSION_LENGTH:
            extension = ""
        entry: dict[str, object] = {"name": name, "extension": extension}
        if short_name is not None and short_name != name:
            entry["short_name"] = short_name
        declared: int | None = None
        if size_cells is not None:
            declared = _int_cell(size_cells[row_index], size_width)
        entry["declared_size_bytes"] = declared

        component_state = "unchecked"
        if component_ref_known and component_refs is not None:
            try:
                component_name = _string_cell(component_refs[row_index], strings)
            except ValueError:
                component_name = None
            if component_name is None:
                # File.Component_ is a required key: a row that cannot be
                # resolved to a component reference is malformed.
                inventory.rows_invalid += 1
                continue
            if component_name in component_ids:
                component_state = "resolved"
                inventory.references_resolved += 1
            else:
                component_state = "unresolved"
                inventory.references_missing += 1
        entry["component_status"] = component_state

        inventory.rows_decoded += 1
        decoded_sequences.append(
            _int_cell(sequence_cells[row_index], sequence_width)
            if sequence_cells is not None
            else None
        )
        if declared is not None and not inventory.declared_size_capped:
            size_total += declared
            if size_total > _MAX_DECLARED_SIZE_TOTAL:
                size_total = _MAX_DECLARED_SIZE_TOTAL
                inventory.declared_size_capped = True
        if (
            extension not in counts
            and len(counts) >= _MAX_DISTINCT_EXTENSIONS
        ):
            inventory.extension_count_overflow = True
        key = (
            extension
            if extension in counts or len(counts) < _MAX_DISTINCT_EXTENSIONS
            else "__other__"
        )
        counts[key] = counts.get(key, 0) + 1
        if len(entries) < _MAX_FILE_INVENTORY_ENTRIES:
            entries.append(entry)
        else:
            inventory.entries_truncated = True

    inventory.entries = entries
    inventory.extension_counts = counts
    inventory.declared_size_total = size_total
    if size_cells is None:
        inventory.detail = "file:filesize_column_missing"
    inventory.complete = not inventory.rows_truncated
    inventory.decoded = True
    _apply_media_mapping(
        media, decoded_sequences, inventory.rows_truncated, sequence_ok
    )
    return inventory, media


def decode_database_inventory(window: bytes) -> DatabaseInventory:
    """Decode everything this module reports from one analysis window."""
    reader, payloads, strings, shared = _open_database(window)
    if shared is not None:
        return DatabaseInventory(
            shared,
            FileTableInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            MediaInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
        )
    assert reader is not None and payloads is not None and strings is not None
    files, media = _decode_file_inventory(reader, payloads, strings)
    return DatabaseInventory(
        _decode_properties(payloads, strings),
        files,
        media,
    )


def decode_package_properties(window: bytes) -> PackageProperties:
    """Decode the allowlisted product properties from one analysis window."""
    return decode_database_inventory(window).properties
