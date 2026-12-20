"""Static PowerPoint feature extraction (bytes only, never executed).

Two specialist extractors, one per PowerPoint format branch:

* :func:`extract_ppt_features` -- legacy OLE/CFB ``.ppt`` (also ``.pps``).
* :func:`extract_pptx_features` -- modern OOXML ``.pptx`` / ``.pptm``.

The security promise is the one every MalGuard extractor carries: everything
reads raw bytes and package structure, nothing renders, opens, evaluates,
activates or executes any content, and the training pipeline parses this
module's AST before a single corpus byte is read.

Measurement bounds
------------------
* ``ANALYSIS_WINDOW`` (16 MiB) bounds every byte scan and byte statistic.
* The CFB "PowerPoint Document" stream window is read through the FAT chain
  with a hard cap (``PPT_STREAM_WINDOW`` = 8 MiB) and its record walk stops
  after ``RECORD_WALK_CAP`` records.
* ZIP entry lists are scanned from the full bytes with ``ZIP_ENTRY_CAP``;
  relationship parts are opened in memory under an aggregate byte budget
  (``RELS_BUDGET`` = 8 MiB), exactly as the office document extractor does.

Determinism: every function here is a pure function of ``bytes``. The same
file always yields the same dict.
"""
from __future__ import annotations

import io
import math
import re
import zipfile
from typing import Any, Sequence

from malguard.ml.powerpoint_schema import (
    PPT_FEATURES,
    PPTX_FEATURES,
)

ANALYSIS_WINDOW = 16 * 1024 * 1024
PPT_STREAM_WINDOW = 8 * 1024 * 1024
RECORD_WALK_CAP = 200_000
ZIP_ENTRY_CAP = 4096
RELS_BUDGET = 8 * 1024 * 1024
ENTROPY_BLOCK = 4096
HIGH_ENTROPY_BITS = 7.5

_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ZIP_MAGIC = b"PK\x03\x04"
_OLE_ENTRY_STREAM = 2
_OLE_ENTRY_STORAGE = 1
_OLE_ENTRY_ROOT = 5

#: Hard cap on how much of the mini stream is materialised when reading one small
#: stream. Mini streams only hold streams below the 4 KiB cutoff, so this bounds
#: the work a hostile directory can ask for without truncating a real document's
#: allocation table.
_MINI_STREAM_CAP = 2 * 1024 * 1024

_IPV4_RE = re.compile(rb"\d{1,3}(?:\.\d{1,3}){3}")
_LONG_NUMERIC_RE = re.compile(rb"(?<!\d)\d{8,}(?!\d)")
_BASE64_LONG_RE = re.compile(rb"[A-Za-z0-9+/]{80,}={0,2}")
_HEX_BLOB_RE = re.compile(rb"(?:[0-9a-fA-F]{2}){48,}")


def _safe_float(value: float) -> float:
    """Coerce to a finite float64; NaN/inf and garbage become 0.0."""
    try:
        v = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    if not math.isfinite(v):
        return 0.0
    return v


def _log1p(count: int) -> float:
    return _safe_float(math.log1p(max(0, count)))


def _count_tokens(region: bytes, tokens: Sequence[bytes]) -> float:
    if not region:
        return 0.0
    return _safe_float(sum(region.count(t) for t in tokens))


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    e = 0.0
    for c in counts:
        if c:
            p = c / n
            e -= p * math.log2(p)
    return _safe_float(e)


def _high_entropy_block_ratio(window: bytes) -> float:
    if len(window) < ENTROPY_BLOCK:
        return 0.0
    blocks = 0
    hot = 0
    for i in range(0, len(window) - ENTROPY_BLOCK + 1, ENTROPY_BLOCK):
        blocks += 1
        if _entropy(window[i : i + ENTROPY_BLOCK]) >= HIGH_ENTROPY_BITS:
            hot += 1
    return _safe_float(hot / blocks) if blocks else 0.0


def _printable_ratio(window: bytes) -> float:
    if not window:
        return 0.0
    printable = sum(
        1 for b in window if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D)
    )
    return _safe_float(printable / len(window))


# ---------------------------------------------------------------------------
# CFB directory walk (same bounded walker the document extractor uses)
# ---------------------------------------------------------------------------


def _cfb_parts(window: bytes) -> tuple[bytes, list[int], int] | None:
    """Directory bytes, FAT table and sector size; ``None`` when unreadable."""
    if len(window) < 512 or not window.startswith(_OLE_MAGIC):
        return None
    sector_shift = int.from_bytes(window[30:32], "little")
    if not (9 <= sector_shift <= 16):
        return None
    sector_size = 1 << sector_shift
    if 512 + sector_size > len(window):
        return None

    def sector_offset(sector_id: int) -> int:
        # MS-CFB 2.1: sector N starts at (N + 1) * sector_size. The shared
        # document walker uses the same rule; ``512 + N * size`` only happens
        # to match for 512-byte sectors and mis-walks 4 KiB (v4) files.
        offset = (sector_id + 1) * sector_size
        if offset < 0 or offset + sector_size > len(window):
            return -1
        return offset

    fat_count = int.from_bytes(window[44:48], "little")
    directory_start = int.from_bytes(window[48:52], "little")

    fat_sectors: list[int] = []
    for index in range(min(109, (sector_size // 4) - 1)):
        if 76 + 4 * index + 4 > len(window):
            break
        sector_id = int.from_bytes(window[76 + 4 * index : 80 + 4 * index], "little")
        fat_sectors.append(sector_id)
        if index == (sector_size // 4) - 2:
            next_difat = int.from_bytes(
                window[80 + 4 * index : 84 + 4 * index], "little"
            )
            if next_difat == 0xFFFFFFFE or next_difat >= len(window):
                break
            offset = sector_offset(next_difat)
            if offset < 0:
                break
            for inner in range((sector_size // 4) - 1):
                sid = int.from_bytes(
                    window[offset + 4 * inner : offset + 4 * inner + 4], "little"
                )
                if sid >= 0xFFFFFFFA:
                    break
                fat_sectors.append(sid)
                if len(fat_sectors) >= fat_count:
                    break
            if len(fat_sectors) >= fat_count:
                break

    fat: list[int] = []
    for sector_id in fat_sectors[:fat_count]:
        offset = sector_offset(sector_id)
        if offset < 0:
            return None
        fat.extend(
            int.from_bytes(window[offset + 4 * i : offset + 4 * i + 4], "little")
            for i in range(sector_size // 4)
        )

    def read_chain(sector_id: int, limit: int) -> bytes:
        out = bytearray()
        seen = 0
        while 0 <= sector_id < len(fat) and sector_id < 0xFFFFFFFA:
            offset = sector_offset(sector_id)
            if offset < 0:
                break
            out += window[offset : offset + sector_size]
            seen += 1
            if seen >= limit:
                break
            sector_id = fat[sector_id]
        return bytes(out)

    return read_chain(directory_start, 8192), fat, sector_size


def _cfb_directory_bytes(window: bytes) -> bytes | None:
    """Read the directory sector chain; ``None`` when it cannot be walked."""
    parts = _cfb_parts(window)
    return parts[0] if parts is not None else None


def cfb_stream_offset(window: bytes, offset: int) -> tuple[str, int] | None:
    """``(stream name, offset inside that stream)`` for one absolute file offset.

    Walks each regular-FAT stream chain, so the answer is exact even for a
    fragmented stream. Mini-stream contents are excluded: their sector ids are a
    second address space and mapping them needs the mini FAT.
    """
    parts = _cfb_parts(window)
    if parts is None:
        return None
    directory, fat, sector_size = parts
    mini_cutoff = int.from_bytes(window[56:60], "little")
    for entry in _cfb_entry_records(directory):
        if entry["type"] != _OLE_ENTRY_STREAM:
            continue
        size = entry["size"]
        if size <= 0 or size < mini_cutoff:
            continue
        sector_id = entry["start"]
        relative = 0
        seen = 0
        while 0 <= sector_id < len(fat) and sector_id < 0xFFFFFFFA:
            sector_start = (sector_id + 1) * sector_size
            if sector_start <= offset < sector_start + sector_size:
                inside = offset - sector_start
                if relative + inside < size:
                    return entry["name"].lower(), relative + inside
                return None
            relative += sector_size
            seen += 1
            if seen > len(fat):
                break
            sector_id = fat[sector_id]
    return None


def _cfb_entry_records(directory: bytes) -> list[dict[str, Any]]:
    """Parse directory slots, keeping the tree links ``cfb_object_entries`` walks.

    ``slot`` is the absolute directory index, which is what the left/right/child
    fields of a CFB entry refer to.
    """
    records: list[dict[str, Any]] = []
    for slot, entry_offset in enumerate(range(0, len(directory) - 127, 128)):
        name_len = int.from_bytes(
            directory[entry_offset + 64 : entry_offset + 66], "little"
        )
        # Entry type is a single byte at offset 66; offset 67 is the red-black
        # tree colour. Reading two bytes folded the colour bit (0x100) into the
        # type and silently dropped half the directory entries.
        entry_type = directory[entry_offset + 66]
        if entry_type not in (
            _OLE_ENTRY_STREAM,
            _OLE_ENTRY_STORAGE,
            _OLE_ENTRY_ROOT,
        ):
            continue
        # UTF-16LE names interleave NUL bytes, so splitting on b"\x00\x00"
        # truncated the final code unit and left an odd byte count. The stored
        # name length (including its 2-byte terminator) is authoritative.
        if not (2 <= name_len <= 64):
            continue
        try:
            name = directory[
                entry_offset : entry_offset + name_len - 2
            ].decode("utf-16-le")
        except UnicodeDecodeError:  # pragma: no cover - defensive
            continue
        name = name.strip("\x00")
        if not name:
            continue
        records.append(
            {
                "slot": slot,
                "name": name,
                "type": entry_type,
                "left": int.from_bytes(
                    directory[entry_offset + 68 : entry_offset + 72], "little"
                ),
                "right": int.from_bytes(
                    directory[entry_offset + 72 : entry_offset + 76], "little"
                ),
                "child": int.from_bytes(
                    directory[entry_offset + 76 : entry_offset + 80], "little"
                ),
                "start": int.from_bytes(
                    directory[entry_offset + 116 : entry_offset + 120], "little"
                ),
                "size": int.from_bytes(
                    directory[entry_offset + 120 : entry_offset + 128], "little"
                ),
            }
        )
    return records


def _cfb_directory(
    window: bytes,
) -> tuple[list[str], list[str], list[int], list[int], list[int]] | None:
    """Walk the CFB directory; return ``(stream_names, storage_names,
    stream_start_sectors, stream_sizes, entry_types)`` all lower-cased.

    ``None`` when the compound structure cannot be walked.
    """
    directory = _cfb_directory_bytes(window)
    if directory is None:
        return None
    streams: list[str] = []
    storages: list[str] = []
    starts: list[int] = []
    sizes: list[int] = []
    types: list[int] = []
    for entry in _cfb_entry_records(directory):
        entry_type = entry["type"]
        name = entry["name"].lower()
        if entry_type == _OLE_ENTRY_STREAM:
            streams.append(name)
            starts.append(entry["start"])
            sizes.append(entry["size"])
        elif entry_type == _OLE_ENTRY_STORAGE:
            storages.append(name)
        else:
            continue
        types.append(entry_type)
    return streams, storages, starts, sizes, types


def cfb_object_entries(window: bytes, *, limit: int = 64) -> list[dict[str, Any]]:
    """Bounded paths of directory entries beneath an ``ObjectPool`` storage.

    Names and sizes come from the compound directory only; no stream body is
    read, so an embedded object is reported as present and inert, never
    inspected or executed.
    """
    directory = _cfb_directory_bytes(window)
    if directory is None:
        return []
    records = _cfb_entry_records(directory)
    by_slot = {record["slot"]: record for record in records}
    root = next(
        (record for record in records if record["type"] == _OLE_ENTRY_ROOT), None
    )
    if root is None:
        return []

    def siblings(slot: int):
        """In-order walk of one red-black sibling tree, cycle-guarded."""
        stack: list[int] = []
        seen: set[int] = set()
        while stack or slot != 0xFFFFFFFF:
            while slot != 0xFFFFFFFF and slot in by_slot and slot not in seen:
                seen.add(slot)
                stack.append(slot)
                slot = by_slot[slot]["left"]
            if not stack:
                break
            current = stack.pop()
            yield current
            slot = by_slot[current]["right"]

    collected: list[tuple[str, dict[str, Any]]] = []

    def walk(slot: int, parent: str, depth: int) -> None:
        if depth > 8:
            return
        for child_slot in siblings(slot):
            entry = by_slot[child_slot]
            path = f"{parent}/{entry['name']}" if parent else entry["name"]
            collected.append((path, entry))
            if len(collected) >= limit:
                return
            if (
                entry["type"] == _OLE_ENTRY_STORAGE
                and entry["child"] != 0xFFFFFFFF
            ):
                walk(entry["child"], path, depth + 1)

    if root["child"] != 0xFFFFFFFF:
        walk(root["child"], "", 0)
    return [
        {
            "path": path,
            "type": (
                "storage" if entry["type"] == _OLE_ENTRY_STORAGE else "stream"
            ),
            "size": entry["size"],
        }
        for path, entry in collected
        if "objectpool" in (part.lower() for part in path.split("/"))
    ]


def _read_cfb_chain(
    window: bytes, fat: list[int], sector_size: int, start: int, want: int
) -> bytes:
    """Read up to ``want`` bytes of a regular-FAT sector chain from ``start``."""
    out = bytearray()
    sector_id = start
    steps = 0
    while 0 <= sector_id < len(fat) and sector_id < 0xFFFFFFFA and len(out) < want:
        offset = (sector_id + 1) * sector_size
        if offset < 0 or offset + sector_size > len(window):
            break
        out += window[offset : offset + sector_size]
        sector_id = fat[sector_id]
        steps += 1
        if steps > len(fat):
            break
    return bytes(out[:want])


def _read_mini_stream(
    window: bytes, start: int, size: int, cap: int
) -> bytes:
    """Read a stream stored in the mini-stream, through the mini FAT.

    A stream smaller than the header's mini-stream cutoff is not stored in
    regular sectors: its bytes live in 64-byte mini sectors inside the root
    entry's own stream, addressed by a second allocation table (the mini FAT).
    Walking the regular FAT from the entry's start sector therefore reads
    unrelated sectors and, for a small enough stream, nothing at all -- which is
    why every small Word or Excel document reported "the WordDocument stream
    body could not be read" while a large PowerPoint document, whose stream is
    over the cutoff, validated.
    """
    parts = _cfb_parts(window)
    if parts is None:
        return b""
    directory_bytes, fat, sector_size = parts
    want = min(size, cap)

    root_start = root_size = None
    for entry in _cfb_entry_records(directory_bytes):
        if entry["type"] == _OLE_ENTRY_ROOT:
            root_start = entry["start"]
            root_size = entry["size"]
            break
    if root_start is None or not root_size:
        return b""

    # The mini stream itself is a regular-FAT stream belonging to the root entry,
    # and it holds every small stream in the container -- not only this one. It
    # is therefore read whole (bounded by its declared size and a hard cap),
    # because this stream's mini sectors can sit anywhere inside it.
    mini_stream = _read_cfb_chain(
        window, fat, sector_size, root_start, min(root_size, _MINI_STREAM_CAP)
    )
    if not mini_stream:
        return b""

    mini_fat_start = int.from_bytes(window[60:64], "little")
    if mini_fat_start >= 0xFFFFFFFA:
        return b""
    mini_fat_bytes = _read_cfb_chain(window, fat, sector_size, mini_fat_start, sector_size * 16)
    mini_fat = [
        int.from_bytes(mini_fat_bytes[index : index + 4], "little")
        for index in range(0, len(mini_fat_bytes) - 3, 4)
    ]

    out = bytearray()
    sector_id = start
    steps = 0
    while (
        0 <= sector_id < len(mini_fat)
        and sector_id < 0xFFFFFFFA
        and len(out) < want
        and steps <= (want // 64) + 8
    ):
        offset = sector_id * 64
        if offset + 64 > len(mini_stream):
            out += mini_stream[offset:]
            break
        out += mini_stream[offset : offset + 64]
        sector_id = mini_fat[sector_id]
        steps += 1
    return bytes(out[:want])


def _read_cfb_stream(
    window: bytes,
    directory,
    name_lower: str,
    cap: int = PPT_STREAM_WINDOW,
) -> bytes:
    """Read one named stream through the FAT chain, bounded by ``cap``."""
    if not directory:
        return b""
    streams, _storages, starts, sizes, _types = directory
    sector_shift = int.from_bytes(window[30:32], "little")
    sector_size = 1 << sector_shift
    fat_sectors: list[int] = []
    fat_count = int.from_bytes(window[44:48], "little")
    for index in range(min(109, (sector_size // 4) - 1)):
        if 76 + 4 * index + 4 > len(window):
            break
        sid0 = int.from_bytes(window[76 + 4 * index : 80 + 4 * index], "little")
        fat_sectors.append(sid0)
    fat: list[int] = []
    for sector_id in fat_sectors[:fat_count]:
        off = (sector_id + 1) * sector_size
        if off < 0 or off + sector_size > len(window):
            break
        fat.extend(
            int.from_bytes(window[off + 4 * i : off + 4 * i + 4], "little")
            for i in range(sector_size // 4)
        )
    # ``streams`` only ever holds stream entries, so its parallel arrays are
    # aligned. Zipping ``types`` in as well misaligned the tuple whenever a
    # storage entry appeared earlier in the directory.
    mini_cutoff = int.from_bytes(window[56:60], "little")
    for sname, start, size in zip(streams, starts, sizes):
        if sname == name_lower:
            if 0 < size < mini_cutoff:
                # Small streams live in the mini-stream, a second address space.
                return _read_mini_stream(window, start, size, cap)
            want = min(size, cap)
            out = bytearray()
            s = start
            steps = 0
            while 0 <= s < len(fat) and s < 0xFFFFFFFA and steps < (cap // sector_size) + 8:
                off = (s + 1) * sector_size
                if off < 0 or off + sector_size > len(window):
                    break
                out += window[off : off + sector_size]
                if len(out) >= want:
                    break
                s = fat[s]
                steps += 1
            return bytes(out[:want])
    return b""


_URL_TOKENS = (b"http://", b"https://", b"ftp://")
_URL_SUSPICIOUS_TOKENS = (
    b".ru/", b".cn/", b".top/", b".xyz/", b":2080", b":8080", b":4444",
    b"pastebin", b"duckdns", b"ngrok",
)
_POWERSHELL_TOKENS = (
    b"powershell", b"POWERsHELL", b"-nop -w hidden", b"-enc", b"FromBase64String",
    b"DownloadFile", b"IEX", b"Invoke-Expression", b"Start-Process", b"wscript",
)
_CMD_TOKENS = (b"cmd.exe", b"/c ", b"cmd /c", b"rundll32", b"regsvr32", b"mshta")
_VBSCRIPT_TOKENS = (b"vbscript", b"CreateObject", b"ShellExecute", b"Scripting.FileSystemObject")
_SHELL_OBJECT_TOKENS = (b"ShellExecute", b"shell:", b"CmdFile", b"RunProgram")
_REGISTRY_TOKENS = (
    b"HKEY_", b"HKCU", b"HKLM", b"Software\\\\Microsoft\\\\Windows",
    b"CurrentVersion\\\\Run",
)
_DOWNLOAD_TOKENS = (
    b"URLDownloadToFile", b"DownloadFile", b"WinHttp", b"MSXML2.ServerXMLHTTP",
    b"XMLHTTP", b"GetEntirePage", b"urllib",
)
_DDE_TOKENS = (b"DDE", b" executed ", b"rdvoice", b" /dde")


def _content_indicators(window: bytes) -> dict[str, float]:
    return {
        "url": _count_tokens(window, _URL_TOKENS),
        "url_suspicious": _count_tokens(window, _URL_SUSPICIOUS_TOKENS),
        "powershell": _count_tokens(window, _POWERSHELL_TOKENS),
        "cmd": _count_tokens(window, _CMD_TOKENS),
        "vbscript": _count_tokens(window, _VBSCRIPT_TOKENS),
        "base64_blob": _safe_float(len(_BASE64_LONG_RE.findall(window))),
        "ip_literal": _safe_float(min(len(_IPV4_RE.findall(window)), 64)),
        "long_numeric": _safe_float(min(len(_LONG_NUMERIC_RE.findall(window)), 64)),
        "shell_object": _count_tokens(window, _SHELL_OBJECT_TOKENS),
        "registry": _count_tokens(window, _REGISTRY_TOKENS),
        "download": _count_tokens(window, _DOWNLOAD_TOKENS),
        "dde": _count_tokens(window, _DDE_TOKENS),
        "mz": _safe_float(min(window.count(b"MZ"), 64)),
        "pe_string": _count_tokens(
            window, (b"This program cannot be run in DOS mode", b"PE\x00\x00")
        ),
    }


# ---------------------------------------------------------------------------
# Legacy .ppt extractor
# ---------------------------------------------------------------------------

_PPT_DOC_STREAMS = ("powerpoint document", "current user")
_VBA_STREAM_MARKERS = ("vba", "_vba_project", "project", "macros")
_OBJECT_STORAGE_PREFIX = "object"
_EMBED_STORAGE_MARKERS = ("embeddings", "ole", "package")
_PERSIST_MARKER = "persist"
_PREVIEW_MARKERS = ("preview", "picture", "thumbnail")

# MS-PPT record types of security interest (public record-type constants).
_SUSPICIOUS_RECORD_TYPES = frozenset(
    {
        0x1011,  # ExOleObjStg (embedded OLE storage record)
        0x1006,  # RT_ActiveX (ActiveX control in the slide)
        0x0FF7,  # RT_ExternalObject / linked object references
        0x100B,  # RT_Control
        0x0FF5,  # RT_ObjectRef
        0x0FC9,  # RT_UserEditAtom (persist directory edits)
    }
)


def _ppt_record_walk(stream_window: bytes) -> tuple[int, int, int]:
    """Bounded walk of PowerPoint record headers.

    Returns ``(records_seen, length_anomalies, suspicious_type_hits)``.
    A record header is 8 bytes: ver/instance (u16), type (u16), length (u32).
    """
    total = 0
    anomalies = 0
    suspicious = 0
    i = 0
    n = len(stream_window)
    while i + 8 <= n and total < RECORD_WALK_CAP:
        rec_type = int.from_bytes(stream_window[i + 2 : i + 4], "little")
        rec_len = int.from_bytes(stream_window[i + 4 : i + 8], "little")
        total += 1
        if rec_type in _SUSPICIOUS_RECORD_TYPES:
            suspicious += 1
        # container records may legitimately be large, but a length far beyond
        # the remaining window at a top-level offset is an anomaly
        if rec_len > (1 << 24) or i + rec_len > n and rec_len > (n - i) * 4:
            anomalies += 1
        # advance: for leaf records skip length; containers we walk one header
        # at a time regardless (bounded by cap)
        i += 8 + rec_len if 0 < rec_len <= (1 << 24) else 8
        if i <= 0:
            break
    return total, anomalies, suspicious


def extract_ppt_features(data: bytes) -> dict[str, float]:
    """Bounded static PowerPoint (legacy OLE) features for one file."""
    window = data[:ANALYSIS_WINDOW]
    out: dict[str, float] = {name: 0.0 for name in PPT_FEATURES}
    directory = _cfb_directory(window)
    out["ppt_cfb_valid"] = 1.0 if directory else 0.0
    if not directory:
        return out
    streams, storages, _starts, sizes, _types = directory

    out["ppt_stream_count"] = _log1p(len(streams))
    out["ppt_storage_count"] = _log1p(len(storages))
    out["ppt_file_size_log1p"] = _log1p(len(data))

    stream_text = " ".join(streams)
    storage_text = " ".join(storages)
    out["ppt_has_powerpoint_document_stream"] = 1.0 if "powerpoint document" in stream_text else 0.0
    out["ppt_has_current_user_stream"] = 1.0 if "current user" in stream_text else 0.0
    out["ppt_pictures_stream_count"] = _log1p(sum(1 for s in streams if "picture" in s or s.startswith("picture")))
    out["ppt_font_stream_count"] = _log1p(sum(1 for s in streams if "font" in s))
    out["ppt_table_stream_count"] = _log1p(sum(1 for s in streams if "table" in s))
    out["ppt_persist_directory_present"] = 1.0 if _PERSIST_MARKER in stream_text or _PERSIST_MARKER in storage_text else 0.0

    out["ppt_vba_storage_count"] = _log1p(sum(1 for s in storages if "vba" in s or "macros" in s))
    out["ppt_vba_stream_markers"] = _log1p(sum(1 for s in streams if any(m in s for m in _VBA_STREAM_MARKERS)))
    out["ppt_macros_storage_present"] = 1.0 if "macros" in storage_text or "macros" in stream_text else 0.0
    out["ppt_project_stream_markers"] = _log1p(sum(1 for s in streams if "project" in s))

    out["ppt_object_storage_count"] = _log1p(sum(1 for s in storages if s.startswith(_OBJECT_STORAGE_PREFIX) or "object" in s))
    out["ppt_ole_stream_count"] = _log1p(sum(1 for s in streams if "ole" in s))
    out["ppt_package_stream_markers"] = _log1p(sum(1 for s in streams if "package" in s))
    out["ppt_embedding_storage_count"] = _log1p(sum(1 for s in storages if any(m in s for m in _EMBED_STORAGE_MARKERS)))
    out["ppt_link_marker_count"] = _log1p(sum(1 for s in streams if "link" in s or "xlink" in s))

    out["ppt_summary_info_stream_count"] = _log1p(sum(1 for s in streams if "summaryinformation" in s))
    out["ppt_compobj_present"] = 1.0 if "compobj" in streams or "compobj" in storages else 0.0
    out["ppt_preview_marker_count"] = _log1p(sum(1 for s in streams + storages if any(m in s for m in _PREVIEW_MARKERS)))

    # content indicators over the whole bounded window
    ind = _content_indicators(window)
    out["ppt_mz_marker_count"] = ind["mz"]
    out["ppt_pe_string_markers"] = ind["pe_string"]
    out["ppt_url_marker_count"] = ind["url"]
    out["ppt_url_suspicious_count"] = ind["url_suspicious"]
    out["ppt_powershell_marker_count"] = ind["powershell"]
    out["ppt_cmd_marker_count"] = ind["cmd"]
    out["ppt_vbscript_marker_count"] = ind["vbscript"]
    out["ppt_base64_blob_count"] = ind["base64_blob"]
    out["ppt_ip_literal_count"] = ind["ip_literal"]
    out["ppt_long_numeric_count"] = ind["long_numeric"]
    out["ppt_shell_object_markers"] = ind["shell_object"]
    out["ppt_registry_markers"] = ind["registry"]
    out["ppt_download_markers"] = ind["download"]
    out["ppt_dde_marker_count"] = ind["dde"]

    # byte statistics
    printable = _printable_ratio(window)
    out["ppt_printable_ratio"] = printable
    hex_blobs = _HEX_BLOB_RE.findall(window)
    out["ppt_xor_hexblob_ratio"] = _safe_float(min(len(hex_blobs), 64) / 64.0)
    # entropy of first 4 MiB in 64 KiB chunks (cheap summary)
    chunk = 1 << 16
    entropies = []
    for i in range(0, min(len(window), 1 << 22), chunk):
        entropies.append(_entropy(window[i : i + chunk]))
    out["ppt_entropy_mean"] = _safe_float(sum(entropies) / len(entropies)) if entropies else 0.0
    out["ppt_entropy_max"] = _safe_float(max(entropies)) if entropies else 0.0
    out["ppt_high_entropy_block_ratio"] = _high_entropy_block_ratio(window)

    # PowerPoint Document stream deep pass (bounded)
    doc_stream = b""
    for name in _PPT_DOC_STREAMS:
        doc_stream += _read_cfb_stream(window, directory, name)
    if doc_stream:
        out["ppt_stream_window_entropy"] = _entropy(doc_stream[: 1 << 20])
        total, anomalies, suspicious = _ppt_record_walk(doc_stream)
        out["ppt_record_walk_count"] = _log1p(total)
        out["ppt_record_len_anomaly_count"] = _safe_float(min(anomalies, 1024))
        out["ppt_record_suspicious_type_count"] = _safe_float(min(suspicious, 1024))
    return out


# ---------------------------------------------------------------------------
# OOXML .pptx extractor
# ---------------------------------------------------------------------------

_CT_PRESENTATIONML = b"presentationml"
_CT_MACRO_ENABLED = b"macroEnabled"
_SLIDE_PREFIX = "ppt/slides/slide"
_LAYOUT_PREFIX = "ppt/slidelayouts/"
_MASTER_PREFIX = "ppt/slidemasters/"
_NOTES_PREFIX = "ppt/notesslides/"
_MEDIA_PREFIX = "ppt/media/"
_THEME_PREFIX = "ppt/theme/"
_EMBEDDING_MARKERS = ("ppt/embeddings/", "ppt/oleobject")
_EXTERNAL_DATA_MARKERS = ("ppt/externaldata/", "externaldata")
_VBA_MARKERS = ("vba", "vbaProject", "ppt/vbaData")
_ACTIVEX_MARKERS = ("ppt/controls/", "activex")
SLIDE_XML_BUDGET = 8 * 1024 * 1024
SLIDE_PART_CAP = 2048

_UNUSUAL_CT_TOKENS = (
    b"vnd.ms-office.activeX", b"ms-office", b"vnd.ms-powerpoint.",
    b"application/octet-stream", b"vnd.openxmlformats-officedocument."
    b"presentationml.slideshow",
)
_EXE_LIKE_EXTS = (".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta")


def _ooxml_walk(data: bytes) -> dict | None:
    """Bounded OPC package walk; None when not a readable zip."""
    if not data.startswith(_ZIP_MAGIC):
        return None
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, NotImplementedError, OSError, RuntimeError):
        return None
    names: list[str] = []
    infos = []
    rels_blobs: list[bytes] = []
    slide_rels_blobs: list[bytes] = []
    slide_blobs: list[bytes] = []
    ct_blob = b""
    anomalies = 0
    budget = RELS_BUDGET
    slide_budget = SLIDE_XML_BUDGET
    try:
        for info in zf.infolist():
            name = (info.filename or "").replace("\\", "/")
            if name.endswith("/") or not name:
                continue
            lower = name.lower()
            if len(names) < ZIP_ENTRY_CAP:
                names.append(lower)
            infos.append((lower, info.file_size, info.compress_size))
            if lower.endswith(".rels") or lower == "_rels/.rels":
                try:
                    with zf.open(info) as member:
                        blob = member.read(1 << 20)
                    if len(rels_blobs) < 256:
                        rels_blobs.append(blob)
                        budget -= len(blob)
                    # slide-level relationships get their own bounded set
                    if (len(slide_rels_blobs) < SLIDE_PART_CAP
                            and "ppt/slides/_rels/" in lower
                            and slide_budget > 0):
                        slide_rels_blobs.append(blob)
                        slide_budget -= len(blob)
                except (RuntimeError, zipfile.BadZipFile, OSError):
                    anomalies += 1
                if budget <= 0:
                    anomalies += 1
            elif lower.startswith(_SLIDE_PREFIX) and lower.endswith(".xml"):
                try:
                    with zf.open(info) as member:
                        blob = member.read(1 << 20)
                    if len(slide_blobs) < SLIDE_PART_CAP and slide_budget > 0:
                        slide_blobs.append(blob)
                        slide_budget -= len(blob)
                except (RuntimeError, zipfile.BadZipFile, OSError):
                    anomalies += 1
            elif lower == "[content_types].xml" and not ct_blob:
                try:
                    with zf.open(info) as member:
                        ct_blob = member.read(1 << 20)
                except (RuntimeError, zipfile.BadZipFile, OSError):
                    anomalies += 1
    finally:
        zf.close()
    return {
        "names": names,
        "infos": infos,
        "rels": rels_blobs,
        "slide_rels": slide_rels_blobs,
        "slides": slide_blobs,
        "content_types": ct_blob,
        "anomalies": anomalies,
    }


_PROG_ID_SUSPICIOUS_TOKENS = (
    b"Shell.Explorer", b"WScript.Shell", b"Word.Document",
    b"Excel.Sheet", b"htmlfile", b"InternetExplorer",
    b"ADOBD", b"ADODB.Connection", b"Scripting.File",
    b"msoApplication", b"Package",
)


def extract_pptx_features(data: bytes) -> dict[str, float]:
    """Bounded static PowerPoint (OOXML) features for one file."""
    window = data[:ANALYSIS_WINDOW]
    out: dict[str, float] = {name: 0.0 for name in PPTX_FEATURES}
    walk = _ooxml_walk(data)
    out["pptx_zip_valid"] = 1.0 if walk else 0.0
    out["pptx_file_size_log1p"] = _log1p(len(data))
    if not walk:
        return out

    names = walk["names"]
    infos = walk["infos"]
    out["pptx_entry_count"] = _log1p(len(names))
    out["pptx_content_types_valid"] = 1.0 if walk["content_types"] else 0.0
    ct = walk["content_types"]

    total_c = sum(c for _n, _u, c in infos)
    total_u = sum(u for _n, u, _c in infos)
    ratio = (total_c / total_u) if total_u else 0.0
    out["pptx_compression_ratio"] = _safe_float(ratio)
    out["pptx_max_entry_size_log1p"] = _log1p(max((u for _n, u, _c in infos), default=0))
    out["pptx_total_uncompressed_log1p"] = _log1p(total_u)

    # encryption marker (OLE EncryptedPackage or strong crypto flag)
    out["pptx_encrypted_marker"] = 1.0 if any("encryptedpackage" in n for n in names) else 0.0

    out["pptx_has_presentation_part"] = 1.0 if any(n.endswith("ppt/presentation.xml") for n in names) else 0.0
    out["pptx_slide_count"] = _log1p(sum(1 for n in names if n.startswith(_SLIDE_PREFIX) and n.endswith(".xml")))
    out["pptx_slide_layout_count"] = _log1p(sum(1 for n in names if n.startswith(_LAYOUT_PREFIX)))
    out["pptx_slide_master_count"] = _log1p(sum(1 for n in names if n.startswith(_MASTER_PREFIX)))
    out["pptx_notes_slide_count"] = _log1p(sum(1 for n in names if n.startswith(_NOTES_PREFIX)))
    out["pptx_media_part_count"] = _log1p(sum(1 for n in names if n.startswith(_MEDIA_PREFIX)))
    out["pptx_theme_part_count"] = _log1p(sum(1 for n in names if n.startswith(_THEME_PREFIX)))
    out["pptx_view_props_present"] = 1.0 if "ppt/viewprops.xml" in names else 0.0
    out["pptx_tablestyles_present"] = 1.0 if "ppt/tablestyles.xml" in names else 0.0
    out["pptx_presprops_present"] = 1.0 if "ppt/presprops.xml" in names else 0.0

    out["pptx_vba_project_present"] = 1.0 if any("vbaproject" in n for n in names) else 0.0
    out["pptx_vba_bin_count"] = _log1p(sum(1 for n in names if n.endswith(".bin") and any(m in n for m in _VBA_MARKERS)))
    out["pptx_macro_enabled_content_type"] = 1.0 if ct and (_CT_MACRO_ENABLED in ct or b"vnd.ms-powerpoint" in ct) else 0.0
    out["pptx_activex_part_count"] = _log1p(sum(1 for n in names if any(m in n for m in _ACTIVEX_MARKERS)))
    out["pptx_embedded_package_count"] = _log1p(sum(1 for n in names if n.startswith(_EMBEDDING_MARKERS[0]) or n.startswith(_EMBEDDING_MARKERS[1])))
    out["pptx_ole_object_part_count"] = _log1p(sum(1 for n in names if "oleobject" in n or "ole object" in n))
    out["pptx_external_data_part_count"] = _log1p(sum(1 for n in names if any(m in n for m in _EXTERNAL_DATA_MARKERS)))
    out["pptx_odata_marker_count"] = _log1p(sum(1 for n in names if "odata" in n))

    # relationships
    rels = walk["rels"]
    out["pptx_rels_part_count"] = _log1p(len(rels))
    rel_blob = b"\n".join(rels)
    out["pptx_external_rel_count"] = _safe_float(min(rel_blob.count(b'TargetMode="External"') + rel_blob.count(b"TargetMode='External'"), 4096))
    targets = []
    for m in re.finditer(rb'Target="([^"]*)"', rel_blob):
        targets.append(m.group(1))
    tgt_blob = b"\n".join(targets).lower()
    out["pptx_rel_target_ext_bin"] = _log1p(tgt_blob.count(b".bin"))
    out["pptx_rel_target_ext_exe_like"] = _log1p(sum(tgt_blob.count(e.encode()) for e in _EXE_LIKE_EXTS))
    out["pptx_rel_target_url_count"] = _log1p(tgt_blob.count(b"http://") + tgt_blob.count(b"https://"))
    out["pptx_rel_target_file_scheme"] = _log1p(tgt_blob.count(b"file:///") + tgt_blob.count(b"file://"))
    out["pptx_rel_traversal_marker"] = _safe_float(min(sum(t.count(b"..") for t in targets), 1024))
    out["pptx_rel_unc_path_marker"] = _log1p(tgt_blob.count(b"\\\\\\"))

    # slide-level relationship-graph features (v0.2.0 additions)
    slide_rel_blob = b"\n".join(walk["slide_rels"])
    slide_ext = _safe_float(min(
        slide_rel_blob.count(b'TargetMode="External"')
        + slide_rel_blob.count(b"TargetMode='External'"), 4096))
    out["pptx_slide_ext_rel_count"] = _log1p(int(slide_ext))
    slide_rel_total = _safe_float(
        slide_rel_blob.count(b"<Relationship ")
        + slide_rel_blob.count(b"<Relationships "))
    out["pptx_slide_ext_rel_ratio"] = _safe_float(
        slide_ext / slide_rel_total) if slide_rel_total > 0 else 0.0
    slide_xml = b"\n".join(walk["slides"])
    out["pptx_hlink_click_count"] = _log1p(slide_xml.count(b"hlinkClick"))
    hlink_external = 0
    for m in re.finditer(
        rb"<Relationship [^>]*Target=\"(https?://|ftp://|file://)[^\"]*\"[^>]*"
        rb"TargetMode=\"External\"", slide_rel_blob,
    ):
        hlink_external += 1
    out["pptx_hlink_external_count"] = _log1p(hlink_external)
    out["pptx_ppaction_count"] = _log1p(slide_xml.count(b"ppaction://"))
    out["pptx_ppaction_program_count"] = _log1p(
        slide_xml.count(b"ppaction://program")
        + slide_xml.count(b"ppaction://hlinkfile")
        + slide_xml.count(b"ppaction://hlinkpres"))
    out["pptx_oleobj_tag_count"] = _log1p(
        slide_xml.count(b"<p:oleObj") + slide_xml.count(b"<p:graphicFrame")
        + slide_xml.count(b"OLEObject"))
    out["pptx_oleobj_prog_id_suspicious"] = _log1p(
        sum(slide_xml.count(t) for t in _PROG_ID_SUSPICIOUS_TOKENS))

    # suspicious package structure
    out["pptx_double_extension_entries"] = _log1p(sum(1 for n in names if n.count(".") >= 2 and (".pptx" in n.split("/", 1)[-1][:-6] if n.endswith(".pptx") else n.count(".ppt") > 1)))
    out["pptx_exe_in_package"] = 1.0 if any(n.endswith(_EXE_LIKE_EXTS) for n in names) else 0.0
    out["pptx_windows_path_marker"] = 1.0 if any("\\" in (n) for n in names) else 0.0
    out["pptx_unusual_content_type_count"] = _count_tokens(ct or b"", _UNUSUAL_CT_TOKENS)
    out["pptx_custom_xml_part_count"] = _log1p(sum(1 for n in names if "customxml" in n))
    out["pptx_zip_anomaly_count"] = _safe_float(min(walk["anomalies"], 1024))

    slide_sizes = [u for n, u, _c in infos if n.startswith(_SLIDE_PREFIX) and n.endswith(".xml")]
    out["pptx_slide_xml_size_mean"] = _safe_float(sum(slide_sizes) / len(slide_sizes)) if slide_sizes else 0.0

    # content indicators over the bounded window
    ind = _content_indicators(window)
    out["pptx_url_marker_count"] = ind["url"]
    out["pptx_url_suspicious_count"] = ind["url_suspicious"]
    out["pptx_powershell_marker_count"] = ind["powershell"]
    out["pptx_cmd_marker_count"] = ind["cmd"]
    out["pptx_vbscript_marker_count"] = ind["vbscript"]
    out["pptx_base64_blob_count"] = ind["base64_blob"]
    out["pptx_ip_literal_count"] = ind["ip_literal"]
    out["pptx_registry_markers"] = ind["registry"]
    out["pptx_download_markers"] = ind["download"]
    out["pptx_shell_object_markers"] = ind["shell_object"]
    out["pptx_dde_marker_count"] = ind["dde"]

    entropies = []
    chunk = 1 << 16
    for i in range(0, min(len(window), 1 << 22), chunk):
        entropies.append(_entropy(window[i : i + chunk]))
    out["pptx_entropy_mean"] = _safe_float(sum(entropies) / len(entropies)) if entropies else 0.0
    out["pptx_high_entropy_block_ratio"] = _high_entropy_block_ratio(window)
    return out


def feature_vector(data: bytes, branch: str) -> list[float]:
    """The contract vector in FEATURE_NAMES order for the format branch."""
    from malguard.ml.powerpoint_schema import (
        PPT_SCHEMA,
        PPTX_SCHEMA,
    )

    if branch == "ppt":
        schema = PPT_SCHEMA
        feats = extract_ppt_features(data)
    elif branch == "pptx":
        schema = PPTX_SCHEMA
        feats = extract_pptx_features(data)
    else:  # pragma: no cover
        raise ValueError(f"unknown PowerPoint branch: {branch}")
    out = [_safe_float(feats.get(name, 0.0)) for name in schema.feature_names]
    if len(out) != len(schema.feature_names):  # pragma: no cover
        raise RuntimeError(
            f"powerpoint {branch} vector has {len(out)} values, contract says "
            f"{len(schema.feature_names)}"
        )
    return out
