"""Static document-type detection and feature extraction for document bytes.

Everything here operates on **raw bytes only**. Documents are the single most
executable class of "data" on a modern system -- OOXML and ODF packages can
carry macros, PDFs can carry JavaScript, OLE compound files can embed OLE
objects -- so the rules that ``script_features`` applies to scripts apply even
more strictly here:

* no sample is ever rendered, opened, evaluated, converted, or handed to any
  component that could activate content;
* there is no ``subprocess``, ``os``, ``exec``, ``eval``, ``compile`` or
  ``__import__`` anywhere in this module, and the training sprint parses this
  module's AST before it reads a single corpus byte;
* :func:`extract_document_features` is a pure function of ``(bytes,
  declared_type)``: the same file always yields the same vector.

Type detection (:func:`detect_document_type`) is content-first and
extension-last; it reads signatures and structure only, never the declared
name, so a file called ``paper.docx`` that is actually a PDF is reported as a
PDF. The dataset's declared type is carried separately so the two can be
compared rather than assumed to agree.

Measurement bounds
------------------
Byte-statistics and marker scans run over a fixed window
(``ANALYSIS_WINDOW``) so a single pathological multi-gigabyte member cannot
turn a deterministic pipeline into a slow one. ZIP/OPC entry lists and the two
small structural entries that decide sub-status ([Content_Types].xml and
mimetype) are read from the *full* bytes because the zip central directory
sits at the end of the file; only their parse is bounded (entry count cap) and
only the structural entries are opened.
"""

from __future__ import annotations

import hashlib
import io
import math
import re
import zipfile
from typing import Sequence

import numpy as np

from malguard.ml.document_schema import FEATURE_NAMES

#: Bytes analysed for byte statistics and marker scans. Larger members are
#: measured on this prefix only, deterministically and inexpensively. 16 MiB
#: (not 8 MiB): real OLE producers place the CFB directory -- the sector that
#: holds the stream names that decide DOC/PPT/XLS -- near the end of large
#: files; on the NapierOne corpus its markers were observed up to ~14.5 MB in.
ANALYSIS_WINDOW = 16 * 1024 * 1024
#: Cap on the number of zip members inspected; a package with more entries is
#: measured on the first ``ZIP_ENTRY_CAP`` members, its totals capped too.
ZIP_ENTRY_CAP = 4096
#: Bytes read from the structural XML entry that decides OOXML/ODF sub-format.
CONTENT_TYPES_READ_LIMIT = 256 * 1024
MIMETYPE_READ_LIMIT = 4 * 1024

_PDF_HEADER = re.compile(rb"%PDF-(\d)\.(\d)")
_ZIP_FILE_MAGIC = b"PK\x03\x04"
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_RTF_MAGIC = b"{\\rtf"

#: Sub-format markers looked for inside a PK\x03\x04 package, by entry name
#: (lower-cased) and by content-type text. Detection is structural: these mark
#: real OOXML/ODF/XPS packages, not "a file that contains the bytes 'docx'".
_WORD_PREFIXES = ("word/",)
_SHEET_PREFIXES = ("xl/",)
_PRESENTATION_PREFIXES = ("ppt/",)
_XPS_MARKERS = ("documents/", "._rels/fixeddocumentseq", "fixeddocument")
_OOXML_WORD_TYPES = ("wordprocessingml.document", "wordprocessingml.template")
_OOXML_SHEET_TYPES = ("spreadsheetml.sheet", "spreadsheetml.template")
_OOXML_PRESENTATION_TYPES = ("presentationml.presentation", "presentationml.template")
_XPS_TYPES = ("application/vnd.ms-package.xps", "application/oxps")
_ODS_MIMETYPE = "application/vnd.oasis.opendocument.spreadsheet"
_ODT_MIMETYPE = "application/vnd.oasis.opendocument.text"
_EPUB_MIMETYPE = "application/epub+zip"


def sample_identity(data: bytes) -> str:
    """Content hash used as the deduplication identity (raw bytes, like PE/APK)."""
    return hashlib.sha256(data).hexdigest()


def _entropy_ratio(counts: Sequence[int], total: int, *, bits: bool) -> float:
    """Shannon entropy (bits) or the distribution spread by value."""
    if total <= 0:
        return 0.0
    entropy = 0.0
    for count in counts:
        if count <= 0:
            continue
        probability = count / total
        entropy -= probability * math.log2(probability)
    return entropy if bits else entropy


def _byte_statistics(window: bytes) -> dict[str, float]:
    """Deterministic byte statistics over the analysis window."""
    n = len(window)
    vector = np.frombuffer(window, dtype=np.uint8) if n else np.zeros(0, dtype=np.uint8)
    if n == 0:
        return {
            "entropy_full": 0.0,
            "entropy_head_4096": 0.0,
            "null_byte_ratio": 0.0,
            "printable_ratio": 0.0,
            "high_byte_ratio": 0.0,
            "alpha_ratio": 0.0,
            "digit_ratio": 0.0,
            "whitespace_ratio": 0.0,
            "mean_byte": 0.0,
        }

    counts = np.bincount(vector, minlength=256)
    nulls = int(counts[0])
    is_printable = np.zeros(256, dtype=bool)
    is_printable[0x20:0x7F] = True
    is_printable[[9, 10, 13]] = True
    alpha = np.zeros(256, dtype=bool)
    alpha[ord("A") : ord("Z") + 1] = True
    alpha[ord("a") : ord("z") + 1] = True
    digit = np.zeros(256, dtype=bool)
    digit[ord("0") : ord("9") + 1] = True
    whitespace = np.zeros(256, dtype=bool)
    whitespace[[9, 10, 11, 12, 13, 32]] = True

    return {
        "entropy_full": _entropy_ratio(counts.tolist(), n, bits=True),
        "entropy_head_4096": _entropy_ratio(
            np.bincount(
                np.frombuffer(window[:4096], dtype=np.uint8), minlength=256
            ).tolist(),
            min(n, 4096),
            bits=True,
        ),
        "null_byte_ratio": nulls / n,
        "printable_ratio": float(counts[is_printable].sum()) / n,
        "high_byte_ratio": float(counts[128:].sum()) / n,
        "alpha_ratio": float(counts[alpha].sum()) / n,
        "digit_ratio": float(counts[digit].sum()) / n,
        "whitespace_ratio": float(counts[whitespace].sum()) / n,
        "mean_byte": float(vector.mean()),
    }


def _marker_count(window: bytes, marker: bytes) -> int:
    """Occurrences of an ASCII marker in the window (``str.count`` semantics)."""
    return window.count(marker)


class _ZipSummary:
    """Bounded structural summary of a ZIP/OPC package.

    Attribute names are only used internally; the public contract for these
    values is the schema module's ``CONTAINER_STRUCTURE`` and
    ``FORMAT_SPECIFIC`` tuples.
    """

    def __init__(self) -> None:
        self.entries = 0
        self.directories = 0
        self.files = 0
        self.compressed = 0
        self.uncompressed = 0
        self.compression_ratios: list[float] = []
        self.has_mimetype = False
        self.has_content_types = False
        self.has_rels = False
        self.has_docprops = False
        self.xml_entries = 0
        self.media_entries = 0
        self.embedded_objects = 0
        self.has_vba_project = False
        self.mimetype = ""
        self.content_types = ""
        #: Root package parts of each OOXML family (canonical entry names).
        self.root_word = False
        self.root_sheet = False
        self.root_presentation = False
        #: Top-level family directories and XPS structural entries.
        self.has_word_dir = False
        self.has_sheet_dir = False
        self.has_presentation_dir = False
        self.xps_package = False


def _read_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    """Read at most ``limit`` bytes of one zip member, safely."""
    try:
        with zf.open(info) as handle:
            return handle.read(limit)
    except (zipfile.BadZipFile, NotImplementedError, OSError, RuntimeError):
        return b""


def _parse_zip(data: bytes) -> _ZipSummary | None:
    """One bounded pass over a PK\\x03\\x04 package's entry list."""
    summary = _ZipSummary()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, NotImplementedError, OSError, RuntimeError):
        return None
    try:
        for index, info in enumerate(zf.infolist()):
            if index >= ZIP_ENTRY_CAP:
                break
            summary.entries += 1
            name = (info.filename or "").replace("\\", "/")
            lower = name.lower()
            if lower in ("word/document.xml",):
                summary.root_word = True
            elif lower in ("xl/workbook.xml",):
                summary.root_sheet = True
            elif lower in ("ppt/presentation.xml",):
                summary.root_presentation = True
            if lower.startswith(_WORD_PREFIXES) and not lower.startswith(
                "word/embeddings"
            ):
                summary.has_word_dir = True
            if lower.startswith(_SHEET_PREFIXES):
                summary.has_sheet_dir = True
            if lower.startswith(_PRESENTATION_PREFIXES):
                summary.has_presentation_dir = True
            if lower.startswith("documents/") or lower.endswith(
                (".fpage", ".fdseq")
            ):
                summary.xps_package = True
            if name.endswith("/"):
                summary.directories += 1
                continue
            summary.files += 1
            summary.compressed += int(info.compress_size)
            summary.uncompressed += int(info.file_size)
            if int(info.compress_size) > 0:
                summary.compression_ratios.append(
                    float(info.file_size) / float(info.compress_size)
                )
            if lower == "mimetype":
                summary.has_mimetype = True
                summary.mimetype = (
                    _read_entry(zf, info, MIMETYPE_READ_LIMIT).decode(
                        "utf-8", errors="replace"
                    ).strip()
                )
            elif lower.endswith("[content_types].xml"):
                summary.has_content_types = True
                summary.content_types = _read_entry(
                    zf, info, CONTENT_TYPES_READ_LIMIT
                ).decode("utf-8", errors="replace")
            elif lower.startswith("_rels/"):
                summary.has_rels = True
            elif lower.startswith("docprops/") or lower == "docprops":
                summary.has_docprops = True
            if lower.endswith(".xml"):
                summary.xml_entries += 1
            if "/media/" in lower or lower.startswith("media/"):
                summary.media_entries += 1
            if "embeddings/" in lower or "oleobject" in lower:
                summary.embedded_objects += 1
            if "vba" in lower and "project" in lower:
                summary.has_vba_project = True
        return summary
    finally:
        zf.close()


def _ole_name_forms(name: str) -> tuple[bytes, bytes]:
    """The two encodings a stream name can take in a real OLE file.

    The OLE directory stores stream names as UTF-16LE; some producers also
    leave ASCII copies in streams. The dataset is real-world office files, so
    both forms are scanned rather than assuming one.
    """
    return name.encode("utf-8"), name.encode("utf-16-le")


def _ole_name_present(window: bytes, name: str) -> bool:
    """Whether an OLE stream-name marker appears in the window, ASCII or UTF-16LE."""
    return any(form in window for form in _ole_name_forms(name))


_OLE_FREESECT = 0xFFFFFFFF
_OLE_ENDOFCHAIN = 0xFFFFFFFE


def _ole_directory_inventory(
    window: bytes,
) -> tuple[list[str], list[str], bool] | None:
    """Stream *and* storage names from the CFB directory of the outer file.

    The directory is the authoritative inventory of the file's own streams.
    A stream *inside an embedded object* never appears here -- an embedded XLS
    is just a stream named like ``MBD...`` whose bytes contain the nested
    compound file -- so a DOC or PPT that embeds spreadsheets (very common in
    NapierOne's mixed corpus) is decided from its own directory rather than by
    a byte scan that also sees the embedded file's markers.

    Returns ``(stream_names, storage_names, saw_root)``, all lower-cased, or
    ``None`` when the CFB structure cannot be walked. Parsing stays strictly
    inside the analysis window, so a multi-gigabyte member still costs a
    bounded amount of work. This is the single bounded CFB walker for both the
    document-feature path and the legacy Office static analyzer; it is never
    given unbounded input.
    """
    if len(window) < 512 or not window.startswith(_OLE_MAGIC):
        return None
    sector_shift = int.from_bytes(window[30:32], "little")
    if not (9 <= sector_shift <= 16):  # 512 B .. 64 KiB sectors (v3/v4 files)
        return None
    sector_size = 1 << sector_shift
    if sector_size + sector_size > len(window):
        return None

    def sector_offset(sector_id: int) -> int:
        # MS-CFB section 2.1: sector N lives at (N+1) * sector_size from the
        # file start. For 512-byte sectors this is the same as 512 + N * size
        # (header + first sector), which is why every 512-byte fixture and
        # Office document parsed correctly so far; 4 KiB-sector compound files
        # (some installer packages use them) were mis-walked by the shifted
        # formula until the real-file acceptance run found this.
        offset = (sector_id + 1) * sector_size
        if offset < 0 or offset + sector_size > len(window):
            return -1
        return offset

    fat_count = int.from_bytes(window[44:48], "little")  # number of FAT sectors
    directory_start = int.from_bytes(window[48:52], "little")

    # DIFAT: the header carries up to 109 FAT-sector locations; larger files
    # continue the list through chained DIFAT sectors.
    fat_sectors: list[int] = []
    for index in range(min(109, (sector_size // 4) - 1)):
        if 76 + 4 * index + 4 > len(window):
            break
        sector_id = int.from_bytes(window[76 + 4 * index : 80 + 4 * index], "little")
        if sector_id >= _OLE_ENDOFCHAIN:
            break
        fat_sectors.append(sector_id)
        if len(fat_sectors) >= fat_count:
            break
    if fat_count > len(fat_sectors):
        next_difat = int.from_bytes(window[76 + 109 * 4 : 80 + 109 * 4], "little")
        while next_difat not in (_OLE_FREESECT, _OLE_ENDOFCHAIN):
            offset = sector_offset(next_difat)
            if offset < 0:
                break
            per_sector = sector_size // 4
            for index in range(per_sector - 1):
                sector_id = int.from_bytes(
                    window[offset + 4 * index : offset + 4 * index + 4], "little"
                )
                if sector_id >= _OLE_ENDOFCHAIN:
                    continue
                fat_sectors.append(sector_id)
                if len(fat_sectors) >= fat_count:
                    break
            if len(fat_sectors) >= fat_count:
                break
            next_difat = int.from_bytes(
                window[offset + 4 * (per_sector - 1) : offset + 4 * per_sector],
                "little",
            )

    fat: list[int] = []
    for sector_id in fat_sectors[:fat_count]:
        offset = sector_offset(sector_id)
        if offset < 0:
            return None
        fat.extend(
            int.from_bytes(window[offset + 4 * i : offset + 4 * i + 4], "little")
            for i in range(sector_size // 4)
        )

    def chain_next(sector_id: int) -> int:
        if 0 <= sector_id < len(fat):
            return fat[sector_id]
        return _OLE_ENDOFCHAIN

    streams: list[str] = []
    storages: list[str] = []
    saw_root = False
    sector_id = directory_start
    guard = 0
    limit = len(window) // sector_size + 1
    while (
        sector_id not in (_OLE_FREESECT, _OLE_ENDOFCHAIN)
        and guard < limit
    ):
        offset = sector_offset(sector_id)
        if offset < 0:
            return None
        for entry in range(sector_size // 128):
            base = offset + entry * 128
            name_len = int.from_bytes(window[base + 64 : base + 66], "little")
            object_type = window[base + 66]
            if object_type == 5:
                saw_root = True
            if object_type not in (1, 2):  # storage / stream
                continue
            if not (2 <= name_len <= 64):
                continue
            try:
                name = window[base : base + name_len - 2].decode("utf-16-le").lower()
            except UnicodeDecodeError:
                continue
            if object_type == 2:
                streams.append(name)
            else:
                storages.append(name)
        guard += 1
        sector_id = chain_next(sector_id)
    if not saw_root:
        return None
    return streams, storages, saw_root


def _ole_directory_streams(window: bytes) -> list[str] | None:
    """Stream names from the CFB *directory* of the outer compound file.

    Thin view over :func:`_ole_directory_inventory` kept under the former
    signature so the document-feature path keeps its exact semantics; the
    legacy Office static analyzer consumes the full inventory.
    """
    inventory = _ole_directory_inventory(window)
    if inventory is None:
        return None
    return inventory[0]


_OLE_DIRECTORY_MARKERS: tuple[tuple[str, str], ...] = (
    ("doc", "worddocument"),
    ("ppt", "powerpoint document"),
    # "current user" is a PowerPoint-only stream: present in PPT files even
    # when the binary "PowerPoint Document" root stream has been stripped or
    # the file was transported without it (NapierOne ships such PPTs). No
    # other office format carries this stream, so it is a safe PPT signal.
    ("ppt", "current user"),
    ("xls", "workbook"),
    ("xls", "book"),
)


def _ole_directory_type(streams: list[str] | None) -> str | None:
    """Type decided from the outer CFB directory (``None`` = walk failed or no
    known root stream). ``None`` is deliberately ambiguous: the caller must
    fall back rather than guess, and must never fabricate a label."""
    if streams is None:
        return None
    lowered = set(streams)
    for type_label, stream_name in _OLE_DIRECTORY_MARKERS:
        if stream_name in lowered:
            return type_label
    return None


def _ole_directory_signal(streams: list[str] | None) -> str | None:
    """The stream name that decided the type, for human-readable evidence."""
    if streams is None:
        return None
    lowered = set(streams)
    for _, stream_name in _OLE_DIRECTORY_MARKERS:
        if stream_name in lowered:
            return stream_name
    return None


def _ole_evidence(window: bytes) -> tuple[list[str], bool, bool, bool, str | None]:
    """Stream-name markers that distinguish DOC/XLS/PPT inside an OLE file.

    Returns ``(evidence, has_word, has_workbook, has_powerpoint, primary)``.
    ``primary`` is the type whose *own* stream name occurs earliest in the
    window: the CFB directory of the outer file is laid down before the mass
    of user streams, while markers belonging to *embedded* OLE objects (a PPT
    carrying an Excel worksheet, a DOC embedding another DOC) sit inside those
    streams and therefore later. The earliest marker is consequently the most
    reliable one -- a plain "contains Workbook" test misreads embedded
    spreadsheets as the file's own type.
    """
    evidence: list[str] = ["OLE compound file signature"]
    markers = (
        ("WordDocument", "doc", "WordDocument stream marker"),
        ("Workbook", "xls", "Workbook stream marker"),
        ("Book", "xls", "Book stream marker (XLS 95)"),
        ("PowerPoint Document", "ppt", "PowerPoint Document stream marker"),
    )
    has_word = has_workbook = has_powerpoint = False
    best: tuple[int, str] | None = None
    for name, type_label, description in markers:
        position = len(window)
        for form in _ole_name_forms(name):
            index = window.find(form)
            if index != -1 and index < position:
                position = index
        present = position < len(window)
        if present:
            evidence.append(description)
            if best is None or position < best[0]:
                best = (position, type_label)
        if type_label == "doc":
            has_word = present
        elif type_label == "xls":
            has_workbook = present
        else:
            has_powerpoint = present
    return evidence, has_word, has_workbook, has_powerpoint, (
        best[1] if best is not None else None
    )


def _suffix_type_evidence(
    summary: _ZipSummary,
) -> tuple[str | None, list[str]]:
    """Decide the OOXML/ODF/OpenXPS sub-format of a parsed ZIP package.

    The decision is anchored on the *root package part*, not on any
    content-type substring that happens to be present: a PPTX that embeds a
    spreadsheet as graph data still has ``ppt/presentation.xml`` as its root,
    while its ``[Content_Types].xml`` legitimately mentions spreadsheetml parts
    for the embedded data. Family substrings are only a last resort, after the
    canonical root parts and the top-level family directories.
    """
    evidence: list[str] = ["ZIP package (PK\\x03\\x04)"]
    if summary.has_mimetype and summary.mimetype:
        evidence.append(f"mimetype={summary.mimetype!r}")
        if summary.mimetype == _ODS_MIMETYPE:
            return "ods", evidence
        if summary.mimetype == _ODT_MIMETYPE:
            return "odt", evidence
        if summary.mimetype == _EPUB_MIMETYPE:
            return "epub", evidence

    if summary.root_presentation:
        return "pptx", evidence + ["root part ppt/presentation.xml"]
    if summary.root_sheet:
        return "xlsx", evidence + ["root part xl/workbook.xml"]
    if summary.root_word:
        return "docx", evidence + ["root part word/document.xml"]
    if summary.xps_package:
        return "oxps", evidence + ["XPS structural entries (fpage/fdseq/documents/)"]

    content = summary.content_types.lower()
    if "/ppt/presentation.xml" in content:
        return "pptx", evidence + ["ppt/presentation.xml override in content types"]
    if "/xl/workbook.xml" in content:
        return "xlsx", evidence + ["xl/workbook.xml override in content types"]
    if "/word/document.xml" in content:
        return "docx", evidence + ["word/document.xml override in content types"]
    if any(t in content for t in _XPS_TYPES) or any(
        m in content for m in ("fixeddocumentseq", "fixeddocument")
    ):
        return "oxps", evidence + ["xps content type"]

    # Entry-name family fallback for packages whose content-types entry is
    # damaged or missing; the canonical family directory is still decisive.
    if summary.has_presentation_dir:
        return "pptx", evidence + ["top-level ppt/ directory"]
    if summary.has_sheet_dir:
        return "xlsx", evidence + ["top-level xl/ directory"]
    if summary.has_word_dir:
        return "docx", evidence + ["top-level word/ directory"]

    return None, evidence


def detect_document_type(
    data: bytes, declared_type: str | None = None
) -> tuple[str, float, list[str]]:
    """Detect the document format from bytes only (content-first, never the name).

    Returns ``(detected_type, score, evidence)``. ``declared_type`` is accepted
    for interface symmetry and is deliberately never consulted: the file name
    can contribute nothing to a verdict about the bytes.
    """
    if not data:
        return "unknown", 0.0, ["empty input"]

    window = data[:ANALYSIS_WINDOW]

    if window.startswith(b"%PDF-"):
        return "pdf", 1.0, ["PDF header %PDF- at byte 0"]
    if _PDF_HEADER.search(window[:1024]):
        return "pdf", 1.0, ["PDF header %PDF- within first 1024 bytes"]
    if window.startswith(_RTF_MAGIC):
        return "rtf", 1.0, ["RTF signature {\\rtf"]

    if window.startswith(_OLE_MAGIC):
        directory_streams = _ole_directory_streams(window)
        if directory_streams is not None:
            # The CFB directory walked cleanly: it is the authoritative name of
            # the outer file. No DOC/PPT/XLS root stream means the outer file
            # is a generic OLE container (NapierOne ships many files whose real
            # document sits inside an embedded stream), and that is reported
            # plainly instead of let a byte scan of *embedded* markers guess.
            directory_type = _ole_directory_type(directory_streams)
            if directory_type is not None:
                signal = _ole_directory_signal(directory_streams)
                return directory_type, 1.0, [
                    "OLE compound file signature",
                    f"CFB directory stream {signal!r}",
                ]
            return "ole", 0.7, [
                "OLE compound file signature",
                "CFB directory walked; no DOC/PPT/XLS root stream "
                "(container/mixed file)",
            ]
        # Directory walk failed (truncated, synthetic, or non-standard CFB):
        # fall back to the lenient byte scan of stream-name markers.
        evidence, _, _, _, primary = _ole_evidence(window)
        if primary == "doc":
            return "doc", 1.0, evidence
        if primary == "xls":
            return "xls", 1.0, evidence
        if primary == "ppt":
            return "ppt", 1.0, evidence
        return "ole", 0.7, evidence + ["subformat not identified"]

    if window.startswith(_ZIP_FILE_MAGIC):
        summary = _parse_zip(data)
        if summary is None:
            return "zip", 0.6, ["ZIP signature but unreadable package; cannot inspect"]
        suffix, evidence = _suffix_type_evidence(summary)
        if suffix is not None:
            return suffix, 1.0, evidence
        return "zip", 0.6, evidence + ["no OOXML/ODF/XPS structural marker"]

    return "unknown", 0.0, ["no recognised document signature"]


def extract_document_features(
    data: bytes, declared_type: str | None = None
) -> dict[str, float]:
    """Static feature vector for one untrusted document, as a dict.

    Deterministic: the result depends only on ``data`` (and ``declared_type``,
    which is recorded for provenance but consumed by no measurement).
    """
    n = len(data)
    window = data[:ANALYSIS_WINDOW]
    stats = _byte_statistics(window)

    has_zip = window.startswith(_ZIP_FILE_MAGIC)
    has_ole = window.startswith(_OLE_MAGIC)
    has_pdf = bool(window.startswith(b"%PDF-") or _PDF_HEADER.search(window[:1024]))
    has_rtf = window.startswith(_RTF_MAGIC)

    summary: _ZipSummary | None = _parse_zip(data) if has_zip else None
    evidence, ole_word, ole_workbook, ole_powerpoint, _ole_primary = (
        _ole_evidence(window) if has_ole else ([], False, False, False, None)
    )

    content_types = (summary.content_types.lower() if summary else "")

    features: dict[str, float] = {}
    features["size_bytes_log1p"] = math.log1p(float(n))
    features["entropy_full"] = stats["entropy_full"]
    features["entropy_head_4096"] = stats["entropy_head_4096"]
    features["null_byte_ratio"] = stats["null_byte_ratio"]
    features["printable_ratio"] = stats["printable_ratio"]
    features["high_byte_ratio"] = stats["high_byte_ratio"]
    features["alpha_ratio"] = stats["alpha_ratio"]
    features["digit_ratio"] = stats["digit_ratio"]
    features["whitespace_ratio"] = stats["whitespace_ratio"]
    features["mean_byte"] = stats["mean_byte"]

    features["has_zip_magic"] = float(has_zip)
    features["has_ole_magic"] = float(has_ole)
    features["has_pdf_magic"] = float(has_pdf)
    features["has_rtf_magic"] = float(has_rtf)
    if summary is not None:
        ratios = summary.compression_ratios
        mean_ratio = sum(ratios) / len(ratios) if ratios else 0.0
        features["zip_entries_count_log1p"] = math.log1p(float(summary.entries))
        features["zip_directory_entries_log1p"] = math.log1p(
            float(summary.directories)
        )
        features["zip_file_entries_log1p"] = math.log1p(float(summary.files))
        features["zip_compressed_bytes_log1p"] = math.log1p(
            float(summary.compressed)
        )
        features["zip_uncompressed_bytes_log1p"] = math.log1p(
            float(summary.uncompressed)
        )
        features["zip_mean_compression_ratio"] = float(mean_ratio)
        features["zip_mimetype_entry_present"] = float(summary.has_mimetype)
        features["zip_content_types_present"] = float(summary.has_content_types)
        features["zip_rels_present"] = float(summary.has_rels)
        features["zip_docprops_present"] = float(summary.has_docprops)
        features["zip_xml_entry_count_log1p"] = math.log1p(
            float(summary.xml_entries)
        )
        features["zip_media_entry_count_log1p"] = math.log1p(
            float(summary.media_entries)
        )
        features["zip_embedded_object_count_log1p"] = math.log1p(
            float(summary.embedded_objects)
        )
        features["zip_vba_project_present"] = float(summary.has_vba_project)
    else:
        defaults = (
            "zip_entries_count_log1p",
            "zip_directory_entries_log1p",
            "zip_file_entries_log1p",
            "zip_compressed_bytes_log1p",
            "zip_uncompressed_bytes_log1p",
            "zip_mean_compression_ratio",
            "zip_mimetype_entry_present",
            "zip_content_types_present",
            "zip_rels_present",
            "zip_docprops_present",
            "zip_xml_entry_count_log1p",
            "zip_media_entry_count_log1p",
            "zip_embedded_object_count_log1p",
            "zip_vba_project_present",
        )
        for name in defaults:
            features[name] = 0.0

    features["ole_worddocument_marker"] = float(ole_word)
    features["ole_workbook_marker"] = float(ole_workbook)
    features["ole_powerpoint_marker"] = float(ole_powerpoint)
    features["ole_summaryinfo_marker"] = float(
        _ole_name_present(window, "SummaryInformation")
    )
    features["ole_docsummaryinfo_marker"] = float(
        _ole_name_present(window, "DocumentSummaryInformation")
    )
    features["ole_vba_marker"] = float(
        (
            _ole_name_present(window, "VBA")
            and _ole_name_present(window, "PROJECT")
        )
        or b"vbaProject" in window
    )

    features["pdf_version_minor"] = _pdf_minor(window)
    features["pdf_object_count_log1p"] = math.log1p(
        float(_marker_count(window, b" obj"))
    )
    features["pdf_stream_count_log1p"] = math.log1p(
        float(_marker_count(window, b"stream"))
    )
    features["pdf_endstream_count_log1p"] = math.log1p(
        float(_marker_count(window, b"endstream"))
    )
    features["pdf_xref_count_log1p"] = math.log1p(
        float(_marker_count(window, b"xref"))
    )
    features["pdf_trailer_count_log1p"] = math.log1p(
        float(_marker_count(window, b"trailer"))
    )
    features["pdf_javascript_marker"] = float(
        b"/JavaScript" in window or b"/JS" in window
    )
    features["pdf_embedded_file_marker"] = float(
        b"/EmbeddedFile" in window or b"/Filespec" in window
    )
    features["pdf_openaction_marker"] = float(b"/OpenAction" in window)
    features["pdf_encrypt_marker"] = float(b"/Encrypt" in window)
    features["pdf_metadata_marker"] = float(b"/Metadata" in window)

    features["xml_declaration_present"] = float(b"<?xml" in window)
    features["ooxml_word_marker"] = float(
        any(t in content_types for t in _OOXML_WORD_TYPES)
    )
    features["ooxml_sheet_marker"] = float(
        any(t in content_types for t in _OOXML_SHEET_TYPES)
    )
    features["ooxml_presentation_marker"] = float(
        any(t in content_types for t in _OOXML_PRESENTATION_TYPES)
    )
    features["openxps_marker"] = float(
        any(t in content_types for t in _XPS_TYPES)
        or any(m in content_types for m in ("fixeddocumentseq", "fixeddocument"))
    )
    features["odf_spreadsheet_mimetype"] = float(
        summary is not None and summary.mimetype == _ODS_MIMETYPE
    )
    features["macro_vba_present_anywhere"] = float(
        features["ole_vba_marker"]
        or (summary is not None and summary.has_vba_project)
        or b"vbaProject" in window
    )
    features["ole_encrypted_package_marker"] = float(
        b"EncryptedPackage" in window
    )

    if list(features) != list(FEATURE_NAMES):
        raise AssertionError(
            "extractor emitted a key set that is not the schema contract: "
            f"got {list(features)}"
        )
    return features


def _pdf_minor(window: bytes) -> float:
    """PDF specification minor version (1.x) from the header, else 0.0."""
    match = _PDF_HEADER.search(window[:1024])
    if not match:
        return 0.0
    return float(f"{int(match.group(1))}.{int(match.group(2))}")


def feature_vector(data: bytes, declared_type: str | None = None) -> list[float]:
    """The contract vector in ``FEATURE_NAMES`` order (ints are measured, floats)."""
    values = extract_document_features(data, declared_type)
    return [float(values[name]) for name in FEATURE_NAMES]


__all__ = [
    "ANALYSIS_WINDOW",
    "ZIP_ENTRY_CAP",
    "detect_document_type",
    "extract_document_features",
    "feature_vector",
    "sample_identity",
]
