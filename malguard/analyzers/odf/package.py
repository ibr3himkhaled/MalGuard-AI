"""Bounded static inspection of an OpenDocument (ODF) package.

Everything here is **static and streaming**: the upload is an untrusted ZIP
package on disk, and only the small members needed for indicator measurement
(``mimetype``, ``META-INF/manifest.xml``, ``content.xml``, ``styles.xml``) are
read from it in memory -- each read capped per member and in aggregate by the
same :class:`~malguard.security.limits.ArchiveBudget` the archive analyzer
runs on. Member XML is parsed by :mod:`defusedxml` only (no entity expansion,
no external references, no DTD fetching), and a member that fails to parse is
a recorded observation, never a crash.

Scripts, Basic libraries, event listeners, embedded objects, pictures and
external references are *counted*. Nothing is ever executed, rendered,
converted, extracted to disk or fetched. A mimetype entry that violates the
spec's first-uncompressed ordering is recorded as a declaration deviation, not
treated as a verdict.
"""

from __future__ import annotations

import zipfile
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path

from defusedxml import ElementTree

from malguard.analyzers.archive.features import SUSPICIOUS_ARCHIVE_EXTS
from malguard.security.limits import ArchiveBudget, is_safe_archive_member_name

#: Bytes read from any single inspected member. ``mimetype`` and the manifest
#: are tiny; real ``content.xml`` fits comfortably; a crafted giant member is
#: read prefix-only and must never inflate memory.
ENTRY_READ_LIMIT = 2 * 1024 * 1024

#: Member-name prefixes (lower-cased) that carry script/macro state for the
#: ODF family: LibreOffice Basic libraries and the script provider roots.
_SCRIPT_MEMBER_PREFIXES = ("basic/", "scripts/", "userscripts/", "userscript/")

_ODF_MIMETYPE_PREFIX = "application/vnd.oasis.opendocument."
_ODF_MIMETYPE_SUBTYPES = frozenset(
    {"text", "spreadsheet", "presentation", "graphics", "formula"}
)

_XLINK_NS = "{http://www.w3.org/1999/xlink}href"
_EXTERNAL_SCHEMES = ("http://", "https://", "ftp://", "mailto:")

#: Bounded evidence storage: at most this many targets / languages /
#: member names are retained; the counters stay faithful beyond that.
MAX_EVIDENCE_ITEMS = 16

_REQUIRED_FALLBACK_MEMBERS = ("content.xml", "META-INF/manifest.xml")


@dataclass
class OdfSummary:
    """What bounded inspection could honestly observe about one package."""

    #: ``False`` when the ZIP container could not be opened at all.
    package_readable: bool = True
    #: ``text``/``spreadsheet``/``presentation``/``graphics``/``formula`` when
    #: the package's own mimetype entry decides it; ``undetermined`` when the
    #: entry is missing or unreadable -- the content-based fallback accepts
    #: the package but never guesses a subtype it did not declare.
    subtype: str = "undetermined"
    mimetype_entry_present: bool = False
    #: The spec's canonical placement: first member, STORED (uncompressed).
    mimetype_first_member: bool = False
    mimetype_stored_uncompressed: bool = False
    mimetype_declared: str | None = None
    #: Accepted without a readable ODF mimetype declaration because the
    #: package's own content proves the family (ODF-namespace ``content.xml``
    #: plus the manifest). Recorded, not implied.
    content_fallback_accepted: bool = False
    has_content_xml: bool = False
    has_styles_xml: bool = False
    has_manifest: bool = False
    manifest_entry_count: int = 0
    manifest_script_media_types: int = 0
    script_member_count: int = 0
    script_member_names: list[str] = field(default_factory=list)
    event_listener_count: int = 0
    event_listener_languages: list[str] = field(default_factory=list)
    external_link_count: int = 0
    external_targets: list[str] = field(default_factory=list)
    embedded_object_count: int = 0
    picture_count: int = 0
    entry_count: int = 0
    directory_count: int = 0
    file_count: int = 0
    total_uncompressed: int = 0
    max_member_ratio: float = 0.0
    duplicate_member_count: int = 0
    encrypted_members: int = 0
    unreadable_members: int = 0
    unsafe_paths: int = 0
    executable_members: int = 0
    xml_parts: int = 0
    #: Members that were read but did not parse as XML -- an observation.
    xml_parse_warnings: int = 0
    limits_truncated: bool = False
    truncated_reason: str | None = None


def inspect_odf_package(file_path: Path | BytesIO) -> OdfSummary:
    """Walk one ODF package's central directory and read the structural parts.

    Every failure -- unreadable container, encrypted member, malformed XML,
    exhausted budget -- degrades to a recorded observation. Inspection never
    raises past container handling and never returns a half-derived guess.
    """
    summary = OdfSummary()
    if isinstance(file_path, BytesIO):
        # detect_from_bytes supplies a seekable memory stream. Count its
        # original buffer length so the decompression budget is identical to
        # the file-path workflow.
        raw_size = file_path.getbuffer().nbytes
    else:
        try:
            raw_size = file_path.stat().st_size
        except OSError:
            raw_size = 0
    budget = ArchiveBudget(raw_size)

    try:
        archive = zipfile.ZipFile(file_path)
    except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError, RuntimeError):
        summary.package_readable = False
        return summary

    with archive:
        # Central-directory order decides everything: the ODF reader resolves
        # duplicate names toward the FIRST occurrence, so reads stay
        # deterministic and are made by explicit ZipInfo objects.
        infos = archive.infolist()
        names = [(info.filename or "").replace("\\", "/") for info in infos]
        name_set = set(names)
        summary.duplicate_member_count = sum(
            1 for name in name_set if names.count(name) > 1
        )

        _read_mimetype(archive, infos, summary, name_set)

        for info in infos:
            name = (info.filename or "").replace("\\", "/")
            lower = name.lower()
            summary.entry_count += 1
            if name.endswith("/"):
                summary.directory_count += 1
                continue
            if info.flag_bits & 0x1:
                summary.encrypted_members += 1
            if not budget.count_entry(name, int(info.file_size)):
                break
            summary.file_count = budget.entries
            summary.total_uncompressed = budget.total_uncompressed
            if not is_safe_archive_member_name(name):
                summary.unsafe_paths += 1
            if int(info.compress_size) > 0:
                ratio = float(info.file_size) / float(info.compress_size)
                summary.max_member_ratio = max(summary.max_member_ratio, ratio)
            if lower.endswith(".xml"):
                summary.xml_parts += 1
            if lower == "content.xml":
                summary.has_content_xml = True
            elif lower == "styles.xml":
                summary.has_styles_xml = True
            elif lower == "meta-inf/manifest.xml":
                summary.has_manifest = True
                _account_manifest(archive, info, summary, budget)
            if _is_script_member(lower):
                summary.script_member_count += 1
                if len(summary.script_member_names) < MAX_EVIDENCE_ITEMS:
                    summary.script_member_names.append(name)
            if _member_suffix(lower) in SUSPICIOUS_ARCHIVE_EXTS:
                summary.executable_members += 1

        # The document XML that decides the richest indicators: content.xml
        # first, styles.xml where present. The FIRST occurrence of each name
        # is read, matching the deterministic rule above.
        for member_name in ("content.xml", "styles.xml"):
            info = next((i for i in infos if (i.filename or "") == member_name), None)
            if info is not None:
                _account_document_xml(archive, info, summary, budget)

    summary.limits_truncated = budget.truncated
    summary.truncated_reason = budget.reason
    summary.unsafe_paths += budget.unsafe_paths
    return summary


def _read_mimetype(
    archive: zipfile.ZipFile,
    infos: list[zipfile.ZipInfo],
    summary: OdfSummary,
    name_set: set[str],
) -> None:
    """The mimetype entry declares the family; never the package filename.

    Read from the FIRST ``mimetype`` occurrence (deterministic). A valid ODF
    value decides the subtype; a non-ODF value marks the package as *not* ODF
    evidence-wise (the analyzer still records what was declared). With no
    readable mimetype the package can only be accepted because its content
    proves it, and the subtype stays ``undetermined``.
    """
    mimetype_info = next((i for i in infos if (i.filename or "") == "mimetype"), None)
    if mimetype_info is not None:
        summary.mimetype_entry_present = True
        summary.mimetype_first_member = bool(infos) and infos[0].filename == "mimetype"
        summary.mimetype_stored_uncompressed = (
            mimetype_info.compress_type == zipfile.ZIP_STORED
        )
        declared = _read_member(archive, mimetype_info)
        if not declared:
            # Encrypted, truncated or empty (declares nothing): the mimetype
            # carries no family, so only the package's own content can accept
            # it -- and the subtype stays undetermined either way.
            summary.unreadable_members += 1
            _content_fallback(summary, name_set, archive, infos)
            return
        text = declared.decode("utf-8", errors="replace").strip()[:128]
        if text.startswith(_ODF_MIMETYPE_PREFIX):
            summary.mimetype_declared = text
            base = text[len(_ODF_MIMETYPE_PREFIX):].split("-")[0]
            if base in _ODF_MIMETYPE_SUBTYPES:
                summary.subtype = base
            return
        # Declared some other mimetype: kept as the honest non-ODF
        # declaration; the subtype stays undetermined rather than in a
        # guessed Office subtype.
        summary.unreadable_members += 1
        summary.mimetype_declared = text or None
        return
    _content_fallback(summary, name_set, archive, infos)


def _content_fallback(
    summary: OdfSummary,
    name_set: set[str],
    archive: zipfile.ZipFile,
    infos: list[zipfile.ZipInfo],
) -> None:
    """Accept only when the package's own content proves ODF, then declare it.

    A package without a readable ODF mimetype is accepted only when a
    ``content.xml`` member carries the ODF namespace *and* the structural
    ``META-INF/manifest.xml`` member exists. The subtype stays
    ``undetermined``: nothing in the package names it.
    """
    if not all(member in name_set for member in _REQUIRED_FALLBACK_MEMBERS):
        return
    content_info = next(
        (i for i in infos if (i.filename or "").replace("\\", "/") == "content.xml"),
        None,
    )
    if content_info is None:
        return
    prefix = _read_member_prefix(archive, content_info, 4096)
    if b"urn:oasis:names:tc:opendocument" in prefix:
        summary.content_fallback_accepted = True


def _account_manifest(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, summary: OdfSummary, budget: ArchiveBudget
) -> None:
    """Measure ``META-INF/manifest.xml``: entry count and script media types.

    Parsing is bounded by the per-member byte cap and the archive time budget;
    a part that fails to parse is a recorded warning, not a crash.
    """
    if not budget.within_time_budget():
        return
    data = _read_member(archive, info)
    if not data:
        summary.unreadable_members += 1
        return
    try:
        root = ElementTree.fromstring(data)
    except Exception:  # noqa: BLE001 - any XML defect is a recorded observation
        summary.xml_parse_warnings += 1
        return
    for element in root.iter():
        if not element.tag.lower().endswith("file-entry"):
            continue
        summary.manifest_entry_count += 1
        media = element.get("{urn:oasis:names:tc:opendocument:xmlns:manifest:1.0}media-type", "")
        if media.startswith("application/vnd.sun.star.script"):
            summary.manifest_script_media_types += 1


def _account_document_xml(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, summary: OdfSummary, budget: ArchiveBudget
) -> None:
    """Measure one document part (content.xml / styles.xml) for indicators.

    Bounded three ways: the per-member byte cap, the aggregate budget, and
    the archive time budget. Elements are matched by local tag name and the
    xlink attribute namespace key, so the ODF namespaces can evolve without
    the indicator contract drifting.
    """
    if not budget.within_time_budget():
        return
    data = _read_member(archive, info)
    if not data:
        summary.unreadable_members += 1
        return
    try:
        root = ElementTree.fromstring(data)
    except Exception:  # noqa: BLE001 - any XML defect is a recorded observation
        summary.xml_parse_warnings += 1
        return
    for element in root.iter():
        tag = ""
        if isinstance(element.tag, str):
            tag = element.tag.lower()
        else:  # comment / PI nodes; nothing to measure
            continue
        # hyperlink and other targets referencing outside the package
        href = element.get(_XLINK_NS)
        if href and href.startswith(_EXTERNAL_SCHEMES):
            summary.external_link_count += 1
            if len(summary.external_targets) < MAX_EVIDENCE_ITEMS:
                summary.external_targets.append(href[:200])
        # event listeners declare script execution inside the document
        if tag.endswith("event-listener"):
            summary.event_listener_count += 1
            language = ""
            for key, value in element.attrib.items():
                if key.endswith("}language"):
                    language = value
                    break
            if language and language not in summary.event_listener_languages:
                if len(summary.event_listener_languages) < MAX_EVIDENCE_ITEMS:
                    summary.event_listener_languages.append(language)
        # embedded objects & OLE parts: counted, never referenced or opened
        if tag.endswith("object"):
            summary.embedded_object_count += 1
        # pictures: counted, not rendered
        if tag.endswith("image"):
            summary.picture_count += 1


def _is_script_member(lower: str) -> bool:
    return any(lower.startswith(prefix) for prefix in _SCRIPT_MEMBER_PREFIXES)


def _member_suffix(lower: str) -> str:
    dot = lower.rfind(".")
    if dot < 0 or "/" in lower[dot:]:
        return ""
    return lower[dot:]


def _read_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    """Read at most :data:`ENTRY_READ_LIMIT` bytes of one member, safely.

    An encrypted, truncated or malformed member reads as ``b""``: callers
    record what the package *declares* and move on. Zip decryption is
    deliberately never attempted.
    """
    return _read_member_prefix(archive, info, ENTRY_READ_LIMIT)


def _read_member_prefix(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int
) -> bytes:
    try:
        with archive.open(info) as handle:
            return handle.read(limit)
    except (
        zipfile.BadZipFile,
        NotImplementedError,
        OSError,
        RuntimeError,
        ValueError,
    ):
        return b""
