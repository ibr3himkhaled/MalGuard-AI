"""Bounded structural inspection of an Office Open XML (OPC) package.

Everything here is **static and streaming**: the upload is an untrusted file on
disk, the ZIP central directory decides what exists, and only the small
structural members needed for classification and indicator measurement
(``[Content_Types].xml`` and ``.rels`` relationship parts) are opened -- each
read capped, each XML parse done by :mod:`defusedxml` (no entity expansion, no
external references, no DTD fetching), and the whole walk is under the same
:class:`~malguard.security.limits.ArchiveBudget` the archive analyzer runs on.

Nothing is ever executed, rendered or converted. Macros, OLE objects and
ActiveX parts are counted, never opened.
"""

from __future__ import annotations

import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from defusedxml import ElementTree

from malguard.analyzers.archive.features import SUSPICIOUS_ARCHIVE_EXTS
from malguard.security.limits import ArchiveBudget, is_safe_archive_member_name

#: Bytes read from any single structural member. ``[Content_Types].xml`` and
#: every ``.rels`` part are far below this in every real Office package; a
#: crafted giant member is read prefix-only and must never inflate memory.
ENTRY_READ_LIMIT = 256 * 1024
#: Cap on how many ``.rels`` parts are read and parsed at all. Real packages
#: carry a handful; anything past the cap is still *counted by name* from the
#: central directory, only its XML is not parsed.
MAX_RELATIONSHIP_PARTS_PARSED = 32

#: Substring markers on member names (lower-cased). The embedding markers
#: mirror the training-side extractor's convention so an observed property can
#: never mean one thing in the dataset and another in the product.
_EMBEDDING_MARKERS = ("embeddings/", "oleobject")
_ACTIVE_X_MARKER = "activex"


@dataclass
class PackageSummary:
    """What bounded inspection could honestly observe about one package."""

    #: ``False`` when the ZIP container could not be opened at all.
    package_readable: bool = True
    #: ``word``/``xl``/``ppt`` when the package's own structure decides it.
    family: str | None = None
    #: One of the six implemented OOXML subtypes, or ``None`` when the
    #: structure does not support a reliable guess (encrypted or unreadable
    #: package declaration, no family). Recorded as ``undetermined``.
    subtype: str | None = None
    has_content_types: bool = False
    #: ``True`` only when ``[Content_Types].xml`` was actually read. A package
    #: whose declaration is unreadable is not guessed.
    content_types_readable: bool = False
    content_types_text: str = ""
    has_vba_project: bool = False
    macro_part_count: int = 0
    vba_part_names: list[str] = field(default_factory=list)
    entry_count: int = 0
    directory_count: int = 0
    file_count: int = 0
    total_uncompressed: int = 0
    max_member_ratio: float = 0.0
    relationships_parsed: int = 0
    relationship_count: int = 0
    external_relationship_count: int = 0
    external_targets: list[str] = field(default_factory=list)
    embedded_objects: int = 0
    active_x_count: int = 0
    executable_members: int = 0
    encrypted_members: int = 0
    unreadable_members: int = 0
    unsafe_paths: int = 0
    xml_parts: int = 0
    #: Relationship parts that were read but did not parse as relationship XML.
    #: A malformed part is an observation, never a crash.
    xml_parse_warnings: int = 0
    limits_truncated: bool = False
    truncated_reason: str | None = None


def inspect_package(file_path: Path) -> PackageSummary:
    """Walk one OPC package's central directory and open the structural parts.

    Every failure -- unreadable container, encrypted member, malformed XML,
    exhausted budget -- degrades to a recorded observation. Inspection never
    raises past container handling and never returns a half-derived guess.
    """
    summary = PackageSummary()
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
        info_map = {info.filename: info for info in archive.infolist()}
        for info in archive.infolist():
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

            if lower.endswith("[content_types].xml"):
                summary.has_content_types = True
                text = _read_member(archive, info).decode("utf-8", errors="replace")
                if text:
                    summary.content_types_readable = True
                    summary.content_types_text = text
                else:
                    summary.unreadable_members += 1
            elif lower.endswith(".xml"):
                summary.xml_parts += 1

            if _macro_name(lower):
                summary.macro_part_count += 1
                summary.vba_part_names.append(name)
            if any(marker in lower for marker in _EMBEDDING_MARKERS):
                summary.embedded_objects += 1
            if _ACTIVE_X_MARKER in lower:
                summary.active_x_count += 1
            if _member_suffix(lower) in SUSPICIOUS_ARCHIVE_EXTS:
                summary.executable_members += 1

            if lower.endswith(".rels"):
                _account_relationships(archive, info, summary, budget)

    summary.limits_truncated = budget.truncated
    summary.truncated_reason = budget.reason
    summary.unsafe_paths += budget.unsafe_paths
    summary.has_vba_project = bool(summary.vba_part_names)

    _decide_family(summary, {name.lower() for name in info_map})
    return summary


def _read_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    """Read at most :data:`ENTRY_READ_LIMIT` bytes of one member, safely.

    An encrypted, truncated or malformed member reads as ``b""``: the caller
    records what the package *declares* and moves on. Zip decryption is
    deliberately never attempted.
    """
    try:
        with archive.open(info) as handle:
            return handle.read(ENTRY_READ_LIMIT)
    except (zipfile.BadZipFile, NotImplementedError, OSError, RuntimeError, ValueError):
        return b""


def _account_relationships(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    summary: PackageSummary,
    budget: ArchiveBudget,
) -> None:
    """Measure one ``.rels`` part: relationship and external-target counts.

    Parsing is bounded three ways -- the per-member byte cap, the cap on how
    many relationship parts are parsed at all, and the archive time budget --
    and anything that fails to parse is counted as a structural warning rather
    than allowed to fail the analysis.
    """
    if summary.relationships_parsed >= MAX_RELATIONSHIP_PARTS_PARSED:
        return
    if not budget.within_time_budget():
        return
    data = _read_member(archive, info)
    if not data:
        return
    summary.relationships_parsed += 1
    try:
        root = ElementTree.fromstring(data)
    except Exception:  # noqa: BLE001 - any XML defect is a recorded observation
        summary.xml_parse_warnings += 1
        return
    relationships = 0
    externals = 0
    for element in root.iter():
        if not element.tag.lower().endswith("relationship"):
            continue
        relationships += 1
        if str(element.get("TargetMode", "")).lower() == "external":
            externals += 1
            target = element.get("Target") or ""
            if target and len(summary.external_targets) < 16:
                summary.external_targets.append(target)
    summary.relationship_count += relationships
    summary.external_relationship_count += externals


def _macro_name(lower: str) -> bool:
    """Member names that carry VBA macro state for any Office family.

    ``vbaProject.bin`` / ``.xml`` (all families) and ``vbaData.xml`` (Word
    document macro state). Mirrors the training-side extractor's ``vba`` +
    ``project`` convention.
    """
    return ("vba" in lower and "project" in lower) or "vbadata" in lower


def _member_suffix(lower: str) -> str:
    dot = lower.rfind(".")
    if dot < 0 or "/" in lower[dot:]:
        return ""
    return lower[dot:]


_FAMILY_ROOT_PARTS = {
    "word": "word/document.xml",
    "xl": "xl/workbook.xml",
    "ppt": "ppt/presentation.xml",
}
#: The subtype label each family maps onto: macro-free members end ``x``
#: (docx/xlsx/pptx), macro-enabled ones ``m`` (docm/xlsm/pptm).
_FAMILY_BASE = {"word": "doc", "xl": "xls", "ppt": "ppt"}
_FAMILY_OVERRIDE_TYPES = {
    "word": "/wordprocessingml.document",
    "xl": "/spreadsheetml.sheet",
    "ppt": "/presentationml.presentation",
}


def _decide_family(summary: PackageSummary, lowered_names: set[str]) -> None:
    """The package's own structure -- never its filename -- names the family.

    Order: canonical root part, then the top-level family directory, then the
    ``[Content_Types].xml`` override text. The subtype follows the package's
    own declaration where readable; a package whose declaration could not be
    read and that carries no macro evidence stays ``undetermined`` instead of
    being guessed into a macro-free label.
    """
    for family, root_part in _FAMILY_ROOT_PARTS.items():
        if root_part in lowered_names:
            summary.family = family
            break
    if summary.family is None:
        for family in _FAMILY_ROOT_PARTS:
            if any(name.startswith(f"{family}/") for name in lowered_names):
                summary.family = family
                break
    if summary.family is None:
        content = summary.content_types_text.lower()
        for family, override in _FAMILY_OVERRIDE_TYPES.items():
            if override in content:
                summary.family = family
                break
    if summary.family is None:
        summary.subtype = "undetermined"
        return

    macro_declared = "macroenabled" in summary.content_types_text.lower()
    macro_evidenced = summary.has_vba_project or macro_declared
    base = _FAMILY_BASE[summary.family]
    if summary.content_types_readable:
        summary.subtype = f"{base}m" if macro_evidenced else f"{base}x"
    elif summary.has_vba_project:
        # Unreadable declaration, but a VBA part is structural evidence.
        summary.subtype = f"{base}m"
    else:
        # The macro-free/macro-enabled distinction cannot be established
        # without the package's own declaration.
        summary.subtype = "undetermined"
