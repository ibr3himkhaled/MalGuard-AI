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

import hashlib
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from defusedxml import ElementTree

from config.settings import settings
from malguard.analyzers.archive.features import SUSPICIOUS_ARCHIVE_EXTS
from malguard.security.limits import ArchiveBudget, inspect_zip_metadata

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
    #: Raw on-disk byte size. Kept beside the ZIP measurements so a feature
    #: contract can compare declared uncompressed size with the container size
    #: without a second stat call (and without the caller having to hand the
    #: package path back to the extractor).
    raw_size: int = 0
    #: Format-specific part counters. These are name-level observations from the
    #: same bounded central-directory walk; no additional member is opened.
    #: They exist so a dedicated DOCX/DOCM/XLSX/XLSM contract can carry
    #: format-relevant structure instead of pretending every OOXML package is
    #: interchangeable.
    word_part_count: int = 0
    xl_part_count: int = 0
    ppt_part_count: int = 0
    vba_project_part_count: int = 0
    vba_data_part_count: int = 0
    macrosheet_part_count: int = 0
    external_link_part_count: int = 0
    worksheet_part_count: int = 0
    chartsheet_part_count: int = 0
    pivot_part_count: int = 0
    media_part_count: int = 0
    theme_part_count: int = 0
    comments_part_count: int = 0
    header_footer_part_count: int = 0
    custom_xml_part_count: int = 0
    shared_strings_present: bool = False
    calc_chain_present: bool = False
    word_styles_present: bool = False
    word_settings_present: bool = False
    word_font_table_present: bool = False
    word_numbering_present: bool = False
    word_footnotes_present: bool = False
    word_endnotes_present: bool = False
    core_props_present: bool = False
    app_props_present: bool = False
    #: True when the package's own ``[Content_Types].xml`` declares a
    #: macro-enabled main part (``macroEnabled``). This is declaration evidence,
    #: not proof that a VBA payload is stored: the counters above remain the
    #: structural measurement.
    macro_enabled_content_type: bool = False
    #: True when the canonical main part for the decided family exists
    #: (``word/document.xml``, ``xl/workbook.xml`` or ``ppt/presentation.xml``).
    root_part_present: bool = False
    #: Order-independent digest of the central-directory layout, with each
    #: member's uncompressed size rounded to 4 KiB. Used by the training
    #: pipeline to keep near-identical package families in one split; it is not
    #: a model feature and never influences a verdict.
    structure_digest: str = ""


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
    summary.raw_size = raw_size
    budget = ArchiveBudget(raw_size)

    # Bound the declaration before ``zipfile.ZipFile`` materialises the whole
    # central directory (including a ZIP64 one). The package is still a valid
    # OPC container; the inspection is what is truncated, and that fact is
    # carried so no ML vector is built from a partial walk.
    metadata = inspect_zip_metadata(file_path)
    if metadata.truncated:
        summary.limits_truncated = True
        summary.truncated_reason = metadata.reason
        return summary

    try:
        archive = zipfile.ZipFile(file_path)
    except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError, RuntimeError):
        summary.package_readable = False
        return summary

    with archive:
        # Bound our own view of the central directory. ``zipfile`` materialises
        # its own list when ``infolist()`` is called, but from here on every
        # collection, classification walk and digest works on at most the
        # configured entry budget instead of an attacker-sized listing.
        info_map: dict[str, zipfile.ZipInfo] = {}
        for info in archive.infolist():
            if len(info_map) >= settings.max_archive_entries:
                budget.truncated = True
                budget.reason = "max_archive_entries"
                break
            name = (info.filename or "").replace("\\", "/")
            info_map[name] = info
            lower = name.lower()
            if not budget.within_time_budget():
                break
            if name.endswith("/"):
                # A directory is an entry too: it costs entry budget and time,
                # so a package padded with directories cannot bypass the bound.
                if not budget.count_entry(name, 0):
                    break
                summary.entry_count += 1
                summary.directory_count += 1
                continue
            if info.flag_bits & 0x1:
                summary.encrypted_members += 1
            if not budget.count_entry(name, int(info.file_size)):
                break
            summary.entry_count += 1
            summary.file_count += 1
            summary.total_uncompressed = budget.total_uncompressed
            if int(info.compress_size) > 0 and int(info.file_size) >= 0:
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
                if "vbadata" in lower:
                    summary.vba_data_part_count += 1
                else:
                    summary.vba_project_part_count += 1
            if any(marker in lower for marker in _EMBEDDING_MARKERS):
                summary.embedded_objects += 1
            if _ACTIVE_X_MARKER in lower:
                summary.active_x_count += 1
            if _member_suffix(lower) in SUSPICIOUS_ARCHIVE_EXTS:
                summary.executable_members += 1

            # Format-specific part counters. Every test is a name-prefix test on
            # the central directory; no part is opened for these counts.
            if lower.startswith("word/"):
                summary.word_part_count += 1
            elif lower.startswith("xl/"):
                summary.xl_part_count += 1
                if lower.startswith("xl/macrosheets/"):
                    summary.macrosheet_part_count += 1
                elif lower.startswith("xl/externallinks/"):
                    summary.external_link_part_count += 1
                elif lower.startswith("xl/worksheets/"):
                    summary.worksheet_part_count += 1
                elif lower.startswith("xl/chartsheets/"):
                    summary.chartsheet_part_count += 1
                elif lower.startswith("xl/pivotcache/"):
                    summary.pivot_part_count += 1
            elif lower.startswith("ppt/"):
                summary.ppt_part_count += 1
            if lower.startswith("word/media/") or lower.startswith("xl/media/") or lower.startswith("ppt/media/"):
                summary.media_part_count += 1
            if "/theme/" in lower:
                summary.theme_part_count += 1
            if lower.startswith("word/comments") or lower.startswith("xl/comments"):
                summary.comments_part_count += 1
            if lower.startswith("word/header") or lower.startswith("word/footer"):
                summary.header_footer_part_count += 1
            if lower.startswith("customxml/"):
                summary.custom_xml_part_count += 1
            if lower == "word/styles.xml":
                summary.word_styles_present = True
            elif lower == "word/settings.xml":
                summary.word_settings_present = True
            elif lower == "word/fonttable.xml":
                summary.word_font_table_present = True
            elif lower == "word/numbering.xml":
                summary.word_numbering_present = True
            elif lower == "word/footnotes.xml":
                summary.word_footnotes_present = True
            elif lower == "word/endnotes.xml":
                summary.word_endnotes_present = True
            if lower.endswith("sharedstrings.xml"):
                summary.shared_strings_present = True
            if lower.endswith("calcchain.xml"):
                summary.calc_chain_present = True
            if lower == "docprops/core.xml":
                summary.core_props_present = True
            if lower == "docprops/app.xml":
                summary.app_props_present = True

            if lower.endswith(".rels"):
                _account_relationships(archive, info, summary, budget)

    summary.limits_truncated = budget.truncated
    summary.truncated_reason = budget.reason
    summary.unsafe_paths += budget.unsafe_paths
    summary.has_vba_project = bool(summary.vba_part_names)
    summary.structure_digest = _structure_digest(info_map)

    _decide_family(summary, {name.lower() for name in info_map})
    return summary


def _structure_digest(info_map: dict[str, zipfile.ZipInfo]) -> str:
    """Hash the package's member layout without reading member contents.

    Sizes are bucketed at 4 KiB so two files produced by the same generator from
    differently-sized inputs can still share a layout family. This value is
    training provenance only; it is deliberately not part of any model vector.
    """
    lines = sorted(
        f"{(name or '').lower()}\t{int(info.file_size) // 4096}"
        for name, info in info_map.items()
    )
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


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
            summary.root_part_present = True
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
    summary.macro_enabled_content_type = macro_declared
    # XLM macro sheets are macro state too. They are not a VBA project, so a
    # subtype decision based on ``has_vba_project`` alone would label an
    # XLM-only workbook macro-free and route it to the wrong candidate.
    xlm_evidenced = summary.macrosheet_part_count > 0
    macro_evidenced = summary.has_vba_project or macro_declared or xlm_evidenced
    base = _FAMILY_BASE[summary.family]
    if summary.content_types_readable:
        summary.subtype = f"{base}m" if macro_evidenced else f"{base}x"
    elif summary.has_vba_project or xlm_evidenced:
        # Unreadable declaration, but a VBA part is structural evidence.
        summary.subtype = f"{base}m"
    else:
        # The macro-free/macro-enabled distinction cannot be established
        # without the package's own declaration.
        summary.subtype = "undetermined"
