from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from . import vbscript
from .models import DeobfuscationResult, DeobfuscationStatus, DecodingLayer


class VbaExtractionUnavailable(RuntimeError):
    """The VBA parser could not be loaded or could not inspect the package.

    Distinct from "no VBA project": that answer is evidence about the file,
    while this one says the inspection never produced an answer.
    """

    def __init__(self, message: str, *, malformed: bool = False) -> None:
        super().__init__(message)
        #: True when the package itself could not be read, as opposed to the
        #: optional parser library being absent.
        self.malformed = malformed


@dataclass(frozen=True)
class VbaExtraction:
    """What package inspection could establish about VBA macros."""

    macros_present: bool
    streams: tuple[tuple[str, str], ...] = ()
    #: Set when the parser saw a VBA project but could not recover its source.
    incomplete_reason: str | None = None
    #: True only when the optional parser actually ran and answered.
    inspected: bool = False


_VBA_KEYWORDS = re.compile(r"\b(Sub|Function|End Sub|Dim |Attribute VB_|AutoOpen|Document_Open)\b", re.I)
# Detect obfuscation patterns in VBA without executing.
_OBFUS_RE = re.compile(r"(?i)\b(chr[w$]?|chrw?)\s*\(|\bStrReverse\s*\(|\bReplace\s*\(|[A-Za-z0-9+/]{40,}={0,2}")


def detect(text: str) -> list[str]:
    if not text.strip():
        return []
    has_kw = bool(_VBA_KEYWORDS.search(text))
    has_obf = bool(_OBFUS_RE.search(text))
    if has_kw and has_obf:
        # Reuse vbscript literal decoders for common VBA string constructions.
        techniques = vbscript.detect(text)
        if "chr" in techniques or "base64" in techniques or "hex" in techniques or "string_concatenation" in techniques:
            return [f"vba_{t}" if not t.startswith("vba_") else t for t in techniques]
    return []


def decode(text: str, guard) -> list[tuple[str, str, DeobfuscationStatus, str | None, list[str]]]:
    # VBA shares literal Chr/Base64/hex/concat patterns with VBScript; keep static-only.
    raw = vbscript.decode(text, guard)
    return [(f"vba_{tech}" if not tech.startswith("vba_") else tech, out, status, loc, warnings) for tech, out, status, loc, warnings in raw]


def _load_parser():
    """The oletools parser class, or raise :class:`VbaExtractionUnavailable`."""
    try:
        from oletools.olevba3 import VBA_Parser
    except Exception as exc:  # noqa: BLE001 - optional dependency
        raise VbaExtractionUnavailable("VBA parser library is unavailable") from exc
    return VBA_Parser


def _ooxml_vba_project_present(file_path: Path) -> bool | None:
    """Whether the OPC package itself carries a VBA project.

    The package is the evidence: a ``vbaProject.bin`` part under the Word,
    Excel or PowerPoint tree. ``None`` means the package could not be
    inspected, which is a different answer from "no project".
    """
    try:
        from malguard.analyzers.ooxml.package import inspect_package

        summary = inspect_package(Path(file_path))
    except Exception:  # noqa: BLE001 - inspection is best effort
        return None
    if not summary.package_readable:
        return None
    return bool(summary.has_vba_project)


def _fallback_without_parser(
    file_path: Path, *, prefix: str, reason: VbaExtractionUnavailable
) -> VbaExtraction:
    """Answer from the package when the parser cannot, else re-raise.

    An OOXML package names its VBA project as a member, so the membership
    itself answers "is there a project" without the parser. A project that is
    present but uninspected is reported as present *and* incomplete -- never
    as source that was not extracted, and never as "no macros".
    """
    if prefix == "ooxml":
        present = _ooxml_vba_project_present(file_path)
        if present is False:
            return VbaExtraction(macros_present=False)
        if present is True:
            return VbaExtraction(
                macros_present=True,
                incomplete_reason=(
                    "VBA project is present in the package but its source "
                    f"could not be inspected: {reason}"
                ),
            )
        raise VbaExtractionUnavailable(
            "OOXML package could not be read; VBA presence could not be determined",
            malformed=True,
        )
    if prefix == "ole":
        # The compound file's own directory names its VBA storage/streams, so
        # membership answers "is there a project" without the parser. Without
        # this branch a macro-free OLE file was reported as an incomplete
        # inspection merely because the optional parser library is absent.
        present = _ole_vba_project_present(file_path)
        if present is False:
            return VbaExtraction(macros_present=False)
        if present is True:
            return VbaExtraction(
                macros_present=True,
                incomplete_reason=(
                    "VBA project is present in the compound file but its "
                    f"source could not be inspected: {reason}"
                ),
            )
        raise VbaExtractionUnavailable(
            "compound-file directory is unreadable; VBA presence could not be determined",
            malformed=True,
        )
    raise reason


def _ole_vba_project_present(file_path: Path) -> bool | None:
    """Whether the OLE/CFB directory names a VBA project, or ``None`` if unknown.

    Reads only the bounded analysis window and the document feature module's
    single CFB directory walker; no stream body is decoded and nothing is
    executed.
    """
    from malguard.ml.document_features import (
        ANALYSIS_WINDOW,
        _ole_directory_inventory,
    )

    try:
        with file_path.open("rb") as handle:
            window = handle.read(ANALYSIS_WINDOW)
    except OSError:
        return None
    inventory = _ole_directory_inventory(window)
    if inventory is None:
        return None
    streams, storages, _saw_root = inventory
    names = set(streams) | set(storages)
    return any(
        marker in name
        for name in names
        for marker in ("_vba_project_cur", "_vba_project", "vba", "macros")
    )


def _project_present(file_path: Path, *, prefix: str) -> bool:
    """Whether the container itself names a VBA project."""
    probe = _ooxml_vba_project_present if prefix == "ooxml" else _ole_vba_project_present
    try:
        return probe(file_path) is True
    except Exception:  # noqa: BLE001 - membership is best effort
        return False


def _extract(file_path: Path, *, prefix: str) -> VbaExtraction:
    """Extract VBA source without executing it.

    Raises :class:`VbaExtractionUnavailable` when neither the parser nor the
    package itself can answer; returns ``macros_present=False`` only when the
    package says there is no VBA project.
    """
    try:
        VBA_Parser = _load_parser()
    except VbaExtractionUnavailable as exc:
        return _fallback_without_parser(file_path, prefix=prefix, reason=exc)
    try:
        parser = VBA_Parser(str(file_path))
    except Exception:  # noqa: BLE001 - parser-level open failure
        return _fallback_without_parser(
            file_path,
            prefix=prefix,
            reason=VbaExtractionUnavailable(
                "VBA parser could not open the package"
            ),
        )
    try:
        try:
            macros_present = bool(parser.detect_vba_macros())
        except Exception as exc:
            raise VbaExtractionUnavailable("VBA macro detection failed") from exc
        if not macros_present:
            # The parser found nothing, but it is not the only witness: an OOXML
            # package or a compound file names its VBA project as a member. When
            # membership says a project is there and the parser could not read
            # it, the honest answer is "present, source unreadable" -- not
            # "absent", which is a false statement about the file.
            present = _project_present(file_path, prefix=prefix)
            if present:
                return VbaExtraction(
                    macros_present=True,
                    incomplete_reason=(
                        "VBA project is present in the package but the parser "
                        "could not read its source"
                    ),
                    inspected=True,
                )
            return VbaExtraction(macros_present=False, inspected=True)

        streams: list[tuple[str, str]] = []
        try:
            for subfilename, stream_path, vba_filename, vba_code in parser.extract_macros():
                if not vba_code:
                    continue
                loc = (
                    f"{prefix}:{subfilename or 'vba'}:{stream_path or ''}:"
                    f"{vba_filename or 'macro'}"
                )
                streams.append((loc, str(vba_code)))
        except Exception as exc:
            raise VbaExtractionUnavailable(
                "VBA macro source extraction failed"
            ) from exc
        if not streams:
            return VbaExtraction(
                macros_present=True,
                incomplete_reason=(
                    "VBA project detected but no macro source was extracted"
                ),
                inspected=True,
            )
        return VbaExtraction(
            macros_present=True, streams=tuple(streams), inspected=True
        )
    finally:
        try:
            parser.close()
        except Exception:
            pass


def extract_ooxml_vba(file_path: Path) -> VbaExtraction:
    """Inspect an OOXML package for VBA source without executing it."""
    return _extract(file_path, prefix="ooxml")


def extract_legacy_office_vba(file_path: Path) -> VbaExtraction:
    """Inspect a legacy OLE Office file for VBA source without executing it."""
    return _extract(file_path, prefix="ole")
