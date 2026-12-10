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


@dataclass(frozen=True)
class VbaExtraction:
    """What package inspection could establish about VBA macros."""

    macros_present: bool
    streams: tuple[tuple[str, str], ...] = ()
    #: Set when the parser saw a VBA project but could not recover its source.
    incomplete_reason: str | None = None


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


def _extract(file_path: Path, *, prefix: str) -> VbaExtraction:
    """Extract VBA source without executing it.

    Raises :class:`VbaExtractionUnavailable` when the parser cannot answer;
    returns ``macros_present=False`` only when the package itself says there
    is no VBA project.
    """
    try:
        from oletools.olevba3 import VBA_Parser
    except Exception as exc:
        raise VbaExtractionUnavailable("VBA parser library is unavailable") from exc
    try:
        parser = VBA_Parser(str(file_path))
    except Exception as exc:
        raise VbaExtractionUnavailable(
            "VBA parser could not open the package"
        ) from exc
    try:
        try:
            macros_present = bool(parser.detect_vba_macros())
        except Exception as exc:
            raise VbaExtractionUnavailable("VBA macro detection failed") from exc
        if not macros_present:
            return VbaExtraction(macros_present=False)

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
            )
        return VbaExtraction(macros_present=True, streams=tuple(streams))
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
