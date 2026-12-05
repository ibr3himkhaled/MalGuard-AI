from __future__ import annotations

import base64
import binascii
import hashlib
import re
from pathlib import Path

from . import vbscript
from .models import DeobfuscationResult, DeobfuscationStatus, DecodingLayer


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


def extract_ooxml_vba(file_path: Path) -> list[tuple[str, str]]:
    """Return list of (location, vba_source) from OOXML without executing."""
    try:
        from oletools.olevba3 import VBA_Parser
    except Exception:
        return []
    try:
        parser = VBA_Parser(str(file_path))
    except Exception:
        return []
    try:
        if not parser.detect_vba_macros():
            return []
        streams = []
        for subfilename, stream_path, vba_filename, vba_code in parser.extract_macros():
            if not vba_code:
                continue
            loc = f"ooxml:{subfilename or 'vba'}:{stream_path or ''}:{vba_filename or 'macro'}"
            streams.append((loc, str(vba_code)))
        return streams
    finally:
        try:
            parser.close()
        except Exception:
            pass


def extract_legacy_office_vba(file_path: Path) -> list[tuple[str, str]]:
    try:
        from oletools.olevba3 import VBA_Parser
    except Exception:
        return []
    try:
        parser = VBA_Parser(str(file_path))
    except Exception:
        return []
    try:
        if not parser.detect_vba_macros():
            return []
        streams = []
        for subfilename, stream_path, vba_filename, vba_code in parser.extract_macros():
            if not vba_code:
                continue
            loc = f"ole:{subfilename or 'vba'}:{stream_path or ''}:{vba_filename or 'macro'}"
            streams.append((loc, str(vba_code)))
        return streams
    finally:
        try:
            parser.close()
        except Exception:
            pass
