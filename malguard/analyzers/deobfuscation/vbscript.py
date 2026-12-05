from __future__ import annotations

import base64
import binascii
import re

from .models import DeobfuscationStatus

_CHR_SEQ_RE = re.compile(r"(?i)(?:chrw?\(\s*\d{1,5}\s*\))(?:\s*(?:&|\+)\s*chrw?\(\s*\d{1,5}\s*\)){2,}")
_B64_RE = re.compile(r"\b([A-Za-z0-9+/]{16,}={0,2})\b")
_QUOTED_B64_RE = re.compile(r"['\"]([A-Za-z0-9+/]{4,}={0,2})['\"]")
_HEX_RE = re.compile(r"((?:&H|0x)[0-9A-Fa-f]{2}(?:[\s,]+(?:&H|0x)?[0-9A-Fa-f]{2}){2,})", re.I)
_CONCAT_RE = re.compile(r"(?:\"[^\"]{0,200}\"|'[^']{0,200}')(?:\s*[&+]\s*(?:\"[^\"]{0,200}\"|'[^']{0,200}')){1,}")


def detect(text: str) -> list[str]:
    techniques = []
    if "chr(" in text.lower() or "chrw(" in text.lower():
        techniques.append("chr")
    if _B64_RE.search(text) or _QUOTED_B64_RE.search(text):
        techniques.append("base64")
    if _HEX_RE.search(text):
        techniques.append("hex")
    if _CONCAT_RE.search(text):
        techniques.append("string_concatenation")
    return techniques


def decode(text: str, guard) -> list[tuple[str, str, DeobfuscationStatus, str | None, list[str]]]:
    m = _CHR_SEQ_RE.search(text)
    if m and guard.can_attempt():
        decoded = _decode_chr(m.group(0))
        if decoded:
            return [("chr", decoded, DeobfuscationStatus.SUCCESS, f"offset:{m.start()}", [])]
        return [("chr", m.group(0), DeobfuscationStatus.UNSUPPORTED, f"offset:{m.start()}", ["non-literal or unsafe Chr arguments"])]

    m = _CONCAT_RE.search(text)
    if m and guard.can_attempt():
        decoded = _decode_concat(m.group(0))
        if decoded != m.group(0):
            return [("string_concatenation", decoded, DeobfuscationStatus.SUCCESS, f"offset:{m.start()}", [])]

    m = _QUOTED_B64_RE.search(text) or _B64_RE.search(text)
    if m and guard.can_attempt():
        decoded = _decode_b64(m.group(1))
        if decoded:
            return [("base64", decoded, DeobfuscationStatus.SUCCESS, f"offset:{m.start()}", [])]

    m = _HEX_RE.search(text)
    if m and guard.can_attempt():
        decoded = _decode_hex(m.group(1))
        if decoded:
            return [("hex", decoded, DeobfuscationStatus.SUCCESS, f"offset:{m.start()}", [])]
    return []


def _decode_chr(expr: str) -> str | None:
    nums = [int(n) for n in re.findall(r"chrw?\(\s*(\d{1,5})\s*\)", expr, re.I)]
    if not nums:
        return None
    out = []
    for n in nums:
        if n in (9, 10, 13) or 32 <= n <= 0xD7FF or 0xE000 <= n <= 0xFFFF:
            out.append(chr(n))
        else:
            return None
    text = "".join(out)
    return text if text.strip() else None


def _decode_concat(expr: str) -> str:
    parts = re.findall(r'"([^"]{0,200})"|\'([^\']{0,200})\'', expr)
    return "".join(a or b for a, b in parts)


def _decode_b64(payload: str) -> str | None:
    try:
        raw = base64.b64decode(payload, validate=False)
    except (binascii.Error, ValueError):
        return None
    for enc in ("utf-8", "latin-1"):
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        printable = sum(ch == "\n" or ch == "\r" or ch == "\t" or ord(ch) >= 32 for ch in text)
        if printable / max(len(text), 1) < 0.85:
            continue
        cleaned = "".join(ch for ch in text if ch == "\n" or ch == "\r" or ch == "\t" or ord(ch) >= 32).strip()
        if cleaned:
            return cleaned
    return None


def _decode_hex(payload: str) -> str | None:
    parts = re.findall(r"[0-9A-Fa-f]{2}", payload.replace("&H", "").replace("0x", ""))
    if not parts:
        return None
    try:
        raw = bytes(int(p, 16) for p in parts)
    except ValueError:
        return None
    for enc in ("utf-8", "latin-1"):
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        cleaned = "".join(ch for ch in text if ch == "\n" or ch == "\r" or ch == "\t" or ord(ch) >= 32).strip()
        if cleaned:
            return cleaned
    return None
