from __future__ import annotations

import base64
import binascii
import re

from .models import DeobfuscationStatus

_FROMCHARCODE_RE = re.compile(
    r"String\.fromCharCode\(\s*([0-9,\s+xXuUlLa-fA-F]+)\s*\)",
    re.I,
)
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
_UNICODE_ESCAPE_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}){4,}")
_B64_RE = re.compile(r"atob\(\s*['\"]([A-Za-z0-9+/=]{8,})['\"]\s*\)")
_LITERAL_B64_RE = re.compile(r"\b([A-Za-z0-9+/]{24,}={0,2})\b")
_CONCAT_RE = re.compile(r"(?:\"[^\"]{0,200}\"|'[^']{0,200}')(?:\s*\+\s*(?:\"[^\"]{0,200}\"|'[^']{0,200}')){2,}")


def detect(text: str) -> list[str]:
    techniques = []
    if _FROMCHARCODE_RE.search(text):
        techniques.append("string_fromcharcode")
    if _HEX_ESCAPE_RE.search(text):
        techniques.append("hex_escape")
    if _UNICODE_ESCAPE_RE.search(text):
        techniques.append("unicode_escape")
    if _B64_RE.search(text) or _LITERAL_B64_RE.search(text):
        techniques.append("base64")
    if _CONCAT_RE.search(text):
        techniques.append("string_concatenation")
    return techniques


def decode(text: str, guard) -> list[tuple[str, str, DeobfuscationStatus, str | None, list[str]]]:
    results = []
    m = _FROMCHARCODE_RE.search(text)
    if m and guard.can_attempt():
        decoded = _decode_fromcharcode(m.group(1))
        if decoded is not None:
            results.append(("string_fromcharcode", decoded, DeobfuscationStatus.SUCCESS, f"offset:{m.start()}", []))
        else:
            results.append(("string_fromcharcode", m.group(0), DeobfuscationStatus.UNSUPPORTED, f"offset:{m.start()}", ["non-literal or unsafe char codes"]))
        return results

    m = _B64_RE.search(text)
    if m and guard.can_attempt():
        decoded, warnings = _decode_b64(m.group(1))
        status = DeobfuscationStatus.SUCCESS if decoded is not None else DeobfuscationStatus.UNSUPPORTED
        results.append(("base64", decoded or m.group(0), status, f"offset:{m.start()}", warnings))
        return results

    m = _UNICODE_ESCAPE_RE.search(text)
    if m and guard.can_attempt():
        decoded = _decode_unicode_escapes(m.group(0))
        if decoded:
            results.append(("unicode_escape", decoded, DeobfuscationStatus.SUCCESS, f"offset:{m.start()}", []))
            return results
    m = _HEX_ESCAPE_RE.search(text)
    if m and guard.can_attempt():
        decoded = _decode_hex_escapes(m.group(0))
        if decoded:
            results.append(("hex_escape", decoded, DeobfuscationStatus.SUCCESS, f"offset:{m.start()}", []))
            return results

    m = _CONCAT_RE.search(text)
    if m and guard.can_attempt():
        decoded = _decode_concat(m.group(0))
        if decoded != m.group(0):
            results.append(("string_concatenation", decoded, DeobfuscationStatus.SUCCESS, f"offset:{m.start()}", []))
            return results

    m = _LITERAL_B64_RE.search(text)
    if m and guard.can_attempt():
        decoded, warnings = _decode_b64(m.group(1))
        if decoded:
            results.append(("base64", decoded, DeobfuscationStatus.SUCCESS, f"offset:{m.start()}", warnings))
    return results


def _parse_int(token: str) -> int | None:
    token = token.strip()
    if not token:
        return None
    try:
        if token.lower().startswith("0x"):
            return int(token, 16)
        return int(token, 10)
    except ValueError:
        return None


def _decode_fromcharcode(payload: str) -> str | None:
    nums = []
    for raw in payload.split(","):
        n = _parse_int(raw)
        if n is None or n < 0 or n > 0x10FFFF:
            return None
        nums.append(n)
    chars = []
    for n in nums:
        if n in (9, 10, 13) or 32 <= n <= 0xD7FF or 0xE000 <= n <= 0x10FFFF:
            chars.append(chr(n))
        else:
            return None
    out = "".join(chars)
    return out if out.strip() else None


def _decode_b64(payload: str) -> tuple[str | None, list[str]]:
    try:
        raw = base64.b64decode(payload, validate=False)
    except (binascii.Error, ValueError):
        return None, ["invalid base64 payload"]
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
            return cleaned, ([] if enc == "utf-8" else [f"decoded as {enc}"])
    return None, ["decoded bytes not printable text"]


def _decode_hex_escapes(payload: str) -> str | None:
    bytes_vals = [int(m.group(1), 16) for m in re.finditer(r"\\x([0-9a-fA-F]{2})", payload)]
    if not bytes_vals:
        return None
    try:
        text = bytes(bytes_vals).decode("utf-8")
    except UnicodeDecodeError:
        text = bytes(bytes_vals).decode("latin-1")
    cleaned = "".join(ch for ch in text if ch == "\n" or ch == "\r" or ch == "\t" or ord(ch) >= 32).strip()
    return cleaned or None


def _decode_unicode_escapes(payload: str) -> str | None:
    chars = [chr(int(m.group(1), 16)) for m in re.finditer(r"\\u([0-9a-fA-F]{4})", payload)]
    if not chars:
        return None
    text = "".join(chars)
    cleaned = "".join(ch for ch in text if ch == "\n" or ch == "\r" or ch == "\t" or ord(ch) >= 32).strip()
    return cleaned or None


def _decode_concat(expr: str) -> str:
    parts = re.findall(r'"([^"]{0,200})"|\'([^\']{0,200})\'', expr)
    return "".join(a or b for a, b in parts)
