from __future__ import annotations

import base64
import binascii
import re

from .models import DeobfuscationStatus

_ENC_RE = re.compile(
    r"(?is)(?:-|/)(?:enc(?:odedcommand)?|ec)\s+(?:\"([A-Za-z0-9+/=]+)\"|'([A-Za-z0-9+/=]+)'|([A-Za-z0-9+/=]+))"
)
_BASE64_RE = re.compile(r"\b([A-Za-z0-9+/]{16,}={0,2})\b")
_HEX_RE = re.compile(r"\b(?:0x[0-9a-fA-F]{2}(?:[\s,]+(?:0x)?[0-9a-fA-F]{2}){2,}|[0-9a-fA-F]{2}(?:[\s,]+[0-9a-fA-F]{2}){7,})\b")
_CONCAT_RE = re.compile(r"(?:\"[^\"]{0,200}\"|'[^']{0,200}')(?:\s*[+&]\s*(?:\"[^\"]{0,200}\"|'[^']{0,200}')){1,}")
_CHARCODE_RE = re.compile(r"\[char\]\s*(\d{1,3})(?:\s*[+,\s]+\s*\[char\]\s*(\d{1,3})){2,}", re.I)


def detect(text: str) -> list[str]:
    techniques = []
    if _ENC_RE.search(text):
        techniques.append("powershell_encoded_command")
    if "frombase64string" in text.lower() or _BASE64_RE.search(text):
        techniques.append("base64")
    if _HEX_RE.search(text):
        techniques.append("hex")
    if _CONCAT_RE.search(text):
        techniques.append("string_concatenation")
    if "[char]" in text.lower() or _CHARCODE_RE.search(text):
        techniques.append("char_code")
    return techniques


def decode(text: str, guard) -> list[tuple[str, str, DeobfuscationStatus, str | None, list[str]]]:
    results = []
    for m in _ENC_RE.finditer(text):
        if not guard.can_attempt():
            break
        payload = next(g for g in m.groups() if g)
        loc = f"offset:{m.start()}"
        decoded, warnings = _decode_ps_b64(payload)
        if decoded is None:
            results.append(("powershell_encoded_command", payload, DeobfuscationStatus.UNSUPPORTED, loc, warnings))
        else:
            results.append(("powershell_encoded_command", decoded, DeobfuscationStatus.SUCCESS, loc, warnings))
    if results:
        return results

    # Generic base64 literals - only decode when printable-ish and meaningful.
    for m in _BASE64_RE.finditer(text):
        if not guard.can_attempt():
            break
        payload = m.group(1)
        if len(payload) % 4 == 1:
            continue
        decoded, warnings = _decode_generic_b64(payload)
        if decoded:
            results.append(("base64", decoded, DeobfuscationStatus.SUCCESS, f"offset:{m.start()}", warnings))
            break

    if not results:
        m = _HEX_RE.search(text)
        if m and guard.can_attempt():
            decoded = _decode_hex(m.group(0))
            if decoded:
                results.append(("hex", decoded, DeobfuscationStatus.SUCCESS, f"offset:{m.start()}", []))
            else:
                results.append(("hex", m.group(0), DeobfuscationStatus.UNSUPPORTED, f"offset:{m.start()}", ["hex sequence not safely decodable"]))

    if not results:
        m = _CONCAT_RE.search(text)
        if m and guard.can_attempt():
            decoded = _decode_concat(m.group(0))
            if decoded != m.group(0):
                results.append(("string_concatenation", decoded, DeobfuscationStatus.SUCCESS, f"offset:{m.start()}", []))
    if not results:
        m = re.search(r"(?i)(?:\[char\]\s*\d{1,3})(?:\s*[+,\s]+\s*(?:\[char\]\s*\d{1,3})){2,}", text)
        if m and guard.can_attempt():
            decoded = _decode_charcode(m.group(0))
            if decoded:
                results.append(("char_code", decoded, DeobfuscationStatus.SUCCESS, f"offset:{m.start()}", []))
    return results


def _decode_ps_b64(payload: str) -> tuple[str | None, list[str]]:
    warnings = []
    try:
        raw = base64.b64decode(payload, validate=False)
    except (binascii.Error, ValueError):
        return None, ["invalid base64 payload"]
    for enc in ("utf-16le", "utf-8", "latin-1"):
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        text = text.replace("\x00", "") if enc != "utf-16le" else text
        cleaned = "".join(ch for ch in text if ch == "\n" or ch == "\r" or ch == "\t" or ord(ch) >= 32)
        if cleaned.strip():
            if enc != "utf-16le":
                warnings.append(f"decoded as {enc}")
            return cleaned, warnings
    return None, ["decoded bytes not printable text"]


def _decode_generic_b64(payload: str) -> tuple[str | None, list[str]]:
    padded = payload + "=" * (-len(payload) % 4)
    try:
        raw = base64.b64decode(padded, validate=False)
    except (binascii.Error, ValueError):
        return None, []
    if not raw:
        return None, []
    # Prefer utf-16le only when NUL pattern is strong; otherwise utf-8 first.
    encodings = ("utf-8", "latin-1")
    if raw.count(b"\x00") >= max(2, len(raw) // 4):
        encodings = ("utf-16le", "utf-8", "latin-1")
    for enc in encodings:
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        printable = sum(ch == "\n" or ch == "\r" or ch == "\t" or ord(ch) >= 32 for ch in text)
        if printable / max(len(text), 1) < 0.85:
            continue
        cleaned = "".join(ch for ch in text if ch == "\n" or ch == "\r" or ch == "\t" or ord(ch) >= 32).strip()
        if len(cleaned) < 4:
            continue
        return cleaned, ([] if enc == "utf-8" else [f"decoded as {enc}"])
    return None, []


def _decode_hex(payload: str) -> str | None:
    parts = re.findall(r"[0-9a-fA-F]{2}", payload)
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


def _decode_concat(expr: str) -> str:
    parts = re.findall(r'"([^"]{0,200})"|\'([^\']{0,200})\'', expr)
    return "".join(a or b for a, b in parts)


def _decode_charcode(expr: str) -> str | None:
    nums = [int(n) for n in re.findall(r"\[char\]\s*(\d{1,3})", expr, re.I)]
    if not nums:
        return None
    chars = []
    for n in nums:
        if n == 9 or n == 10 or n == 13 or 32 <= n <= 126 or n >= 160:
            chars.append(chr(n))
        else:
            return None
    return "".join(chars)
