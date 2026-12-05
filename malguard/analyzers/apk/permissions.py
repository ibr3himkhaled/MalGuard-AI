"""Structured Android permission evidence.

The old APK path kept only two integers: how many permissions were declared and
how many of those matched a hard-coded "dangerous" set. That cannot explain a
score, and it silently conflated a manifest declaration with runtime use.

This module reads the manifest declaration (bounded, no extraction) and returns
one record per unique permission: the full name, a short display name, the
MalGuard sensitivity category, whether the conservative sensitivity policy
matches it, whether it is a vendor/custom permission, the SDK context, and the
``maxSdkVersion`` when the manifest declares one.

Hard rules:

* A declared permission is **not** evidence that it was granted or used. The
  wording everywhere keeps "declared/requested" distinct from "granted/used".
* Unknown/custom permission names are preserved, never dropped.
* Duplicates are removed by full name while keeping manifest order.
* The parser is bounded: a fixed manifest read limit, chunk-count/offset
  validation, and no extraction to disk. It handles compiled binary AXML and a
  plain-text manifest (the form used by synthetic fixtures); an unreadable
  manifest yields an empty, explicitly unparsed result, never invented names.
"""

from __future__ import annotations

import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Iterable

#: MalGuard's conservative sensitivity policy. ``INTERNET`` and
#: ``ACCESS_NETWORK_STATE`` are Android "normal" permissions, but they are kept
#: here because this repository has always treated them as worth explaining.
#: The flag is a policy statement, not a claim about Android's runtime grant.
PERMISSION_CATEGORIES: dict[str, str] = {
    "android.permission.READ_SMS": "sms",
    "android.permission.SEND_SMS": "sms",
    "android.permission.RECEIVE_SMS": "sms",
    "android.permission.RECEIVE_MMS": "sms",
    "android.permission.CALL_PHONE": "phone",
    "android.permission.CALL_PRIVILEGED": "phone",
    "android.permission.PROCESS_OUTGOING_CALLS": "phone",
    "android.permission.READ_CALL_LOG": "phone",
    "android.permission.WRITE_CALL_LOG": "phone",
    "android.permission.READ_PHONE_STATE": "phone",
    "android.permission.ANSWER_PHONE_CALLS": "phone",
    "android.permission.READ_CONTACTS": "contacts",
    "android.permission.WRITE_CONTACTS": "contacts",
    "android.permission.GET_ACCOUNTS": "contacts",
    "android.permission.ACCESS_FINE_LOCATION": "location",
    "android.permission.ACCESS_COARSE_LOCATION": "location",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "location",
    "android.permission.RECORD_AUDIO": "microphone",
    "android.permission.CAMERA": "camera",
    "android.permission.INTERNET": "network",
    "android.permission.ACCESS_NETWORK_STATE": "network",
    "android.permission.CHANGE_NETWORK_STATE": "network",
    "android.permission.ACCESS_WIFI_STATE": "network",
    "android.permission.CHANGE_WIFI_STATE": "network",
    "android.permission.READ_EXTERNAL_STORAGE": "storage",
    "android.permission.WRITE_EXTERNAL_STORAGE": "storage",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "storage",
    "android.permission.READ_MEDIA_IMAGES": "storage",
    "android.permission.READ_MEDIA_VIDEO": "storage",
    "android.permission.READ_MEDIA_AUDIO": "storage",
    "android.permission.INSTALL_PACKAGES": "packages",
    "android.permission.DELETE_PACKAGES": "packages",
    "android.permission.REQUEST_INSTALL_PACKAGES": "packages",
    "android.permission.REQUEST_DELETE_PACKAGES": "packages",
    "android.permission.SYSTEM_ALERT_WINDOW": "system",
    "android.permission.GET_TASKS": "system",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "accessibility",
    "android.permission.PACKAGE_USAGE_STATS": "system",
    "android.permission.WRITE_SETTINGS": "system",
    "android.permission.RECEIVE_BOOT_COMPLETED": "system",
    "android.permission.READ_CALENDAR": "calendar",
    "android.permission.WRITE_CALENDAR": "calendar",
}

DANGEROUS_PERMISSIONS: frozenset[str] = frozenset(PERMISSION_CATEGORIES)

ANDROID_PERMISSION_PREFIX = "android.permission."

#: Bound for one manifest payload read. The structural validator uses the same
#: order of magnitude; nothing here extracts or executes package code.
MANIFEST_READ_BOUND = 2 * 1024 * 1024
_MAX_CHUNKS = 20_000
_MAX_ATTRIBUTES_PER_ELEMENT = 64

_RES_XML = 0x0003
_RES_STRING_POOL = 0x0001
_RES_XML_START_ELEMENT = 0x0102
_RES_XML_RESOURCE_MAP = 0x0180
_TYPE_STRING = 0x03
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11

_ANDROID_NS = "http://schemas.android.com/apk/res/android"
_USES_PERMISSION_TAGS = ("uses-permission", "uses-permission-sdk-23")


@dataclass(frozen=True)
class PermissionRecord:
    """One declared permission, with the context needed to explain it."""

    name: str
    short_name: str
    category: str
    dangerous: bool
    custom: bool
    source: str = "AndroidManifest.xml"
    max_sdk_version: int | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "short_name": self.short_name,
            "category": self.category,
            "dangerous": self.dangerous,
            "custom": self.custom,
            "source": self.source,
            "max_sdk_version": self.max_sdk_version,
            "min_sdk": self.min_sdk,
            "target_sdk": self.target_sdk,
        }


@dataclass
class ManifestPermissions:
    """The permission declarations read from one manifest.

    ``parsed`` is the honesty bit: ``False`` means the manifest could not be
    read or understood, so the empty list is "unknown", not "no permissions".
    """

    permissions: list[PermissionRecord] = field(default_factory=list)
    min_sdk: int | None = None
    target_sdk: int | None = None
    parsed: bool = False
    reason: str | None = None


def classify_permission(
    name: str,
    *,
    max_sdk_version: int | None = None,
    min_sdk: int | None = None,
    target_sdk: int | None = None,
    source: str = "AndroidManifest.xml",
) -> PermissionRecord:
    """Normalise one permission name and attach its sensitivity policy."""
    full = str(name or "").strip()
    short = full.rsplit(".", 1)[-1] if full else ""
    custom = bool(full) and not full.startswith(ANDROID_PERMISSION_PREFIX)
    category = PERMISSION_CATEGORIES.get(full)
    if category is None:
        category = "custom" if custom else "unknown"
    return PermissionRecord(
        name=full,
        short_name=short,
        category=category,
        dangerous=full in DANGEROUS_PERMISSIONS,
        custom=custom,
        source=source,
        max_sdk_version=max_sdk_version,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
    )


def classify_permissions(
    entries: Iterable[Any],
    *,
    min_sdk: int | None = None,
    target_sdk: int | None = None,
    source: str = "AndroidManifest.xml",
) -> list[PermissionRecord]:
    """Dedupe by full name, preserve manifest order, classify each permission."""
    records: list[PermissionRecord] = []
    seen: set[str] = set()
    for entry in entries:
        if isinstance(entry, dict):
            name = str(entry.get("name") or "").strip()
            max_sdk = _as_int(entry.get("max_sdk_version"))
        else:
            name = str(entry or "").strip()
            max_sdk = None
        if not name or name in seen:
            continue
        seen.add(name)
        records.append(
            classify_permission(
                name,
                max_sdk_version=max_sdk,
                min_sdk=min_sdk,
                target_sdk=target_sdk,
                source=source,
            )
        )
    return records


def parse_manifest_permissions(payload: bytes | None) -> ManifestPermissions:
    """Read ``uses-permission`` declarations from a bounded manifest payload.

    Binary AXML is parsed directly; a plain XML manifest (fixtures and some
    rebuilt packages) goes through the standard library parser. Any structural
    problem is reported as ``parsed=False`` rather than as "no permissions".
    """
    if not payload:
        return ManifestPermissions(parsed=False, reason="manifest payload missing")
    if len(payload) > MANIFEST_READ_BOUND:
        return ManifestPermissions(
            parsed=False, reason="manifest exceeds the bounded read limit"
        )
    if payload.startswith(b"\x03\x00\x08\x00"):
        try:
            entries, min_sdk, target_sdk = _parse_axml(payload)
        except (struct.error, IndexError, ValueError) as exc:
            return ManifestPermissions(
                parsed=False, reason=f"AXML parse failed: {type(exc).__name__}"
            )
    else:
        try:
            entries, min_sdk, target_sdk = _parse_text_xml(payload)
        except (ET.ParseError, ValueError) as exc:
            return ManifestPermissions(
                parsed=False, reason=f"XML parse failed: {type(exc).__name__}"
            )

    records = classify_permissions(
        entries, min_sdk=min_sdk, target_sdk=target_sdk
    )
    return ManifestPermissions(
        permissions=records,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        parsed=True,
    )


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _parse_text_xml(payload: bytes) -> tuple[list[dict[str, Any]], int | None, int | None]:
    root = ET.fromstring(payload)
    entries: list[dict[str, Any]] = []
    min_sdk: int | None = None
    target_sdk: int | None = None
    for element in root.iter():
        tag = element.tag.rsplit("}", 1)[-1]
        if tag == "uses-sdk":
            min_sdk = _as_int(_android_attr(element, "minSdkVersion"))
            target_sdk = _as_int(_android_attr(element, "targetSdkVersion"))
        elif tag in _USES_PERMISSION_TAGS:
            name = _android_attr(element, "name")
            if name:
                entries.append(
                    {
                        "name": name,
                        "max_sdk_version": _as_int(
                            _android_attr(element, "maxSdkVersion")
                        ),
                    }
                )
    return entries, min_sdk, target_sdk


def _android_attr(element: ET.Element, name: str) -> str | None:
    value = element.get(f"{{{_ANDROID_NS}}}{name}")
    if value is None:
        value = element.get(name)
    return value


def _parse_axml(
    payload: bytes,
) -> tuple[list[dict[str, Any]], int | None, int | None]:
    """Minimal, bounded AXML reader for manifest declarations.

    Only the string pool and start-element chunks are interpreted. Unknown
    chunks are skipped by their declared size. No resource, DEX, or nested
    archive is touched.
    """
    strings: list[str] = []
    entries: list[dict[str, Any]] = []
    min_sdk: int | None = None
    target_sdk: int | None = None
    pos = 8  # file header
    size = len(payload)
    chunks = 0
    while pos + 8 <= size and chunks < _MAX_CHUNKS:
        chunks += 1
        chunk_type = struct.unpack_from("<H", payload, pos)[0]
        header_size = struct.unpack_from("<H", payload, pos + 2)[0]
        chunk_size = struct.unpack_from("<I", payload, pos + 4)[0]
        if chunk_size < 8 or pos + chunk_size > size:
            break
        if chunk_type == _RES_STRING_POOL:
            strings = _read_string_pool(payload, pos, header_size, chunk_size)
        elif chunk_type == _RES_XML_START_ELEMENT:
            tag, attrs = _read_start_element(payload, pos, header_size, chunk_size, strings)
            if tag in _USES_PERMISSION_TAGS:
                name = attrs.get("name")
                if isinstance(name, str) and name:
                    entries.append(
                        {
                            "name": name,
                            "max_sdk_version": _as_int(attrs.get("maxSdkVersion")),
                        }
                    )
            elif tag == "uses-sdk":
                min_sdk = _as_int(attrs.get("minSdkVersion"))
                target_sdk = _as_int(attrs.get("targetSdkVersion"))
        elif chunk_type == _RES_XML_RESOURCE_MAP:
            pass
        pos += chunk_size
    return entries, min_sdk, target_sdk


def _read_string_pool(
    payload: bytes, pos: int, header_size: int, chunk_size: int
) -> list[str]:
    string_count = struct.unpack_from("<I", payload, pos + 8)[0]
    flags = struct.unpack_from("<I", payload, pos + 16)[0]
    strings_start = struct.unpack_from("<I", payload, pos + 20)[0]
    utf8 = bool(flags & 0x100)
    offsets_at = pos + header_size
    data_at = pos + strings_start
    chunk_end = pos + chunk_size
    strings: list[str] = []
    for index in range(string_count):
        offset_slot = offsets_at + index * 4
        if offset_slot + 4 > chunk_end:
            break
        offset = struct.unpack_from("<I", payload, offset_slot)[0]
        cursor = data_at + offset
        if cursor < data_at or cursor >= chunk_end:
            strings.append("")
            continue
        try:
            if utf8:
                length = payload[cursor]
                cursor += 1
                if length & 0x80:
                    length = ((length & 0x7F) << 8) | payload[cursor]
                    cursor += 1
                end = cursor + length
                if end > chunk_end:
                    strings.append("")
                    continue
                strings.append(payload[cursor:end].decode("utf-8", "replace"))
            else:
                length = struct.unpack_from("<H", payload, cursor)[0]
                cursor += 2
                if length & 0x8000:
                    length = ((length & 0x7FFF) << 16) | struct.unpack_from(
                        "<H", payload, cursor
                    )[0]
                    cursor += 2
                end = cursor + length * 2
                if end > chunk_end:
                    strings.append("")
                    continue
                strings.append(
                    payload[cursor:end].decode("utf-16-le", "replace")
                )
        except (struct.error, IndexError):
            strings.append("")
    return strings


def _read_start_element(
    payload: bytes,
    pos: int,
    header_size: int,
    chunk_size: int,
    strings: list[str],
) -> tuple[str, dict[str, Any]]:
    """Return the element tag and its resolved attributes."""
    if header_size < 16 or pos + 36 > len(payload):
        return "", {}
    name_index = struct.unpack_from("<I", payload, pos + 20)[0]
    tag = _string_at(strings, name_index)
    attr_start = struct.unpack_from("<H", payload, pos + 24)[0]
    attr_size = struct.unpack_from("<H", payload, pos + 26)[0]
    attr_count = struct.unpack_from("<H", payload, pos + 28)[0]
    if attr_size < 20:
        return tag, {}
    attributes_at = pos + 16 + attr_start
    end = pos + chunk_size
    resolved: dict[str, Any] = {}
    for index in range(min(attr_count, _MAX_ATTRIBUTES_PER_ELEMENT)):
        cursor = attributes_at + index * attr_size
        if cursor + 20 > end:
            break
        attr_name = _string_at(strings, struct.unpack_from("<I", payload, cursor + 4)[0])
        if not attr_name:
            continue
        data_type = payload[cursor + 15]
        data = struct.unpack_from("<I", payload, cursor + 16)[0]
        if data_type == _TYPE_STRING:
            resolved[attr_name] = _string_at(strings, data)
        elif data_type in (_TYPE_INT_DEC, _TYPE_INT_HEX):
            resolved[attr_name] = struct.unpack_from("<i", payload, cursor + 16)[0]
        else:
            raw_index = struct.unpack_from("<I", payload, cursor + 8)[0]
            resolved[attr_name] = _string_at(strings, raw_index)
    return tag, resolved


def _string_at(strings: list[str], index: int) -> str:
    if 0 <= index < len(strings):
        return strings[index]
    return ""


__all__ = [
    "ANDROID_PERMISSION_PREFIX",
    "DANGEROUS_PERMISSIONS",
    "MANIFEST_READ_BOUND",
    "ManifestPermissions",
    "PERMISSION_CATEGORIES",
    "PermissionRecord",
    "classify_permission",
    "classify_permissions",
    "parse_manifest_permissions",
]
