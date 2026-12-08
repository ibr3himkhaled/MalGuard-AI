"""Structured Android permission evidence.

The old APK path kept only two integers: how many permissions were declared and
how many of those matched a hard-coded "dangerous" set. That cannot explain a
score, and it silently conflated a manifest declaration with runtime use.

This module reads the manifest declaration (bounded, no extraction) and returns
one record per unique permission: the full name, a short display name, the
Android protection level for the declared SDK range (normal, dangerous,
special access/app-op, signature/privileged, deprecated, custom or unknown), the
platform permission group, the SDK context, and the ``maxSdkVersion`` when the
manifest declares one. Nothing is inferred from a keyword in the name.

Hard rules:

* A declared permission is **not** evidence that it was granted or used. The
  wording everywhere keeps "declared/requested" distinct from "granted/used".
* Normal permissions are not dangerous and carry no risk points; special-access
  app-ops are assessed separately from runtime-dialog permissions.
* Unknown/custom permission names are preserved, never dropped, and never
  assumed dangerous.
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

#: Android protection levels used by this registry. ``special_access`` is the
#: app-op form (``signature|appop|pre23|preinstalled`` on the platform); it is
#: kept separate because it is enabled in Settings, not by a runtime dialog.
PROTECTION_LEVELS = (
    "normal",
    "dangerous",
    "signature",
    "signature_or_system",
    "special_access",
    "deprecated_or_ineffective",
    "custom",
    "unknown",
)


@dataclass(frozen=True)
class PermissionDefinition:
    """Platform metadata for one ``android.permission.*`` name.

    ``level`` is the platform protection level from the Android SDK manifest
    permission reference. ``deprecated_at_target_sdk`` /
    ``deprecated_at_min_sdk`` model releases where the request stops being
    honoured, so scoring reflects the declared SDK range instead of guessing
    from the name.
    """

    level: str
    group: str
    summary: str
    restricted: bool = False
    deprecated_at_target_sdk: int | None = None
    deprecated_at_min_sdk: int | None = None
    deprecation_note: str | None = None


#: The registry. Every entry names a real platform permission and its declared
#: protection level; nothing is inferred from a keyword in the name.
PERMISSION_REGISTRY: dict[str, PermissionDefinition] = {
    # Normal: granted at install, no runtime prompt.
    "android.permission.INTERNET": PermissionDefinition(
        "normal", "network", "Open network sockets."
    ),
    "android.permission.ACCESS_NETWORK_STATE": PermissionDefinition(
        "normal", "network", "Read network connectivity state."
    ),
    "android.permission.CHANGE_NETWORK_STATE": PermissionDefinition(
        "normal", "network", "Change network connectivity state."
    ),
    "android.permission.ACCESS_WIFI_STATE": PermissionDefinition(
        "normal", "network", "Read Wi-Fi state."
    ),
    "android.permission.CHANGE_WIFI_STATE": PermissionDefinition(
        "normal", "network", "Change Wi-Fi state."
    ),
    "android.permission.RECEIVE_BOOT_COMPLETED": PermissionDefinition(
        "normal", "system", "Receive the boot-completed broadcast."
    ),
    "android.permission.FOREGROUND_SERVICE": PermissionDefinition(
        "normal", "system", "Run a foreground service."
    ),
    "android.permission.VIBRATE": PermissionDefinition(
        "normal", "device", "Control the vibrator."
    ),
    "android.permission.WAKE_LOCK": PermissionDefinition(
        "normal", "device", "Keep the CPU or screen awake."
    ),
    "android.permission.SET_ALARM": PermissionDefinition(
        "normal", "system", "Set an exact alarm (legacy name)."
    ),
    "android.permission.REQUEST_DELETE_PACKAGES": PermissionDefinition(
        "normal", "packages", "Request deletion of a package."
    ),
    "android.permission.QUERY_ALL_PACKAGES": PermissionDefinition(
        "normal", "packages", "Query installed packages (Play policy restricted).",
    ),
    "android.permission.USE_EXACT_ALARM": PermissionDefinition(
        "normal", "system", "Use exact alarms (API 33+, Play policy restricted)."
    ),
    # Dangerous runtime permissions.
    "android.permission.READ_PHONE_STATE": PermissionDefinition(
        "dangerous", "phone", "Read phone state and identity."
    ),
    "android.permission.READ_PHONE_NUMBERS": PermissionDefinition(
        "dangerous", "phone", "Read the device phone number."
    ),
    "android.permission.CALL_PHONE": PermissionDefinition(
        "dangerous", "phone", "Place a phone call."
    ),
    "android.permission.ANSWER_PHONE_CALLS": PermissionDefinition(
        "dangerous", "phone", "Answer incoming calls (API 26+)."
    ),
    "android.permission.PROCESS_OUTGOING_CALLS": PermissionDefinition(
        "dangerous",
        "phone",
        "Observe/redirect outgoing calls.",
        deprecated_at_min_sdk=29,
        deprecation_note="Deprecated in API 29; ignored on Android 10+.",
    ),
    "android.permission.RECEIVE_SMS": PermissionDefinition(
        "dangerous", "sms", "Receive SMS messages.", restricted=True
    ),
    "android.permission.READ_SMS": PermissionDefinition(
        "dangerous", "sms", "Read SMS messages.", restricted=True
    ),
    "android.permission.SEND_SMS": PermissionDefinition(
        "dangerous", "sms", "Send SMS messages.", restricted=True
    ),
    "android.permission.RECEIVE_MMS": PermissionDefinition(
        "dangerous", "sms", "Receive MMS messages.", restricted=True
    ),
    "android.permission.READ_CALL_LOG": PermissionDefinition(
        "dangerous", "phone", "Read the call log.", restricted=True
    ),
    "android.permission.WRITE_CALL_LOG": PermissionDefinition(
        "dangerous", "phone", "Write the call log.", restricted=True
    ),
    "android.permission.READ_CONTACTS": PermissionDefinition(
        "dangerous", "contacts", "Read the contacts provider."
    ),
    "android.permission.WRITE_CONTACTS": PermissionDefinition(
        "dangerous", "contacts", "Write the contacts provider."
    ),
    "android.permission.GET_ACCOUNTS": PermissionDefinition(
        "dangerous", "contacts", "List accounts on the device."
    ),
    "android.permission.ACCESS_FINE_LOCATION": PermissionDefinition(
        "dangerous", "location", "Access precise location."
    ),
    "android.permission.ACCESS_COARSE_LOCATION": PermissionDefinition(
        "dangerous", "location", "Access approximate location."
    ),
    "android.permission.ACCESS_BACKGROUND_LOCATION": PermissionDefinition(
        "dangerous", "location", "Access location while in the background (API 29+)."
    ),
    "android.permission.RECORD_AUDIO": PermissionDefinition(
        "dangerous", "microphone", "Record audio."
    ),
    "android.permission.CAMERA": PermissionDefinition(
        "dangerous", "camera", "Take pictures or record video."
    ),
    "android.permission.READ_CALENDAR": PermissionDefinition(
        "dangerous", "calendar", "Read calendar events."
    ),
    "android.permission.WRITE_CALENDAR": PermissionDefinition(
        "dangerous", "calendar", "Write calendar events."
    ),
    "android.permission.POST_NOTIFICATIONS": PermissionDefinition(
        "dangerous", "notifications", "Post notifications (API 33+ runtime grant)."
    ),
    "android.permission.READ_EXTERNAL_STORAGE": PermissionDefinition(
        "dangerous",
        "storage",
        "Read shared storage.",
        deprecated_at_target_sdk=33,
        deprecation_note=(
            "Ignored for apps targeting Android 13+; READ_MEDIA_* replaces it."
        ),
    ),
    "android.permission.WRITE_EXTERNAL_STORAGE": PermissionDefinition(
        "dangerous",
        "storage",
        "Write shared storage.",
        deprecated_at_target_sdk=30,
        deprecation_note=(
            "Scoped storage: has no effect for apps targeting Android 11+ "
            "(API 30) unless legacy storage is explicitly allowed."
        ),
    ),
    "android.permission.READ_MEDIA_IMAGES": PermissionDefinition(
        "dangerous", "storage", "Read image media (API 33+)."
    ),
    "android.permission.READ_MEDIA_VIDEO": PermissionDefinition(
        "dangerous", "storage", "Read video media (API 33+)."
    ),
    "android.permission.READ_MEDIA_AUDIO": PermissionDefinition(
        "dangerous", "storage", "Read audio media (API 33+)."
    ),
    # Special access / app-op: enabled by the user in system settings.
    "android.permission.SYSTEM_ALERT_WINDOW": PermissionDefinition(
        "special_access",
        "system",
        "Draw overlays over other apps (app-op).",
    ),
    "android.permission.WRITE_SETTINGS": PermissionDefinition(
        "special_access",
        "system",
        "Modify system settings (app-op, not a runtime dialog).",
    ),
    "android.permission.PACKAGE_USAGE_STATS": PermissionDefinition(
        "special_access",
        "system",
        "Read app usage statistics (app-op).",
    ),
    "android.permission.MANAGE_EXTERNAL_STORAGE": PermissionDefinition(
        "special_access",
        "storage",
        "All-files access (app-op; API 30+).",
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": PermissionDefinition(
        "special_access",
        "packages",
        "Install unknown packages (app-op).",
    ),
    "android.permission.SCHEDULE_EXACT_ALARM": PermissionDefinition(
        "special_access",
        "system",
        "Schedule exact alarms (special app access on API 31+).",
    ),
    # Signature / privileged: not grantable to ordinary third-party apps.
    "android.permission.INSTALL_PACKAGES": PermissionDefinition(
        "signature_or_system", "packages", "Install packages (privileged)."
    ),
    "android.permission.DELETE_PACKAGES": PermissionDefinition(
        "signature_or_system", "packages", "Delete packages (privileged)."
    ),
    "android.permission.CALL_PRIVILEGED": PermissionDefinition(
        "signature_or_system", "phone", "Place privileged calls."
    ),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": PermissionDefinition(
        "signature", "accessibility", "Bind an accessibility service."
    ),
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": PermissionDefinition(
        "signature", "notifications", "Bind a notification listener."
    ),
    "android.permission.BIND_VPN_SERVICE": PermissionDefinition(
        "signature", "system", "Bind a VPN service."
    ),
    "android.permission.BIND_DEVICE_ADMIN": PermissionDefinition(
        "signature", "system", "Bind a device-admin receiver."
    ),
    "android.permission.WRITE_SECURE_SETTINGS": PermissionDefinition(
        "signature_or_system", "system", "Write secure settings."
    ),
    "android.permission.READ_PRIVILEGED_PHONE_STATE": PermissionDefinition(
        "signature_or_system", "phone", "Read privileged phone state."
    ),
    "android.permission.GET_TASKS": PermissionDefinition(
        "signature_or_system",
        "system",
        "Deprecated task-listing permission.",
        deprecated_at_min_sdk=21,
        deprecation_note="Deprecated in API 21; no longer granted to new apps.",
    ),
}

#: Backwards-compatible view of the platform "dangerous" level. An entry here is
#: dangerous by classification, even where a given target SDK makes it
#: ineffective.
PERMISSION_CATEGORIES: dict[str, str] = {
    name: definition.group for name, definition in PERMISSION_REGISTRY.items()
}

DANGEROUS_PERMISSIONS: frozenset[str] = frozenset(
    name
    for name, definition in PERMISSION_REGISTRY.items()
    if definition.level == "dangerous"
)

#: Scoring categories. Only ``dangerous_runtime`` and ``special_access`` carry
#: points; everything else is disclosed without fabricated risk.
RISK_CATEGORIES = (
    "dangerous_runtime",
    "special_access",
    "normal",
    "privileged",
    "deprecated_or_ineffective",
    "custom",
    "unknown",
)

DANGEROUS_POINTS_PER_CAPABILITY = 5.0
DANGEROUS_POINTS_CAP = 20.0
SPECIAL_ACCESS_POINTS_PER_CAPABILITY = 5.0
SPECIAL_ACCESS_POINTS_CAP = 10.0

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
    """One declared permission, with the context needed to explain it.

    A record is a **request** read from the manifest. ``granted`` is always
    ``None`` here because static inspection cannot observe a runtime grant.
    """

    name: str
    short_name: str
    category: str
    dangerous: bool
    custom: bool
    source: str = "AndroidManifest.xml"
    max_sdk_version: int | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    protection_level: str = "unknown"
    base_protection_level: str = "unknown"
    effective_dangerous: bool = False
    special_access: bool = False
    restricted: bool = False
    deprecated: bool = False
    risk_category: str = "unknown"
    risk_points: float = 0.0
    rationale: str = ""
    sdk_note: str | None = None
    requested: bool = True
    granted: bool | None = None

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
            "protection_level": self.protection_level,
            "base_protection_level": self.base_protection_level,
            "effective_dangerous": self.effective_dangerous,
            "special_access": self.special_access,
            "restricted": self.restricted,
            "deprecated": self.deprecated,
            "risk_category": self.risk_category,
            "risk_points": self.risk_points,
            "rationale": self.rationale,
            "sdk_note": self.sdk_note,
            "requested": self.requested,
            # Static inspection never observes a grant; the field exists so a
            # consumer can never mistake a declaration for a runtime grant.
            "granted": self.granted,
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


def _effective_level(
    definition: PermissionDefinition,
    *,
    min_sdk: int | None,
    target_sdk: int | None,
) -> tuple[str, str | None]:
    """Return the level that applies for this declared SDK range.

    Version gates are only applied when the relevant SDK value is known; an
    absent ``targetSdkVersion`` keeps the platform-level classification rather
    than guessing a deprecation.
    """
    if (
        definition.deprecated_at_target_sdk is not None
        and target_sdk is not None
        and target_sdk >= definition.deprecated_at_target_sdk
    ):
        return "deprecated_or_ineffective", definition.deprecation_note
    if (
        definition.deprecated_at_min_sdk is not None
        and min_sdk is not None
        and min_sdk >= definition.deprecated_at_min_sdk
    ):
        return "deprecated_or_ineffective", definition.deprecation_note
    return definition.level, None


def _risk_category(level: str) -> str:
    return {
        "dangerous": "dangerous_runtime",
        "special_access": "special_access",
        "normal": "normal",
        "signature": "privileged",
        "signature_or_system": "privileged",
        "deprecated_or_ineffective": "deprecated_or_ineffective",
        "custom": "custom",
        "unknown": "unknown",
    }.get(level, "unknown")


def _rationale(
    definition: PermissionDefinition | None,
    level: str,
    sdk_note: str | None,
) -> str:
    if definition is None:
        if level == "custom":
            return (
                "Vendor- or app-defined permission: the Android platform does "
                "not assign it a protection level here, so it is not assumed "
                "dangerous and scores no points."
            )
        return (
            "Not present in the Android permission registry; classification is "
            "unknown. It is not assumed dangerous."
        )
    base = {
        "normal": "Platform protection level: normal. Granted at install; not a "
        "dangerous runtime permission.",
        "dangerous": "Platform protection level: dangerous (runtime). The user "
        "must grant it at runtime; a manifest declaration is only a request.",
        "special_access": "Special app access / app-op. The user enables it in "
        "system settings; it is not an ordinary runtime dialog.",
        "signature": "Platform protection level: signature. Not grantable to "
        "ordinary third-party apps.",
        "signature_or_system": "Platform protection level: signature or "
        "privileged. Not grantable to ordinary third-party apps.",
        "deprecated_or_ineffective": "Deprecated or ineffective for this SDK "
        "range; declaring it does not grant the capability.",
    }.get(level, "")
    if definition.summary:
        base = f"{definition.summary} {base}"
    if definition.restricted:
        base += (
            " Hard-restricted permission: only the default handler role (or a "
            "privileged app) can receive it."
        )
    if sdk_note:
        base += f" {sdk_note}"
    return base


def classify_permission(
    name: str,
    *,
    max_sdk_version: int | None = None,
    min_sdk: int | None = None,
    target_sdk: int | None = None,
    source: str = "AndroidManifest.xml",
) -> PermissionRecord:
    """Normalise one permission name and attach platform classification."""
    full = str(name or "").strip()
    short = full.rsplit(".", 1)[-1] if full else ""
    custom = bool(full) and not full.startswith(ANDROID_PERMISSION_PREFIX)
    definition = PERMISSION_REGISTRY.get(full)
    if definition is not None:
        level, sdk_note = _effective_level(
            definition, min_sdk=min_sdk, target_sdk=target_sdk
        )
        group = definition.group
    elif custom:
        level, sdk_note, group = "custom", None, "custom"
    else:
        level, sdk_note, group = "unknown", None, "unknown"

    risk_category = _risk_category(level)
    points = {
        "dangerous_runtime": DANGEROUS_POINTS_PER_CAPABILITY,
        "special_access": SPECIAL_ACCESS_POINTS_PER_CAPABILITY,
    }.get(risk_category, 0.0)
    return PermissionRecord(
        name=full,
        short_name=short,
        category=group,
        # ``dangerous`` keeps the platform classification even when this SDK
        # range makes the request ineffective.
        dangerous=bool(definition and definition.level == "dangerous"),
        custom=custom,
        source=source,
        max_sdk_version=max_sdk_version,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        protection_level=level,
        base_protection_level=definition.level if definition else level,
        effective_dangerous=risk_category == "dangerous_runtime",
        special_access=level == "special_access",
        restricted=bool(definition and definition.restricted),
        deprecated=level == "deprecated_or_ineffective",
        risk_category=risk_category,
        risk_points=points,
        rationale=_rationale(definition, level, sdk_note),
        sdk_note=sdk_note,
        requested=True,
        granted=None,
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
    "DANGEROUS_POINTS_CAP",
    "DANGEROUS_POINTS_PER_CAPABILITY",
    "MANIFEST_READ_BOUND",
    "ManifestPermissions",
    "PERMISSION_CATEGORIES",
    "PERMISSION_REGISTRY",
    "PROTECTION_LEVELS",
    "PermissionDefinition",
    "PermissionRecord",
    "RISK_CATEGORIES",
    "SPECIAL_ACCESS_POINTS_CAP",
    "SPECIAL_ACCESS_POINTS_PER_CAPABILITY",
    "classify_permission",
    "classify_permissions",
    "parse_manifest_permissions",
]
