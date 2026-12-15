from __future__ import annotations

import re
from pathlib import Path

from malguard.analyzers.apk.archive import (
    ApkArchiveInspection,
    inspect_apk_archive,
)
from malguard.analyzers.apk.permissions import (
    DANGEROUS_PERMISSIONS,
    PermissionRecord,
    classify_permission,
    classify_permissions,
    parse_manifest_permissions,
)
from malguard.common.types import FeatureVector
from malguard.common.utils.logger import get_logger

logger = get_logger("apk_features")

#: Keys this analyzer adds *beside* the universal contract. Declared so
#: feature diagnostics can tell an intentional APK extension from an
#: unexpected contract violation. None of these is part of the universal
#: model input.
APK_STATIC_FEATURE_NAMES: frozenset[str] = frozenset(
    {
        "apk_archive",
        "apk_container_entropy",
        "apk_entropy_basis",
        "dangerous_permission_unbounded",
        "dangerous_permissions",
        "declared_dangerous_count",
        "risk_eligible_dangerous_count",
        "has_dex",
        "has_native_code",
        "min_sdk",
        "num_activities",
        "num_api_calls",
        "num_intents",
        "num_permissions",
        "num_providers",
        "num_receivers",
        "num_services",
        "num_urls",
        "permission_count",
        "permission_details",
        "permission_manifest_parsed",
        "permission_manifest_reason",
        "suspicious_api_count",
        "target_sdk",
    }
)

#: Bounded raw scan for URLs/API strings. The archive inspection already
#: decompresses bounded samples; this pass is a separate, explicitly capped
#: read of the container so a 200 MB APK cannot be re-read without a ceiling.
RAW_SCAN_BOUND = 32 * 1024 * 1024

SUSPICIOUS_API_PATTERNS: list[re.Pattern[bytes]] = [
    re.compile(rb"Landroid/telephony/TelephonyManager", re.I),
    re.compile(rb"Landroid/accounts/AccountManager", re.I),
    re.compile(rb"Ljavax/crypto", re.I),
    re.compile(rb"Ljava/net/HttpURLConnection", re.I),
    re.compile(rb"Lorg/apache/http", re.I),
    re.compile(rb"Landroid/app/DownloadManager", re.I),
    re.compile(rb"Ljava/lang/Runtime.*exec", re.I),
    re.compile(rb"Landroid/content/pm/PackageManager.*getInstalled", re.I),
]


def extract_apk_features(
    file_path: Path, *, defaults_out: set[str] | None = None
) -> FeatureVector:
    try:
        file_size = file_path.stat().st_size
    except OSError:
        file_size = 0
    features: FeatureVector = {
        "file_size": file_size,
        "num_permissions": 0,
        "dangerous_permissions": 0,
        "permission_count": 0,
        "permission_details": [],
        "permission_manifest_parsed": False,
        "permission_manifest_reason": None,
        "num_activities": 0,
        "num_services": 0,
        "num_receivers": 0,
        "num_providers": 0,
        "num_intents": 0,
        "num_urls": 0,
        "num_api_calls": 0,
        "suspicious_api_count": 0,
        "has_native_code": False,
        "has_dex": False,
        "min_sdk": 0,
        "target_sdk": 0,
        "apk_container_entropy": 0.0,
        "apk_archive": None,
        # Appended after the existing entries so the file's mypy ratchet
        # entries (which are keyed by dict entry index) do not shift.
        "declared_dangerous_count": 0,
        "risk_eligible_dangerous_count": 0,
    }

    archive = inspect_apk_archive(file_path)
    features["apk_archive"] = archive.to_dict()
    _apply_archive_observations(features, archive)
    if not archive.readable or archive.truncated:
        # A bounded or unreadable listing cannot certify "no DEX" or "no
        # native code"; record those values as policy defaults.
        _mark_defaults(defaults_out, "has_dex", "has_native_code")

    manifest = parse_manifest_permissions(archive.manifest_payload)
    features["permission_manifest_parsed"] = manifest.parsed
    features["permission_manifest_reason"] = manifest.reason
    permission_names: list[PermissionRecord] = list(manifest.permissions)
    if manifest.min_sdk is not None:
        features["min_sdk"] = manifest.min_sdk
    if manifest.target_sdk is not None:
        features["target_sdk"] = manifest.target_sdk

    # The raw bounded scan is independent of androguard and always runs, so a
    # missing parser does not silently erase these observations.
    raw = _read_bounded(file_path)
    features["num_urls"] = len(_extract_urls(raw))
    features["suspicious_api_count"] = _count_suspicious_apis(raw)

    a = _analyze_with_androguard(file_path)
    if a is None:
        _set_permission_features(features, permission_names)
        if not manifest.parsed:
            _mark_defaults(defaults_out, *_PERMISSION_DEFAULT_NAMES)
        if not features["min_sdk"]:
            _mark_defaults(defaults_out, "min_sdk")
        if not features["target_sdk"]:
            _mark_defaults(defaults_out, "target_sdk")
        _mark_defaults(defaults_out, *_COMPONENT_DEFAULT_NAMES)
        return features

    # androguard is the production parser for components and SDK values. Merge
    # its permission list with the bounded manifest parse: the manifest parse
    # carries maxSdkVersion, which androguard's list does not.
    declared = [str(p) for p in (a.get_permissions() or [])]
    if declared:
        merged = {record.name: record for record in permission_names}
        for name in declared:
            merged.setdefault(name, classify_permissions([name])[0])
        permission_names = list(merged.values())
    _set_permission_features(
        features,
        permission_names,
        min_sdk=_as_int(features.get("min_sdk")),
        target_sdk=_as_int(features.get("target_sdk")),
    )

    features["num_activities"] = len(a.get_activities() or [])
    features["num_services"] = len(a.get_services() or [])
    features["num_receivers"] = len(a.get_receivers() or [])
    features["num_providers"] = len(a.get_providers() or [])
    features["num_intents"] = len(a.get_intent_filters("activity", "main") or [])
    features["num_api_calls"] = _count_dex_classes(a)

    if not features["min_sdk"]:
        min_sdk = a.get_min_sdk_version()
        features["min_sdk"] = _as_int(min_sdk) or 0
    if not features["target_sdk"]:
        target_sdk = a.get_target_sdk_version()
        features["target_sdk"] = _as_int(target_sdk) or 0

    return features


_PERMISSION_DEFAULT_NAMES = (
    "num_permissions",
    "dangerous_permissions",
    "declared_dangerous_count",
    "risk_eligible_dangerous_count",
    "permission_count",
    "permission_details",
    "dangerous_permission_unbounded",
)

_COMPONENT_DEFAULT_NAMES = (
    "num_activities",
    "num_services",
    "num_receivers",
    "num_providers",
    "num_intents",
    "num_api_calls",
)


def _mark_defaults(
    defaults_out: set[str] | None, *names: str
) -> None:
    """Record values that are policy defaults, not measurements."""
    if defaults_out is not None:
        defaults_out.update(names)


def _analyze_with_androguard(file_path: Path):
    """Return an androguard APK object, or ``None`` when parsing is unavailable.

    A missing or failing parser is not an error worth aborting extraction: the
    bounded manifest reader still supplies permissions, and the caller marks
    the values androguard alone could have measured as defaults.
    """
    try:
        from androguard.core.apk import APK
    except ImportError:
        logger.warning(
            "androguard not installed; APK permissions come from the bounded "
            "manifest parser when it can read the manifest"
        )
        return None
    try:
        return APK(str(file_path))
    except Exception as e:  # noqa: BLE001 - parser failure is reported as default
        logger.warning(f"androguard failed to parse {file_path}: {e}")
        return None


def _apply_archive_observations(
    features: FeatureVector, archive: ApkArchiveInspection
) -> None:
    """Record the container/entry distinction and the cheap entry facts."""
    if not archive.readable:
        # Unreadable is unknown, not "no DEX" or "no native code". Leave the
        # fallback values in place and let the extraction provenance say why.
        return
    features["has_dex"] = any(
        entry.name == "classes.dex" for entry in archive.entries
    )
    features["has_native_code"] = any(
        entry.name.lower().endswith(".so") for entry in archive.entries
    )


def _set_permission_features(
    features: FeatureVector,
    records: list[PermissionRecord],
    *,
    min_sdk: int | None = None,
    target_sdk: int | None = None,
) -> None:
    """Write the deduped, normalised permission structure and its counts."""
    # Re-classify once the SDK values are known: classification (including
    # deprecation for this SDK range) must not depend on parse order.
    records = [
        classify_permission(
            record.name,
            max_sdk_version=record.max_sdk_version,
            min_sdk=record.min_sdk if record.min_sdk is not None else min_sdk,
            target_sdk=(
                record.target_sdk
                if record.target_sdk is not None
                else target_sdk
            ),
            source=record.source,
        )
        for record in records
    ]
    features["permission_count"] = len(records)
    features["num_permissions"] = len(records)
    # Two separate facts: the platform's raw dangerous classification (which
    # includes permissions that grant nothing for this SDK range) and the
    # subset that is a risk-scoring input. ``dangerous_permissions`` keeps its
    # historical meaning -- the risk-eligible count -- for the model contract.
    features["declared_dangerous_count"] = sum(
        1 for record in records if record.dangerous
    )
    features["risk_eligible_dangerous_count"] = sum(
        1 for record in records if record.risk_category == "dangerous_runtime"
    )
    features["dangerous_permissions"] = features["risk_eligible_dangerous_count"]
    # A dangerous runtime permission with no maxSdkVersion is declared for the
    # whole supported SDK range. Inverting the set is the exact statement, not
    # a guess about what the app does with it.
    features["dangerous_permission_unbounded"] = sum(
        1
        for record in records
        if record.risk_category == "dangerous_runtime"
        and record.max_sdk_version is None
    )
    features["permission_details"] = [record.to_dict() for record in records]


def _read_bounded(file_path: Path) -> bytes:
    try:
        with open(file_path, "rb") as handle:
            return handle.read(RAW_SCAN_BOUND)
    except OSError:
        return b""


def _extract_urls(content: bytes) -> set[str]:
    urls: set[str] = set()
    url_pattern = re.compile(rb"https?://[^\s\"'<>]+")
    for match in url_pattern.finditer(content):
        urls.add(match.group().decode("utf-8", errors="ignore"))
    return urls


def _count_dex_classes(a) -> int:
    try:
        if hasattr(a, "get_dex") and a.get_dex():
            dex = a.get_dex()[0]
            if hasattr(dex, "get_classes"):
                return len(dex.get_classes())
    except Exception:
        pass
    return 0


def _count_suspicious_apis(content: bytes) -> int:
    count = 0
    for pattern in SUSPICIOUS_API_PATTERNS:
        count += len(pattern.findall(content))
    return count


def _as_int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


__all__ = [
    "APK_STATIC_FEATURE_NAMES",
    "DANGEROUS_PERMISSIONS",
    "RAW_SCAN_BOUND",
    "SUSPICIOUS_API_PATTERNS",
    "extract_apk_features",
]
