from __future__ import annotations

import re
from pathlib import Path

from malguard.common.types import FeatureVector
from malguard.common.utils.logger import get_logger

logger = get_logger("apk_features")

DANGEROUS_PERMISSIONS: set[str] = {
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.CALL_PHONE",
    "android.permission.CALL_PRIVILEGED",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.INTERNET",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.INSTALL_PACKAGES",
    "android.permission.DELETE_PACKAGES",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.GET_TASKS",
    "android.permission.READ_PHONE_STATE",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
}

SUSPICIOUS_API_PATTERNS: list[re.Pattern] = [
    re.compile(r"Landroid/telephony/TelephonyManager", re.I),
    re.compile(r"Landroid/accounts/AccountManager", re.I),
    re.compile(r"Ljavax/crypto", re.I),
    re.compile(r"Ljava/net/HttpURLConnection", re.I),
    re.compile(r"Lorg/apache/http", re.I),
    re.compile(r"Landroid/app/DownloadManager", re.I),
    re.compile(r"Ljava/lang/Runtime.*exec", re.I),
    re.compile(r"Landroid/content/pm/PackageManager.*getInstalled", re.I),
]


def extract_apk_features(file_path: Path) -> FeatureVector:
    try:
        file_size = file_path.stat().st_size
    except OSError:
        file_size = 0
    features: FeatureVector = {
        "file_size": file_size,
        "num_permissions": 0,
        "dangerous_permissions": 0,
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
    }

    try:
        from androguard.misc import AnalyzeAPK
    except ImportError:
        logger.warning("androguard not installed; returning basic APK features")
        return features

    try:
        a, _, _ = AnalyzeAPK(str(file_path))
    except Exception as e:
        logger.warning(f"androguard failed to parse {file_path}: {e}")
        return features

    permissions = a.get_permissions()
    features["num_permissions"] = len(permissions)
    features["dangerous_permissions"] = sum(
        1 for p in permissions if p in DANGEROUS_PERMISSIONS
    )

    activities = a.get_activities()
    features["num_activities"] = len(activities)

    services = a.get_services()
    features["num_services"] = len(services)

    receivers = a.get_receivers()
    features["num_receivers"] = len(receivers)

    providers = a.get_providers()
    features["num_providers"] = len(providers)

    intents_list = a.get_intent_filters("activity", "main")
    features["num_intents"] = len(intents_list)

    urls = _extract_urls(str(file_path))
    features["num_urls"] = len(urls)

    dex_classes = _count_dex_classes(a)
    features["num_api_calls"] = dex_classes

    suspicious = _count_suspicious_apis(a)
    features["suspicious_api_count"] = suspicious

    features["has_native_code"] = len(a.get_files_types()) > 0 and any(
        ".so" in f for f in a.get_files_types()
    )

    features["has_dex"] = "classes.dex" in a.get_files_list()

    min_sdk = a.get_min_sdk_version()
    features["min_sdk"] = int(min_sdk) if min_sdk and str(min_sdk).isdigit() else 0

    target_sdk = a.get_target_sdk_version()
    features["target_sdk"] = int(target_sdk) if target_sdk and str(target_sdk).isdigit() else 0

    return features


def _extract_urls(apk_path: str) -> set[str]:
    urls: set[str] = set()
    url_pattern = re.compile(rb"https?://[^\s\"'<>]+")
    try:
        with open(apk_path, "rb") as f:
            content = f.read()
            for match in url_pattern.finditer(content):
                urls.add(match.group().decode("utf-8", errors="ignore"))
    except OSError:
        pass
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


def _count_suspicious_apis(a) -> int:
    count = 0
    try:
        raw = Path(a.filename).read_bytes() if hasattr(a, "filename") else b""
        for pattern in SUSPICIOUS_API_PATTERNS:
            count += len(pattern.findall(raw))
    except Exception:
        pass
    return count
