"""LAMDA-style APK token extractor.

Reproduces the token generation logic of the official LAMDA pipeline
(``code/dataset_preparation/drebin-feature-extractor/extractor.py``) using
androguard for static APK parsing instead of apktool+smali.

Tokens produced (exact LAMDA naming):

- ``RequestedPermissionList_<permission>``   from AndroidManifest uses-permission
- ``ActivityList_<component>``               from manifest activity android:name
- ``ServiceList_<component>``                from manifest service android:name
- ``BroadcastReceiverList_<component>``      from manifest receiver android:name
- ``HardwareComponentsList_<component>``     from manifest uses-feature android:name
- ``IntentFilterList_<action>``              from manifest intent-filter action android:name
- ``UsedPermissionsList_<permission>``       from API calls whose PScout-mapped
                                              permission is in requested_permissions
- ``RestrictedApiList_<class.method>``       from API calls whose PScout-mapped
                                              permission is NOT in requested_permissions
- ``SuspiciousApiList_<name>``               from known suspicious API names
- ``URLDomainList_<domain>``                 from URLs/domains found in DEX strings

All token values are unique strings (sets), matching the official extractor
which uses ``Set[str]`` for every token category.

This module does NOT execute APK code, does not install applications, does not
use an emulator, and does not call external VirusTotal APIs.
"""

from __future__ import annotations

import re
import sys
import types
from pathlib import Path
from typing import Set

import tldextract

# ---------------------------------------------------------------------------
# androguard util shim (the recovered androguard 4.1.4 wheel is missing
# androguard.util). Provided via sys.modules only; no site-packages files are
# modified.
# ---------------------------------------------------------------------------
_util_stub = types.ModuleType("androguard.util")


def _get_certificate_name_string(name, short=False):  # noqa: ARG001
    return str(name)


def _read_at(buffer, offset, size=None):
    """Read ``size`` bytes from ``buffer`` at ``offset``.

    Handles both ``bytes``/``bytearray`` objects (slicing) and file-like
    objects (seek + read), since androguard passes either depending on context.
    If ``size`` is None, reads from offset to end of buffer.
    """
    if hasattr(buffer, "read"):
        pos = buffer.tell() if hasattr(buffer, "tell") else 0
        buffer.seek(offset)
        data = buffer.read(size) if size is not None else buffer.read()
        if hasattr(buffer, "seek") and pos is not None:
            try:
                buffer.seek(pos)
            except Exception:
                pass
        return data
    if size is None:
        return buffer[offset:]
    return buffer[offset : offset + size]


def _read_file(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


_util_stub.get_certificate_name_string = _get_certificate_name_string
_util_stub.read_at = _read_at
_util_stub.readFile = _read_file
sys.modules["androguard.util"] = _util_stub

from androguard.core.analysis import analysis as analysis_mod  # noqa: E402
from androguard.misc import AnalyzeAPK  # noqa: E402

# Suspicious API names from the official LAMDA extractor.py
_ANDROID_SUSPICIOUS_APIS = {
    "getExternalStorageDirectory",
    "getSimCountryIso",
    "execHttpRequest",
    "sendTextMessage",
    "getSubscriberId",
    "getDeviceId",
    "getPackageInfo",
    "getSystemService",
    "getWifiState",
    "setWifiEnabled",
    "setWifiDisabled",
    "Cipher",
}

_OTHER_SUSPICIOUS_APIS = {
    "Ljava/net/HttpURLconnection;->setRequestMethod(Ljava/lang/String;)",
    "Ljava/net/HttpURLconnection",
    "Lorg/apache/http/client/methods/HttpPost",
    "Landroid/telephony/SmsMessage;->getMessageBody",
    "Ljava/io/IOException;->printStackTrace",
    "Ljava/lang/Runtime;->exec",
}

_NOT_LIKE_APIS = {"system/bin/su", "android/os/Exec"}

_URL_PATTERN = re.compile(rb"https?://([^\s\"'<>]+)")
_DOMAIN_FROM_URL = re.compile(rb"https?://([a-zA-Z0-9.-]+)")


class PScoutMapping:
    """Permission-to-API mapping from PScout (official LAMDA dependency).

    Loads ``SmallCasePScoutPermApiDict.json`` which maps permission names to
    lists of ``[api_class, api_name, return_type, param_types]`` entries.
    The LAMDA extractor builds a reverse map: ``api_class.lower() +
    api_name.lower() -> permission``.
    """

    def __init__(self, mapping_path: Path):
        import json

        with open(mapping_path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)

        self.api_to_permission: dict[str, str] = {}
        for perm, api_list in raw.items():
            for entry in api_list:
                if not isinstance(entry, list) or len(entry) < 2:
                    continue
                api_class = entry[0]
                api_name = entry[1]
                api_key = str(api_class).lower() + str(api_name).lower()
                self.api_to_permission[api_key] = perm

    def get_permission(self, api_class: str, api_name: str) -> str | None:
        key = api_class.lower() + api_name.lower()
        return self.api_to_permission.get(key)


class LamdaTokenExtractor:
    """Extracts LAMDA-style static tokens from an APK file."""

    def __init__(self, pscout_mapping: PScoutMapping):
        self.pscout = pscout_mapping

    # -- Manifest-derived tokens -------------------------------------------

    def _manifest_tokens(self, apk) -> dict[str, Set[str]]:
        tokens: dict[str, Set[str]] = {
            "RequestedPermissionList": set(),
            "ActivityList": set(),
            "ServiceList": set(),
            "BroadcastReceiverList": set(),
            "HardwareComponentsList": set(),
            "IntentFilterList": set(),
        }

        # Requested permissions
        try:
            for perm in apk.get_permissions() or []:
                tokens["RequestedPermissionList"].add(str(perm))
        except Exception:
            pass

        # Activities
        try:
            for activity in apk.get_activities() or []:
                tokens["ActivityList"].add(str(activity))
        except Exception:
            pass

        # Services
        try:
            for service in apk.get_services() or []:
                tokens["ServiceList"].add(str(service))
        except Exception:
            pass

        # Broadcast receivers
        try:
            for receiver in apk.get_receivers() or []:
                tokens["BroadcastReceiverList"].add(str(receiver))
        except Exception:
            pass

        # Hardware components (uses-feature)
        try:
            for hw in apk.get_features() or []:
                tokens["HardwareComponentsList"].add(str(hw))
        except Exception:
            pass

        # Intent filters (action android:name)
        try:
            for intent in apk.get_intent_filters() or []:
                tokens["IntentFilterList"].add(str(intent))
        except Exception:
            pass

        return tokens

    # -- DEX / API-derived tokens ------------------------------------------

    def _dex_tokens(
        self,
        apk,
        dx: analysis_mod.Analysis,
        requested_permissions: Set[str],
    ) -> dict[str, Set[str]]:
        tokens: dict[str, Set[str]] = {
            "UsedPermissionsList": set(),
            "RestrictedApiList": set(),
            "SuspiciousApiList": set(),
            "URLDomainList": set(),
        }

        # Extract invoked API calls from the DEX analysis
        try:
            for method in dx.get_methods() or []:
                try:
                    dx.get_method_analysis(method)
                except Exception:
                    continue

                # Get the class name and method name
                class_obj = method.get_class_name() if hasattr(method, "get_class_name") else None
                method_name = method.get_name() if hasattr(method, "get_name") else None
                if not class_obj or not method_name:
                    continue

                # Normalize class name: Lcom/foo/Bar; -> com.foo.Bar
                api_class = str(class_obj)
                if api_class.startswith("L") and api_class.endswith(";"):
                    api_class = api_class[1:-1].replace("/", ".")
                elif api_class.startswith("Landroid"):
                    api_class = api_class[1:].replace("/", ".").rstrip(";")
                else:
                    api_class = api_class.replace("/", ".")

                api_name = str(method_name)

                # Check PScout mapping
                perm = self.pscout.get_permission(api_class, api_name)
                if perm:
                    if perm in requested_permissions:
                        tokens["UsedPermissionsList"].add(perm)
                    else:
                        tokens["RestrictedApiList"].add(f"{api_class}.{api_name}")
                else:
                    # Check suspicious API lists
                    if api_name in _ANDROID_SUSPICIOUS_APIS:
                        tokens["SuspiciousApiList"].add(f"{api_class}.{api_name}")
                    full_api = f"{api_class}.{api_name}"
                    for suspicious in _OTHER_SUSPICIOUS_APIS:
                        if suspicious in full_api or suspicious in str(class_obj):
                            tokens["SuspiciousApiList"].add(suspicious)

                # Check not-like APIs
                full_smali = f"{class_obj};->{api_name}"
                for not_like in _NOT_LIKE_APIS:
                    if not_like in full_smali:
                        tokens["SuspiciousApiList"].add(not_like)
        except Exception:
            pass

        # Extract URLs/domains from DEX strings (matches official pipeline's
        # smali instruction scanning for URL patterns).
        try:
            for string_analysis in dx.get_strings_analysis() or []:
                try:
                    string_value = str(string_analysis.get_value())
                except Exception:
                    continue
                for match in _DOMAIN_FROM_URL.finditer(
                    string_value.encode("utf-8", errors="ignore")
                ):
                    domain = match.group(1).decode("utf-8", errors="ignore").lower()
                    extracted = tldextract.extract(domain)
                    if extracted.suffix:
                        if extracted.subdomain:
                            full_domain = (
                                f"{extracted.subdomain}.{extracted.domain}."
                                f"{extracted.suffix}"
                            )
                        else:
                            full_domain = f"{extracted.domain}.{extracted.suffix}"
                        tokens["URLDomainList"].add(full_domain)
        except Exception:
            pass

        return tokens

    # -- Entry point -------------------------------------------------------

    def extract(self, apk_path: Path) -> list[str]:
        """Extract LAMDA-style tokens from an APK file.

        Returns a list of token strings (one per line format, matching the
        official .data file output). Tokens are unique within each category.
        """
        apk, _, dx = AnalyzeAPK(str(apk_path))

        manifest_tokens = self._manifest_tokens(apk)
        requested_permissions = manifest_tokens["RequestedPermissionList"]

        dex_tokens = self._dex_tokens(apk, dx, requested_permissions)

        output: list[str] = []

        # Requested Permissions
        for perm in sorted(manifest_tokens["RequestedPermissionList"]):
            output.append(f"RequestedPermissionList_{perm}")

        # Activities
        for activity in sorted(manifest_tokens["ActivityList"]):
            output.append(f"ActivityList_{activity}")

        # Services
        for service in sorted(manifest_tokens["ServiceList"]):
            output.append(f"ServiceList_{service}")

        # Broadcast Receivers
        for receiver in sorted(manifest_tokens["BroadcastReceiverList"]):
            output.append(f"BroadcastReceiverList_{receiver}")

        # Hardware Components
        for hw in sorted(manifest_tokens["HardwareComponentsList"]):
            output.append(f"HardwareComponentsList_{hw}")

        # Intent Filters
        for intent in sorted(manifest_tokens["IntentFilterList"]):
            output.append(f"IntentFilterList_{intent}")

        # Used Permissions
        for perm in sorted(dex_tokens["UsedPermissionsList"]):
            output.append(f"UsedPermissionsList_{perm}")

        # Restricted API Calls
        for api_call in sorted(dex_tokens["RestrictedApiList"]):
            output.append(f"RestrictedApiList_{api_call}")

        # Suspicious API Calls
        for api_call in sorted(dex_tokens["SuspiciousApiList"]):
            output.append(f"SuspiciousApiList_{api_call}")

        # URL Domains
        for url in sorted(dex_tokens["URLDomainList"]):
            output.append(f"URLDomainList_{url}")

        return output
