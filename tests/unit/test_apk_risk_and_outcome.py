"""APK risk factors and canonical outcome must tell one story.

Pinned behaviour:

* a compressed APK container's whole-file entropy is informational, never a
  malicious structural factor on its own;
* only individually flagged entries (encrypted / over-compressed) score, and
  their names are explained;
* structured permission records drive the permission factor, deduped, with
  exact names and SDK context; a count-only fallback stays honest;
* the canonical outcome is decided by evidence and static risk, while the
  advisory model stays out of it.
"""

from __future__ import annotations

from malguard.analyzers.apk.permissions import (
    DANGEROUS_PERMISSIONS,
    PERMISSION_REGISTRY,
    classify_permission,
)
from malguard.risk.engine import RiskEngine
from malguard.risk.outcome import determine_system_outcome, stored_verdict_for


class _AdvisoryML:
    prediction = 1
    confidence = 0.9
    enforcement_eligible = False
    report_only = True


def _permission(name: str, *, dangerous: bool = True, max_sdk=None) -> dict:
    category = "custom"
    if dangerous:
        category = "sms" if "SMS" in name else "camera"
    return {
        "name": name,
        "short_name": name.rsplit(".", 1)[-1],
        "category": category,
        "dangerous": dangerous,
        "custom": not name.startswith("android.permission."),
        "source": "AndroidManifest.xml",
        "max_sdk_version": max_sdk,
        "min_sdk": 21,
        "target_sdk": 33,
    }


def test_container_entropy_alone_does_not_score() -> None:
    features = {
        "apk_entropy_basis": "container",
        "apk_container_entropy": 7.8,
        "entropy": 7.8,
        "apk_archive": {"suspicious_entries": []},
        "dangerous_permissions": 0,
    }

    result = RiskEngine().compute(features, None)

    names = {factor.factor_name for factor in result.breakdown}
    assert "High Entropy" not in names
    assert "Suspicious APK Entries" not in names
    assert result.score == 0


def test_suspicious_entries_score_by_name_not_container_entropy() -> None:
    features = {
        "apk_entropy_basis": "container",
        "apk_container_entropy": 7.8,
        "entropy": 7.8,
        "apk_archive": {
            "suspicious_entries": [
                {"name": "assets/padding.bin"},
                {"name": "lib/x.so"},
            ]
        },
        "dangerous_permissions": 0,
    }

    result = RiskEngine().compute(features, None)
    factor = next(f for f in result.breakdown if f.factor_name == "Suspicious APK Entries")

    assert factor.contribution == 10.0
    assert "assets/padding.bin" in factor.description
    assert "lib/x.so" in factor.description
    assert "File entropy is 7.80" not in factor.description
    assert "informational" in factor.description


def test_structured_permissions_explain_exact_names_and_dedupe() -> None:
    features = {
        "permission_details": [
            _permission("android.permission.CAMERA"),
            _permission("android.permission.CAMERA"),
            _permission("android.permission.READ_SMS", max_sdk=28),
            _permission("com.vendor.permission.SPECIAL", dangerous=False),
        ],
        "dangerous_permissions": 999,  # stale count must not be trusted or added
    }

    result = RiskEngine().compute(features, None)
    factor = next(f for f in result.breakdown if f.factor_name == "Dangerous Runtime Permissions")

    assert factor.contribution == 10.0
    assert factor.description.count("android.permission.CAMERA") == 1
    assert "android.permission.READ_SMS [sms] (maxSdkVersion=28)" in factor.description
    assert "com.vendor.permission.SPECIAL" not in factor.description
    assert "not evidence that a permission was granted or used" in factor.description


def test_count_only_permissions_stay_honest() -> None:
    result = RiskEngine().compute({"dangerous_permissions": 2}, None)
    factor = next(f for f in result.breakdown if f.factor_name == "Dangerous Runtime Permissions")

    assert factor.contribution == 10.0
    assert "count only" in factor.description
    assert "granted or used" in factor.description


def test_apk_outcome_is_evidence_based_and_advisory_model_does_not_decide() -> None:
    features = {
        "apk_entropy_basis": "container",
        "apk_container_entropy": 7.8,
        "apk_archive": {"suspicious_entries": [{"name": "assets/padding.bin"}] * 3},
        "permission_details": [
            _permission(
                f"android.permission.PERM_{index}",
            )
            for index in range(3)
        ],
    }
    risk = RiskEngine().compute(features, None)
    assert risk.level == "medium"

    outcome = determine_system_outcome(
        status="completed", risk_result=risk, ml_result=_AdvisoryML()
    )

    assert outcome.outcome == "suspicious"
    assert stored_verdict_for(outcome.outcome) == "inconclusive"
    assert "advisory" not in outcome.reason.lower()
    assert "review" in outcome.reason.lower()


def _classified(name: str) -> dict:
    return classify_permission(name, min_sdk=21, target_sdk=33).to_dict()


def test_normal_permissions_do_not_score_and_special_access_is_separate() -> None:
    names = [
        "android.permission.INTERNET",
        "android.permission.ACCESS_NETWORK_STATE",
        "android.permission.ACCESS_WIFI_STATE",
        "android.permission.CHANGE_NETWORK_STATE",
        "android.permission.READ_PHONE_STATE",
        "android.permission.RECEIVE_MMS",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.WRITE_SETTINGS",
        "android.permission.CAMERA",
        "android.permission.RECEIVE_BOOT_COMPLETED",
        "com.vendor.permission.SPECIAL",
    ]
    features = {
        "permission_details": [_classified(name) for name in names],
        # A stale aggregate must not be trusted or added.
        "dangerous_permissions": 999,
    }

    result = RiskEngine().compute(features, None)
    factors = {finding.factor_name: finding for finding in result.breakdown}

    assert "Dangerous Permissions" not in factors
    dangerous = factors["Dangerous Runtime Permissions"]
    assert dangerous.contribution == 15.0  # phone + sms + camera
    assert "READ_PHONE_STATE" in dangerous.description
    assert "RECEIVE_MMS" in dangerous.description
    assert "CAMERA" in dangerous.description
    assert "INTERNET" not in dangerous.description

    special = factors["Special Access Permissions"]
    assert special.contribution == 5.0
    assert "WRITE_SETTINGS" in special.description

    informational = factors["Other Declared Permissions (not scored)"]
    assert informational.contribution == 0.0
    # All eleven declarations stay visible; normal permissions are not danger.
    assert "INTERNET" in informational.description
    assert "RECEIVE_BOOT_COMPLETED" in informational.description
    assert "com.vendor.permission.SPECIAL" in informational.description
    assert "(+" not in dangerous.description + special.description + informational.description
    assert result.score == 20.0


def test_duplicate_permission_records_score_once() -> None:
    record = _classified("android.permission.CAMERA")
    result = RiskEngine().compute({"permission_details": [record, dict(record)]}, None)
    factor = next(
        finding
        for finding in result.breakdown
        if finding.factor_name == "Dangerous Runtime Permissions"
    )

    assert factor.contribution == 5.0
    assert factor.description.count("android.permission.CAMERA") == 1


def test_legacy_permission_records_keep_their_original_meaning() -> None:
    """Stored records from before the registry must not change meaning."""
    legacy = [
        {
            "name": "android.permission.CAMERA",
            "category": "camera",
            "dangerous": True,
            "custom": False,
        },
        {
            "name": "com.vendor.permission.SPECIAL",
            "category": "custom",
            "dangerous": False,
            "custom": True,
        },
        {
            "name": "android.permission.INTERNET",
            "category": "network",
            "dangerous": False,
            "custom": False,
        },
    ]

    result = RiskEngine().compute({"permission_details": legacy}, None)
    factors = {finding.factor_name: finding for finding in result.breakdown}

    # The old ``dangerous`` flag is a dangerous-runtime claim; name-guessing
    # again would restate history under a policy it was not scored with.
    assert factors["Dangerous Runtime Permissions"].contribution == 5.0
    assert "CAMERA" in factors["Dangerous Runtime Permissions"].description
    assert factors["Other Declared Permissions (not scored)"].contribution == 0.0
    assert result.score == 5.0


def test_permission_findings_cap_score_and_render_for_large_manifests() -> None:
    special_names = [
        name
        for name, definition in PERMISSION_REGISTRY.items()
        if definition.level == "special_access"
    ]
    dangerous_names = sorted(DANGEROUS_PERMISSIONS)[:5]
    features = {
        "permission_details": [
            classify_permission(name, min_sdk=21, target_sdk=21).to_dict()
            for name in special_names + dangerous_names
        ]
    }

    result = RiskEngine().compute(features, None)
    factors = {finding.factor_name: finding for finding in result.breakdown}

    assert factors["Dangerous Runtime Permissions"].contribution == 20.0
    assert factors["Special Access Permissions"].contribution == 10.0
    assert result.score == 30.0


def test_permission_text_is_bounded_for_large_and_hostile_manifests() -> None:
    dangerous = [
        classify_permission(name, min_sdk=21, target_sdk=21).to_dict()
        for name in sorted(DANGEROUS_PERMISSIONS)
    ]
    others = [
        classify_permission(f"com.vendor.permission.P{index:03d}").to_dict()
        for index in range(40)
    ]
    huge = classify_permission("com.vendor.permission." + "A" * 500).to_dict()

    result = RiskEngine().compute(
        {"permission_details": dangerous + [huge] + others}, None
    )
    factors = {finding.factor_name: finding for finding in result.breakdown}
    danger_description = factors["Dangerous Runtime Permissions"].description
    others_description = factors["Other Declared Permissions (not scored)"].description

    assert danger_description.count("android.permission.") == 12
    assert f"(+{len(dangerous) - 12} more)" in danger_description
    assert others_description.count("com.vendor.permission.") == 12
    assert f"(+{len(others) + 1 - 12} more)" in others_description
    # One declared name cannot stretch the finding to the manifest read bound.
    assert "A" * 120 not in others_description
    assert "..." in others_description
