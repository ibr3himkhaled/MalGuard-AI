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
    factor = next(f for f in result.breakdown if f.factor_name == "Dangerous Permissions")

    assert factor.contribution == 10.0
    assert factor.description.count("android.permission.CAMERA") == 1
    assert "android.permission.READ_SMS [sms] (maxSdkVersion=28)" in factor.description
    assert "com.vendor.permission.SPECIAL" not in factor.description
    assert "not evidence that a permission was granted or used" in factor.description


def test_count_only_permissions_stay_honest() -> None:
    result = RiskEngine().compute({"dangerous_permissions": 2}, None)
    factor = next(f for f in result.breakdown if f.factor_name == "Dangerous Permissions")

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
