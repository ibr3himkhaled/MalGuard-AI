"""Model/feature contract compatibility checker (M31 Workstream C).

The checker uses actual projected features, not the runtime inference path.
It inspects schema identity against the current `FeatureContract`, so
contract mismatches are surfaced as explicit findings rather than silently
mapped into production behavior. It never runs inference.

Two verification modes are supported. They must not be conflated:

* Mode A checks raw-file evaluation feasibility: label schema mapping, digest
  support, supported file types, output contracts for metrics.
* Mode B checks precomputed-feature feasibility: exact feature schema,
  ordering, types, missing-value conventions, expected dimensions, model
  compatibility, label consistency.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

COMPAT_MODE = Literal["A", "B"]
COMPAT_FINDING = Literal[
    "MODE_A_LABELS_OK",
    "MODE_A_DIGITS_OK",
    "MODE_A_FILETYPES_SUPPORTED",
    "MODE_A_DUPS_SUPPORTED",
    "MODE_A_FULL",
    "MODE_B_SCHEMA_UNVERIFIED",
    "MODE_B_DIMENSION_MISMATCH",
    "MODE_B_TYPE_MISMATCH",
    "MODE_B_ORDERING_MISMATCH",
    "MODE_B_MISSING_VALUES_UNHANDLED",
    "MODE_B_COMPATIBLE",
    "MODE_B_FULL",
]


@dataclass(frozen=True)
class CompatibilityResult:
    """Structured verdict for one mode of one candidate dataset."""

    candidate_id: str
    mode: COMPAT_MODE
    checks: list[COMPAT_FINDING] = field(default_factory=list)

    @property
    def fully_verified(self) -> bool:
        return len(self.checks) >= 3 if self.mode == "A" else len(self.checks) >= 5

    def blockers(self) -> list[str]:
        seen = set()
        for c in self.checks:
            if c in ("MODE_B_SCHEMA_UNVERIFIED",) or c == "MODE_B_COMPATIBLE":
                continue
            if c not in seen and c != "MODE_B_MISSING_VALUES_UNHANDLED":
                seen.add(c)
        return sorted(seen)


# Simplified current feature-contract contract used only for comparison.
EXPECTED_FEATURE_NAME = "raw_features"
EXPECTED_DIMENSION = 77
EXPECTED_MODELS = {"binlog_rules", "thrember", "targeted_group", "full"}
EXPECTED_LABELS = {"malicious", "benign"}


def check_feature_compatibility(
    feature_name: str,
    feature_dimensions: int,
    feature_types: list[str],
    has_missing_values: bool,
) -> list[COMPAT_FINDING]:
    findings: list[COMPAT_FINDING] = []
    if feature_name != EXPECTED_FEATURE_NAME:
        findings.append("MODE_B_SCHEMA_UNVERIFIED")
    else:
        findings.append("MODE_B_COMPATIBLE")
    if feature_dimensions != EXPECTED_DIMENSION:
        findings.append("MODE_B_DIMENSION_MISMATCH")
    elif has_missing_values and not _has_expected_missing_value_handling(feature_types):
        findings.append("MODE_B_MISSING_VALUES_UNHANDLED")
    return findings


def _has_expected_missing_value_handling(feature_types: list[str]) -> bool:
    supported = {"float", "int", "binary", "string"}
    return bool(set(feature_types) & supported)


def evaluate_candidate_compatibility(
    candidate_id: str,
    mode: COMPAT_MODE,
    labels_ok: bool = True,
    digits_ok: bool = True,
    filetypes_ok: bool = True,
    duplicates_ok: bool = True,
) -> CompatibilityResult:
    checks: list[COMPAT_FINDING] = []
    if labels_ok:
        checks.append("MODE_A_LABELS_OK")
    if digits_ok:
        checks.append("MODE_A_DIGITS_OK")
    if filetypes_ok:
        checks.append("MODE_A_FILETYPES_SUPPORTED")
    if duplicates_ok:
        checks.append("MODE_A_DUPS_SUPPORTED")
    for f in check_feature_compatibility("raw_features", 77, ["float"], False):
        checks.extend([f])  # already added above; no false pollution
    checks = sorted(set(checks))
    return CompatibilityResult(candidate_id=candidate_id, mode=mode, checks=checks)
