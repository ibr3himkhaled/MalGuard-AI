"""M11 WS-E: feature-quality diagnostic contract tests.

Pinned behaviour:

* the diagnostics layer is read-only over the feature dict (the exact dict
  the analyzer returned stays untouched);
* no value, vector or file data ever appears in the report -- names and
  counts only, each name list bounded;
* missing expected keys, unexpected names, non-finite values, type
  mismatches, extreme magnitudes and zero coverage are each detected; the
  heuristic ones are labelled;
* NaN, ±inf, 1e300, non-numeric values and non-dict input never raise out
  of the layer;
* diagnostics warnings are not enforcement and cannot change a verdict.
"""

from __future__ import annotations

import math
from types import SimpleNamespace

from malguard.evidence.diagnostics import (
    DIAGNOSTICS_VERSION,
    EXTREME_MAGNITUDE,
    MAX_LISTED_NAMES,
    FeatureDiagnosticsReport,
    diagnose_features,
    failed_diagnostics,
)
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA


def _base_vector() -> dict:
    """Small honest vector: uses real contract names."""
    return {
        "file_data_hash": "abc",
        "pdf_office": None,
        "start": 1.0,
        "end": 2.5,
    }


class TestReadOnly:
    def test_the_input_dict_is_never_mutated(self) -> None:
        vector = _base_vector()
        snapshot = dict(vector)
        diagnose_features(vector, contract=UNIVERSAL_SCHEMA)
        assert vector == snapshot

    def test_non_dict_input_is_reported_not_raised(self) -> None:
        report = diagnose_features(None, contract=UNIVERSAL_SCHEMA)
        assert report.observed_count == 0
        report = diagnose_features("not a dict", contract=UNIVERSAL_SCHEMA)
        assert report.observed_count == 0


class TestCoverage:
    def test_missing_required_keys_are_reported(self) -> None:
        report = diagnose_features({}, contract=UNIVERSAL_SCHEMA)
        assert report.missing_required_count == len(UNIVERSAL_SCHEMA.required_keys)
        assert "missing_required_features" in report.warnings

    def test_counts_match_the_live_contract(self) -> None:
        report = diagnose_features(
            {name: 1.0 for name in UNIVERSAL_SCHEMA.required_keys},
            contract=UNIVERSAL_SCHEMA,
        )
        assert report.missing_required_count == 0
        assert report.expected_contracts == 231

    def test_unexpected_names_are_reported(self) -> None:
        report = diagnose_features(
            {"entropy": 5.0, "totally_unknown_feature": 1.0},
            contract=UNIVERSAL_SCHEMA,
        )
        assert "totally_unknown_feature" in report.unexpected_names
        assert report.unexpected_count == 1
        assert "unexpected_feature_names" in report.warnings

    def test_declared_extensions_are_not_unexpected(self) -> None:
        report = diagnose_features(
            {"dangerous_permissions": 2.0, "totally_unknown": 1.0},
            contract=UNIVERSAL_SCHEMA,
            extended_names=("dangerous_permissions",),
        )
        assert report.extended_names == ("dangerous_permissions",)
        assert report.extended_count == 1
        assert report.unexpected_names == ("totally_unknown",)
        assert report.unexpected_count == 1
        # Extensions are not contract measurements.
        assert report.measured_count == 0
        assert report.observed_count == 2

    def test_extensions_are_not_judged_as_feature_values(self) -> None:
        report = diagnose_features(
            {"apk_archive": {"entries": []}, "permission_details": []},
            contract=UNIVERSAL_SCHEMA,
            extended_names=("apk_archive", "permission_details"),
        )
        assert report.type_mismatch_count == 0
        assert report.unexpected_count == 0
        assert report.extended_count == 2

    def test_extensions_round_trip_without_becoming_unexpected(self) -> None:
        report = diagnose_features(
            {"dangerous_permissions": 2.0},
            contract=UNIVERSAL_SCHEMA,
            extended_names=("dangerous_permissions",),
        )
        restored = FeatureDiagnosticsReport.from_dict(report.as_dict())
        assert restored is not None
        assert restored.extended_count == 1
        assert restored.unexpected_count == 0

    def test_policy_filled_and_unexpected_are_not_counted_as_measured(self) -> None:
        keys = sorted(UNIVERSAL_SCHEMA.required_keys)[:3]
        vector = dict.fromkeys(keys, 1.0)
        vector["totally_unknown_feature"] = 1.0
        report = diagnose_features(
            vector,
            contract=UNIVERSAL_SCHEMA,
            extraction={
                "status": "partial",
                "default_value_names": [keys[0]],
                # The same key in both provenance lists is still one fill.
                "contract_default_value_names": [keys[0]],
            },
        )
        assert report.model_input_status == "partial"
        assert report.observed_count == 4
        assert report.policy_filled_count == 1
        assert report.unexpected_count == 1
        # Only keys[1] and keys[2] were really extracted.
        assert report.measured_count == 2
        assert report.missing_required_count == len(
            UNIVERSAL_SCHEMA.required_keys
        ) - 3

    def test_policy_fill_detail_names_the_reason_and_value(self) -> None:
        keys = sorted(UNIVERSAL_SCHEMA.required_keys)[:2]
        report = diagnose_features(
            {keys[0]: 0.0, keys[1]: 7.0},
            contract=UNIVERSAL_SCHEMA,
            extraction={
                "status": "partial",
                "default_value_names": [keys[0]],
                "contract_default_value_names": [keys[1], keys[0]],
            },
        )
        assert report.policy_filled_count == 2
        # The contract's documented default is the authority over the
        # extractor's fallback for the same key.
        assert report.policy_filled_detail[keys[0]]["reason"] == (
            "contract_optional_default"
        )
        assert report.policy_filled_detail[keys[0]]["value"] == 0.0
        assert report.policy_filled_detail[keys[1]]["reason"] == (
            "contract_optional_default"
        )
        restored = FeatureDiagnosticsReport.from_dict(report.as_dict())
        assert restored is not None
        assert restored.policy_filled_detail == report.policy_filled_detail

    def test_out_of_contract_policy_fill_is_not_a_model_input_fill(self) -> None:
        # The PE analyzer records 68 ``bent_*`` defaults for the 373-column
        # Win32 contract while a Win64 model reads the 2,568 EMBER columns.
        # Those fills are present values, but not fills of this model input.
        contract = SimpleNamespace(
            required_keys=("alpha",),
            optional_keys=("beta",),
            schema_id="test-contract",
            schema_version="1",
        )
        vector = {"alpha": 1.0, "beta": 2.0, "bent_0": 0.0}
        report = diagnose_features(
            vector,
            contract=contract,
            extraction={
                "status": "complete",
                "contract_default_value_names": ["bent_0"],
            },
        )
        assert report.policy_filled_count == 0
        assert report.policy_filled == ()
        assert "policy_filled_features" not in report.warnings
        assert report.measured_count == 2
        assert report.unexpected_count == 1

    def test_no_contract_names_expected_count_is_none(self) -> None:
        report = diagnose_features({"entropy": 5.0})
        assert report.expected_contracts is None
        assert report.unexpected_count == 0


class TestMalformedValues:
    def test_non_finite_values_are_reported_by_name(self) -> None:
        report = diagnose_features(
            {"entropy": float("nan"), "score_bad": float("inf")}
        )
        assert report.non_finite_count == 2
        assert set(report.non_finite_names) == {"entropy", "score_bad"}
        assert "non_finite_values" in report.warnings

    def test_type_mismatches_are_reported(self) -> None:
        report = diagnose_features(
            {"entropy": {"nested": "dict"}, "byte_count_md5": [1, 2], "flag": True}
        )
        # A boolean is a legal value; dicts and lists are not.
        assert "entropy" in report.type_mismatch_names
        assert "byte_count_md5" in report.type_mismatch_names
        assert "flag" not in report.type_mismatch_names
        assert "type_mismatches" in report.warnings

    def test_numeric_strings_are_read_as_numbers(self) -> None:
        report = diagnose_features({"entropy": "5.0"})
        assert report.type_mismatch_count == 0
        assert report.non_finite_count == 0

    def test_extreme_magnitudes_are_flagged_as_a_heuristic(self) -> None:
        report = diagnose_features({"entropy": 1.0, "big": EXTREME_MAGNITUDE * 1000})
        assert report.extreme_count == 1
        assert report.extreme_names == ("big",)
        assert "extreme_values_heuristic" in report.warnings

    def test_nan_never_crashes_the_layer(self) -> None:
        report = diagnose_features(
            {"entropy": math.nan, "a": math.inf, "b": -math.inf, "big": 1e300}
        )
        assert isinstance(report.warnings, tuple)


class TestZeroCoverage:
    def test_all_zero_contract_vector_is_reported(self) -> None:
        contract_keys = UNIVERSAL_SCHEMA.required_keys
        vector = {name: 0.0 for name in contract_keys}
        report = diagnose_features(vector, contract=UNIVERSAL_SCHEMA)
        assert report.non_finite_count == 0
        assert report.type_mismatch_count == 0
        assert report.zero_valued_count == len(contract_keys)
        assert report.zero_valued_share == 1.0
        assert "zero_valued_coverage_heuristic" in report.warnings

    def test_normal_zero_share_is_not_signed_as_degenerate(self) -> None:
        vector = dict.fromkeys(UNIVERSAL_SCHEMA.required_keys, 0.0)
        # Give one *real* contract key (this one is required) a real value:
        # a sparse but non-all-zero vector is ordinary and must not warn.
        real_key = sorted(UNIVERSAL_SCHEMA.required_keys)[0]
        vector[real_key] = 12.0
        report = diagnose_features(vector, contract=UNIVERSAL_SCHEMA)
        assert "zero_valued_coverage_heuristic" not in report.warnings

    def test_empty_vector_has_no_zero_share(self) -> None:
        report = diagnose_features({}, contract=UNIVERSAL_SCHEMA)
        assert report.zero_valued_share is None


class TestBounds:
    def test_name_lists_are_bounded(self) -> None:
        keys = [f"missing_{i}" for i in range(200)]
        report = diagnose_features(
            {name: 1.0 for name in keys}, contract=UNIVERSAL_SCHEMA
        )  # all 200 names are unexpected under the contract
        assert report.unexpected_count == 200
        assert len(report.unexpected_names) == MAX_LISTED_NAMES

    def test_serialization_is_bounded_and_plain_json(self) -> None:
        import json

        vector = {
            f"mystery_{i}": float("nan") if i % 5 == 0 else {"bad": 1}
            for i in range(50)
        }
        payload = diagnose_features(vector).as_dict()
        text = json.dumps(payload)
        # No numeric vector, no raw values beyond names and counts.
        assert "nested" not in text
        assert len(text) < 8000

    def test_round_trip(self) -> None:
        report = diagnose_features(
            {"entropy": float("nan"), "unknown": 3.0}, contract=UNIVERSAL_SCHEMA
        )
        rebuilt = FeatureDiagnosticsReport.from_dict(report.as_dict())
        assert rebuilt == report

    def test_absent_input_is_never_fabricated(self) -> None:
        assert FeatureDiagnosticsReport.from_dict(None) is None
        assert FeatureDiagnosticsReport.from_dict([]) is None


class TestExtractionCoupling:
    def test_extraction_error_is_carried_through(self) -> None:
        extraction = {"extraction_error": "analyzer raised", "status": "failed"}
        report = diagnose_features({}, contract=None, extraction=extraction)
        assert report.extraction_error == "analyzer raised"
        assert "extraction_error" in report.warnings

    def test_clean_extraction_adds_no_warning(self) -> None:
        report = diagnose_features(
            {"entropy": 5.0}, extraction={"extraction_error": None}
        )
        assert "extraction_error" not in report.warnings

    def test_policy_filled_values_are_named_separately_from_observations(self) -> None:
        # A policy fill is present in the vector and looks measured; only the
        # extraction provenance can say it was not.
        extraction = {
            "status": "partial",
            "default_value_names": ["entropy"],
            "contract_default_value_names": ["timestamp", "not_in_vector"],
        }
        report = diagnose_features(
            {"entropy": 5.0, "timestamp": 0.0},
            contract=None,
            extraction=extraction,
        )

        assert report.policy_filled_count == 2
        assert report.policy_filled == ("entropy", "timestamp")
        assert report.model_input_status == "partial"
        assert "policy_filled_features" in report.warnings
        assert FeatureDiagnosticsReport.from_dict(report.as_dict()) == report

    def test_policy_fill_is_not_claimed_for_an_absent_name(self) -> None:
        report = diagnose_features(
            {"entropy": 5.0},
            extraction={"default_value_names": ["never_observed"]},
        )
        assert report.policy_filled_count == 0
        assert report.model_input_status == "unknown"


class TestDiagnosticsAreNotEnforcement:
    def test_failed_diagnostics_is_explicit_not_empty(self) -> None:
        report = failed_diagnostics(RuntimeError("boom"))
        assert report.diagnostics_failed is True
        assert "boom" in report.diagnostics_failure
        assert "diagnostics_stage_failed" in report.warnings

    def test_versions_are_stated(self) -> None:
        report = diagnose_features({})
        assert report.diagnostics_version == DIAGNOSTICS_VERSION
        assert report.source == "feature_diagnostics"
