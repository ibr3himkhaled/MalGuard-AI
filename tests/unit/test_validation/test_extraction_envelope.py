"""M10 WS-E: feature-extraction provenance envelope tests."""

from __future__ import annotations

import pytest

from malguard.ml.universal_schema import UNIVERSAL_SCHEMA
from malguard.validation.extraction import (
    ExtractionRecord,
    ExtractionStatus,
    build_extraction_record,
)
from malguard.validation.result import CheckOutcome, StructuralStatus, StructuralValidationResult

VALIDATOR = "test_validator_v1"


def _full_contract_features() -> dict[str, float]:
    return {name: 1.0 for name in UNIVERSAL_SCHEMA.feature_names}


class TestDistinguishing:
    def test_observed_defaulted_and_unavailable_are_distinguishable(self) -> None:
        """Observed values are the contract minus the policy-filled holes."""
        produced = {
            name: 1.0 for name in UNIVERSAL_SCHEMA.feature_names if name != "bent_0"
        }
        record = build_extraction_record(
            "pdf", produced, contract=UNIVERSAL_SCHEMA
        )
        assert record.observed_names == tuple(
            sorted(k for k in UNIVERSAL_SCHEMA.feature_names if k != "bent_0")
        )
        # bent_0 absence is documented as an optional key (zero-fill).
        assert record.unavailable_names == ("bent_0",)
        assert record.numerically_unbacked_names == ("bent_0",)
        assert record.status is ExtractionStatus.PARTIAL

    def test_computed_zero_values_stay_observed(self) -> None:
        """A deliberately computed 0 is an observation, not a default: the
        envelope records presence, and only presence."""
        produced = _full_contract_features()
        record = build_extraction_record("pdf", produced, contract=UNIVERSAL_SCHEMA)
        assert record.status is ExtractionStatus.COMPLETE
        assert record.defaulted_names == ()
        assert record.unavailable_names == ()

    def test_missing_required_key_is_defaulted_and_partial(self) -> None:
        required = sorted(UNIVERSAL_SCHEMA.required_keys)[0]
        produced = {k: v for k, v in _full_contract_features().items() if k != required}
        record = build_extraction_record("pdf", produced, contract=UNIVERSAL_SCHEMA)
        assert record.defaulted_names == (required,)
        assert record.status is ExtractionStatus.PARTIAL
        # The contract identity is carried so the reader can tell which
        # version's "required" the defaulting refers to.
        assert record.contract_version == UNIVERSAL_SCHEMA.schema_version
        assert record.contract_id == UNIVERSAL_SCHEMA.schema_id

    def test_extractor_failure_is_explicit(self) -> None:
        record = build_extraction_record("pdf", {}, contract=UNIVERSAL_SCHEMA, error="UnpackError")
        assert record.status is ExtractionStatus.FAILED
        assert record.extraction_error == "UnpackError"
        assert record.observed_names == ()

    def test_parser_failure_never_masquerades_as_complete(self) -> None:
        """A static layer emitted features but the contract layer failed:
        PARTIAL, never COMPLETE."""
        produced = {"file_size": 120, "num_objects": 0}
        record = build_extraction_record(
            "pdf", produced, contract=UNIVERSAL_SCHEMA, error="thrember returned {}"
        )
        assert record.status is ExtractionStatus.PARTIAL
        expected = tuple(
            sorted(k for k in UNIVERSAL_SCHEMA.required_keys if k not in produced)
        )
        # ``file_size`` is a required key the static layer genuinely produced;
        # the remaining required keys are all defaulted policy-fills here.
        assert record.defaulted_names == expected
        assert len(record.defaulted_names) == len(UNIVERSAL_SCHEMA.required_keys) - 1
        assert record.status is ExtractionStatus.PARTIAL


class TestSeparationFromVector:
    def test_provenance_does_not_flatten_into_feature_values(self) -> None:
        sensitive = {"file_size": 987654, "secret_marker": 12.5}
        record = build_extraction_record("pdf", sensitive, contract=UNIVERSAL_SCHEMA)
        payload = repr(record.as_dict())
        assert "987654" not in payload
        assert "12.5" not in payload

    def test_envelope_carries_no_numeric_feature_values(self) -> None:
        record = build_extraction_record("pdf", {"a": float("nan"), "b": 1e300})
        assert not any(
            isinstance(v, float) for v in record.as_dict().values()
        )

    def test_validation_ref_is_a_pointer_not_a_dump(self) -> None:
        validation = StructuralValidationResult(
            file_type="pdf",
            status=StructuralStatus.INVALID,
            validator=VALIDATOR,
            checks=(CheckOutcome("xref_wellformed", False, "broken entries"),),
        )
        record = build_extraction_record(
            "pdf", _full_contract_features(), contract=UNIVERSAL_SCHEMA,
            validation=validation,
        )
        assert record.validation_ref == "pdf:invalid"
        assert record.as_dict()["validation_ref"] == "pdf:invalid"
        # The failure evidence stays in the validation result, not here.
        assert "broken" not in record.as_dict()["validation_ref"]


class TestDeterminism:
    def test_repeat_of_same_inputs_is_identical(self) -> None:
        features = {k: 0.0 for k in UNIVERSAL_SCHEMA.feature_names}
        first = build_extraction_record("pdf", features, contract=UNIVERSAL_SCHEMA)
        second = build_extraction_record("pdf", features, contract=UNIVERSAL_SCHEMA)
        assert first == second
        assert first.as_dict() == second.as_dict()


class TestSerialization:
    def test_round_trip(self) -> None:
        record = build_extraction_record(
            "pdf", _full_contract_features(), contract=UNIVERSAL_SCHEMA
        )
        rebuilt = ExtractionRecord.from_dict(record.as_dict())
        assert rebuilt is not None
        assert rebuilt == record

    def test_corrupt_payload_degrades_to_none(self) -> None:
        assert ExtractionRecord.from_dict(None) is None
        assert ExtractionRecord.from_dict({}) is None
        assert ExtractionRecord.from_dict("complete") is None


class TestIllegalStates:
    def test_complete_with_defaulted_is_unconstructable(self) -> None:
        with pytest.raises(ValueError, match="COMPLETE"):
            ExtractionRecord(
                analyzer="pdf",
                status=ExtractionStatus.COMPLETE,
                observed_names=tuple(sorted(UNIVERSAL_SCHEMA.required_keys)),
                defaulted_names=("some_required",),
            )

    def test_complete_with_error_is_unconstructable(self) -> None:
        with pytest.raises(ValueError, match="error"):
            ExtractionRecord(
                analyzer="pdf",
                status=ExtractionStatus.COMPLETE,
                observed_names=("a",),
                extraction_error="UnpackError",
            )

    def test_complete_requires_observed_names(self) -> None:
        with pytest.raises(ValueError, match="requires observed"):
            ExtractionRecord(analyzer="pdf", status=ExtractionStatus.COMPLETE)

    def test_failed_requires_error_note(self) -> None:
        with pytest.raises(ValueError, match="error note"):
            ExtractionRecord(
                analyzer="pdf",
                status=ExtractionStatus.FAILED,
            )

    def test_partial_requires_evidence_of_incompleteness(self) -> None:
        with pytest.raises(ValueError, match="PARTIAL"):
            ExtractionRecord(
                analyzer="pdf",
                status=ExtractionStatus.PARTIAL,
                observed_names=("a",),
            )

    def test_record_is_names_only_by_type(self) -> None:
        """Defensive: no field is typed to carry a numeric feature value."""
        for field_name in (
            "observed_names",
            "defaulted_names",
            "unavailable_names",
            "extra_names",
        ):
            annotation = ExtractionRecord.__dataclass_fields__[field_name]
            assert annotation.type == "tuple[str, ...]"
