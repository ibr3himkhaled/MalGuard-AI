"""M10 WS-A: tests for the shared structural-validation contract.

State meanings and invariants are asserted here once; per-format validator
tests build on top of them rather than re-proving them.
"""

from __future__ import annotations

import dataclasses

import pytest

from malguard.validation.result import (
    CONTRACT_VERSION,
    MAX_EVIDENCE_LENGTH,
    CheckOutcome,
    StructuralStatus,
    StructuralValidationResult,
    not_checked,
)

VALIDATOR = "test_validator_v1"


def _validated() -> StructuralValidationResult:
    return StructuralValidationResult(
        file_type="pdf",
        status=StructuralStatus.VALIDATED,
        validator=VALIDATOR,
        checks=(
            CheckOutcome("header", True, "%PDF-1.4"),
            CheckOutcome("eof", True),
        ),
    )


class TestStatusMeanings:
    """The five states are distinct and usable as intended."""

    def test_five_states_exist_with_exact_values(self) -> None:
        assert {s.value for s in StructuralStatus} == {
            "not_checked",
            "validated",
            "invalid",
            "indeterminate",
            "unsupported",
        }

    def test_validated_result_is_downstream_eligible(self) -> None:
        assert _validated().downstream_eligible is True

    def test_only_validated_is_downstream_eligible(self) -> None:
        for status in (
            StructuralStatus.NOT_CHECKED,
            StructuralStatus.INVALID,
            StructuralStatus.INDETERMINATE,
            StructuralStatus.UNSUPPORTED,
        ):
            checks: tuple[CheckOutcome, ...] = ()
            if status is StructuralStatus.INVALID:
                checks = (CheckOutcome("header", False, "no header"),)
            result = StructuralValidationResult(
                file_type="pdf",
                status=status,
                validator=VALIDATOR,
                reason="no validator ran"
                if status is not StructuralStatus.INVALID
                else None,
                parser_available=status is not StructuralStatus.UNSUPPORTED,
                checks=checks,
            )
            assert result.downstream_eligible is False

    def test_failed_and_passed_check_lists_are_derived(self) -> None:
        result = StructuralValidationResult(
            file_type="pdf",
            status=StructuralStatus.INVALID,
            validator=VALIDATOR,
            checks=(
                CheckOutcome("header", True, "ok"),
                CheckOutcome("xref", False, "xref offset points past end of file"),
            ),
        )
        assert result.passed_checks == ("header",)
        assert result.failed_checks == ("xref",)

    def test_structural_status_is_not_a_malware_verdict(self) -> None:
        """A structural result carries no verdict semantics at all: there is no
        field on the contract that could be read as "safe" or "malicious"."""
        result = _validated()
        assert not hasattr(result, "verdict")
        assert not hasattr(result, "is_malicious")


class TestIllegalStateCombinations:
    """Illegal states must be unconstructable, not merely unlikely."""

    def test_signature_only_detection_cannot_claim_validated(self) -> None:
        with pytest.raises(ValueError, match="signature-only"):
            StructuralValidationResult(
                file_type="pdf",
                status=StructuralStatus.VALIDATED,
                validator=VALIDATOR,
                signature_only_detection=True,
                checks=(CheckOutcome("header", True, "%PDF- found"),),
            )

    def test_incomplete_validation_cannot_claim_validated(self) -> None:
        with pytest.raises(ValueError, match="incomplete"):
            StructuralValidationResult(
                file_type="pdf",
                status=StructuralStatus.VALIDATED,
                validator=VALIDATOR,
                complete=False,
                checks=(CheckOutcome("header", True, "ok"),),
            )

    def test_validated_with_failed_check_is_refused(self) -> None:
        with pytest.raises(ValueError, match="failed checks"):
            StructuralValidationResult(
                file_type="pdf",
                status=StructuralStatus.VALIDATED,
                validator=VALIDATOR,
                checks=(
                    CheckOutcome("header", True, "ok"),
                    CheckOutcome("eof", False, "missing %%EOF"),
                ),
            )

    def test_validated_requires_at_least_one_passing_check(self) -> None:
        with pytest.raises(ValueError, match="passing check"):
            StructuralValidationResult(
                file_type="pdf",
                status=StructuralStatus.VALIDATED,
                validator=VALIDATOR,
                checks=(),
            )

    def test_invalid_requires_a_failed_check_with_evidence(self) -> None:
        with pytest.raises(ValueError, match="INVALID requires"):
            StructuralValidationResult(
                file_type="pdf",
                status=StructuralStatus.INVALID,
                validator=VALIDATOR,
                checks=(CheckOutcome("header", True, "ok"),),
            )
        # Zero checks is also not INVALID (that is what INDETERMINATE is for).
        with pytest.raises(ValueError, match="INVALID requires"):
            StructuralValidationResult(
                file_type="pdf",
                status=StructuralStatus.INVALID,
                validator=VALIDATOR,
            )

    def test_failed_check_must_record_evidence(self) -> None:
        with pytest.raises(ValueError, match="must record why"):
            CheckOutcome("eof", False)

    def test_indeterminate_requires_a_reason(self) -> None:
        with pytest.raises(ValueError, match="reason"):
            StructuralValidationResult(
                file_type="pdf",
                status=StructuralStatus.INDETERMINATE,
                validator=VALIDATOR,
            )

    def test_unsupported_requires_parser_unavailable_and_reason(self) -> None:
        with pytest.raises(ValueError, match="UNSUPPORTED requires"):
            StructuralValidationResult(
                file_type="pe",
                status=StructuralStatus.UNSUPPORTED,
                validator=VALIDATOR,
                parser_available=True,
                reason="lief is missing",
            )
        with pytest.raises(ValueError, match="reason"):
            StructuralValidationResult(
                file_type="pe",
                status=StructuralStatus.UNSUPPORTED,
                validator=VALIDATOR,
                parser_available=False,
            )

    def test_not_checked_must_not_carry_checks(self) -> None:
        with pytest.raises(ValueError, match="NOT_CHECKED"):
            StructuralValidationResult(
                file_type="unknown",
                status=StructuralStatus.NOT_CHECKED,
                validator=VALIDATOR,
                checks=(CheckOutcome("header", True, "ok"),),
            )

    def test_not_checked_helper_sets_exactly_that(self) -> None:
        result = not_checked("unknown", VALIDATOR, "no structural validator for unknown")
        assert result.status is StructuralStatus.NOT_CHECKED
        assert result.downstream_eligible is False
        assert result.reason == "no structural validator for unknown"
        assert result.checks == ()

    def test_identity_and_file_type_are_required(self) -> None:
        with pytest.raises(ValueError, match="validator identity"):
            StructuralValidationResult(
                file_type="pdf", status=StructuralStatus.NOT_CHECKED, validator=""
            )
        with pytest.raises(ValueError, match="file_type"):
            StructuralValidationResult(
                file_type=" ", status=StructuralStatus.NOT_CHECKED, validator=VALIDATOR
            )

    def test_reason_and_evidence_are_bounded(self) -> None:
        with pytest.raises(ValueError, match="bound"):
            CheckOutcome("xref", False, "x" * (MAX_EVIDENCE_LENGTH + 1))
        with pytest.raises(ValueError, match="bound"):
            StructuralValidationResult(
                file_type="pdf",
                status=StructuralStatus.INDETERMINATE,
                validator=VALIDATOR,
                reason="y" * (MAX_EVIDENCE_LENGTH + 1),
            )


class TestSerialization:
    """The contract crosses the worker->pool frame boundary, so its serialized
    form is part of the contract."""

    def test_round_trip(self) -> None:
        result = _validated()
        rebuilt = StructuralValidationResult.from_dict(result.as_dict())
        assert rebuilt is not None
        assert rebuilt == result

    def test_serialized_form_carries_no_feature_values(self) -> None:
        text = repr(_validated().as_dict())
        for forbidden in ("file_size", "num_objects", "feature_name", "risk_score"):
            assert forbidden not in text

    def test_serialized_carries_contract_version(self) -> None:
        assert _validated().as_dict()["contract_version"] == CONTRACT_VERSION

    def test_from_dict_of_garbage_returns_none_not_a_fabricated_result(self) -> None:
        assert StructuralValidationResult.from_dict(None) is None
        assert StructuralValidationResult.from_dict({}) is None
        assert StructuralValidationResult.from_dict("validated") is None
        # Valid shape, missing required fields.
        assert (
            StructuralValidationResult.from_dict(
                {"file_type": "pdf", "status": "validated"}
            )
            is None
        )

    def test_from_dict_survives_illegal_state_payloads(self) -> None:
        """A corrupted frame must degrade to None, not raise past the boundary."""
        payload = _validated().as_dict()
        payload["status"] = "not_a_state"
        assert StructuralValidationResult.from_dict(payload) is None

    def test_string_status_is_coerced(self) -> None:
        payload = _validated().as_dict()
        payload["status"] = "validated"
        rebuilt = StructuralValidationResult.from_dict(payload)
        assert rebuilt is not None
        assert rebuilt.status is StructuralStatus.VALIDATED


class TestShape:
    def test_contract_version_is_recorded(self) -> None:
        assert CONTRACT_VERSION == "1.0.0"

    def test_result_is_a_plain_dataclass_with_frozen_checks(self) -> None:
        assert dataclasses.is_dataclass(_validated())
        with pytest.raises(dataclasses.FrozenInstanceError):
            CheckOutcome("x", False, "why").name = "y"  # type: ignore[misc]
