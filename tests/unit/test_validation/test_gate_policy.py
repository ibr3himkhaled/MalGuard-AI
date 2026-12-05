"""M10 WS-F: dry-run gate policy tests.

The policy must be deterministic, evidence-driven, and provably NOT wired
into production. Activation remains an explicitly outstanding owner decision
(``docs/evaluation/REFUSAL_GATE_DECISION_MEMO.md``).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from malguard.validation.gate_policy import (
    ACTION_ALLOW,
    ACTION_NOT_EVALUABLE,
    ACTION_WOULD_REFUSE,
    evaluate_structural_gate,
)
from malguard.validation.result import (
    CheckOutcome,
    StructuralStatus,
    StructuralValidationResult,
)

VALIDATOR = "test"


def _validation(
    status: StructuralStatus, checks=(), reason: str | None = None
) -> StructuralValidationResult:
    return StructuralValidationResult(
        file_type="pdf",
        status=status,
        validator=VALIDATOR,
        reason=reason,
        complete=status is not StructuralStatus.NOT_CHECKED,
        checks=tuple(checks),
    )


class TestDecisions:
    def test_validated_and_accepted_allows(self) -> None:
        decision = evaluate_structural_gate(
            _validation(
                StructuralStatus.VALIDATED,
                (CheckOutcome("header", True, "ok"),),
            ),
            schema_accepted=True,
            file_type="pdf",
        )
        assert decision.action == ACTION_ALLOW

    def test_validated_but_schema_refused_still_refuses(self) -> None:
        decision = evaluate_structural_gate(
            _validation(
                StructuralStatus.VALIDATED,
                (CheckOutcome("header", True, "ok"),),
            ),
            schema_accepted=False,
            file_type="pdf",
        )
        assert decision.action == ACTION_WOULD_REFUSE
        assert "schema" in decision.reason

    def test_invalid_refusals_name_the_evidence(self) -> None:
        decision = evaluate_structural_gate(
            _validation(
                StructuralStatus.INVALID,
                (CheckOutcome("startxref_resolves", False, "no startxref"),),
            ),
            schema_accepted=True,
            file_type="pdf",
        )
        assert decision.action == ACTION_WOULD_REFUSE
        assert "startxref_resolves" in decision.reason
        assert decision.as_dict()["dry_run"] is True

    def test_indeterminate_refuses_without_calling_it_invalid(self) -> None:
        decision = evaluate_structural_gate(
            _validation(
                StructuralStatus.INDETERMINATE, reason="parser raised Something"
            ),
            schema_accepted=True,
            file_type="pdf",
        )
        assert decision.action == ACTION_WOULD_REFUSE
        assert "Something" in decision.reason

    def test_unsupported_is_never_a_refusal(self) -> None:
        validation = StructuralValidationResult(
            file_type="unknown",
            status=StructuralStatus.UNSUPPORTED,
            validator=VALIDATOR,
            parser_available=False,
            reason="no parser",
            complete=False,
        )
        decision = evaluate_structural_gate(
            validation, schema_accepted=False, file_type="unknown"
        )
        assert decision.action == ACTION_NOT_EVALUABLE
        assert decision.reason != ""

    def test_not_checked_is_not_asserting_either_way(self) -> None:
        decision = evaluate_structural_gate(
            _validation(StructuralStatus.NOT_CHECKED, reason="no validator"),
            schema_accepted=True,
            file_type="script",
        )
        assert decision.action == ACTION_NOT_EVALUABLE

    def test_missing_evidence_never_becomes_a_pass(self) -> None:
        decision = evaluate_structural_gate(
            None, schema_accepted=True, file_type="msi"
        )
        assert decision.action == ACTION_NOT_EVALUABLE
        assert "no structural validation evidence" in decision.reason


class TestDeterminism:
    def test_identical_inputs_yield_identical_decisions(self) -> None:
        validation = _validation(
            StructuralStatus.INVALID,
            (CheckOutcome("eof_marker", False, "no %%EOF"),),
        )
        first = evaluate_structural_gate(
            validation, schema_accepted=True, file_type="pdf"
        )
        second = evaluate_structural_gate(
            validation, schema_accepted=True, file_type="pdf"
        )
        assert first == second
        assert first.as_dict() == second.as_dict()

    def test_no_side_channel_outcomes(self) -> None:
        """Every decision is one of the three documented dry-run actions."""
        statuses = {
            StructuralStatus.NOT_CHECKED: ((), "no validator ran"),
            StructuralStatus.INDETERMINATE: ((), "reason"),
            StructuralStatus.UNSUPPORTED: ((), "no parser"),
        }
        for status, (checks, reason) in statuses.items():
            kwargs: dict = (
                {"parser_available": False} if status is StructuralStatus.UNSUPPORTED else {}
            )
            validation = StructuralValidationResult(
                file_type="unknown",
                status=status,
                validator=VALIDATOR,
                reason=reason,
                complete=status is not StructuralStatus.NOT_CHECKED,
                checks=tuple(checks),
                **kwargs,
            )
            decision = evaluate_structural_gate(
                validation, schema_accepted=True, file_type="unknown"
            )
            assert decision.action in (
                ACTION_ALLOW,
                ACTION_WOULD_REFUSE,
                ACTION_NOT_EVALUABLE,
            )


class TestNotWiredIntoProduction:
    @pytest.mark.parametrize(
        "module_path",
        [
            "malguard/execution/executor.py",
            "malguard/execution/pool.py",
            "malguard/execution/worker.py",
            "malguard/execution/contracts.py",
            "malguard/ml/inference.py",
            "malguard/ml/engine.py",
            "malguard/core/file_type_detector.py",
            "malguard/analyzers/pdf/analyzer.py",
            "malguard/analyzers/apk/analyzer.py",
            "malguard/analyzers/pe/analyzer.py",
        ],
    )
    def test_no_production_module_consumes_the_gate(self, module_path: str) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        source = (repo_root / module_path).read_text(encoding="utf-8")
        assert "gate_policy" not in source
        assert "evaluate_structural_gate" not in source
