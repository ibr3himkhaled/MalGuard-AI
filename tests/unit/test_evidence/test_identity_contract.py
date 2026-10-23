"""WS-A (M15): the execution-identity contract.

The durable analysis identifier is this architecture's per-attempt execution
identity; these tests pin the *shape* of identifiers the identity contract
accepts and the exact, non-normalizing classification of everything that
claims to be one. The module under test is pure: no clock, no database, no
model, no mutation -- safe to test exhaustively.
"""

from __future__ import annotations

import uuid

import pytest

from malguard.evidence.identity import (
    INVALID,
    LEGACY_UNAVAILABLE,
    MAX_EXECUTION_ID_LENGTH,
    MISSING,
    VALID,
    execution_identity_state,
    is_valid_execution_identity,
)

# --------------------------------------------------------------- domain shape


def test_a_uuid4_analysis_id_is_valid() -> None:
    """The identifier shape the system actually mints (str(uuid4))."""
    assessment = execution_identity_state(str(uuid.uuid4()))
    assert assessment.state == VALID


def test_non_uuid_but_wellformed_strings_are_valid() -> None:
    """The contract accepts any bounded printable string: id *format* policy
    lives at the minting boundary (API ingress), not in shape checks."""
    assert is_valid_execution_identity("m15-wellformed-id")


def test_the_bound_mirrors_the_durable_column() -> None:
    assert MAX_EXECUTION_ID_LENGTH == 64, (
        "the identity bound must stay in step with analyses.external_id "
        "(String(64)); a divergent bound would accept ids the store cannot "
        "persist"
    )


# ---------------------------------------------------------------- missing


@pytest.mark.parametrize("value", [None])
def test_none_is_missing_not_invalid(value) -> None:
    """An absent identity is a *distinct state* from a malformed one: legacy
    records legitimately have no identity, and conflating them would accuse
    honest data of tampering."""
    assessment = execution_identity_state(value)
    assert assessment.state == MISSING


# ---------------------------------------------------------------- invalid


@pytest.mark.parametrize(
    "value",
    [5, 3.14, True, ("a",), ["a"], {"a": 1}, b"a-bytes", uuid.uuid4()],
)
def test_wrong_type_is_invalid_and_not_normalized(value) -> None:
    """A non-string identity is refused: str() coercion would silently create
    a *different* identity value out of a corrupted record."""
    assessment = execution_identity_state(value)
    assert assessment.state == INVALID
    assert "expected a string" in assessment.detail


def test_empty_string_is_invalid() -> None:
    assert execution_identity_state("").state == INVALID


def test_whitespace_only_is_invalid() -> None:
    assert execution_identity_state("   \t\n").state == INVALID


def test_oversized_identity_is_invalid() -> None:
    assessment = execution_identity_state("a" * (MAX_EXECUTION_ID_LENGTH + 1))
    assert assessment.state == INVALID
    assert "exceeds" in assessment.detail


def test_exactly_at_the_bound_is_valid() -> None:
    assert is_valid_execution_identity("a" * MAX_EXECUTION_ID_LENGTH)


@pytest.mark.parametrize(
    "value",
    ["id\nwith#newline", "id\ttab", "id\x00nul", "id\x1cunit-sep", "id\x7fdel"],
)
def test_control_characters_are_invalid(value) -> None:
    """Control characters cannot survive a JSON API response or a log line
    unmolested; an identity carrying them is corrupted, not unusual."""
    assert execution_identity_state(value).state == INVALID


# ---------------------------------------------------------------- non-goals


def test_assessment_never_echoes_the_value() -> None:
    """Details are bounded and non-sensitive: an oversized or corrupt value's
    *content* must not be echoed into diagnostics, so a bad id cannot be
    laundered into another record's logs."""
    oversized = "secret-" + "a" * 200
    assessment = execution_identity_state(oversized)
    assert "secret-" not in assessment.detail


def test_legacy_unavailable_is_a_named_state_of_the_contract() -> None:
    """The legacy state is part of the contract's vocabulary so producers and
    checkers name the same thing; the checker (not this module) decides when a
    record deserves it."""
    assert LEGACY_UNAVAILABLE == "legacy_identity_unavailable"
    assert MISSING == "missing"
    assert INVALID == "invalid"
    assert VALID == "valid"


def test_validation_is_pure_and_bounded() -> None:
    """O(n) in the identifier's length: validating does not copy or scan the
    surrounding record."""
    value = "a" * MAX_EXECUTION_ID_LENGTH
    first = execution_identity_state(value)
    second = execution_identity_state(value)
    assert first == second
