"""Layer provenance must reflect the value that survived the merge.

Analyzers report defaults per layer; the PE analyzer then overwrites earlier
values with later layers (the .NET training-path block is highest priority).
A stale lower-layer default marker made a complete 469-name model input look
"79 policy-filled / partial", so the merge now clears markers for names a later
layer actually derived -- while names nothing derived stay policy-filled.
"""

from __future__ import annotations

from malguard.analyzers.pe.analyzer import _resolve_layer_provenance


def test_overridden_lower_layer_default_is_not_policy_filled() -> None:
    defaults = {"bent_0", "size_of_headers", "str_clipboard"}
    contract_defaults = {"bent_0", "bent_1", "file_align"}
    measured = {"bent_0", "size_of_headers"}

    _resolve_layer_provenance(defaults, contract_defaults, measured)

    assert defaults == {"str_clipboard"}
    assert contract_defaults == {"bent_1", "file_align"}


def test_names_nothing_measured_stay_policy_filled() -> None:
    defaults = {"file_align"}
    contract_defaults = {"bent_2"}

    _resolve_layer_provenance(defaults, contract_defaults, set())

    assert defaults == {"file_align"}
    assert contract_defaults == {"bent_2"}


def test_absent_collectors_are_tolerated() -> None:
    _resolve_layer_provenance(None, None, {"anything"})