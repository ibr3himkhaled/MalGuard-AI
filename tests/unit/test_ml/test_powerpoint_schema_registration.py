"""The PowerPoint contracts must be registered, and diagnostics must describe
the vector the model actually scored.

Before registration, ``PPT_SCHEMA``/``PPTX_SCHEMA`` were absent from the
engine's registry, so a PowerPoint prediction was stamped with an
``unregistered:<hash>`` schema id and the recorded contract could not be
resolved. Legacy PowerPoint is also scored from a second, format-specific
vector built in the worker; judging the analyzer's container dict against the
45-name model contract manufactured type mismatches and missing-name counts.
"""

from __future__ import annotations

from dataclasses import dataclass

from malguard.execution.executor import AnalysisExecutor
from malguard.ml.engine import _registered_schemas
from malguard.ml.powerpoint_features import extract_ppt_features
from malguard.ml.powerpoint_schema import PPT_SCHEMA, PPT_SCHEMA_ID, PPTX_SCHEMA
from tests.conftest import build_legacy_office_cfb


def _ppt_bytes() -> bytes:
    return build_legacy_office_cfb(
        (("PowerPoint Document", 2), ("Current User", 1))
    )


@dataclass
class _MLResult:
    schema_id: str = PPT_SCHEMA_ID


def test_both_powerpoint_contracts_are_registered() -> None:
    registered = {schema.schema_id for schema in _registered_schemas()}

    assert PPT_SCHEMA.schema_id in registered
    assert PPTX_SCHEMA.schema_id in registered


def test_diagnostics_judge_the_scored_ppt_vector() -> None:
    vector = extract_ppt_features(_ppt_bytes())
    analyzed = {
        "analysis_mode": "static_heuristic",
        "legacy_subtype": "ppt",
        "subtype_evidence": "powerpoint document,current user",
    }

    diagnostics = AnalysisExecutor._diagnose(
        analyzed,
        "legacy_office",
        None,
        _MLResult(),
        worker_enrichment={"secondary": {"legacy_ppt": vector}},
    )

    assert diagnostics.type_mismatch_count == 0
    assert diagnostics.missing_required_count == 0
    assert diagnostics.unexpected_count == 0
    assert diagnostics.contract_id == PPT_SCHEMA_ID


def test_diagnostics_without_a_model_do_not_invent_mismatches() -> None:
    analyzed = {
        "analysis_mode": "static_heuristic",
        "legacy_subtype": "ppt",
        "subtype_evidence": "powerpoint document,current user",
    }

    diagnostics = AnalysisExecutor._diagnose(
        analyzed, "legacy_office", None, None
    )

    assert diagnostics.type_mismatch_count == 0
    assert diagnostics.missing_required_count == 0
    assert diagnostics.unexpected_count == 0
