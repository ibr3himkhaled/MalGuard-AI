"""Characterization tests for the evidence-correlation audit.

``docs/architecture/CROSS_ANALYZER_EVIDENCE_CORRELATION.md`` records three
correlation windows where one script evidence item is credited by two risk
factors (all conservative: they can only over-state risk), and one verified
non-contribution: MSI declarations are consumed by no risk rule at all.

These are *characterization* tests: they pin the measured behavior so any
future change to indicator weights, a factor's trigger keys, or the MSI
honesty posture is a deliberate, doc-updated decision rather than a silent
drift. The measured contributions double as the numbers the doc's "not
implemented yet" correlation-rule proposal must be evaluated against.
"""

from __future__ import annotations

import pytest

from malguard.common.types import MLResult
from malguard.risk.engine import RiskEngine


@pytest.fixture()
def engine() -> RiskEngine:
    return RiskEngine()


# ------------------------------------------------------------------ invariants


def test_no_factor_name_appears_twice_in_one_call(engine: RiskEngine) -> None:
    """Every rich-input path must still emit each factor at most once."""
    everything: dict[str, float | int | str | bool] = {
        "file_size": 10_000,
        "entropy": 7.9,
        "suspicious_api_count": 9,
        "has_encoded_payload": True,
        "dangerous_permissions": 4,
        "num_network_indicators": 5,
        "num_embedded_files": 3,
        "nested_archive_depth": 4,
        "obfuscation_score": 0.9,
        "dangerous_cmdlet_count": 6,
        "has_iex": True,
        "has_javascript": True,
        "has_launch_action": True,
        "has_executable": True,
        "has_suspicious_filename": True,
        "suspicious_file_count": 4,
        "has_vba_project": True,
        "macro_part_count": 2,
    }
    ml = MLResult(
        prediction=1,
        confidence=0.9,
        model_name="xgboost",
        model_version="1.0",
    )
    result = engine.compute(everything, ml)
    names = [f.factor_name for f in result.breakdown]
    assert len(names) == len(set(names))
    assert result.score == min(sum(f.contribution for f in result.breakdown), 100.0)


def test_the_model_is_exactly_one_factor_no_matter_what(engine: RiskEngine) -> None:
    ml = MLResult(
        prediction=1,
        confidence=0.99,
        model_name="xgboost",
        model_version="1.0",
    )
    result = engine.compute({"entropy": 8.5}, ml)
    model_factors = [f for f in result.breakdown if f.factor_name == "Model prediction (malicious)"]
    assert len(model_factors) == 1
    assert result.score == min(sum(f.contribution for f in result.breakdown), 100.0)


# -------------------------------------------------- measured correlation windows


def test_one_iex_token_is_credited_by_two_factors(engine: RiskEngine) -> None:
    """Documented window 1: ``iex`` lives in the cmdlet set *and* triggers
    ``has_iex``. One token, 23.0 points, two factor names."""
    result = engine.compute({"dangerous_cmdlet_count": 1, "has_iex": True}, None)
    by_name = {f.factor_name: f.contribution for f in result.breakdown}
    assert by_name == {
        "Dangerous Cmdlets": 3.0,
        "Invoke-Expression (IEX)": 20.0,
    }
    assert result.score == 23.0
    assert result.level == "low"


def test_one_b64_run_is_credited_by_two_factors(engine: RiskEngine) -> None:
    """Documented window 2: a base64 run sets ``has_encoded_payload`` and feeds
    the obfuscation score from the same bytes."""
    result = engine.compute(
        {"has_encoded_payload": True, "obfuscation_score": round(1 / 13, 4)}, None
    )
    by_name = {f.factor_name: f.contribution for f in result.breakdown}
    assert by_name["Encoded Payload"] == 15.0
    assert 0.0 < by_name["Obfuscation Indicators"] <= 2.0
    assert result.score == round(sum(by_name.values()), 1)


def test_ps1_download_tokens_are_credited_by_two_factors(engine: RiskEngine) -> None:
    """Documented window 3: ``DownloadFile``/``DownloadString``/``WebClient``
    count once as cmdlets and once as network indicators."""
    result = engine.compute(
        {"dangerous_cmdlet_count": 2, "num_network_indicators": 2}, None
    )
    by_name = {f.factor_name: f.contribution for f in result.breakdown}
    assert by_name == {"Dangerous Cmdlets": 6.0, "Network Indicators": 8.0}


def test_overlap_never_understates_or_overflows(engine: RiskEngine) -> None:
    """The overlap direction is conservative and capped: more shared evidence
    can only raise the score, and the 0-100 ceiling holds."""
    small = engine.compute({"dangerous_cmdlet_count": 1, "has_iex": True}, None)
    large = engine.compute({"dangerous_cmdlet_count": 9, "has_iex": True}, None)
    assert large.score >= small.score
    assert small.score <= 100.0 and large.score <= 100.0


# ----------------------------------------------------- verified non-contribution


def test_msi_declarations_are_never_independent_malware_evidence(
    engine: RiskEngine,
) -> None:
    """No risk rule consumes any MSI key: a package declaring a CustomAction
    table, sequence rows and service installs produces an empty breakdown."""
    msi_features: dict[str, float | int | str | bool] = {
        "analysis_mode": "static_heuristic",
        "msi_cfb_inventory_readable": True,
        "msi_structurally_confirmed": True,
        "summary_information_stream_present": True,
        "system_stream_count": 5,
        "recognized_table_count": 12,
        "has_property_table": True,
        "has_file_table": True,
        "has_component_table": True,
        "has_binary_table": True,
        "has_customaction_table": True,
        "has_installexecutesequence_table": True,
        "mangled_string_pool_present": False,
        "directory_stream_count": 3,
        "table_contents_decoded": False,
        "custom_action_decoded": True,
    }
    result = engine.compute(msi_features, None)
    assert result.breakdown == []
    assert result.score == 0.0


def test_analyzer_keys_that_do_not_exist_cannot_double_credit(
    engine: RiskEngine,
) -> None:
    """The engine's alternate-name fallbacks (``num_network_indicators or
    network_indicators`` etc.) pick one interpretation, they never add both."""
    for alt_name in ("network_indicators", "num_network_indicators"):
        with_alt = engine.compute({alt_name: 3}, None)
        assert [f.factor_name for f in with_alt.breakdown] == ["Network Indicators"]
        assert with_alt.score == 12.0
