"""Impact of the documented evidence-overlap windows on scores and levels.

``test_evidence_correlation.py`` pins the *measured* per-window contributions
(one IEX token: 3.0 + 20.0 = 23.0; one base64 run: 15.0 + <=2.0; one download
verb: 3.0 + 4.0). This module answers the question those tests deliberately
left open: what do the overlapping points do to the reported severity level,
and what would a hypothetical deduplication rule change?

Everything labelled **simulation** below computes a hypothetical post-dedup
score by constructing the feature dict such a rule *would* hand the engine.
No production rule, weight, threshold, contract or verdict policy is changed:
the engine is invoked twice with different synthetic inputs and nothing else.

Measured formulas these tests rely on (verified live on this HEAD,
``malguard/risk/engine.py``):

* Dangerous Cmdlets: ``min(n * 3.0, 18.0)``; Invoke-Expression (IEX): 20.0 flat.
* Network Indicators: ``min(n * 4.0, 20.0)``.
* High Entropy: ``min((e - 6.0) / 2.0 * 20.0, 20.0)``.
* Severity bands (``RISK_THRESHOLDS``): low <= 25 < medium <= 50 < high
  <= 75 < critical <= 100.
"""

from __future__ import annotations

import pytest

from malguard.common.constants import RISK_THRESHOLDS
from malguard.ml.script_schema import SCRIPT_SCHEMA
from malguard.risk.engine import RiskEngine


@pytest.fixture(scope="module")
def engine() -> RiskEngine:
    return RiskEngine()


# ------------------------------------------------- severity-level impact


def test_measured_overlap_pushes_a_light_evidence_set_across_the_low_band(
    engine: RiskEngine,
) -> None:
    """Measured baseline (production has no dedup rule): a light script-evidence
    set where every point of overlap is decisive for the band. The single IEX
    token contributes twice (Dangerous Cmdlets 3.0 + IEX 20.0) and the separate
    download-verb token contributes twice more (Dangerous Cmdlets +3.0, Network
    Indicators 4.0). Without the 7.0 overlap points the set would sit exactly
    on the LOW/MEDIUM boundary - with them it crosses it."""
    baseline = engine.compute(
        {
            "entropy": 6.5,  # High Entropy: min(5.0, 20.0) -> 5.0
            "dangerous_cmdlet_count": 1,  # the IEX token: 3.0
            "has_iex": True,  # 20.0
            "num_network_indicators": 1,  # the separate download verb: 4.0
        },
        None,
    )
    assert baseline.score == 32.0  # 5.0 + 3.0 + 20.0 + 4.0
    assert baseline.level == "medium"

    # SIMULATION of the hypothetical dedup policy recommended (never shipped):
    # exclude iex-family tokens from the cmdlet count and suppress network
    # credit for download verbs already counted as cmdlets - expressed here as
    # the feature dict that policy would produce for the same evidence.
    deduplicated = engine.compute(
        {
            "entropy": 6.5,
            "dangerous_cmdlet_count": 0,
            "has_iex": True,
            "num_network_indicators": 0,
        },
        None,
    )
    assert deduplicated.score == 25.0  # 5.0 + 20.0; exactly the LOW boundary
    assert deduplicated.level == "low"


def test_without_dedup_the_band_crossing_depends_only_on_overlap_points(
    engine: RiskEngine,
) -> None:
    """The complement of the previous test, measured: with the independent
    evidence reduced to exactly the IEX window (one token, counted twice), the
    set is 23.0 = low; a hypothetical dedup policy would leave 20.0 = low.
    Same level, 3.0 points apart - i.e. the overlap alone never crosses a band
    when the remaining independent evidence is below the threshold."""
    baseline = engine.compute(
        {"dangerous_cmdlet_count": 1, "has_iex": True}, None
    )
    assert baseline.score == 23.0
    assert baseline.level == "low"  # 23.0 <= 25.0

    # SIMULATION: post-dedup feature dict for the same evidence.
    deduplicated = engine.compute(
        {"dangerous_cmdlet_count": 0, "has_iex": True}, None
    )
    assert deduplicated.score == 20.0
    assert deduplicated.level == "low"


def test_overlap_delta_vanishes_once_the_overlapped_factors_hit_their_caps(
    engine: RiskEngine,
) -> None:
    """Measured heavy regime, then SIMULATION: when Dangerous Cmdlets and
    Network Indicators are already at their per-factor caps (18.0 / 20.0),
    removing tokens from the counts changes the *unscaled* count but not the
    capped contribution - the overlap delta is exactly 0.0 and the level is
    unchanged. The impact of the overlap is therefore bounded to the light
    regime (sub-cap counts)."""
    heavy = {
        "entropy": 8.5,  # min(25.0, 20.0) -> 20.0 (capped)
        "dangerous_cmdlet_count": 9,  # min(27.0, 18.0) -> 18.0 (capped)
        "has_iex": True,  # 20.0
        "num_network_indicators": 6,  # min(24.0, 20.0) -> 20.0 (capped)
    }
    baseline = engine.compute(heavy, None)
    assert baseline.score == 78.0
    assert baseline.level == "critical"

    # SIMULATION: same evidence after the hypothetical dedup policy (one cmdlet
    # and one network token removed); both factors are still capped.
    post_dedup = dict(heavy, dangerous_cmdlet_count=8, num_network_indicators=5)
    deduplicated = engine.compute(post_dedup, None)
    assert deduplicated.score == 78.0
    assert deduplicated.level == "critical"


# --------------------------------------------------------- governance pins


def test_overlap_keys_are_not_contract_governed_except_obfuscation_score() -> None:
    """Governance pin, and a correction of the previous sprint's claim:
    ``dangerous_cmdlet_count`` is NOT a required key of the shipped ``script``
    feature contract. The contract (v0.1.0) governs ``obfuscation_score``,
    ``char_count``, ``line_count`` and ``max_line_length``; the other overlap
    keys are engine-facing analyzer outputs that never entered the contract.

    Consequence: a dedup fix would NOT require a schema-version bump. What it
    would change is the effective meaning of the cmdlet/network counts feeding
    the risk engine - a score-semantics change, which stays out of production
    without measured justification (no authorized script-risk corpus exists to
    measure it on)."""
    contract = set(SCRIPT_SCHEMA.feature_names)
    governed = {"obfuscation_score", "char_count", "line_count", "max_line_length"}
    assert governed <= contract
    assert "obfuscation_score" in set(SCRIPT_SCHEMA.required_keys)
    for key in (
        "dangerous_cmdlet_count",
        "has_iex",
        "num_network_indicators",
        "has_encoded_payload",
        "network_indicators",
    ):
        assert key not in contract, f"{key} unexpectedly became contract-governed"


def test_risk_thresholds_the_simulations_depend_on_are_unchanged() -> None:
    """The band arithmetic above only holds against the shipped thresholds;
    any future change to them must revisit the impact analysis."""
    assert {lvl.value: value for lvl, value in RISK_THRESHOLDS.items()} == {
        "low": 25,
        "medium": 50,
        "high": 75,
        "critical": 100,
    }
