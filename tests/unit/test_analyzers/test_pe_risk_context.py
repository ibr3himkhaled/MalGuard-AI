"""PE risk wording must use the context actually measured, without trust.

The reference Intel installer is signed, has a compressed overlay and imported
``ConnectNamedPipe``/``GetProcAddress``/``IsDebuggerPresent``/``WriteFile`` plus
``advapi32.dll``. Those are import-table facts, not observed calls, and a valid
signature is provenance, not proof of benign behaviour. These tests pin the
wording, the import-vs-behaviour distinction and the absence of any score
subtraction for a signature or an installer-shaped overlay.
"""

from __future__ import annotations

from malguard.analyzers.pe.features import _suspicious_api_matches
from malguard.risk.engine import RiskEngine

ENTROPY_FEATURES = {"entropy": 7.5, "section_max_entropy": 7.9}


def _entropy_finding(result):
    return next(f for f in result.breakdown if f.factor_name == "High Entropy")


def _authenticode(*, integrity: str, signer: str | None = "Intel Corporation"):
    return {
        "signature_integrity": integrity,
        "signature_reason": "successful" if integrity == "valid" else "invalid_digest",
        "signer_name": signer,
    }


def _layout(*, container: str | None, ratio: float = 0.62):
    return {
        "entry": ".text",
        "sections": [{"name": ".text", "entropy": 6.1, "offset": 1024, "size": 2048}],
        "overlay": {
            "offset": 4096,
            "size": 8192,
            "size_ratio": ratio,
            "entropy": 7.9,
            "container": container,
        },
    }


def test_verified_signature_is_named_as_context_and_changes_no_points() -> None:
    engine = RiskEngine()
    plain = engine.compute(dict(ENTROPY_FEATURES), None)
    contextual = engine.compute(
        dict(ENTROPY_FEATURES),
        None,
        pe_evidence={"authenticode": _authenticode(integrity="valid")},
    )
    assert contextual.score == plain.score
    description = _entropy_finding(contextual).description
    assert "Authenticode signature verifies" in description
    assert "Intel Corporation" in description
    assert "provenance context" in description
    assert "not proof of benign" in description


def test_invalid_signature_is_never_reported_as_verified() -> None:
    result = RiskEngine().compute(
        dict(ENTROPY_FEATURES),
        None,
        pe_evidence={"authenticode": _authenticode(integrity="invalid")},
    )
    description = _entropy_finding(result).description
    assert "does NOT verify" in description
    assert "Authenticode signature verifies" not in description


def test_unsigned_pe_is_reported_as_unsigned() -> None:
    result = RiskEngine().compute(
        dict(ENTROPY_FEATURES),
        None,
        pe_evidence={"authenticode": _authenticode(integrity="not_applicable", signer=None)},
    )
    assert "No Authenticode signature" in _entropy_finding(result).description


def test_recognized_installer_overlay_is_context_not_an_exemption() -> None:
    result = RiskEngine().compute(
        dict(ENTROPY_FEATURES),
        None,
        pe_evidence={"pe_layout": _layout(container="7z")},
    )
    description = _entropy_finding(result).description
    assert "7z" in description
    assert "installer" in description
    assert "no points are subtracted" in description
    assert _entropy_finding(result).contribution == 15.0


def test_large_overlay_without_container_metadata_stays_unexplained() -> None:
    result = RiskEngine().compute(
        dict(ENTROPY_FEATURES),
        None,
        pe_evidence={"pe_layout": _layout(container=None, ratio=0.55)},
    )
    description = _entropy_finding(result).description
    assert "no installer/archive container was recognized" in description
    assert _entropy_finding(result).contribution == 15.0


def test_signed_pe_with_independent_suspicious_evidence_still_scores() -> None:
    result = RiskEngine().compute(
        {**ENTROPY_FEATURES, "suspicious_api_count": 4},
        None,
        pe_evidence={"authenticode": _authenticode(integrity="valid")},
    )
    assert any(f.factor_name == "High Entropy" for f in result.breakdown)
    assert any(f.factor_name == "Suspicious API Imports" for f in result.breakdown)
    assert result.score >= 20.0


def test_import_table_presence_is_not_named_as_observed_behaviour() -> None:
    result = RiskEngine().compute({"suspicious_api_count": 4}, None)
    finding = next(
        f for f in result.breakdown if f.factor_name == "Suspicious API Imports"
    )
    assert finding.category == "static_indicator"
    assert "import" in finding.description.lower()
    assert "not observed" in finding.description.lower()


def test_same_dll_is_not_counted_as_both_a_dll_and_an_api_match() -> None:
    matches = _suspicious_api_matches({"advapi32.dll": ["RegCreateKey"]})
    # advapi32 has a suspicious API, so its DLL-level match is redundant.
    assert [m["kind"] for m in matches] == ["api"]


def test_reference_installer_still_scores_the_pinned_static_total() -> None:
    """The reference case keeps its measured 32.2 (19.7 + 12.5).

    Entropy 7.97 and five import-table matches (4 kernel32 APIs plus the
    advapi32 module, which has no API-level match) are the recorded facts; the
    added signature/overlay context changes wording only, never the score.
    """
    result = RiskEngine().compute(
        {
            "entropy": 7.97,
            "section_max_entropy": 6.81,
            "section_entropy": {".reloc": 6.81, ".text": 6.48, ".rsrc": 6.25, ".rdata": 5.03},
            "suspicious_api_count": 5,
        },
        None,
        pe_evidence={
            "authenticode": _authenticode(integrity="valid"),
            "pe_layout": _layout(container="7z", ratio=0.93),
        },
    )
    assert result.score == 32.2
    assert result.level == "medium"
    contributions = {f.factor_name: f.contribution for f in result.breakdown}
    assert contributions == {"High Entropy": 19.7, "Suspicious API Imports": 12.5}
