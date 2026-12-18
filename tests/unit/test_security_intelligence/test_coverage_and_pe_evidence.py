"""Coverage is reported per dimension, and PE risk text names real facts."""

from __future__ import annotations

from malguard.analyzers.pe.features import (
    _get_suspicious_api_count,
    _suspicious_api_evidence,
)
from malguard.common.types import RiskFinding, RiskResult, Severity
from malguard.risk.engine import RiskEngine
from malguard.security_intelligence.models import (
    ConfidenceLevel,
    EngineResult,
    EngineStatus,
    Evidence,
)
from malguard.security_intelligence.risk_engine import ExtendedRiskEngine


def _baseline() -> RiskResult:
    return RiskResult(
        score=30.0,
        level="medium",
        breakdown=[
            RiskFinding(
                factor_name="Suspicious API Imports",
                contribution=30.0,
                description="Import table matched suspicious indicators",
                severity=Severity.MEDIUM,
                category="behavioral",
            )
        ],
        score_basis="static",
    )


def test_engine_execution_coverage_counts_every_engine_not_only_evidence():
    engine = ExtendedRiskEngine()
    statuses = {
        "yara": EngineStatus.NOT_CONFIGURED.value,
        "ioc": EngineStatus.COMPLETED_WITH_FINDINGS.value,
        "capa": EngineStatus.ERROR.value,
        "attck": EngineStatus.SKIPPED_DEPENDENCY_FAILED.value,
        "misp": EngineStatus.NOT_CONFIGURED.value,
    }
    assessment = engine.assess(
        {},
        None,
        baseline_risk_result=_baseline(),
        engine_statuses=statuses,
    )

    assert assessment.evidence_coverage == "minimal"
    assert assessment.coverage["engine_execution"] == "minimal"
    assert assessment.coverage["engines_completed"] == 1
    assert assessment.coverage["engines_total"] == 5
    assert assessment.coverage["evidence_collection"] == "empty"
    assert any("engine coverage is minimal" in lim for lim in assessment.limitations)


def test_all_engines_completed_is_full_and_extraction_status_is_separate():
    engine = ExtendedRiskEngine()
    completed = EngineStatus.COMPLETED_NO_FINDINGS.value
    assessment = engine.assess(
        {},
        None,
        baseline_risk_result=_baseline(),
        engine_statuses={"yara": completed, "ioc": completed, "capa": completed},
        extraction={"status": "partial", "extraction_error": None},
    )

    assert assessment.evidence_coverage == "full"
    assert assessment.coverage["engine_execution"] == "full"
    assert assessment.coverage["static_extraction"] == "partial"
    assert assessment.coverage["model_input"] == "partial"
    assert assessment.coverage["risk_scoring"] == "baseline_only"


def test_ooxml_coverage_excludes_unsupported_and_not_applicable_engines():
    """CAPA cannot read an OOXML package; ATT&CK has no capability input.

    Both states are non-failures, so neither may enter the configured
    denominator. With the three engines that do apply completing, the run is
    full coverage and (extraction complete + structure validated) complete.
    """
    completed = EngineStatus.COMPLETED_NO_FINDINGS.value
    assessment = ExtendedRiskEngine().assess(
        {},
        None,
        baseline_risk_result=_baseline(),
        engine_statuses={
            "yara": completed,
            "ioc": EngineStatus.COMPLETED_WITH_FINDINGS.value,
            "deobfuscator": completed,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        extraction={"status": "complete", "extraction_error": None},
        structural={"status": "validated", "complete": True},
        file_type="ooxml",
    )

    coverage = assessment.coverage
    assert coverage["engines_configured_total"] == 3
    assert coverage["engines_completed"] == 3
    assert coverage["engine_execution"] == "full"
    assert coverage["analysis_complete"] is True
    assert assessment.evidence_coverage == "full"


def test_supported_format_with_missing_optional_engine_keeps_optional_partial():
    """A missing optional engine is a real optional gap, not a core failure.

    CAPA is optional enrichment for PE, so its unavailability is recorded in
    the optional denominator; ATT&CK is skipped because its only input failed.
    Both stay in that optional denominator and optional enrichment is partial,
    while the required core analysis is complete.
    """
    completed = EngineStatus.COMPLETED_NO_FINDINGS.value
    assessment = ExtendedRiskEngine().assess(
        {},
        None,
        baseline_risk_result=_baseline(),
        engine_statuses={
            "yara": completed,
            "ioc": completed,
            "deobfuscator": completed,
            "capa": EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
            "attck": EngineStatus.SKIPPED_DEPENDENCY_FAILED.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        extraction={"status": "complete", "extraction_error": None},
        structural={"status": "validated", "complete": True},
        file_type="pe",
    )

    coverage = assessment.coverage
    # Legacy mixed view remains partial for compatibility.
    assert coverage["engines_configured_total"] == 5
    assert coverage["engines_completed"] == 3
    assert coverage["engine_execution"] == "partial"
    assert assessment.evidence_coverage == "partial"
    # Authoritative separated view: core complete, optional enrichment partial.
    assert coverage["analysis_complete"] is True
    assert coverage["core_analysis"]["status"] == "complete"
    assert coverage["core_analysis"]["complete"] is True
    optional = coverage["optional_enrichment"]
    assert optional["status"] == "partial"
    assert optional["complete"] is False
    assert optional["engines_completed"] == 1
    assert optional["engines_configured_total"] == 3
    assert optional["engine_states"]["capa"] == EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value
    assert optional["engine_states"]["attck"] == EngineStatus.SKIPPED_DEPENDENCY_FAILED.value


def test_pe_inventory_has_no_deobfuscation_slot():
    """PE never runs deobfuscation, so the slot must not be in its inventory.

    Counting a slot policy never invokes made an otherwise complete PE run
    look partial. Scripts are still deobfuscated and keep the slot.
    """
    from malguard.security_intelligence.models import ENGINE_INVENTORY, applicable_engines

    pe = applicable_engines("pe")
    assert "deobfuscator" not in pe
    assert set(pe) == set(ENGINE_INVENTORY) - {"deobfuscator"}
    assert "deobfuscator" in applicable_engines("script")


def test_extended_risk_names_the_authoritative_score():
    """20 is authoritative; 12 is a labelled evidence-weighted diagnostic."""
    engine = ExtendedRiskEngine()
    assessment = engine.assess({}, None, baseline_risk_result=_baseline())
    payload = engine.to_dict(assessment)

    assert payload["authoritative_score"] == assessment.baseline_score == 30.0
    assert payload["authoritative_score_name"] == "baseline_static_score"
    assert payload["combined_score"] == assessment.combined_score == 18.0
    assert payload["combined_score_role"] == "diagnostic"


def test_score_basis_does_not_claim_an_ml_signal():
    assessment = ExtendedRiskEngine().assess({}, None, baseline_risk_result=_baseline())
    assert assessment.score_basis.startswith("baseline risk score 30.0")
    assert "static+ML" not in assessment.score_basis


def test_pe_evidence_names_real_apis_and_sections():
    features = {"entropy": 7.5, "section_max_entropy": 7.9, "suspicious_api_count": 4}
    result = RiskEngine().compute(
        features,
        None,
        pe_evidence={
            "suspicious_dlls": ["wininet.dll"],
            "suspicious_apis": ["wininet.dll!InternetOpenA"],
            "section_entropy": [
                {"name": ".text", "entropy": 7.9},
                {"name": ".data", "entropy": 6.1},
            ],
        },
    )

    text = " ".join(f.description for f in result.breakdown)
    assert "wininet.dll" in text
    assert "wininet.dll!InternetOpenA" in text
    assert ".text=7.90" in text
    assert ".data=6.10" in text


def test_pe_evidence_absent_changes_only_wording():
    features = {"entropy": 7.5, "suspicious_api_count": 4}
    result = RiskEngine().compute(features, None)
    descriptions = " ".join(f.description for f in result.breakdown)
    assert "wininet.dll" not in descriptions
    assert "sections:" not in descriptions


def test_engine_result_statuses_are_still_counted_without_explicit_map():
    assessment = ExtendedRiskEngine().assess(
        {},
        None,
        baseline_risk_result=_baseline(),
        engine_results={
            "capa": EngineResult(
                engine="capa",
                component="capa_runner",
                status=EngineStatus.ERROR,
            )
        },
    )
    assert assessment.coverage["engines_total"] == 1
    assert assessment.coverage["engine_execution"] == "none"


def _evidence(engine: str = "ioc_extractor") -> Evidence:
    return Evidence(
        evidence_id="ev_alias",
        analysis_id="test",
        engine=engine,
        component=engine,
        finding_type="ioc_extracted",
        description="one observation",
        severity="medium",
        confidence=ConfidenceLevel.MODERATE_STATIC,
    )


def test_reference_engine_map_counts_five_engines_not_six():
    """``ioc_extractor`` evidence is the ``ioc`` slot, not an extra engine.

    The reference analysis reported 3/6 because the IOC producer name and the
    IOC engine slot were both counted. The inventory still has five slots, but
    unsupported and not-applicable engines are not candidates to complete: the
    execution denominator is the two engines that actually applied.
    """
    assessment = ExtendedRiskEngine().assess(
        {},
        None,
        baseline_risk_result=_baseline(),
        engine_results={
            "ioc_extractor": EngineResult(
                engine="ioc_extractor",
                component="ioc_extractor",
                status=EngineStatus.COMPLETED_WITH_FINDINGS,
                evidence=[_evidence()],
            )
        },
        engine_statuses={
            "yara": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "ioc": EngineStatus.COMPLETED_WITH_FINDINGS.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
    )

    assert assessment.coverage["engines_total"] == 5
    assert assessment.coverage["engines_configured_total"] == 2
    assert assessment.coverage["engines_completed"] == 2
    assert assessment.coverage["engine_execution"] == "full"
    assert assessment.coverage["engines_excluded"] == {
        "capa": EngineStatus.UNSUPPORTED_INPUT.value,
        "attck": EngineStatus.NOT_APPLICABLE.value,
        "misp": EngineStatus.NOT_CONFIGURED.value,
    }
    assert "ioc_extractor" not in assessment.engine_results
    assert "ioc" in assessment.engine_results


def test_coverage_keeps_failure_statuses_distinct_and_not_completed():
    assessment = ExtendedRiskEngine().assess(
        {},
        None,
        baseline_risk_result=_baseline(),
        engine_statuses={
            "yara": EngineStatus.TIMEOUT.value,
            "ioc": EngineStatus.ERROR.value,
            "capa": EngineStatus.SKIPPED_DEPENDENCY_FAILED.value,
            "attck": EngineStatus.NOT_CONFIGURED.value,
            "misp": EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
        },
    )

    assert assessment.coverage["engines_total"] == 5
    assert assessment.coverage["engines_completed"] == 0
    assert assessment.coverage["engine_execution"] == "none"


def test_reference_apk_statuses_count_only_configured_engines() -> None:
    """The reference run: yara/ioc ran, CAPA unsupported, ATT&CK N/A, MISP absent."""
    assessment = ExtendedRiskEngine().assess(
        {},
        None,
        baseline_risk_result=_baseline(),
        engine_statuses={
            "yara": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        file_type="apk",
    )

    assert assessment.coverage["engines_completed"] == 2
    assert assessment.coverage["engines_total"] == 5
    assert assessment.coverage["engines_configured_total"] == 2
    assert assessment.coverage["engine_execution"] == "full"
    assert assessment.coverage["evidence_collection"] == "empty"
    assert assessment.evidence_coverage == "full"
    assert not any("engine coverage is" in lim for lim in assessment.limitations)


def _match_set(imports: dict[str, list[str]]):
    count = _get_suspicious_api_count(imports)
    dlls, apis, records = _suspicious_api_evidence(imports)
    return count, dlls, apis, records


def test_ordinary_imports_match_nothing() -> None:
    count, dlls, apis, records = _match_set(
        {"kernel32.dll": ["CreateFileW", "CloseHandle", "ReadFile"]}
    )
    assert (count, dlls, apis, records) == (0, [], [], [])


def test_combination_reports_exact_matches_and_count() -> None:
    imports = {"advapi32.dll": ["GetProcAddress", "WriteFile"]}
    count, dlls, apis, records = _match_set(imports)

    # The DLL record is redundant once the same module has API-level matches,
    # so the module appears only through its API evidence.
    assert count == len(records) == 2
    assert dlls == []
    assert apis == ["advapi32.dll!GetProcAddress", "advapi32.dll!WriteFile"]
    kinds = {record["kind"] for record in records}
    assert kinds == {"api"}
    # Every record names the fixed rule that matched, not just a name.
    assert {record["rule"] for record in records} == {"SUSPICIOUS_APIS"}

    result = RiskEngine().compute(
        {"suspicious_api_count": count},
        None,
        pe_evidence={
            "suspicious_dlls": dlls,
            "suspicious_apis": apis,
            "suspicious_api_matches": records,
        },
    )
    finding = next(f for f in result.breakdown if f.factor_name == "Suspicious API Imports")
    assert "2 suspicious indicator(s)" in finding.description
    assert "advapi32.dll!GetProcAddress" in finding.description
    assert "advapi32.dll!WriteFile" in finding.description
    assert "not proof of malicious behavior" in finding.description


def test_duplicate_import_is_recorded_but_scored_once() -> None:
    imports = {
        "advapi32.dll": ["GetProcAddress", "GetProcAddress", "WriteFile"],
    }
    count, _, _, records = _match_set(imports)

    assert count == len(records) == 2
    get_proc = next(r for r in records if r["name"] == "GetProcAddress")
    assert get_proc["occurrences"] == 2

    result = RiskEngine().compute(
        {"suspicious_api_count": count},
        None,
        pe_evidence={"suspicious_api_matches": records},
    )
    finding = next(f for f in result.breakdown if f.factor_name == "Suspicious API Imports")
    assert "GetProcAddress [SUSPICIOUS_APIS] x2" in finding.description
    assert "1 duplicate import(s) counted once" in finding.description


def test_dll_only_match_counts_one() -> None:
    count, dlls, apis, records = _match_set({"advapi32.dll": []})
    assert count == len(records) == 1
    assert dlls == ["advapi32.dll"]
    assert apis == []
    assert records[0]["kind"] == "dll"

    result = RiskEngine().compute(
        {"suspicious_api_count": count},
        None,
        pe_evidence={"suspicious_api_matches": records},
    )
    finding = next(f for f in result.breakdown if f.factor_name == "Suspicious API Imports")
    # A module match must read as the module, not as a fabricated dll!dll import.
    assert "advapi32.dll [SUSPICIOUS_DLLS]" in finding.description
    assert "advapi32.dll!advapi32.dll" not in finding.description


def test_informational_observation_is_kept_at_zero_points() -> None:
    """A deobfuscation/string observation is context, not threat evidence."""
    informational = Evidence(
        evidence_id="ev_info",
        analysis_id="test",
        engine="deobfuscator",
        component="static_deobfuscation",
        finding_type="deobfuscation_status",
        description="Static deobfuscation status: detected",
        severity="informational",
        confidence=ConfidenceLevel.MODERATE_STATIC,
    )
    assessment = ExtendedRiskEngine().assess(
        {},
        None,
        baseline_risk_result=_baseline(),
        evidence=[informational],
    )

    row = next(r for r in assessment.evidence_breakdown if r["evidence_id"] == "ev_info")
    assert row["points"] == 0.0
    assert "ev_info" not in assessment.scoring_evidence_ids


def test_no_model_result_never_claims_enforcement() -> None:
    assessment = ExtendedRiskEngine().assess({}, None, baseline_risk_result=_baseline())

    assert assessment.enforcement_state == "not_invoked"
    assert assessment.model_advisory is False


def test_analysis_complete_requires_structural_validation_not_just_engines() -> None:
    completed = EngineStatus.COMPLETED_NO_FINDINGS.value
    statuses = {"yara": completed, "ioc": completed}
    complete_extraction = {"status": "complete", "extraction_error": None}

    without_structural = ExtendedRiskEngine().assess(
        {}, None, baseline_risk_result=_baseline(),
        engine_statuses=statuses, extraction=complete_extraction,
    )
    assert without_structural.coverage["structural_validation"] == "not_checked"
    assert without_structural.analysis_complete is False
    # The configured-engine dimension is still full, and stays separate.
    assert without_structural.evidence_coverage == "full"

    with_structural = ExtendedRiskEngine().assess(
        {}, None, baseline_risk_result=_baseline(),
        engine_statuses=statuses, extraction=complete_extraction,
        structural={"status": "validated", "complete": True},
    )
    assert with_structural.coverage["structural_validation"] == "validated"
    assert with_structural.analysis_complete is True
