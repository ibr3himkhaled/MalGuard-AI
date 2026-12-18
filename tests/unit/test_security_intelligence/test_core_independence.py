"""Core analysis must not depend on optional threat engines."""

from __future__ import annotations

from pathlib import Path

from config.settings import settings
from malguard.risk.engine import RiskEngine
from malguard.security_intelligence.capa.runner import CapaRunner
from malguard.security_intelligence.models import EngineStatus
from malguard.security_intelligence.pipeline import SecurityIntelligenceService
from malguard.security_intelligence.risk_engine import ExtendedRiskEngine
from malguard.security_intelligence.threat_intelligence.misp import (
    MISPAttribute,
    MISPService,
    MISPStatus,
)
from malguard.security_intelligence.yara import YaraScanner
from malguard.security_intelligence.yara.engine import UnavailableYaraEngine


def _sample(tmp_path: Path) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(b"ordinary content without indicators")
    return path


def _disable_optional(monkeypatch) -> None:
    monkeypatch.setattr(settings, "yara_enabled", False, raising=False)
    monkeypatch.setattr(settings, "capa_enabled", False, raising=False)
    monkeypatch.setattr(settings, "misp_enabled", False, raising=False)


def test_core_analysis_completes_with_all_optional_engines_disabled(
    tmp_path: Path, monkeypatch
) -> None:
    _disable_optional(monkeypatch)
    baseline = RiskEngine().compute({"entropy": 7.9}, None)
    service = SecurityIntelligenceService()

    result = service.analyze(
        analysis_id="core-disabled-engines",
        file_sha256="a" * 64,
        file_type="pe",
        storage_path=str(_sample(tmp_path)),
        features={"entropy": 7.9},
        ml_result=None,
        baseline_risk_result=baseline,
        extraction={"status": "complete"},
        structural={"status": "validated", "complete": True},
        ml_inference={"inference_status": "predicted"},
    )

    verdicts = {name: v.status for name, v in result.engine_verdicts.items()}
    assert verdicts["yara"] == EngineStatus.DISABLED.value
    assert verdicts["capa"] == EngineStatus.DISABLED.value
    assert verdicts["attck"] == EngineStatus.NOT_APPLICABLE.value
    assert verdicts["misp"] == EngineStatus.DISABLED.value
    assert verdicts["ioc"] in {
        EngineStatus.COMPLETED_WITH_FINDINGS.value,
        EngineStatus.COMPLETED_NO_FINDINGS.value,
    }

    coverage = result.extended_risk.coverage
    assert coverage["engine_execution"] == "full"
    assert coverage["engines_completed"] == 1
    assert coverage["engines_configured_total"] == 1
    assert coverage["engines_excluded"] == {
        "yara": EngineStatus.DISABLED.value,
        "capa": EngineStatus.DISABLED.value,
        "attck": EngineStatus.NOT_APPLICABLE.value,
        "misp": EngineStatus.DISABLED.value,
    }
    assert coverage["analysis_complete"] is True
    assert result.extended_risk.analysis_complete is True
    assert result.extended_risk.baseline_score == baseline.score
    authoritative = ExtendedRiskEngine().to_dict(result.extended_risk)
    assert authoritative["authoritative_score"] == baseline.score


def test_core_analysis_survives_unavailable_optional_engines(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "yara_enabled", True, raising=False)
    monkeypatch.setattr(settings, "capa_enabled", True, raising=False)
    monkeypatch.setattr(settings, "misp_enabled", False, raising=False)
    baseline = RiskEngine().compute({"entropy": 7.9}, None)
    service = SecurityIntelligenceService()
    service.yara_scanner = YaraScanner(engine=UnavailableYaraEngine())
    service.capa_runner = CapaRunner(
        capa_binary=str(tmp_path / "missing-capa.exe"),
        rules_dir=None,
    )

    result = service.analyze(
        analysis_id="core-unavailable-engines",
        file_sha256="b" * 64,
        file_type="pe",
        storage_path=str(_sample(tmp_path)),
        features={"entropy": 7.9},
        ml_result=None,
        baseline_risk_result=baseline,
        extraction={"status": "complete"},
        structural={"status": "validated", "complete": True},
    )

    verdicts = {name: v.status for name, v in result.engine_verdicts.items()}
    assert verdicts["yara"] == EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value
    assert verdicts["capa"] == EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value
    assert verdicts["attck"] == EngineStatus.SKIPPED_DEPENDENCY_FAILED.value
    assert verdicts["misp"] == EngineStatus.DISABLED.value
    assert verdicts["ioc"] in {
        EngineStatus.COMPLETED_WITH_FINDINGS.value,
        EngineStatus.COMPLETED_NO_FINDINGS.value,
    }

    coverage = result.extended_risk.coverage
    # Legacy mixed fields remain for compatibility: optional engines that were
    # unavailable remain visible as incomplete in that legacy denominator.
    assert coverage["engine_execution"] == "minimal"
    assert coverage["engines_completed"] == 1
    assert coverage["engines_configured_total"] == 4
    # Core analysis is independent of optional enrichment.
    assert coverage["analysis_complete"] is True
    assert result.extended_risk.analysis_complete is True
    assert coverage["core_analysis"]["status"] == "complete"
    assert coverage["core_analysis"]["complete"] is True
    optional = coverage["optional_enrichment"]
    assert optional["status"] == "unavailable"
    assert optional["engines_completed"] == 0
    assert optional["engines_configured_total"] == 3
    assert optional["engine_states"]["yara"] == EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value
    assert optional["engine_states"]["capa"] == EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value
    assert optional["engine_states"]["attck"] == EngineStatus.SKIPPED_DEPENDENCY_FAILED.value
    assert result.extended_risk.baseline_score == baseline.score


def test_misp_disabled_vs_enabled_missing_credentials_in_pipeline(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "yara_enabled", False, raising=False)
    monkeypatch.setattr(settings, "capa_enabled", False, raising=False)
    monkeypatch.setattr(settings, "misp_enabled", False, raising=False)
    baseline = RiskEngine().compute({}, None)

    disabled_service = SecurityIntelligenceService()
    disabled = disabled_service.analyze(
        analysis_id="misp-disabled",
        file_sha256="c" * 64,
        file_type="pe",
        storage_path=str(_sample(tmp_path)),
        features={},
        ml_result=None,
        baseline_risk_result=baseline,
    )
    assert disabled.engine_verdicts["misp"].status == EngineStatus.DISABLED.value

    monkeypatch.setattr(settings, "misp_enabled", True, raising=False)
    monkeypatch.setattr(settings, "misp_url", "", raising=False)
    monkeypatch.setattr(settings, "misp_api_key", "", raising=False)
    missing_service = SecurityIntelligenceService()
    missing = missing_service.analyze(
        analysis_id="misp-not-configured",
        file_sha256="d" * 64,
        file_type="pe",
        storage_path=str(_sample(tmp_path)),
        features={},
        ml_result=None,
        baseline_risk_result=baseline,
    )
    assert missing.engine_verdicts["misp"].status == EngineStatus.NOT_CONFIGURED.value
    assert "MALGUARD_MISP_URL" in (missing.engine_verdicts["misp"].error or "")


def _configured_service(monkeypatch, client) -> SecurityIntelligenceService:
    monkeypatch.setattr(settings, "yara_enabled", False, raising=False)
    monkeypatch.setattr(settings, "capa_enabled", False, raising=False)
    monkeypatch.setattr(settings, "misp_enabled", True, raising=False)
    monkeypatch.setattr(settings, "misp_url", "https://misp.example.invalid", raising=False)
    monkeypatch.setattr(settings, "misp_api_key", "test-key", raising=False)
    service = SecurityIntelligenceService()
    assert isinstance(service.misp_service, MISPService)
    service.misp_service.client = client
    return service


class _MatchingMISPClient:
    def is_available(self) -> bool:
        return True

    def search_attribute(self, value: str, attribute_type: str):
        from malguard.security_intelligence.threat_intelligence.misp import MISPResult

        return MISPResult(
            status=MISPStatus.ENABLED,
            indicator=value,
            indicator_type=attribute_type,
            matches=[
                MISPAttribute(
                    attribute_uuid="attr-1",
                    attribute_type="domain",
                    value="example.invalid",
                    event_info="MOCKED EVENT",
                    threat_level_id=2,
                    confidence="high",
                )
            ],
        )

    def check_warning_list(self, value: str) -> list[str]:
        return []


class _ErrorMISPClient:
    def is_available(self) -> bool:
        return True

    def search_attribute(self, value: str, attribute_type: str):
        from malguard.security_intelligence.threat_intelligence.misp import MISPResult

        return MISPResult(
            status=MISPStatus.ERROR,
            indicator=value,
            indicator_type=attribute_type,
            error="upstream failure",
        )

    def check_warning_list(self, value: str) -> list[str]:
        return []


class _CircuitOpenMISPClient:
    def is_available(self) -> bool:
        return False

    def search_attribute(self, value: str, attribute_type: str):
        from malguard.security_intelligence.threat_intelligence.misp import MISPResult

        return MISPResult(
            status=MISPStatus.CIRCUIT_OPEN,
            indicator=value,
            indicator_type=attribute_type,
            error="circuit breaker open",
        )

    def check_warning_list(self, value: str) -> list[str]:
        return []


def test_misp_matches_create_evidence_without_changing_authoritative_score(
    tmp_path: Path, monkeypatch
) -> None:
    service = _configured_service(monkeypatch, _MatchingMISPClient())
    baseline = RiskEngine().compute({}, None)
    result = service.analyze(
        analysis_id="misp-match",
        file_sha256="e" * 64,
        file_type="pe",
        storage_path=str(_sample(tmp_path)),
        features={},
        ml_result=None,
        baseline_risk_result=baseline,
    )

    verdict = result.engine_verdicts["misp"]
    assert verdict.status == EngineStatus.COMPLETED_WITH_FINDINGS.value
    assert verdict.evidence_count >= 1
    misp_evidence = [ev for ev in result.evidence_store.all() if ev.engine == "misp"]
    assert misp_evidence
    assert misp_evidence[0].finding_type == "ti_match"
    assert result.extended_risk.baseline_score == baseline.score
    authoritative = ExtendedRiskEngine().to_dict(result.extended_risk)
    assert authoritative["authoritative_score"] == baseline.score


def test_misp_errors_and_open_circuit_are_not_clean_no_findings(
    tmp_path: Path, monkeypatch
) -> None:
    baseline = RiskEngine().compute({}, None)
    failing = _configured_service(monkeypatch, _ErrorMISPClient())
    result = failing.analyze(
        analysis_id="misp-error",
        file_sha256="f" * 64,
        file_type="pe",
        storage_path=str(_sample(tmp_path)),
        features={},
        ml_result=None,
        baseline_risk_result=baseline,
    )
    assert result.engine_verdicts["misp"].status == EngineStatus.ERROR.value
    assert result.engine_verdicts["misp"].status != EngineStatus.COMPLETED_NO_FINDINGS.value
    assert result.extended_risk.baseline_score == baseline.score
    assert result.extended_risk.combined_score == round(baseline.score * 0.60, 2)

    circuit = _configured_service(monkeypatch, _CircuitOpenMISPClient())
    circuit_result = circuit.analyze(
        analysis_id="misp-circuit",
        file_sha256="1" * 64,
        file_type="pe",
        storage_path=str(_sample(tmp_path)),
        features={},
        ml_result=None,
        baseline_risk_result=baseline,
    )
    assert circuit_result.engine_verdicts["misp"].status in {
        EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
        EngineStatus.ERROR.value,
        EngineStatus.PARTIAL_ANALYSIS.value,
    }
    assert circuit_result.engine_verdicts["misp"].status != EngineStatus.COMPLETED_NO_FINDINGS.value
    assert circuit_result.extended_risk.baseline_score == baseline.score


def test_coverage_never_counts_disabled_or_unconfigured_as_completed() -> None:
    assessment = ExtendedRiskEngine().assess(
        {},
        None,
        engine_statuses={
            "yara": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.DISABLED.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        file_type="pe",
    )
    coverage = assessment.coverage
    assert coverage["engines_completed"] == 2
    assert coverage["engines_configured_total"] == 2
    assert coverage["engines_excluded"] == {
        "capa": EngineStatus.DISABLED.value,
        "attck": EngineStatus.NOT_APPLICABLE.value,
        "misp": EngineStatus.NOT_CONFIGURED.value,
    }
