"""Analysis detail page: honest per-engine and per-state rendering.

Seeds :class:`~malguard.common.types.AnalysisResult` rows straight into the
store (the same seeding pattern as
``tests/integration/test_result_detail_honesty.py``: ``analysis_store.create``
then ``analysis_store.save``) and GETs ``/dashboard/analysis/{id}`` with the
authenticated ``client`` fixture.

There is no ``seeded_analysis`` fixture, so each test seeds the result it needs.
"""

from __future__ import annotations

from datetime import datetime, timezone

import re

from malguard.api.analysis_store import analysis_store
from malguard.common.types import AnalysisResult, MLResult, RiskFinding, RiskResult

FINDING = RiskFinding(
    factor_name="Packed section entropy",
    contribution=31.5,
    description="A section shows entropy above 7.0, consistent with packing.",
    severity="high",
    category="obfuscation",
    evidence="static_indicator",
)


def _seed(
    analysis_id: str,
    *,
    status: str,
    ml_result: MLResult | None,
    risk_result: RiskResult,
    error: str | None = None,
    ml_error: str | None = None,
    file_type: str = "pe",
    security_intelligence: dict | None = None,
    extraction_provenance: dict | None = None,
    structural_validation: dict | None = None,
) -> None:
    analysis_store.create(
        analysis_id,
        file_name="probe.exe",
        file_type=file_type,
        sha256=analysis_id.ljust(64, "0")[:64],
        file_size=64,
    )
    now = datetime.now(timezone.utc)
    analysis_store.save(
        analysis_id,
        AnalysisResult(
            file_name="probe.exe",
            file_type=file_type,
            sha256=analysis_id.ljust(64, "0")[:64],
            file_size=64,
            is_malicious=False,
            ml_result=ml_result,
            risk_result=risk_result,
            explanation="",
            features={},
            started_at=now,
            completed_at=now,
            status=status,
            error=error,
            ml_error=ml_error,
            extraction_provenance=extraction_provenance,
            structural_validation=structural_validation,
            analysis_evidence=(
                {"security_intelligence": security_intelligence}
                if security_intelligence is not None
                else None
            ),
        ),
    )


def _get(client, analysis_id: str) -> str:
    response = client.get(f"/dashboard/analysis/{analysis_id}")
    assert response.status_code == 200, response.text
    return response.text


class TestAnalysisDetailDistinguishesStates:
    def test_successful_ml_shows_verdict_and_confidence(self, client) -> None:
        _seed(
            "scored-malicious",
            status="completed",
            ml_result=MLResult(
                prediction=1,
                confidence=0.83,
                model_name="xgboost",
                model_version="1.0",
            ),
            risk_result=RiskResult(score=41.0, level="high", breakdown=[FINDING]),
        )
        html = _get(client, "scored-malicious")
        assert "Malicious" in html
        assert "Model score:" in html
        assert "83.0%" in html
        assert "Packed section entropy" in html

    def test_no_ml_shows_decline_message_and_no_score(self, client) -> None:
        _seed(
            "no-ml",
            status="completed",
            ml_result=None,
            risk_result=RiskResult(
                score=0.0, level="inconclusive", breakdown=[]
            ),
            ml_error="No model supports file type 'xyz'",
        )
        html = _get(client, "no-ml")
        assert "No model verdict for this file." in html
        assert "ML classification is not currently validated" in html
        assert "Detected: PE." in html
        assert "Model score:" not in html

    def test_failed_shows_error_not_a_verdict(self, client) -> None:
        _seed(
            "failed",
            status="failed",
            ml_result=None,
            risk_result=RiskResult(score=0.0, level="inconclusive", breakdown=[]),
            error="pe parser: truncated header",
        )
        html = _get(client, "failed")
        assert "Analysis failed." in html
        assert "pe parser: truncated header" in html
        assert "Malicious" not in html
        assert "Benign" not in html
        assert "Model score:" not in html


class TestAnalysisDetailLabelsSecurityIntelligenceStates:
    def test_distinct_text_label_per_engine_status(self, client) -> None:
        _seed(
            "si-states",
            status="completed",
            ml_result=None,
            risk_result=RiskResult(score=0.0, level="inconclusive", breakdown=[]),
            security_intelligence={
                "engine_verdicts": {
                    "yara": {
                        "engine": "yara",
                        "status": "completed_with_findings",
                        "evidence_count": 3,
                        "error": None,
                    },
                    "ioc": {
                        "engine": "ioc",
                        "status": "completed_no_findings",
                        "evidence_count": 0,
                        "error": None,
                    },
                    "attck": {
                        "engine": "attck",
                        "status": "not_configured",
                        "evidence_count": 0,
                        "error": None,
                    },
                    "capa": {
                        "engine": "capa",
                        "status": "error",
                        "evidence_count": 0,
                        "error": "boom",
                    },
                },
                "evidence": {"evidence": []},
            },
        )
        html = _get(client, "si-states")
        for label in (
            "Completed with findings",
            "Completed, no findings",
            "Not configured",
            "Error",
        ):
            assert label in html, f"missing SI label: {label!r}"
        # Only engines that ran get cards/pills; unavailable or failed optional
        # engines are named as neutral optional enrichment status, not alarming
        # failure cards.
        pills = re.findall(
            r'<span class="mg-pill mg-pill-([a-z_]+)">([^<]*)</span>', html
        )
        labels = [label for _state, label in pills]
        assert len(labels) == len(set(labels)) == 2, f"pills are not distinct: {pills!r}"
        assert set(labels) == {"Completed, no findings", "Completed with findings"}
        assert "Optional enrichment status (not core failures):" in html
        assert "capa: Error (boom)" in html
        assert "ATT&amp;CK: Not configured" in html

    def test_core_complete_is_shown_despite_optional_engine_unavailable(self, client) -> None:
        _seed(
            "core-complete-optional-unavailable",
            status="completed",
            ml_result=MLResult(
                prediction=0, confidence=0.1, model_name="xgboost", model_version="1.0"
            ),
            risk_result=RiskResult(score=0.0, level="low", breakdown=[]),
            extraction_provenance={"status": "complete"},
            structural_validation={"status": "validated", "complete": True},
            security_intelligence={
                "engine_verdicts": {
                    "yara": {
                        "engine": "yara",
                        "status": "external_service_unavailable",
                        "evidence_count": 0,
                        "error": "YARA engine not installed",
                    },
                    "ioc": {
                        "engine": "ioc",
                        "status": "completed_no_findings",
                        "evidence_count": 0,
                        "error": None,
                    },
                    "capa": {
                        "engine": "capa",
                        "status": "timeout",
                        "evidence_count": 0,
                        "error": "capa timed out",
                    },
                    "attck": {
                        "engine": "attck",
                        "status": "skipped_dependency_failed",
                        "evidence_count": 0,
                        "error": "no capability input",
                    },
                    "misp": {
                        "engine": "misp",
                        "status": "disabled",
                        "evidence_count": 0,
                        "error": "MISP integration is disabled",
                    },
                },
                "extended_risk": {
                    "coverage": {
                        "core_analysis": {
                            "status": "complete",
                            "complete": True,
                            "label": "Analysis Complete",
                            "basis": "core engine execution 1/1 required core engines completed",
                            "engine_states": {"ioc": "completed_no_findings"},
                            "incomplete_reasons": [],
                        },
                        "optional_enrichment": {
                            "status": "partial",
                            "complete": False,
                            "label": "Optional Enrichment Partial",
                            "basis": "optional engine execution minimal (0 of 3)",
                            "engines_completed": 0,
                            "engines_configured_total": 3,
                            "engine_states": {
                                "yara": "external_service_unavailable",
                                "capa": "timeout",
                                "attck": "skipped_dependency_failed",
                                "misp": "disabled",
                            },
                            "engines_excluded": {"misp": "disabled"},
                        },
                    }
                },
                "evidence": {"evidence": []},
            },
        )
        html = _get(client, "core-complete-optional-unavailable")

        assert "Analysis Complete" in html
        assert 'data-core-analysis-status="complete"' in html
        assert "Core analysis" in html
        assert "Optional enrichment" in html
        assert "YARA: External service unavailable" in html
        assert "capa: Timeout" in html
        assert "MISP: Disabled" in html


class TestAnalysisDetailHasNoFabricatedSections:
    def test_no_yara_heading_when_yara_did_not_run(self, client) -> None:
        _seed(
            "si-no-yara",
            status="completed",
            ml_result=None,
            risk_result=RiskResult(score=0.0, level="inconclusive", breakdown=[]),
            security_intelligence={
                "engine_verdicts": {
                    "ioc": {
                        "engine": "ioc",
                        "status": "completed_with_findings",
                        "evidence_count": 1,
                        "error": None,
                    },
                    "attck": {
                        "engine": "attck",
                        "status": "completed_no_findings",
                        "evidence_count": 0,
                        "error": None,
                    },
                    "capa": {
                        "engine": "capa",
                        "status": "unsupported_input",
                        "evidence_count": 0,
                        "error": "capa does not support txt",
                    },
                },
                "evidence": {
                    "evidence": [
                        {
                            "engine": "ioc_extractor",
                            "severity": "informational",
                            "description": "Extracted domain: example.invalid",
                        }
                    ]
                },
                "limitations": ["capa: unsupported_input"],
            },
        )
        html = _get(client, "si-no-yara")
        assert "Security Intelligence" in html
        assert "IOCs" in html
        assert "capa" in html
        # The base navigation includes a YARA link on every dashboard page.
        # Assert only the rendered Security Intelligence section.
        section_start = html.index("Security Intelligence</h2>")
        section_end = html.index("<!-- Deobfuscation Analysis -->", section_start)
        security_intelligence_html = html[section_start:section_end]
        assert "YARA" not in security_intelligence_html


def test_history_and_dashboard_show_core_status_without_mixing_optional(client) -> None:
    _seed(
        "history-core-status",
        status="completed",
        ml_result=MLResult(
            prediction=0, confidence=0.1, model_name="xgboost", model_version="1.0"
        ),
        risk_result=RiskResult(score=0.0, level="low", breakdown=[]),
        extraction_provenance={"status": "complete"},
        structural_validation={"status": "validated", "complete": True},
        security_intelligence={
            "extended_risk": {
                "coverage": {
                    "core_analysis": {
                        "status": "complete",
                        "complete": True,
                        "label": "Analysis Complete",
                    },
                    "optional_enrichment": {
                        "status": "unavailable",
                        "complete": False,
                        "label": "Optional Enrichment Unavailable",
                    },
                }
            }
        },
    )
    history = client.get("/dashboard/history")
    assert history.status_code == 200
    assert "Analysis Complete" in history.text
    assert "Optional Enrichment Unavailable" in history.text
    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    assert "Analysis Complete" in dashboard.text


class TestAnalysisDetailTablesHaveScope:
    def test_every_th_has_scope_and_every_table_has_a_caption(
        self, client,
    ) -> None:
        _seed(
            "scoped",
            status="completed",
            ml_result=MLResult(
                prediction=0,
                confidence=0.1,
                model_name="xgboost",
                model_version="1.0",
                feature_importance={"entropy": 0.5, "file_size": 0.3},
            ),
            risk_result=RiskResult(score=5.0, level="low", breakdown=[FINDING]),
        )
        html = _get(client, "scoped")
        for tag in re.findall(r"<th\b[^>]*>", html, re.IGNORECASE):
            assert "scope=" in tag.lower(), f"<th> without scope: {tag}"
        for table in re.findall(
            r"<table\b.*?</table>", html, re.IGNORECASE | re.DOTALL
        ):
            assert '<caption class="sr-only">' in table, "table missing sr-only caption"
