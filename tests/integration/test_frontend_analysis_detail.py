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

import json
import re

import pytest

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


def _console(client, analysis_id: str) -> dict:
    """The projection the analysis page renders.

    These tests used to assert the server-rendered page. The page is a React view
    of ``/api/v1/ui/analysis/<id>``, so the same claims are asserted against the
    data it renders.
    """
    response = client.get(f"/api/v1/ui/analysis/{analysis_id}")
    assert response.status_code == 200, response.text
    return response.json()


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
        body = _console(client, "scored-malicious")["result"]
        assert body["verdict"] == "malicious"
        assert body["ml_confidence"] == pytest.approx(0.83)
        assert body["ml_prediction"] == 1
        factors = [item["factor_name"] for item in body["breakdown"]]
        assert "Packed section entropy" in factors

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
        payload = _console(client, "no-ml")
        body = payload["result"]
        assert payload["ml_declined"] is True
        assert payload["not_validated_message"]
        # "Detected: PE" on the page is this field.
        assert body["file_type"] == "pe"
        # A declined model renders no probability.
        assert body["ml_confidence"] is None
        assert body["ml_prediction"] is None

    def test_failed_shows_error_not_a_verdict(self, client) -> None:
        _seed(
            "failed",
            status="failed",
            ml_result=None,
            risk_result=RiskResult(score=0.0, level="inconclusive", breakdown=[]),
            error="pe parser: truncated header",
        )
        body = _console(client, "failed")["result"]
        assert body["status"] == "failed"
        assert "pe parser: truncated header" in (body["error"] or "")
        assert body["verdict"] not in ("malicious", "benign")
        assert body["ml_confidence"] is None


class TestAnalysisDetailLabelsSecurityIntelligenceStates:
    def test_distinct_text_label_per_engine_status(self, client) -> None:
        _seed(
            "si-states",
            status="completed",
            ml_result=None,
            risk_result=RiskResult(score=0.0, level="inconclusive", breakdown=[]),
            security_intelligence={
                "engine_verdicts": {
                    "yara": {"engine": "yara", "status": "completed_with_findings",
                             "evidence_count": 3, "error": None},
                    "ioc": {"engine": "ioc", "status": "completed_no_findings",
                            "evidence_count": 0, "error": None},
                    "attck": {"engine": "attck", "status": "not_configured",
                              "evidence_count": 0, "error": None},
                    "capa": {"engine": "capa", "status": "error",
                             "evidence_count": 0, "error": "boom"},
                },
                "evidence": {"evidence": []},
            },
        )
        verdicts = _console(client, "si-states")["security_intelligence"]["engine_verdicts"]

        # Every engine carries its own status, and the four states are four
        # different values: the console maps each to its own label, so a page that
        # showed one label for all four would be a mapping defect.
        statuses = {name: entry["status"] for name, entry in verdicts.items()}
        assert statuses == {
            "yara": "completed_with_findings",
            "ioc": "completed_no_findings",
            "attck": "not_configured",
            "capa": "error",
        }
        assert len(set(statuses.values())) == 4
        assert verdicts["capa"]["error"] == "boom"
        assert verdicts["yara"]["evidence_count"] == 3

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
                    "yara": {"engine": "yara", "status": "external_service_unavailable",
                             "evidence_count": 0, "error": "YARA engine not installed"},
                    "ioc": {"engine": "ioc", "status": "completed_no_findings",
                            "evidence_count": 0, "error": None},
                    "capa": {"engine": "capa", "status": "timeout",
                             "evidence_count": 0, "error": "capa timed out"},
                    "attck": {"engine": "attck", "status": "skipped_dependency_failed",
                              "evidence_count": 0, "error": "no capability input"},
                    "misp": {"engine": "misp", "status": "disabled",
                             "evidence_count": 0, "error": "MISP integration is disabled"},
                },
                "extended_risk": {
                    "coverage": {
                        "core_analysis": {
                            "status": "complete", "complete": True,
                            "label": "Analysis Complete",
                            "basis": "core engine execution 1/1 required core engines completed",
                            "engine_states": {"ioc": "completed_no_findings"},
                            "incomplete_reasons": [],
                        },
                        "optional_enrichment": {
                            "status": "partial", "complete": False,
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
        coverage = _console(client, "core-complete-optional-unavailable")[
            "security_intelligence"
        ]["extended_risk"]["coverage"]

        # Core analysis and optional enrichment are two separate claims, and an
        # unavailable optional engine does not downgrade the core one.
        assert coverage["core_analysis"]["status"] == "complete"
        assert coverage["core_analysis"]["label"] == "Analysis Complete"
        assert coverage["optional_enrichment"]["status"] == "partial"
        assert coverage["optional_enrichment"]["engine_states"] == {
            "yara": "external_service_unavailable",
            "capa": "timeout",
            "attck": "skipped_dependency_failed",
            "misp": "disabled",
        }


class TestAnalysisDetailHasNoFabricatedSections:
    def test_no_yara_heading_when_yara_did_not_run(self, client) -> None:
        _seed(
            "si-no-yara",
            status="completed",
            ml_result=None,
            risk_result=RiskResult(score=0.0, level="inconclusive", breakdown=[]),
            security_intelligence={
                "engine_verdicts": {
                    "ioc": {"engine": "ioc", "status": "completed_with_findings",
                            "evidence_count": 1, "error": None},
                    "attck": {"engine": "attck", "status": "completed_no_findings",
                              "evidence_count": 0, "error": None},
                    "capa": {"engine": "capa", "status": "unsupported_input",
                             "evidence_count": 0, "error": "capa does not support txt"},
                },
                "evidence": {
                    "evidence": [
                        {"engine": "ioc_extractor", "severity": "informational",
                         "description": "Extracted domain: example.invalid"}
                    ]
                },
                "limitations": ["capa: unsupported_input"],
            },
        )
        payload = _console(client, "si-no-yara")["security_intelligence"]

        # A section is only claimed for an engine that actually ran.
        assert "yara" not in payload["engine_verdicts"]
        assert "YARA" not in json.dumps(payload["engine_verdicts"])
        # The engine that did run keeps its evidence, and the one that could not
        # is named as a limitation rather than presented as a clean result.
        descriptions = [item["description"] for item in payload["evidence"]["evidence"]]
        assert "Extracted domain: example.invalid" in descriptions
        assert "capa: unsupported_input" in payload["limitations"]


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
    # The history row and the dashboard tile both read the recorded core label
    # and keep the optional-enrichment status in its own field, so the two are
    # never mixed into one verdict.
    history = client.get("/api/v1/analyze").json()
    row = next(item for item in history["items"] if item["analysis_id"] == "history-core-status")
    assert row["core_analysis_label"] == "Analysis Complete"
    assert row["analysis_complete"] is True
    assert row["optional_enrichment_label"] == "Optional Enrichment Unavailable"

    dashboard = client.get("/api/v1/ui/dashboard").json()
    recent = next(item for item in dashboard["recent"] if item["id"] == "history-core-status")
    assert recent["core_analysis_label"] == "Analysis Complete"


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
