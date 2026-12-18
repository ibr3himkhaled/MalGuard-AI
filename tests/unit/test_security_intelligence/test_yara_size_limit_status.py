"""Oversized inputs must be reported as a policy-limit skip, never as an error.

The reference archive (67,871,232 bytes) exceeded YARA's 50 MiB outer-file
limit. That is an intentional resource control, not an execution failure. It
must stay in the applicable-configured denominator (so coverage is partial)
and be distinguishable from a successful no-findings scan in coverage,
explanations, API, PDF and UI.
"""

from __future__ import annotations

from pathlib import Path

from malguard.security_intelligence.explanations import SecurityExplainer
from malguard.security_intelligence.models import EngineStatus
from malguard.security_intelligence.risk_engine import ExtendedRiskEngine
from malguard.security_intelligence.yara.scanner import YaraScanConfig, YaraScanner


class _FakeEngine:
    engine_type = "yara"


def test_unavailable_engine_is_reported_before_size_limit(tmp_path: Path) -> None:
    sample = tmp_path / "oversized.exe"
    sample.write_bytes(b"x" * 128)
    calls: list[str] = []

    class UnavailableEngine:
        engine_type = "unavailable"

        def is_available(self) -> bool:
            return False

        def compile_rules(self, rule_sources):
            calls.append("compile")
            return {"loaded": 0, "errors": [], "warnings": [], "namespaces": {}}

        def scan_file(self, file_path, timeout_seconds=30.0, max_matches=100):
            calls.append("scan")
            raise AssertionError("unavailable engine must never scan")

    scanner = YaraScanner(
        engine=UnavailableEngine(),
        config=YaraScanConfig(max_file_size_bytes=64),
    )

    output = scanner.scan(str(sample), analysis_id="unavailable-before-limit")

    result = output["result"]
    assert result["status"] == EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value
    assert result["status"] != EngineStatus.SKIPPED_SIZE_LIMIT.value
    assert result["status"] != EngineStatus.COMPLETED_NO_FINDINGS.value
    assert "not installed" in (result["error"] or "").lower()
    assert result["matches"] == []
    assert output["evidence"] == []
    assert calls == []


def test_scanner_returns_dedicated_size_limit_status(tmp_path: Path) -> None:
    sample = tmp_path / "oversized.tar"
    sample.write_bytes(b"x" * 128)
    scanner = YaraScanner(
        engine=_FakeEngine(),
        config=YaraScanConfig(max_file_size_bytes=64),
    )

    output = scanner.scan(str(sample), analysis_id="a-size-limit")

    result = output["result"]
    assert result["status"] == EngineStatus.SKIPPED_SIZE_LIMIT.value
    assert result["status"] != EngineStatus.ERROR.value
    assert "exceeds limit 64" in (result["error"] or "")
    assert result["matches"] == []
    assert output["evidence"] == []


def test_explainer_names_size_limit_skip_separately_from_failures() -> None:
    explanation = SecurityExplainer().explain_findings(
        "a1",
        None,
        [],
        engine_statuses={
            "yara": EngineStatus.SKIPPED_SIZE_LIMIT.value,
            "ioc": "completed_no_findings",
            "capa": "unsupported_input",
            "attck": "not_applicable",
            "misp": "not_configured",
        },
    )

    summary = explanation.technical_summary
    assert "applicable and configured engines completed: 1 of 2" in summary
    assert "skipped by size/resource limit: YARA" in summary
    assert "YARA=error" not in summary
    assert explanation.missing_evidence == ["YARA: skipped_size_limit"]


def test_coverage_counts_size_limit_skip_as_incomplete_not_excluded() -> None:
    assessment = ExtendedRiskEngine().assess(
        {},
        None,
        engine_statuses={
            "yara": EngineStatus.SKIPPED_SIZE_LIMIT.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        extraction={"status": "complete"},
        structural={"status": "validated"},
        file_type="archive",
    )

    coverage = assessment.coverage
    assert coverage["engine_execution"] == "partial"
    assert coverage["engines_completed"] == 1
    assert coverage["engines_configured_total"] == 2
    assert coverage["engine_states"]["yara"] == "skipped_size_limit"
    assert "yara" not in coverage["engines_excluded"]
    assert coverage["analysis_complete"] is False
    assert any(
        "yara" in item.lower() and "size" in item.lower() and "limit" in item.lower()
        for item in assessment.limitations
    )
