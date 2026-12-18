"""YARA timeout, disable and cache-refresh behavior."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from config.settings import settings
from malguard.security_intelligence.yara import YaraScanner
from malguard.security_intelligence.yara.engine import (
    YaraEngine,
    YaraEngineType,
    YaraScanResult,
    _RealYaraEngine,
)
from malguard.security_intelligence.yara.rules import YaraRuleManager


def _sample(tmp_path: Path) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(b"benign content\n")
    return path


def test_yara_timeout_error_maps_to_timeout_status(tmp_path: Path) -> None:
    class FakeError(Exception):
        pass

    class FakeTimeout(FakeError):
        pass

    class FakeRules:
        def match(self, file_path, timeout):
            raise FakeTimeout("execution timed out")

    fake_module = SimpleNamespace(Error=FakeError, TimeoutError=FakeTimeout)
    engine = _RealYaraEngine(fake_module)
    engine._compiled_rules = FakeRules()
    engine._rule_sources = {"ns": "rule r { condition: true }"}
    engine._manifest_digest = "a" * 64

    result = engine.scan_file(str(_sample(tmp_path)), timeout_seconds=5)

    assert result.status == "timeout"
    assert result.status != "error"
    assert result.status != "completed_no_findings"
    assert result.matches == []
    assert "timed out" in (result.error or "").lower()
    assert result.limitations


def test_yara_scanner_reports_disabled_without_running_engine(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "yara_enabled", False, raising=False)

    class NeverCalledEngine(YaraEngine):
        engine_type = YaraEngineType.YARA.value

        def is_available(self) -> bool:
            return True

        def compile_rules(self, rule_sources):
            raise AssertionError("disabled YARA must not compile rules")

        def scan_file(self, file_path, timeout_seconds=30.0, max_matches=100):
            raise AssertionError("disabled YARA must not scan")

        def get_ruleset_digest(self):
            return None

    scanner = YaraScanner(engine=NeverCalledEngine(), rule_manager=YaraRuleManager())
    output = scanner.scan(str(_sample(tmp_path)), analysis_id="disabled-yara")

    result = output["result"]
    assert result["status"] == "disabled"
    assert result["status"] != "completed_no_findings"
    assert result["matches"] == []
    assert output["evidence"] == []
    assert result["error"]


def test_yara_ruleset_refreshes_when_initial_manifest_digest_was_absent(
    tmp_path: Path,
) -> None:
    class CountingEngine(YaraEngine):
        engine_type = YaraEngineType.YARA.value

        def __init__(self) -> None:
            self.compile_calls = 0

        def is_available(self) -> bool:
            return True

        def compile_rules(self, rule_sources):
            self.compile_calls += 1
            return {"loaded": 0, "errors": [], "warnings": [], "namespaces": {}}

        def scan_file(self, file_path, timeout_seconds=30.0, max_matches=100):
            return YaraScanResult(
                engine_type=self.engine_type,
                status="completed_no_findings",
            )

        def get_ruleset_digest(self):
            return None

    class FakeStore:
        manifest_digest: str | None = None

        def get_rule_manager(self):
            return YaraRuleManager()

        def get_active_rules(self):
            return []

        def get_ruleset(self):
            if self.manifest_digest is None:
                return None
            return SimpleNamespace(manifest_digest=self.manifest_digest)

    engine = CountingEngine()
    store = FakeStore()
    scanner = YaraScanner(engine=engine, rule_store=store)
    sample = _sample(tmp_path)

    scanner.scan(str(sample), analysis_id="a1")
    assert engine.compile_calls == 1

    store.manifest_digest = "digest-after-activation"
    scanner.scan(str(sample), analysis_id="a2")
    assert engine.compile_calls == 2


def test_yara_pipeline_marks_disabled_not_completed(tmp_path: Path, monkeypatch):
    from malguard.risk.engine import RiskEngine
    from malguard.security_intelligence.pipeline import SecurityIntelligenceService

    monkeypatch.setattr(settings, "yara_enabled", False, raising=False)
    monkeypatch.setattr(settings, "capa_enabled", False, raising=False)
    monkeypatch.setattr(settings, "misp_enabled", False, raising=False)

    service = SecurityIntelligenceService()
    result = service.analyze(
        analysis_id="disabled-yara-pipeline",
        file_sha256="a" * 64,
        file_type="pe",
        storage_path=str(_sample(tmp_path)),
        features={},
        ml_result=None,
        baseline_risk_result=RiskEngine().compute({}, None),
    )

    assert result.engine_verdicts["yara"].status == "disabled"
    coverage = result.extended_risk.coverage
    assert coverage["engine_states"]["yara"] == "disabled"
    assert coverage["engines_completed"] == 1
    assert coverage["engines_configured_total"] == 1
    assert coverage["engines_excluded"]["yara"] == "disabled"
