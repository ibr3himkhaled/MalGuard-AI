"""YARA ruleset snapshots are checked and scanned in the worker process."""

from __future__ import annotations

import hashlib

import pytest

from malguard.security_intelligence.yara.rules import (
    YaraRuleCategory,
    YaraRuleMetadata,
)
from malguard.security_intelligence.yara.worker import (
    _manifest_digest,
    scan_yara_snapshot,
)


def _snapshot() -> dict:
    rule_id = "00000000-0000-0000-0000-000000000123"
    source = """
rule WorkerSnapshotRule {
    strings:
        $marker = "MALGUARD_WORKER_YARA_TEST_MARKER"
    condition:
        $marker
}
"""
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    metadata = YaraRuleMetadata(
        rule_id=rule_id,
        rule_name="WorkerSnapshotRule",
        description="YARA worker snapshot regression rule",
        author="MalGuard tests",
        version="1.0",
        severity="high",
        confidence=0.9,
    ).to_dict()
    rule = {
        "id": rule_id,
        "name": "Worker snapshot regression",
        "category": YaraRuleCategory.GENERIC_MALWARE.value,
        "namespace": "WorkerSnapshotTests",
        "version": "1.0",
        "source": source,
        "source_sha256": digest,
        "metadata": metadata,
    }
    return {
        "status": "ok",
        "manifest_digest": _manifest_digest([rule]),
        "rules": [rule],
    }


def test_worker_scans_snapshot_and_returns_serialized_evidence(tmp_path):
    pytest.importorskip("yara")
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"safe prefix MALGUARD_WORKER_YARA_TEST_MARKER safe suffix")
    file_sha = hashlib.sha256(sample.read_bytes()).hexdigest()

    result = scan_yara_snapshot(
        sample,
        _snapshot(),
        analysis_id="worker-yara-test-01",
        file_sha256=file_sha,
    )

    assert result["status"] == "completed_with_findings"
    assert result["ruleset_manifest_digest"]
    assert len(result["evidence"]) == 1
    evidence = result["evidence"][0]
    assert evidence["analysis_id"] == "worker-yara-test-01"
    assert evidence["file_sha256"] == file_sha
    assert evidence["matched_rule"] == "00000000-0000-0000-0000-000000000123"



def test_worker_preserves_compile_errors_as_partial_analysis(monkeypatch, tmp_path):
    import malguard.security_intelligence.yara.scanner as scanner_module
    import malguard.security_intelligence.yara.worker as worker_module

    monkeypatch.setattr(worker_module, "_SCANNER_CACHE_KEY", None)
    monkeypatch.setattr(worker_module, "_SCANNER_CACHE", None)

    class FakeScanner:
        def __init__(self, *, rule_store):
            self.rule_store = rule_store

        def is_available(self):
            return True

        def scan(self, file_path, *, analysis_id, file_sha256):
            return {
                "result": {
                    "status": "completed_no_findings",
                    "error": None,
                    "errors": ["one active rule failed compilation"],
                    "rules_loaded": 1,
                    "scan_time_ms": 3.0,
                    "ruleset_manifest_digest": self.rule_store.get_ruleset().manifest_digest,
                },
                "evidence": [],
            }

    monkeypatch.setattr(scanner_module, "YaraScanner", FakeScanner)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"benign")
    result = scan_yara_snapshot(
        sample,
        _snapshot(),
        analysis_id="worker-yara-test-04",
        file_sha256=hashlib.sha256(sample.read_bytes()).hexdigest(),
    )
    assert result["status"] == "partial_analysis"
    assert "failed to compile" in result["error"]
    assert result["evidence"] == []


def test_worker_reports_error_when_no_active_rules_compile(monkeypatch, tmp_path):
    import malguard.security_intelligence.yara.scanner as scanner_module
    import malguard.security_intelligence.yara.worker as worker_module

    monkeypatch.setattr(worker_module, "_SCANNER_CACHE_KEY", None)
    monkeypatch.setattr(worker_module, "_SCANNER_CACHE", None)

    class FakeScanner:
        def __init__(self, *, rule_store):
            self.rule_store = rule_store

        def is_available(self):
            return True

        def scan(self, file_path, *, analysis_id, file_sha256):
            return {
                "result": {
                    "status": "error",
                    "error": "YARA rule compilation failed",
                    "errors": ["all rules failed"],
                    "rules_loaded": 0,
                    "scan_time_ms": None,
                    "ruleset_manifest_digest": self.rule_store.get_ruleset().manifest_digest,
                },
                "evidence": [],
            }

    monkeypatch.setattr(scanner_module, "YaraScanner", FakeScanner)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"benign")
    result = scan_yara_snapshot(
        sample,
        _snapshot(),
        analysis_id="worker-yara-test-05",
        file_sha256=hashlib.sha256(sample.read_bytes()).hexdigest(),
    )
    assert result["status"] == "error"
    assert "all active YARA rules failed to compile" in result["error"]


def test_worker_rejects_a_modified_ruleset_manifest(tmp_path):
    pytest.importorskip("yara")
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"benign")
    snapshot = _snapshot()
    snapshot["manifest_digest"] = "0" * 64

    result = scan_yara_snapshot(
        sample,
        snapshot,
        analysis_id="worker-yara-test-02",
        file_sha256=hashlib.sha256(sample.read_bytes()).hexdigest(),
    )

    assert result["status"] == "error"
    assert "manifest digest mismatch" in result["error"]
    assert result["evidence"] == []


def test_api_snapshot_exports_active_rules_and_the_canonical_manifest(monkeypatch):
    from types import ModuleType, SimpleNamespace

    from malguard.security_intelligence.yara.worker import (
        build_yara_ruleset_snapshot,
    )

    rule_id = "00000000-0000-0000-0000-000000000456"
    source = "rule ApiSnapshotRule { condition: true }"
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    metadata = YaraRuleMetadata(
        rule_id=rule_id,
        rule_name="ApiSnapshotRule",
        description="snapshot builder test",
    )
    row = SimpleNamespace(
        id=rule_id,
        name="API snapshot",
        category=YaraRuleCategory.GENERIC_MALWARE.value,
        namespace="ApiSnapshotTests",
        version="1.0",
        source=source,
        source_sha256=digest,
    )
    managed_rule = SimpleNamespace(
        metadata=metadata,
        source=source,
        namespace=row.namespace,
    )
    manager = SimpleNamespace(
        get_rule=lambda identity: managed_rule if identity == rule_id else None
    )
    exported = {
        "id": rule_id,
        "name": row.name,
        "category": row.category,
        "namespace": row.namespace,
        "version": row.version,
        "source": source,
        "source_sha256": digest,
        "metadata": metadata.to_dict(),
    }
    manifest_digest = _manifest_digest([exported])
    store = SimpleNamespace(
        get_active_rules=lambda: [row],
        get_rule_manager=lambda: manager,
        get_ruleset=lambda: SimpleNamespace(manifest_digest=manifest_digest),
    )
    module = ModuleType("malguard.forensics.yara_rules")
    module.yara_rule_store = store
    monkeypatch.setitem(__import__("sys").modules, "malguard.forensics.yara_rules", module)

    result = build_yara_ruleset_snapshot()

    assert result["status"] == "ok"
    assert result["manifest_digest"] == manifest_digest
    assert result["rules"][0]["source_sha256"] == digest


def test_worker_rejects_nonempty_snapshot_without_manifest_digest(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"benign")
    snapshot = _snapshot()
    snapshot["manifest_digest"] = None

    result = scan_yara_snapshot(
        sample,
        snapshot,
        analysis_id="worker-yara-test-06",
        file_sha256=hashlib.sha256(sample.read_bytes()).hexdigest(),
    )

    assert result["status"] == "error"
    assert result["evidence"] == []


def test_worker_rejects_rule_without_source_digest_even_when_manifest_matches(
    tmp_path,
):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"benign")
    snapshot = _snapshot()
    snapshot["rules"][0]["source_sha256"] = ""
    # Keep the manifest internally consistent with the altered snapshot so this
    # test proves the per-rule digest is independently mandatory.
    snapshot["manifest_digest"] = _manifest_digest(snapshot["rules"])

    result = scan_yara_snapshot(
        sample,
        snapshot,
        analysis_id="worker-yara-test-07",
        file_sha256=hashlib.sha256(sample.read_bytes()).hexdigest(),
    )

    assert result["status"] == "error"
    assert result["evidence"] == []


def test_worker_rejects_rule_metadata_version_mismatch(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"benign")
    snapshot = _snapshot()
    snapshot["rules"][0]["metadata"]["version"] = "9.9"
    # The canonical manifest binds the DB version, not the descriptive metadata.
    result = scan_yara_snapshot(
        sample,
        snapshot,
        analysis_id="worker-yara-test-08",
        file_sha256=hashlib.sha256(sample.read_bytes()).hexdigest(),
    )

    assert result["status"] == "error"
    assert result["evidence"] == []


def _install_api_snapshot_store(
    monkeypatch,
    *,
    source_sha256: str,
    manifest_digest: str | None,
) -> None:
    from types import ModuleType, SimpleNamespace

    from malguard.security_intelligence.yara.worker import _manifest_digest

    rule_id = "00000000-0000-0000-0000-000000000789"
    source = "rule ApiSnapshotStrictRule { condition: true }"
    metadata = YaraRuleMetadata(
        rule_id=rule_id,
        rule_name="ApiSnapshotStrictRule",
        description="strict snapshot regression",
        version="1.0",
    )
    row = SimpleNamespace(
        id=rule_id,
        name="API snapshot strict",
        category=YaraRuleCategory.GENERIC_MALWARE.value,
        namespace="ApiSnapshotStrictTests",
        version="1.0",
        source=source,
        source_sha256=source_sha256,
    )
    managed_rule = SimpleNamespace(
        metadata=metadata,
        source=source,
        namespace=row.namespace,
    )
    manager = SimpleNamespace(
        get_rule=lambda identity: managed_rule if identity == rule_id else None
    )
    exported = {
        "id": rule_id,
        "name": row.name,
        "category": row.category,
        "namespace": row.namespace,
        "version": row.version,
        "source": source,
        "source_sha256": source_sha256,
        "metadata": metadata.to_dict(),
    }
    effective_manifest = (
        manifest_digest
        if manifest_digest is not None
        else _manifest_digest([exported])
    )
    store = SimpleNamespace(
        get_active_rules=lambda: [row],
        get_rule_manager=lambda: manager,
        get_ruleset=(
            lambda: SimpleNamespace(manifest_digest=effective_manifest)
            if manifest_digest is not None
            else None
        ),
    )
    module = ModuleType("malguard.forensics.yara_rules")
    module.yara_rule_store = store
    monkeypatch.setitem(__import__("sys").modules, "malguard.forensics.yara_rules", module)


def test_api_snapshot_refuses_active_rule_without_source_digest(monkeypatch):
    from malguard.security_intelligence.yara.worker import (
        build_yara_ruleset_snapshot,
    )

    _install_api_snapshot_store(
        monkeypatch,
        source_sha256="",
        manifest_digest=None,
    )

    result = build_yara_ruleset_snapshot()

    assert result["status"] == "error"
    assert "source digest" in result["error"]


def test_api_snapshot_refuses_active_rules_without_manifest(monkeypatch):
    from malguard.security_intelligence.yara.worker import (
        build_yara_ruleset_snapshot,
    )

    source = "rule ApiSnapshotStrictRule { condition: true }"
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    _install_api_snapshot_store(
        monkeypatch,
        source_sha256=digest,
        manifest_digest=None,
    )

    result = build_yara_ruleset_snapshot()

    assert result["status"] == "error"
    assert "manifest" in result["error"]


def test_worker_refuses_to_assume_an_absent_snapshot_means_no_findings(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"benign")

    result = scan_yara_snapshot(
        sample,
        None,
        analysis_id="worker-yara-test-03",
        file_sha256=hashlib.sha256(sample.read_bytes()).hexdigest(),
    )

    assert result["status"] == "error"
    assert result["evidence"] == []
