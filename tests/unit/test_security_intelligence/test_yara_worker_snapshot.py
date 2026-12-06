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
    manager = SimpleNamespace(get_rule=lambda identity: managed_rule if identity == rule_id else None)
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
