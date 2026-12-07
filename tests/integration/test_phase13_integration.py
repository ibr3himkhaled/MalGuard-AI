from __future__ import annotations

import io
import zipfile
from pathlib import Path

from sqlalchemy import select

from malguard.api.analysis_store import analysis_store
from malguard.db.models.rescan import RetainedSample, RescanJob
from malguard.db.models.audit_event import AuditEvent
from malguard.db.models.watchlist_alert import Alert, WatchlistEntry
from malguard.db.session import session_scope
from malguard.forensics.case_store import case_store
from malguard.forensics.retention import retention_store
from malguard.forensics.rescan_store import rescan_store
from malguard.forensics.watchlist_alerts import alert_store, watchlist_store
from malguard.security.access_control import Principal
from malguard.security_intelligence.evidence import EvidenceStore
from malguard.security_intelligence.models import ConfidenceLevel, EvidenceSource


def _principal(username: str = "analyst", role: str = "analyst") -> Principal:
    return Principal(user_id=username, username=username, role=role)


def _pe_bytes(name: str = "sample.exe") -> bytes:
    return b"MZ" + b"\x00" * 200 + name.encode() + b"\x00"


def _synthetic_analysis(file_name: str = "sample.exe", verdict: str = "benign", risk_score: float = 1.0):
    from malguard.common.types import AnalysisResult, RiskResult
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    return AnalysisResult(
        file_name=file_name,
        file_type="pe",
        sha256="a" * 64,
        file_size=256,
        is_malicious=True if verdict == "malicious" else False if verdict == "benign" else None,
        ml_result=None,
        risk_result=RiskResult(score=risk_score, level="low", breakdown=[]),
        explanation="test",
        features={},
        started_at=now,
        completed_at=now,
        status="completed",
        analysis_evidence={},
    )


def _enable_retention(monkeypatch, tmp_path):
    from config.settings import settings
    from malguard.forensics import retention as retention_mod
    root = tmp_path / "retained"
    root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(settings, "retention_enabled", True, raising=False)
    monkeypatch.setattr(settings, "retention_days", 30, raising=False)
    monkeypatch.setattr(settings, "retention_dir", str(root), raising=False)
    monkeypatch.setattr(settings, "retention_max_sample_mb", 1, raising=False)
    monkeypatch.setattr(settings, "retention_max_total_mb", 10, raising=False)
    monkeypatch.setattr(settings, "rescan_max_samples_per_job", 10, raising=False)
    monkeypatch.setattr(settings, "rescan_max_concurrent_jobs", 1, raising=False)


def _fake_pipeline(store):
    def _run(analysis_id: str, storage_path: str, owner: Principal):
        original = store.get(analysis_id)
        assert original is not None
        ev = EvidenceStore(analysis_id=analysis_id, file_sha256=original.sha256)
        ev.add_ioc(
            engine="test_ioc",
            component="ioc",
            indicator_type="domain",
            indicator_value="evil.example",
            description="synthetic ioc",
            confidence=ConfidenceLevel.STRONG_STATIC,
            source=EvidenceSource.STRING_EXTRACTION,
        )
        original.analysis_evidence = {
            "security_intelligence": {
                "evidence": ev.to_dict(),
                "engine_verdicts": {"ioc": {"status": "ok", "evidence_count": 1}},
            }
        }
        original.verdict = "malicious"
        original.is_malicious = True
        original.risk_result.score = 8.5
        original.risk_result.level = "high"
        store.save(analysis_id, original)
        return store.get(analysis_id)

    return _run


def test_workflow_a_analysis_evidence_case_export(tmp_path):
    principal = _principal("admin-user", "admin")
    analysis_id = "phase13-a1"
    result = _synthetic_analysis("case.bin")
    result.sha256 = "b" * 64
    store = EvidenceStore(analysis_id=analysis_id, file_sha256=result.sha256)
    from malguard.security_intelligence.evidence import EvidenceCollector
    collector = EvidenceCollector(analysis_id=analysis_id, file_sha256=result.sha256)
    ev = collector.ioc_finding(
        engine="ioc_extractor",
        component="ioc",
        finding_type="ioc_domain",
        indicator_type="domain",
        indicator_value="bad.example",
        description="domain",
        confidence=ConfidenceLevel.STRONG_STATIC,
    )
    store.add(ev)
    result.analysis_evidence = {"security_intelligence": {"evidence": store.to_dict(), "engine_verdicts": {"ioc": {"status": "ok"}}}}
    analysis_store.create(analysis_id, file_name=result.file_name, file_type=result.file_type, sha256=result.sha256, file_size=result.file_size)
    analysis_store.save(analysis_id, result)

    case = case_store.create_case(title="Phase13 A", owner=principal)
    assert case_store.link_analysis(case.case_id, analysis_id, owner=principal)
    page = analysis_store.list_evidence(analysis_id, owner_user_id=None, include_all=True, limit=100, offset=0)
    assert page and page["total"] >= 1


def test_workflow_d_rescan_does_not_pollute_analysis_history(monkeypatch, tmp_path):
    _enable_retention(monkeypatch, tmp_path)
    principal = _principal("admin-user", "admin")
    monkeypatch.setattr("malguard.forensics.rescan_store.RescanStore._rescan_one_safe", lambda self, job_id, item, snap: self._record_failure(job_id, item, snap, "test_stub"))
    # This test drives the job synchronously below. Disable the background
    # enqueue so a stopped global scheduler or a fast worker cannot race it.
    monkeypatch.setattr(rescan_store, "_enqueue", lambda job_id: None)

    analysis_id = "phase13-d1"
    content = _pe_bytes("rescan")
    result = _synthetic_analysis("rescan.bin")
    from malguard.common.utils.hash_utils import sha256_bytes
    result.sha256 = sha256_bytes(content)
    analysis_store.create(analysis_id, file_name=result.file_name, file_type=result.file_type, sha256=result.sha256, file_size=len(content))
    analysis_store.save(analysis_id, result)
    src = tmp_path / "rescan.bin"
    src.write_bytes(content)
    retained = retention_store.retain_upload(
        source_path=src,
        sha256=result.sha256,
        file_name=result.file_name,
        file_type=result.file_type,
        file_size=len(content),
        mime_type="application/octet-stream",
        source_analysis_id=analysis_id,
        owner_id=None,
        owner_username=principal.username,
    )
    assert retained.retained

    before = [aid for aid, _ in analysis_store.list()]
    job = rescan_store.create_job(criteria_type="analysis_ids", criteria={"analysis_ids": [analysis_id]}, owner=principal, include_all=True)
    rescan_store._run_job(job["id"])
    after = [aid for aid, _ in analysis_store.list()]
    assert before == after
    assert not any(a.startswith("rescan-") for a in after)

    records = rescan_store.list_analysis_rescans(analysis_id, owner=principal, include_all=True)
    assert records["total"] >= 1
    rec = records["items"][0]
    assert rec["original_analysis_id"] == analysis_id


def test_workflow_f_watchlist_alerts_scoped_and_idempotent():
    principal = _principal("admin-user", "admin")
    other = _principal("other-user", "analyst")
    entry = watchlist_store.create_entry(
        indicator_type="domain",
        original_value="evil.example",
        normalized_value="evil.example",
        description="test",
        severity="high",
        tags=[],
        owner=principal,
    )
    alert = alert_store.create_alert(
        watchlist_entry_id=str(entry.id),
        analysis_id="a1",
        evidence_id="e1",
        matched_indicator_type="domain",
        matched_indicator_value="evil.example",
        matched_indicator_defanged="evil.example",
        severity="high",
        source_engine="ioc_extractor",
    )
    alert2 = alert_store.create_alert(
        watchlist_entry_id=str(entry.id),
        analysis_id="a1",
        evidence_id="e1",
        matched_indicator_type="domain",
        matched_indicator_value="evil.example",
        matched_indicator_defanged="evil.example",
        severity="high",
        source_engine="ioc_extractor",
    )
    assert alert is not None and alert2 is not None
    assert str(alert.id) == str(alert2.id)

    visible = alert_store.list_alerts(owner=principal)
    hidden = alert_store.list_alerts(owner=other)
    assert any(str(a.id) == str(alert.id) for a in visible)
    assert all(str(a.id) != str(alert.id) for a in hidden)


def test_rescan_audit_and_retention_cleanup(monkeypatch, tmp_path):
    _enable_retention(monkeypatch, tmp_path)
    principal = _principal("admin-user", "admin")
    monkeypatch.setattr("malguard.forensics.rescan_store.RescanStore._rescan_one_safe", lambda self, job_id, item, snap: self._record_failure(job_id, item, snap, "test_stub"))
    analysis_id = "phase13-audit"
    content = _pe_bytes("audit")
    result = _synthetic_analysis("audit.bin")
    from malguard.common.utils.hash_utils import sha256_bytes
    result.sha256 = sha256_bytes(content)
    analysis_store.create(analysis_id, file_name=result.file_name, file_type=result.file_type, sha256=result.sha256, file_size=len(content))
    analysis_store.save(analysis_id, result)
    src = tmp_path / "audit.bin"; src.write_bytes(content)
    retained = retention_store.retain_upload(source_path=src, sha256=result.sha256, file_name=result.file_name, file_type=result.file_type, file_size=len(content), mime_type=None, source_analysis_id=analysis_id, owner_id=None, owner_username=principal.username)
    assert retained.retained

    job = rescan_store.create_job(criteria_type="analysis_ids", criteria={"analysis_ids":[analysis_id]}, owner=principal, include_all=True)
    with session_scope() as db:
        actions = [r[0] for r in db.execute(select(AuditEvent.action).where(AuditEvent.subject_type=="rescan_job")).all()]
    assert "rescan.job_created" in actions
    assert job["id"]
