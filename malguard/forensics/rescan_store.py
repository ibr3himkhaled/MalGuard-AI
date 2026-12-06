"""Durable Phase 12 retro-hunt/rescan orchestration.

Safety: static-only rescans through existing analyzers; never executes samples;
never overwrites original Analysis rows; no startup bulk scan; DB-backed state.
"""

from __future__ import annotations

import hashlib
import json
import queue
import threading
import time
import uuid as _uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import desc, or_, select

from config.settings import settings
from malguard.common.utils.logger import get_logger
from malguard.db.models.analysis import Analysis
from malguard.db.models.case import CaseAnalysisLink
from malguard.db.models.file_sample import FileSample
from malguard.db.models.audit_event import AuditEvent
from malguard.db.models.rescan import RescanFinding, RescanJob, RescanRecord, RescanSchedule, RetainedSample
from malguard.db.session import session_scope
from malguard.forensics.case_store import case_store
from malguard.forensics.retention import retention_store

logger = get_logger("rescan")

SIGNIFICANT = {"newly_detected", "verdict_changed", "risk_increased", "evidence_updated"}
TERMINAL = {"completed", "completed_with_errors", "cancelled", "failed"}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _jhash(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def _owner_filter(owner, include_all: bool):
    if include_all or owner is None or getattr(owner, "is_admin", False):
        return []
    u = getattr(owner, "username", None)
    return [or_(Analysis.owner_username == u, Analysis.owner_username.is_(None))] if u else [Analysis.owner_username.is_(None)]


class RescanStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._idle = threading.Condition(self._lock)
        self._running: set[str] = set()
        self._executor: ThreadPoolExecutor | None = None
        self._sched_thread: threading.Thread | None = None
        self._stop = threading.Event()

    def config_snapshot(self) -> dict[str, Any]:
        model = self._model_snapshot()
        rules = self._ruleset_snapshot()
        snap = {
            "schema": "malguard.rescan_config.v1",
            "static_only": True,
            "retention_enabled": bool(settings.retention_enabled),
            "rescan_timeout_seconds": int(settings.rescan_timeout_seconds),
            "rescan_max_concurrent_jobs": int(settings.rescan_max_concurrent_jobs),
            "rescan_max_samples_per_job": int(settings.rescan_max_samples_per_job),
            "model": model,
            "ruleset": rules,
        }
        snap["config_digest"] = _jhash(snap)
        return snap

    def _model_snapshot(self) -> dict[str, Any]:
        try:
            from malguard.ml.registry.model_registry import ModelRegistry
            reg = ModelRegistry(settings.model_dir)
            models = reg.list_models() or []
            candidates = [m for m in models if m.get("is_active") or m.get("is_champion")] or models
            candidates = sorted(candidates, key=lambda m: (0 if m.get("is_active") else 1, str(m.get("model_name") or ""), str(m.get("version") or "")))
            m = candidates[0] if candidates else {}
            ident = {k: m.get(k) for k in ("model_name", "version", "file_format", "artifact_hash", "sidecar_hash", "sha256") if m.get(k) is not None}
            ident["digest"] = _jhash(ident) if ident else "none"
            return ident
        except Exception as exc:  # noqa: BLE001
            logger.warning("model snapshot unavailable: %s", exc)
            return {"digest": "unavailable"}

    def _ruleset_snapshot(self) -> dict[str, Any]:
        try:
            from malguard.forensics.yara_rules import YaraRuleStore
            active = YaraRuleStore().get_active_rules()
            ids = sorted(str(getattr(r, "id", "")) for r in active if getattr(r, "id", None))
            return {"active_rule_count": len(ids), "rule_ids": ids[:200], "digest": _jhash({"rule_ids": ids})}
        except Exception as exc:  # noqa: BLE001
            logger.warning("ruleset snapshot unavailable: %s", exc)
            return {"active_rule_count": 0, "rule_ids": [], "digest": "unavailable"}


    # ---------------------------------------------------------------- eligibility
    def preview_eligibility(self, criteria_type: str, criteria: dict[str, Any], owner, include_all: bool) -> dict[str, Any]:
        with session_scope() as db:
            eligible, unavailable = self._resolve(db, criteria_type, criteria or {}, owner, include_all)
            return {"eligible_count": len(eligible), "unavailable_count": len(unavailable), "unavailable": unavailable[:100]}

    def _resolve(
        self,
        db,
        criteria_type: str,
        criteria: dict[str, Any],
        owner,
        include_all: bool,
        max_samples: int | None = None,
    ):
        scope = _owner_filter(owner, include_all)
        # A schedule may set its own per-run cap; it can only tighten the
        # server-wide bound, never exceed it.
        cap = int(settings.rescan_max_samples_per_job)
        if max_samples is not None:
            cap = max(1, min(cap, int(max_samples)))
        unavailable: list[dict[str, Any]] = []
        out: list[dict[str, Any]] = []
        q = select(Analysis, FileSample).join(FileSample, FileSample.id == Analysis.file_sample_id).where(*scope).order_by(desc(Analysis.created_at))
        if criteria_type == "all_eligible_retained":
            q = q.join(RetainedSample, RetainedSample.sha256 == FileSample.sha256).where(RetainedSample.status == "retained")
        elif criteria_type == "date_range":
            # Stored or client-supplied ranges are untrusted: a malformed date
            # is reported as unavailable, never raised into a 500 or a dead
            # scheduler tick.
            try:
                if criteria.get("start"):
                    q = q.where(Analysis.created_at >= datetime.fromisoformat(str(criteria["start"]).replace("Z", "+00:00")))
                if criteria.get("end"):
                    q = q.where(Analysis.created_at <= datetime.fromisoformat(str(criteria["end"]).replace("Z", "+00:00")))
            except (TypeError, ValueError):
                return [], [{"reason": "invalid_date_range"}]
        elif criteria_type == "file_type":
            ft = str(criteria.get("file_type") or "").strip().lower()
            if ft:
                q = q.where(Analysis.file_type == ft)
        elif criteria_type == "analysis_ids":
            ids = [str(x) for x in (criteria.get("analysis_ids") or []) if str(x).strip()]
            if ids:
                q = q.where(Analysis.external_id.in_(ids))
        elif criteria_type == "case_id":
            case_id = str(criteria.get("case_id") or "").strip()
            case = case_store.get_case(case_id, owner=owner) if case_id else None
            if case is None:
                return [], [{"reason": "case_not_found_or_forbidden", "case_id": case_id}]
            q = q.join(CaseAnalysisLink, CaseAnalysisLink.analysis_id == Analysis.external_id).where(CaseAnalysisLink.case_id == case.id)
        elif criteria_type == "detection_update":
            q = q.join(RetainedSample, RetainedSample.sha256 == FileSample.sha256).where(RetainedSample.status == "retained")
        else:
            return [], [{"reason": "unsupported_criteria_type", "criteria_type": criteria_type}]
        rows = db.execute(q.limit(cap + 500)).all()
        seen: set[str] = set()
        for analysis, sample in rows:
            sha = (sample.sha256 or "").lower()
            if not sha or sha in seen:
                continue
            seen.add(sha)
            retained = db.execute(select(RetainedSample).where(RetainedSample.sha256 == sha)).scalar_one_or_none()
            if not retained or retained.status != "retained":
                unavailable.append({"sample_sha256": sha, "analysis_id": analysis.external_id, "reason": (retained.status if retained else "not_retained")})
                continue
            expires = retained.expires_at
            if expires and expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            if expires and expires <= _utcnow():
                unavailable.append({"sample_sha256": sha, "analysis_id": analysis.external_id, "reason": "expired"})
                continue
            out.append({"sample_sha256": sha, "analysis_id": analysis.external_id, "file_name": sample.file_name, "file_type": analysis.file_type, "retained_sample_id": str(retained.id)})
            if len(out) >= cap:
                break
        return out, unavailable

    # ---------------------------------------------------------------- jobs
    def _audit(self, db, *, action: str, actor=None, subject_type=None, subject_id=None, detail=None):
        try:
            payload = json.dumps(detail, default=str)[:4000] if detail is not None else None
            db.add(AuditEvent(action=action, outcome="ok", actor_username=getattr(actor, "username", None), subject_type=subject_type, subject_id=str(subject_id) if subject_id else None, detail=payload))
        except Exception:
            logger.debug("rescan audit write failed", exc_info=True)

    def create_job(self, *, criteria_type: str, criteria: dict[str, Any], owner, include_all: bool, job_type: str = "manual", schedule_id=None, max_samples: int | None = None) -> dict[str, Any]:
        criteria = dict(criteria or {})
        snap = self.config_snapshot()
        digest = snap["config_digest"]
        with session_scope() as db:
            eligible, unavailable = self._resolve(db, criteria_type, criteria, owner, include_all, max_samples)
            filtered, dupes = [], 0
            for item in eligible:
                exists = db.execute(select(RescanRecord.id).where(RescanRecord.sample_sha256 == item["sample_sha256"], RescanRecord.config_digest == digest, RescanRecord.status.in_(["completed", "inconclusive"]))).first()
                if exists:
                    dupes += 1
                else:
                    filtered.append(item)
            owner_username = getattr(owner, "username", None)
            owner_id = None
            if owner_username:
                from malguard.db.models.user import User
                row = db.execute(select(User).where(User.username == owner_username)).scalar_one_or_none()
                owner_id = row.id if row else None
            job = RescanJob(job_type=job_type, criteria_type=criteria_type, criteria=criteria, config_snapshot=snap, status="queued", requested_by=owner_username, owner_id=owner_id, owner_username=owner_username, schedule_id=schedule_id, total_eligible=len(filtered), total_unavailable=len(unavailable) + dupes, skipped_count=dupes)
            db.add(job)
            db.flush()
            self._audit(db, action="rescan.job_created", actor=owner, subject_type="rescan_job", subject_id=job.id, detail={"criteria_type": criteria_type, "total_eligible": job.total_eligible, "dupes": dupes})
            job_id = str(job.id)
        self._enqueue(job_id)
        return self.get_job(job_id, owner=owner, include_all=include_all) or {"id": job_id}

    def _enqueue(self, job_id: str) -> None:
        with self._idle:
            if self._stop.is_set():
                with session_scope() as db:
                    job = db.get(RescanJob, self._job_uuid(job_id))
                    if job and job.status not in TERMINAL:
                        job.status = "failed"
                        job.error_summary = "rescan_scheduler_stopping"
                        job.completed_at = _utcnow()
                return
            if job_id in self._running:
                return
            if self._executor is None:
                self._executor = ThreadPoolExecutor(
                    max_workers=max(1, int(settings.rescan_max_concurrent_jobs)),
                    thread_name_prefix="rescan",
                )
            self._running.add(job_id)
            try:
                self._executor.submit(self._run_safe, job_id)
            except Exception:
                self._running.discard(job_id)
                self._idle.notify_all()
                raise

    @property
    def active_jobs(self) -> int:
        with self._idle:
            return len(self._running)

    def wait_idle(self, timeout: float = 30.0) -> bool:
        """Wait for rescan jobs and the scheduler thread, then close its pool."""
        deadline = time.monotonic() + max(0.0, timeout)
        with self._idle:
            while self._running or (
                self._sched_thread is not None and self._sched_thread.is_alive()
            ):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._idle.wait(timeout=min(remaining, 0.25))
            executor = self._executor
            self._executor = None

        # No rescan jobs remain, so joining the now-idle pool cannot block on
        # analysis work and prevents its threads from outliving API shutdown.
        if executor is not None:
            executor.shutdown(wait=True, cancel_futures=False)
        return True

    def _run_safe(self, job_id: str) -> None:
        try:
            self._run_job(job_id)
        except Exception:
            logger.exception("rescan job crashed: %s", job_id)
            with session_scope() as db:
                job = db.get(RescanJob, self._job_uuid(job_id))
                if job and job.status not in TERMINAL:
                    job.status = "failed"; job.error_summary = "job_crash"; job.completed_at = _utcnow()
        finally:
            with self._idle:
                self._running.discard(job_id)
                self._idle.notify_all()


    def get_job(self, job_id: str, *, owner, include_all: bool):
        with session_scope() as db:
            job = db.get(RescanJob, self._job_uuid(job_id))
            if not job or not self._visible(job, owner, include_all):
                return None
            return self._job_dict(job)

    def list_jobs(self, *, owner, include_all: bool, limit: int = 50, offset: int = 0):
        limit, offset = max(1, min(int(limit), 200)), max(0, int(offset))
        with session_scope() as db:
            q = select(RescanJob).order_by(desc(RescanJob.created_at))
            if not include_all and owner and not getattr(owner, "is_admin", False):
                q = q.where(or_(RescanJob.owner_username == owner.username, RescanJob.owner_username.is_(None)))
            rows = db.execute(q.limit(limit).offset(offset)).scalars().all()
            return {"items": [self._job_dict(r) for r in rows], "limit": limit, "offset": offset}

    def cancel_job(self, job_id: str, *, owner, include_all: bool):
        with session_scope() as db:
            job = db.get(RescanJob, self._job_uuid(job_id))
            if not job or not self._visible(job, owner, include_all):
                return None
            if job.status not in TERMINAL:
                job.cancel_requested = True
                job.cancel_requested_at = _utcnow()
                if job.status == "queued":
                    job.status = "cancelled"; job.completed_at = _utcnow()
                self._audit(db, action="rescan.job_cancelled", actor=owner, subject_type="rescan_job", subject_id=job.id, detail={"status": job.status})
            return self._job_dict(job)

    def list_job_records(self, job_id: str, *, owner, include_all: bool, limit=100, offset=0):
        with session_scope() as db:
            job = db.get(RescanJob, self._job_uuid(job_id))
            if not job or not self._visible(job, owner, include_all):
                return None
            rows = db.execute(select(RescanRecord).where(RescanRecord.job_id == job.id).order_by(desc(RescanRecord.created_at)).limit(max(1, min(int(limit), 500))).offset(max(0, int(offset)))).scalars().all()
            return {"job_id": str(job.id), "items": [self._rec_dict(r) for r in rows], "limit": limit, "offset": offset}

    def list_analysis_rescans(self, analysis_id: str, *, owner, include_all: bool):
        from malguard.api.analysis_store import analysis_store
        owner_id = getattr(owner, "user_id", None) if owner else None
        if not analysis_store.visible_to(analysis_id, owner_id, include_all=include_all):
            return {"items": [], "total": 0}
        with session_scope() as db:
            rows = db.execute(select(RescanRecord).where(RescanRecord.original_analysis_id == analysis_id).order_by(desc(RescanRecord.created_at))).scalars().all()
            return {"items": [self._rec_dict(r) for r in rows], "total": len(rows)}

    def _visible(self, job: RescanJob, owner, include_all: bool) -> bool:
        if include_all or getattr(owner, "is_admin", False):
            return True
        if owner is None:
            return False
        return job.owner_username == getattr(owner, "username", None)

    def _job_dict(self, job: RescanJob) -> dict[str, Any]:
        return {"id": str(job.id), "job_type": job.job_type, "criteria_type": job.criteria_type, "criteria": job.criteria or {}, "config_snapshot": job.config_snapshot or {}, "status": job.status, "requested_by": job.requested_by, "owner_username": job.owner_username, "schedule_id": str(job.schedule_id) if job.schedule_id else None, "total_eligible": job.total_eligible, "total_unavailable": job.total_unavailable, "processed_count": job.processed_count, "succeeded_count": job.succeeded_count, "failed_count": job.failed_count, "skipped_count": job.skipped_count, "error_summary": job.error_summary, "started_at": job.started_at.isoformat() if job.started_at else None, "completed_at": job.completed_at.isoformat() if job.completed_at else None, "cancel_requested": job.cancel_requested, "created_at": job.created_at.isoformat() if job.created_at else None, "updated_at": job.updated_at.isoformat() if job.updated_at else None}

    def _rec_dict(self, r: RescanRecord) -> dict[str, Any]:
        return {"id": str(r.id), "job_id": str(r.job_id), "original_analysis_id": r.original_analysis_id, "sample_sha256": r.sample_sha256, "file_name": r.file_name, "file_type": r.file_type, "status": r.status, "original_verdict": r.original_verdict, "rescan_verdict": r.rescan_verdict, "original_risk_score": r.original_risk_score, "rescan_risk_score": r.rescan_risk_score, "original_risk_level": r.original_risk_level, "rescan_risk_level": r.rescan_risk_level, "model_name": r.model_name, "model_version": r.model_version, "model_digest": r.model_digest, "ruleset_digest": r.ruleset_digest, "config_digest": r.config_digest, "change_classification": r.change_classification, "comparison_summary": r.comparison_summary or {}, "error": r.error, "started_at": r.started_at.isoformat() if r.started_at else None, "completed_at": r.completed_at.isoformat() if r.completed_at else None, "created_at": r.created_at.isoformat() if r.created_at else None}


    # ---------------------------------------------------------------- execution
    def _owner_principal(self, username: str | None):
        from malguard.security.access_control import Principal
        if not username:
            return None
        try:
            from malguard.security.user_store import user_store
            rec = user_store.get_by_username(username)
            if not rec:
                return Principal(user_id=username, username=username, role="analyst")
            return Principal(user_id=str(rec.get("id", username)), username=username, role=str(rec.get("role", "analyst")))
        except Exception:
            return Principal(user_id=username, username=username, role="analyst")

    @staticmethod
    def _job_uuid(job_id):
        if isinstance(job_id, _uuid.UUID):
            return job_id
        try:
            return _uuid.UUID(str(job_id))
        except Exception:
            return job_id

    @classmethod
    def _coerce_uuid(cls, value):
        if value is None or isinstance(value, _uuid.UUID):
            return value
        try:
            return _uuid.UUID(str(value))
        except Exception:
            return value

    def _is_cancelled(self, job_id: str) -> bool:
        with session_scope() as db:
            job = db.get(RescanJob, self._job_uuid(job_id))
            return bool(job and job.cancel_requested)

    def _bump(self, job_id: str, processed=0, succeeded=0, failed=0, skipped=0):
        with session_scope() as db:
            job = db.get(RescanJob, self._job_uuid(job_id))
            if not job: return
            job.processed_count += processed; job.succeeded_count += succeeded; job.failed_count += failed; job.skipped_count += skipped
            job.last_heartbeat_at = _utcnow()

    def _run_job(self, job_id: str) -> None:
        with session_scope() as db:
            job = db.get(RescanJob, self._job_uuid(job_id))
            if not job or job.status in TERMINAL: return
            if job.cancel_requested:
                job.status = "cancelled"; job.completed_at = _utcnow(); return
            job.status = "running"; job.started_at = job.started_at or _utcnow(); job.last_heartbeat_at = _utcnow()
            criteria_type, criteria, snap, owner_username = job.criteria_type, dict(job.criteria or {}), dict(job.config_snapshot or {}), job.owner_username
            schedule = db.get(RescanSchedule, job.schedule_id) if job.schedule_id else None
            max_samples = int(schedule.max_samples_per_run) if schedule is not None else None
        owner = self._owner_principal(owner_username)
        include_all = bool(owner and getattr(owner, "is_admin", False))
        with session_scope() as db:
            eligible, unavailable = self._resolve(db, criteria_type, criteria, owner, include_all, max_samples)
        deduped = []
        for item in eligible:
            with session_scope() as db:
                exists = db.execute(select(RescanRecord.id).where(RescanRecord.sample_sha256 == item["sample_sha256"], RescanRecord.config_digest == snap.get("config_digest"), RescanRecord.status.in_(["completed", "inconclusive"]))).first()
                if exists: self._bump(job_id, skipped=1)
                else: deduped.append(item)
        with session_scope() as db:
            job = db.get(RescanJob, self._job_uuid(job_id))
            if job:
                job.total_eligible = len(deduped); job.total_unavailable = len(unavailable) + job.skipped_count; job.last_heartbeat_at = _utcnow()
        maxw = max(1, min(4, int(settings.rescan_max_concurrent_jobs), len(deduped) or 1))
        with ThreadPoolExecutor(max_workers=maxw, thread_name_prefix=f"rescan-{job_id[:8]}") as pool:
            futs = []
            for item in deduped:
                if self._is_cancelled(job_id): break
                futs.append(pool.submit(self._rescan_one_safe, job_id, item, snap))
            for f in as_completed(futs):
                try: f.result()
                except Exception: logger.exception("rescan task failed in job %s", job_id)
        with session_scope() as db:
            job = db.get(RescanJob, self._job_uuid(job_id))
            if not job: return
            if job.cancel_requested and job.status not in TERMINAL: job.status = "cancelled"
            elif job.failed_count and (job.succeeded_count or job.skipped_count): job.status = "completed_with_errors"
            elif job.failed_count and not job.succeeded_count: job.status = "failed"
            else: job.status = "completed"
            job.completed_at = _utcnow(); job.last_heartbeat_at = _utcnow()


    def _rescan_one_safe(self, job_id: str, item: dict[str, Any], snap: dict[str, Any]) -> None:
        try:
            self._rescan_one(job_id, item, snap)
        except Exception as exc:  # noqa: BLE001
            logger.exception("rescan failed for %s", item.get("sample_sha256"))
            self._record_failure(job_id, item, snap, str(exc) or type(exc).__name__)

    def _record_failure(self, job_id: str, item: dict[str, Any], snap: dict[str, Any], error: str) -> None:
        with session_scope() as db:
            rec = RescanRecord(job_id=self._job_uuid(job_id), original_analysis_id=item.get("analysis_id"), retained_sample_id=self._coerce_uuid(item.get("retained_sample_id")), sample_sha256=item["sample_sha256"], file_name=item.get("file_name") or item["sample_sha256"], file_type=item.get("file_type") or "unknown", status="failed", config_digest=snap.get("config_digest", "unknown"), config_snapshot=snap, change_classification="inconclusive_comparison", comparison_summary={"reason": "rescan_failed"}, error=error[:2000], started_at=_utcnow(), completed_at=_utcnow())
            db.add(rec)
            job = db.get(RescanJob, self._job_uuid(job_id))
            if job:
                job.processed_count += 1; job.failed_count += 1; job.last_heartbeat_at = _utcnow(); job.error_summary = error[:500]

    def _snapshot(self, result: Any) -> dict[str, Any]:
        if result is None: return {}
        si = {}
        ev = getattr(result, "analysis_evidence", None) or {}
        if isinstance(ev, dict): si = ev.get("security_intelligence") or {}
        summary = si.get("summary") if isinstance(si, dict) else {}
        ml = getattr(result, "ml_result", None)
        risk = getattr(result, "risk_result", None)
        return {"analysis_id": getattr(result, "analysis_id", None), "verdict": getattr(result, "verdict", None), "status": getattr(result, "status", None), "risk_score": getattr(risk, "score", None) if risk else None, "risk_level": getattr(risk, "level", None) if risk else None, "model_name": getattr(ml, "model_name", None) if ml else None, "model_version": getattr(ml, "model_version", None) if ml else None, "evidence_count": (summary or {}).get("evidence_count"), "yara_matches": (summary or {}).get("yara_matches"), "ioc_count": (summary or {}).get("ioc_count"), "attack_techniques": (summary or {}).get("attack_technique_count")}

    def _compare(self, old: dict[str, Any] | None, new: dict[str, Any] | None, snap: dict[str, Any]):
        old, new = old or {}, new or {}
        findings = []; cls = "no_significant_change"; reasons = []
        if not old:
            cls = "inconclusive_comparison"; reasons.append("original_analysis_unavailable")
        elif not new or (new.get("status") not in {"completed", None}):
            cls = "inconclusive_comparison"; reasons.append("rescan_result_unavailable")
        else:
            ov, nv = old.get("verdict"), new.get("verdict")
            os, ns = old.get("risk_score"), new.get("risk_score")
            if ov != nv and nv is not None:
                cls = "verdict_changed"; reasons.append(f"verdict:{ov}->{nv}")
                findings.append({"classification":"verdict_changed","severity":"high","summary":f"Verdict changed: {ov} -> {nv}","details":{"old":ov,"new":nv}})
            if isinstance(os,(int,float)) and isinstance(ns,(int,float)):
                if ns > os + 0.01:
                    findings.append({"classification":"risk_increased","severity":"medium","summary":f"Risk increased: {os} -> {ns}","details":{"old":os,"new":ns}})
                    if cls == "no_significant_change": cls = "risk_increased"
                elif ns < os - 0.01:
                    findings.append({"classification":"risk_decreased","severity":"info","summary":f"Risk decreased: {os} -> {ns}","details":{"old":os,"new":ns}})
                    if cls == "no_significant_change": cls = "risk_decreased"
            for k,label in (("yara_matches","YARA matches"),("ioc_count","IOC count"),("attack_techniques","ATT&CK techniques")):
                if old.get(k) != new.get(k):
                    findings.append({"classification":"evidence_updated","severity":"info","summary":f"{label} changed: {old.get(k)} -> {new.get(k)}","details":{"field":k,"old":old.get(k),"new":new.get(k)}})
                    if cls == "no_significant_change": cls = "evidence_updated"
            om, nm = (old.get("model_name"), old.get("model_version")), (new.get("model_name"), new.get("model_version"))
            if om != nm and any(nm):
                findings.append({"classification":"model_updated","severity":"info","summary":f"Model changed: {om} -> {nm}","details":{"old":om,"new":nm},"model_identity":f"{nm[0]}:{nm[1]}"})
                if cls == "no_significant_change": cls = "model_updated"
            if ov != "malicious" and nv == "malicious": cls = "newly_detected"
            if ov == "malicious" and nv and nv != "malicious": cls = "no_longer_detected"
        if not findings:
            findings.append({"classification":cls,"severity":"info","summary":"No significant change" if cls=="no_significant_change" else cls,"details":{"reasons":reasons}})
        return {"classification":cls, "summary":{"classification":cls,"reasons":reasons,"old":old,"new":new,"config_digest":snap.get("config_digest")}, "findings":findings}


    def _rescan_one(self, job_id: str, item: dict[str, Any], snap: dict[str, Any]) -> None:
        if self._is_cancelled(job_id):
            self._bump(job_id, skipped=1); return
        sha = item["sample_sha256"]
        path, reason = retention_store.resolve_for_rescan(sha)
        if path is None:
            self._record_failure(job_id, item, snap, f"retained_sample_unavailable:{reason}"); return
        from malguard.api.analysis_store import analysis_store
        from malguard.execution.contracts import AnalysisJob, limits_from_settings
        from malguard.execution.executor import JobContext, analysis_executor

        original = analysis_store.get(item.get("analysis_id")) if item.get("analysis_id") else None
        if original is None:
            # best-effort latest analysis for sha; no reconstruction of deleted sample
            with session_scope() as db:
                row = db.execute(select(Analysis).join(FileSample, FileSample.id == Analysis.file_sample_id).where(FileSample.sha256 == sha).order_by(desc(Analysis.created_at)).limit(1)).scalars().first()
                if row is not None:
                    original = analysis_store.get(row.external_id)
        old_snap = self._snapshot(original) if original else None
        config_digest = snap.get("config_digest") or _jhash(snap)
        started = _utcnow()
        executor = analysis_executor
        job = AnalysisJob(analysis_id=f"rescan-{job_id[:8]}-{sha[:12]}", storage_path=str(path), file_name=item.get("file_name") or path.name, file_type=item.get("file_type") or (getattr(original, "file_type", None) or "unknown"), sha256=sha, file_size=path.stat().st_size, limits=limits_from_settings(settings))
        ctx = JobContext(safe_name=job.file_name, file_hash=sha, size=job.file_size, started_at=started)
        stages: Any = queue.SimpleQueue()
        payload = executor.execute_preserving_sample(job, ctx, stages)
        rescan_result = analysis_store.get(job.analysis_id)
        new_snap = self._snapshot(rescan_result) if rescan_result else {"status": payload.get("status")}
        comparison = self._compare(old_snap, new_snap, snap)
        try:
            analysis_store.delete(job.analysis_id)
        except Exception:  # noqa: BLE001
            logger.warning("failed to delete transient rescan analysis %s", job.analysis_id)

        with session_scope() as db:
            rec = RescanRecord(job_id=self._job_uuid(job_id), original_analysis_id=item.get("analysis_id") or (getattr(original, "analysis_id", None) if original else None), retained_sample_id=self._coerce_uuid(item.get("retained_sample_id")), sample_sha256=sha, file_name=item.get("file_name") or (getattr(original, "file_name", None) if original else sha), file_type=item.get("file_type") or (getattr(original, "file_type", None) if original else "unknown"), status="completed" if payload.get("status") == "completed" else "failed", original_verdict=(old_snap or {}).get("verdict"), rescan_verdict=(new_snap or {}).get("verdict"), original_risk_score=(old_snap or {}).get("risk_score"), rescan_risk_score=(new_snap or {}).get("risk_score"), original_risk_level=(old_snap or {}).get("risk_level"), rescan_risk_level=(new_snap or {}).get("risk_level"), model_name=(new_snap or {}).get("model_name"), model_version=(new_snap or {}).get("model_version"), model_digest=((snap.get("model") or {}).get("digest")), ruleset_digest=((snap.get("ruleset") or {}).get("digest")), config_digest=config_digest, config_snapshot=snap, comparison_summary=comparison["summary"], change_classification=comparison["classification"], original_snapshot=old_snap, rescan_snapshot=new_snap, error=None if payload.get("status") == "completed" else str(payload.get("error") or "rescan_failed"), started_at=started, completed_at=_utcnow())
            db.add(rec); db.flush()
            for f in comparison["findings"]:
                db.add(RescanFinding(record_id=rec.id, job_id=self._job_uuid(job_id), original_analysis_id=rec.original_analysis_id, sample_sha256=sha, classification=f["classification"], severity=f.get("severity", "info"), summary=f["summary"], details=f.get("details"), evidence_refs=f.get("evidence_refs", []), rule_id=f.get("rule_id"), model_identity=f.get("model_identity")))
            job_row = db.get(RescanJob, self._job_uuid(job_id))
            if job_row:
                job_row.processed_count += 1
                if rec.status == "completed": job_row.succeeded_count += 1
                else: job_row.failed_count += 1
                job_row.last_heartbeat_at = _utcnow()
        if comparison["classification"] in SIGNIFICANT:
            self._emit_watchlist_alerts(item=item, original=original)

    def _emit_watchlist_alerts(self, *, item: dict[str, Any], original: Any) -> None:
        # Significant rescan changes are recorded as immutable RescanFindings.
        # Do not emit watchlist alerts pointing at transient/non-existent rescan
        # analysis IDs; live alerting remains on persisted analysis pipeline.
        return


    # ---------------------------------------------------------------- scheduling
    def start_scheduler(self) -> None:
        if not settings.scheduler_enabled: return
        if self._sched_thread and self._sched_thread.is_alive(): return
        self._stop.clear()
        self._sched_thread = threading.Thread(target=self._sched_loop, name="rescan-scheduler", daemon=True)
        self._sched_thread.start()

    def stop_scheduler(self) -> None:
        self._stop.set()

    def _sched_loop(self) -> None:
        try:
            while not self._stop.wait(max(15, int(settings.scheduler_poll_seconds))):
                try:
                    self.run_due_schedules()
                except Exception:
                    logger.exception("rescan scheduler tick failed")
        finally:
            with self._idle:
                self._idle.notify_all()

    def run_due_schedules(self) -> list[str]:
        if not settings.scheduler_enabled: return []
        now = _utcnow(); due = []
        with session_scope() as db:
            rows = db.execute(select(RescanSchedule).where(RescanSchedule.status == "enabled", RescanSchedule.next_run_at.is_not(None), RescanSchedule.next_run_at <= now)).scalars().all()
            for s in rows:
                if s.last_job_id:
                    last = db.get(RescanJob, s.last_job_id)
                    if last and last.status in {"queued", "running"}:
                        continue
                s.last_run_at = now
                s.next_run_at = now + timedelta(minutes=max(5, int(s.interval_minutes)))
                due.append(str(s.id))
        created = []
        for sid in due:
            with session_scope() as db:
                s = db.get(RescanSchedule, sid)
                if not s: continue
                owner = self._owner_principal(s.owner_username)
                job = self.create_job(criteria_type=s.criteria_type, criteria=dict(s.criteria or {}), owner=owner, include_all=bool(owner and getattr(owner, "is_admin", False)), job_type="recurring", schedule_id=s.id, max_samples=int(s.max_samples_per_run or settings.rescan_max_samples_per_job))
                s.last_job_id = job.get("id")
                created.append(str(job.get("id")))
        return created

    def recover_interrupted(self) -> None:
        with session_scope() as db:
            for job in db.execute(select(RescanJob).where(RescanJob.status.in_(["queued", "running"]))).scalars().all():
                job.status = "failed"; job.error_summary = (job.error_summary or "interrupted_by_restart")[:500]; job.completed_at = _utcnow(); job.last_heartbeat_at = _utcnow()

    def list_schedules(self, *, owner, include_all: bool):
        with session_scope() as db:
            q = select(RescanSchedule).order_by(desc(RescanSchedule.created_at))
            if not include_all and owner and not getattr(owner, "is_admin", False):
                q = q.where(or_(RescanSchedule.owner_username == owner.username, RescanSchedule.owner_username.is_(None)))
            return [self._sched_dict(r) for r in db.execute(q).scalars().all()]

    def upsert_schedule(self, *, schedule_id: str | None, payload: dict[str, Any], owner):
        with session_scope() as db:
            row = db.get(RescanSchedule, schedule_id) if schedule_id else None
            if row is None:
                row = RescanSchedule(name=str(payload.get("name") or "Retro-Hunt Schedule"), status="disabled", criteria_type=str(payload.get("criteria_type") or "all_eligible_retained"), criteria=dict(payload.get("criteria") or {}), interval_minutes=max(5, int(payload.get("interval_minutes") or 1440)), max_samples_per_run=max(1, min(int(payload.get("max_samples_per_run") or 100), int(settings.rescan_max_samples_per_job))), owner_username=getattr(owner, "username", None))
                db.add(row)
            for k in ["name", "criteria_type"]:
                if k in payload and payload[k] is not None: setattr(row, k, payload[k])
            if "criteria" in payload and payload["criteria"] is not None: row.criteria = dict(payload["criteria"])
            if "interval_minutes" in payload and payload["interval_minutes"] is not None: row.interval_minutes = max(5, int(payload["interval_minutes"]))
            if "max_samples_per_run" in payload and payload["max_samples_per_run"] is not None: row.max_samples_per_run = max(1, min(int(payload["max_samples_per_run"]), int(settings.rescan_max_samples_per_job)))
            req_status = str(payload.get("status") or row.status or "disabled")
            if req_status == "enabled" and settings.scheduler_enabled:
                row.status = "enabled"; row.next_run_at = row.next_run_at or _utcnow() + timedelta(minutes=row.interval_minutes); row.enabled_by = getattr(owner, "username", None)
            else:
                row.status = "disabled"; row.next_run_at = None
            db.flush()
            self._audit(db, action="rescan.schedule_upserted", actor=owner, subject_type="rescan_schedule", subject_id=row.id, detail={"status": row.status, "criteria_type": row.criteria_type})
            return self._sched_dict(row)

    def _sched_dict(self, r: RescanSchedule) -> dict[str, Any]:
        return {
            "id": str(r.id),
            "name": r.name,
            "status": r.status,
            "criteria_type": r.criteria_type,
            "criteria": r.criteria or {},
            "interval_minutes": r.interval_minutes,
            "max_samples_per_run": r.max_samples_per_run,
            "next_run_at": r.next_run_at.isoformat() if r.next_run_at else None,
            "last_run_at": r.last_run_at.isoformat() if r.last_run_at else None,
            "last_job_id": str(r.last_job_id) if r.last_job_id else None,
            "owner_username": r.owner_username,
            "enabled_by": r.enabled_by,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
        }


rescan_store = RescanStore()
