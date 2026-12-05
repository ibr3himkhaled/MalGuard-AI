"""Managed sample retention for Phase 12 Retro-Hunt / Rescan.

Default-off. Retained bytes are stored only in the configured managed retention
directory. Cleanup/expiry operates only inside that managed store. API callers
never receive absolute storage paths.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import func, select

from config.settings import settings
from malguard.common.utils.hash_utils import sha256_file
from malguard.common.utils.logger import get_logger
from malguard.db.models.audit_event import AuditEvent
from malguard.db.models.rescan import RetainedSample
from malguard.db.session import session_scope

logger = get_logger("retention")


@dataclass(frozen=True)
class RetentionOutcome:
    retained: bool
    status: str
    reason: str | None = None
    sha256: str | None = None
    size: int | None = None
    expires_at: datetime | None = None


class RetentionStore:
    """Managed, non-public retained-sample storage.

    Security invariants:
    - disabled by default
    - writes only under settings.retention_path
    - no path traversal: storage ref is a SHA-256-derived relative name
    - cleanup/deletion only affects managed store files/metadata
    - SHA-256 verified before rescan use
    """

    def _root_path(self) -> Path:
        """Resolved managed root without creating it.

        Read-only paths (status, rescan resolution, deletion checks) must not
        create a retention directory as a side effect.
        """
        return Path(settings.retention_path).resolve()

    def _root(self) -> Path:
        root = self._root_path()
        root.mkdir(parents=True, exist_ok=True)
        return root

    def _managed_path(self, sha256: str) -> Path:
        name = f"{sha256.lower()}.bin"
        path = (self._root() / name).resolve()
        if path.parent != self._root() or path.name != name:
            raise ValueError("invalid managed retention path")
        return path

    def _inside_root(self, path: Path) -> bool:
        try:
            path.resolve().relative_to(self._root_path())
            return True
        except Exception:
            return False

    def _total_bytes(self, db) -> int:
        total = db.execute(
            select(func.coalesce(func.sum(RetainedSample.file_size), 0)).where(
                RetainedSample.status == "retained"
            )
        ).scalar_one()
        return int(total or 0)

    def retain_upload(
        self,
        *,
        source_path: Path,
        sha256: str,
        file_name: str,
        file_type: str,
        file_size: int,
        mime_type: str | None,
        source_analysis_id: str | None,
        owner_id=None,
        owner_username: str | None,
    ) -> RetentionOutcome:
        if not settings.retention_enabled:
            return RetentionOutcome(False, "disabled", "retention_disabled", sha256=sha256, size=file_size)
        if not source_path.exists() or not source_path.is_file():
            return RetentionOutcome(False, "missing", "source_missing", sha256=sha256, size=file_size)
        if file_size > settings.retention_max_sample_bytes:
            return RetentionOutcome(False, "rejected", "sample_too_large", sha256=sha256, size=file_size)

        digest = sha256_file(source_path)
        if digest.lower() != sha256.lower():
            return RetentionOutcome(False, "rejected", "sha256_mismatch", sha256=sha256, size=file_size)

        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(days=max(1, int(settings.retention_days)))
        managed = self._managed_path(digest)

        with session_scope() as db:
            existing = db.execute(
                select(RetainedSample).where(RetainedSample.sha256 == digest.lower())
            ).scalar_one_or_none()
            if existing and existing.status == "retained":
                if managed.exists() and sha256_file(managed).lower() == digest.lower():
                    existing.last_verified_at = now
                    existing.source_analysis_id = existing.source_analysis_id or source_analysis_id
                    return RetentionOutcome(
                        True, "retained", "already_retained", digest.lower(), existing.file_size, existing.expires_at
                    )
                existing.status = "missing"
                existing.cleanup_outcome = "integrity_or_missing"

            projected_total = self._total_bytes(db) + file_size
            if projected_total > settings.retention_max_total_bytes:
                return RetentionOutcome(False, "rejected", "total_storage_limit", digest.lower(), file_size)

            managed.parent.mkdir(parents=True, exist_ok=True)
            # Two concurrent retentions of the same digest must not share a
            # temp path: one rename would delete the other's partial copy.
            with tempfile.NamedTemporaryFile(
                dir=str(managed.parent), suffix=".tmp", delete=False
            ) as tmp:
                tmp_path = Path(tmp.name)
            try:
                shutil.copy2(source_path, tmp_path)
                tmp_path.replace(managed)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise
            stored_digest = sha256_file(managed)
            if stored_digest.lower() != digest.lower():
                try:
                    managed.unlink(missing_ok=True)
                except Exception:
                    pass
                return RetentionOutcome(False, "rejected", "stored_digest_mismatch", digest.lower(), file_size)

            row = existing or RetainedSample(sha256=digest.lower())
            row.original_file_name = file_name
            row.file_type = file_type
            row.file_size = file_size
            row.mime_type = mime_type
            row.storage_ref = managed.name
            row.storage_digest = stored_digest.lower()
            row.status = "retained"
            row.retained_at = now
            row.expires_at = expires_at
            row.last_verified_at = now
            row.deleted_at = None
            row.cleanup_outcome = None
            row.cleanup_error = None
            row.source_analysis_id = source_analysis_id
            row.owner_id = owner_id
            row.owner_username = owner_username
            row.metadata_json = {"retention_version": 1}
            if existing is None:
                db.add(row)
            logger.info("retained sample %s for analysis %s", digest.lower(), source_analysis_id)
            return RetentionOutcome(True, "retained", None, digest.lower(), file_size, expires_at)

    def resolve_for_rescan(self, sha256: str) -> tuple[Path | None, str | None]:
        """Return managed path only when retained and SHA-256 verified."""
        digest = sha256.lower()
        with session_scope() as db:
            row = db.execute(select(RetainedSample).where(RetainedSample.sha256 == digest)).scalar_one_or_none()
            if row is None:
                return None, "not_retained"
            if row.status != "retained":
                return None, row.status
            path = (self._root_path() / row.storage_ref).resolve()
            if not self._inside_root(path) or path.name != f"{digest}.bin":
                row.status = "missing"
                row.cleanup_outcome = "invalid_storage_ref"
                return None, "invalid_storage_ref"
            if not path.exists() or not path.is_file():
                row.status = "missing"
                row.cleanup_outcome = "missing_file"
                return None, "missing"
            actual = sha256_file(path).lower()
            row.last_verified_at = datetime.now(timezone.utc)
            if actual != row.storage_digest.lower() or actual != digest:
                row.status = "corrupted"
                row.cleanup_outcome = "digest_mismatch"
                return None, "corrupted"
            if row.expires_at and row.expires_at <= datetime.now(timezone.utc):
                return None, "expired"
            return path, None

    def cleanup_expired(self) -> dict[str, int]:
        now = datetime.now(timezone.utc)
        expired = deleted = errors = 0
        with session_scope() as db:
            rows = db.execute(
                select(RetainedSample).where(
                    RetainedSample.status == "retained",
                    RetainedSample.expires_at.is_not(None),
                    RetainedSample.expires_at <= now,
                )
            ).scalars().all()
            for row in rows:
                expired += 1
                path = (self._root() / row.storage_ref).resolve()
                try:
                    if self._inside_root(path) and path.exists() and path.is_file():
                        path.unlink()
                    row.status = "expired"
                    row.deleted_at = now
                    row.cleanup_outcome = "expired_deleted"
                    row.cleanup_error = None
                    deleted += 1
                except Exception as exc:  # noqa: BLE001
                    row.cleanup_outcome = "expired_delete_failed"
                    row.cleanup_error = type(exc).__name__
                    errors += 1
        return {"expired": expired, "deleted": deleted, "errors": errors}

    def delete_managed(self, sha256: str, *, reason: str) -> bool:
        digest = sha256.lower()
        with session_scope() as db:
            row = db.execute(select(RetainedSample).where(RetainedSample.sha256 == digest)).scalar_one_or_none()
            if row is None:
                return False
            path = (self._root() / row.storage_ref).resolve()
            if self._inside_root(path) and path.exists() and path.is_file():
                path.unlink()
            row.status = "deleted"
            row.deleted_at = datetime.now(timezone.utc)
            row.cleanup_outcome = reason
            row.cleanup_error = None
            return True

    def get_status(self, sha256: str) -> dict[str, Any] | None:
        digest = sha256.lower()
        with session_scope() as db:
            row = db.execute(select(RetainedSample).where(RetainedSample.sha256 == digest)).scalar_one_or_none()
            if row is None:
                return None
            return {
                "sha256": row.sha256,
                "status": row.status,
                "retained_at": row.retained_at.isoformat() if row.retained_at else None,
                "expires_at": row.expires_at.isoformat() if row.expires_at else None,
                "last_verified_at": row.last_verified_at.isoformat() if row.last_verified_at else None,
                "deleted_at": row.deleted_at.isoformat() if row.deleted_at else None,
                "cleanup_outcome": row.cleanup_outcome,
                "file_size": row.file_size,
                "file_type": row.file_type,
                "original_file_name": row.original_file_name,
            }


retention_store = RetentionStore()
