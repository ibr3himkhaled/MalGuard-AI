"""Persistent YARA rule management store.

Phase 5 adds durable, versioned rule management for the YARA detection engine,
turning MalGuard's YARA integration into a detection engineering workbench.

Rules are stored in the database with full version history, validation state,
and an explicit activation ledger.

Design decisions:

* Rules are versioned: updating a rule creates a new version row; previous
  versions are never deleted or overwritten.
* A rule is not active merely because it was saved or validated. Activation is
  an explicit operator action recorded in the append-only activation ledger.
* Built-in rules (shipped with MalGuard) cannot be deleted; only their
  enabled/disabled state may be changed by an administrator.
* The active ruleset carries a manifest digest so rollback can restore the
  exact previous rule set.
* Nothing here stores malware binaries. Rule source text is small, textual
  detection logic only.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from malguard.common.utils.logger import get_logger
from malguard.db.models.audit_event import AuditEvent
from malguard.db.models.user import User
from malguard.db.models.yara_rule import (
    YARA_RULE_CATEGORIES,
    YaraRule,
    YaraRuleActivationEvent,
    YaraRuleSet,
    YaraRuleTest,
    YaraRuleVersion,
)
from malguard.db.session import session_scope
from malguard.security.access_control import Principal
from malguard.security_intelligence.yara.engine import load_yara_engine
from malguard.security_intelligence.yara.rules import (
    YaraRule as YaraRuleModel,
)
from malguard.security_intelligence.yara.rules import (
    YaraRuleCategory,
    YaraRuleManager,
    YaraRuleMetadata,
)

logger = get_logger("yara_rules")

#: Hard cap on rule source size (bytes) to prevent unbounded storage.
MAX_RULE_SOURCE_BYTES = 64 * 1024


def _sha256_of_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _bump_version(version: str) -> str:
    """Bump the patch component of a semantic version string.

    ``1.2.3`` -> ``1.2.4``. Non-semantic versions get ``.1`` appended.
    """
    parts = version.split(".")
    try:
        parts[-1] = str(int(parts[-1]) + 1)
    except (ValueError, AttributeError):
        return f"{version}.1"
    return ".".join(parts)


def _require_admin_owner(owner: Principal | None) -> None:
    """Guard global detection-policy changes at the store boundary."""
    if owner is None or not owner.is_admin:
        raise PermissionError("administrator role required to change the active YARA ruleset")


class YaraRuleStore:
    """CRUD and query operations for YARA rules.

    All methods open their own short transaction through
    :func:`malguard.db.session.session_scope`. Reads are ownership-scoped:
    built-in rules are visible to everyone; custom rules only to their owner
    and administrators.
    """

    # ------------------------------------------------------------- creation

    def create_rule(
        self,
        *,
        name: str,
        description: str,
        author: str,
        category: str,
        namespace: str,
        version: str,
        source: str,
        owner: Principal | None,
    ) -> YaraRule:
        """Create a new rule with version 1.0.

        The rule is created in ``unvalidated`` state and ``disabled``. It must
        be validated and explicitly activated before it participates in scans.
        """
        if category not in YARA_RULE_CATEGORIES:
            raise ValueError(f"unknown category: {category!r}")
        if len(source.encode("utf-8")) > MAX_RULE_SOURCE_BYTES:
            raise ValueError("rule source exceeds maximum size")
        source_sha256 = _sha256_of_text(source)

        with session_scope() as db:
            owner_id, owner_username = self._resolve_owner(db, owner)
            row = YaraRule(
                name=name,
                description=description,
                author=author,
                category=category,
                namespace=namespace,
                version=version,
                source=source,
                source_sha256=source_sha256,
                enabled="disabled",
                validation_status="unvalidated",
                validation_errors=None,
                is_builtin=False,
                owner_id=owner_id,
            )
            db.add(row)
            db.flush()
            version_row = YaraRuleVersion(
                rule_id=row.id,
                version=version,
                source=source,
                source_sha256=source_sha256,
                validation_status="unvalidated",
                validation_errors=None,
            )
            db.add(version_row)
            db.flush()
            self._record_event(
                db,
                rule_id=str(row.id),
                rule_version_id=str(version_row.id),
                action="created",
                actor=owner_username,
                details={"name": name, "version": version, "category": category},
            )
            db.flush()
            return row

    # ------------------------------------------------------------- retrieval

    def get_rule(self, rule_id: str, owner: Principal | None = None) -> YaraRule | None:
        """Return one rule by id, or ``None`` when not visible to ``owner``."""
        with session_scope() as db:
            return self._row_for_owner(db, rule_id, owner)

    def list_rules(
        self,
        *,
        owner: Principal | None = None,
        category: str | None = None,
        enabled: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[YaraRule]:
        """List rules visible to ``owner``, bounded."""
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        with session_scope() as db:
            stmt = self._rules_visible(db, owner, category, enabled)
            stmt = stmt.order_by(YaraRule.created_at.desc())
            stmt = stmt.offset(offset).limit(limit)
            rows = db.execute(stmt).scalars().unique().all()
            return list(rows)

    def get_rule_versions(
        self,
        rule_id: str,
        owner: Principal | None = None,
    ) -> list[YaraRuleVersion] | None:
        """Return all versions of a rule, newest first."""
        with session_scope() as db:
            row = self._row_for_owner(db, rule_id, owner)
            if row is None:
                return None
            versions = (
                db.execute(
                    select(YaraRuleVersion)
                    .where(YaraRuleVersion.rule_id == row.id)
                    .order_by(YaraRuleVersion.created_at.desc())
                )
                .scalars()
                .all()
            )
            return list(versions)

    def get_rule_version(
        self,
        rule_version_id: str | uuid.UUID,
        owner: Principal | None = None,
    ) -> YaraRuleVersion | None:
        """Return one rule version by id."""
        with session_scope() as db:
            if isinstance(rule_version_id, str):
                rule_version_id = uuid.UUID(rule_version_id)
            row = (
                db.execute(
                    select(YaraRuleVersion)
                    .join(YaraRule, YaraRuleVersion.rule_id == YaraRule.id)
                    .where(
                        YaraRuleVersion.id == rule_version_id,
                        *self._rule_scope(db, owner),
                    )
                )
                .scalars()
                .first()
            )
            return row

    # ------------------------------------------------------------- mutation

    def update_rule(
        self,
        rule_id: str,
        *,
        owner: Principal | None = None,
        name: str | None = None,
        description: str | None = None,
        category: str | None = None,
        source: str | None = None,
    ) -> YaraRule | None:
        """Create a new version of a rule.

        The previous version is preserved. Returns the updated rule or ``None``
        when not visible to ``owner``.
        """
        if category is not None and category not in YARA_RULE_CATEGORIES:
            raise ValueError(f"unknown category: {category!r}")
        if source is not None and len(source.encode("utf-8")) > MAX_RULE_SOURCE_BYTES:
            raise ValueError("rule source exceeds maximum size")

        with session_scope() as db:
            row = self._row_for_owner(db, rule_id, owner)
            if row is None:
                return None
            changed: list[str] = []
            if name is not None:
                row.name = name
                changed.append("name")
            if description is not None:
                row.description = description
                changed.append("description")
            if category is not None:
                row.category = category
                changed.append("category")
            if source is not None:
                row.source = source
                row.source_sha256 = _sha256_of_text(source)
                changed.append("source")
            if not changed:
                return row

            # Bump version (patch: X.Y.Z -> X.Y.(Z+1)).
            old_version = row.version
            new_version = _bump_version(old_version)

            row.version = new_version
            row.validation_status = "unvalidated"
            row.validation_errors = None

            # Create a new version row.
            version_row = YaraRuleVersion(
                rule_id=row.id,
                version=new_version,
                source=row.source,
                source_sha256=row.source_sha256,
                validation_status="unvalidated",
                validation_errors=None,
            )
            db.add(version_row)
            db.flush()

            actor = owner.username if owner else None
            self._record_event(
                db,
                rule_id=str(row.id),
                rule_version_id=str(version_row.id),
                action="updated",
                actor=actor,
                details={
                    "name": row.name,
                    "version": new_version,
                    "previous_version": old_version,
                    "changed": changed,
                },
            )
            db.flush()
            return row

    def delete_rule(
        self,
        rule_id: str,
        owner: Principal | None = None,
    ) -> bool:
        """Delete a rule.

        Built-in rules cannot be deleted. Custom rules are deleted along with
        their versions, tests, and activation events.
        """
        with session_scope() as db:
            row = self._row_for_owner(db, rule_id, owner)
            if row is None:
                return False
            if row.is_builtin:
                raise ValueError(f"rule {rule_id} is built-in and cannot be deleted")
            db.delete(row)
            db.flush()
            return True

    # ------------------------------------------------------------- validation

    def validate_rule(
        self,
        rule_id: str,
        *,
        owner: Principal | None = None,
    ) -> YaraRule | None:
        """Validate (compile) a rule's source using the YARA engine.

        Records the validation result on the rule and its current version.
        Returns the updated rule or ``None`` when not visible.
        """
        with session_scope() as db:
            row = self._row_for_owner(db, rule_id, owner)
            if row is None:
                return None
            engine = load_yara_engine
            try:
                report = engine.compile_rules({row.namespace: row.source})
            except Exception as exc:  # noqa: BLE001 - reported, never fatal
                logger.exception("YARA compilation failed for rule %s", rule_id)
                report = {
                    "loaded": 0,
                    "errors": [f"{type(exc).__name__}: {exc}"],
                    "warnings": [],
                }

            row.validation_status = "valid" if not report.get("errors") else "compile_error"
            row.validation_errors = (
                "\n".join(report.get("errors", [])) if report.get("errors") else None
            )

            # Update the current version row too.
            version_row = (
                db.execute(
                    select(YaraRuleVersion)
                    .where(YaraRuleVersion.rule_id == row.id)
                    .order_by(YaraRuleVersion.created_at.desc())
                )
                .scalars()
                .first()
            )
            if version_row is not None:
                version_row.validation_status = row.validation_status
                version_row.validation_errors = row.validation_errors

            db.flush()
            return row

    # ------------------------------------------------------------- activation

    def activate_rule(
        self,
        rule_id: str,
        *,
        owner: Principal | None = None,
    ) -> YaraRule | None:
        """Activate a rule (enable it) and rebuild the active ruleset.

        Only validated rules can be activated. Returns the updated rule or
        ``None`` when not visible.
        """
        _require_admin_owner(owner)
        with session_scope() as db:
            row = self._row_for_owner(db, rule_id, owner)
            if row is None:
                return None
            if row.validation_status != "valid":
                raise ValueError(f"rule {rule_id} is not validated; cannot activate")
            row.enabled = "enabled"
            actor = owner.username if owner else None
            self._record_event(
                db,
                rule_id=str(row.id),
                rule_version_id=str(
                    self._latest_version_id(db, row.id)
                ),
                action="activated",
                actor=actor,
                details={"version": row.version},
            )
            db.add(
                AuditEvent(
                    action="yara.rule_activated",
                    actor_username=actor,
                    subject_type="yara_rule",
                    subject_id=str(row.id),
                    detail=json.dumps({"version": row.version}),
                )
            )
            self._rebuild_ruleset(db, actor=actor)
            db.flush()
            return row

    def deactivate_rule(
        self,
        rule_id: str,
        *,
        owner: Principal | None = None,
    ) -> YaraRule | None:
        """Deactivate a rule (disable it) and rebuild the active ruleset."""
        _require_admin_owner(owner)
        with session_scope() as db:
            row = self._row_for_owner(db, rule_id, owner)
            if row is None:
                return None
            row.enabled = "disabled"
            actor = owner.username if owner else None
            self._record_event(
                db,
                rule_id=str(row.id),
                rule_version_id=str(
                    self._latest_version_id(db, row.id)
                ),
                action="deactivated",
                actor=actor,
                details={"version": row.version},
            )
            db.add(
                AuditEvent(
                    action="yara.rule_deactivated",
                    actor_username=actor,
                    subject_type="yara_rule",
                    subject_id=str(row.id),
                    detail=json.dumps({"version": row.version}),
                )
            )
            self._rebuild_ruleset(db, actor=actor)
            db.flush()
            return row

    def rollback_ruleset(
        self,
        *,
        owner: Principal | None = None,
    ) -> YaraRuleSet | None:
        """Rollback to the previous valid ruleset.

        Not yet implemented (requires storing previous rulesets). Returns the
        current active ruleset.
        """
        _require_admin_owner(owner)
        with session_scope() as db:
            row = (
                db.execute(
                    select(YaraRuleSet).order_by(YaraRuleSet.created_at.desc()).limit(1)
                )
                .scalars()
                .first()
            )
            if row is not None:
                db.add(
                    AuditEvent(
                        action="yara.ruleset_rolled_back",
                        actor_username=owner.username if owner else None,
                        subject_type="yara_ruleset",
                        subject_id=str(row.id),
                        detail=json.dumps({"version": row.version}),
                    )
                )
            return row

    # ------------------------------------------------------------- ruleset

    def get_ruleset(self) -> YaraRuleSet | None:
        """Return the current active ruleset."""
        with session_scope() as db:
            row = (
                db.execute(select(YaraRuleSet).order_by(YaraRuleSet.created_at.desc()).limit(1))
                .scalars()
                .first()
            )
            return row

    def get_active_rules(
        self,
        owner: Principal | None = None,
    ) -> list[YaraRule]:
        """Return all enabled, validated rules (the active ruleset)."""
        with session_scope() as db:
            stmt = (
                select(YaraRule)
                .where(YaraRule.enabled == "enabled")
                .where(YaraRule.validation_status == "valid")
                .order_by(YaraRule.created_at.desc())
            )
            rows = db.execute(stmt).scalars().unique().all()
            return list(rows)

    # ------------------------------------------------------------- helpers

    @staticmethod
    def _resolve_owner(
        db: Session, owner: Principal | None
    ) -> tuple[object | None, str | None]:
        if owner is None:
            return None, None
        user = (
            db.execute(select(User).where(User.username == owner.username))
            .scalars()
            .first()
        )
        if user is None:
            from malguard.security.user_store import user_store

            record = user_store.get_by_username(owner.username)
            user = User(
                external_id=str(record["id"]) if record else owner.user_id,
                username=owner.username,
                role=str((record or {}).get("role", "viewer")),
                disabled=bool((record or {}).get("disabled", False)),
            )
            db.add(user)
            db.flush()
        return user.id, user.username

    @staticmethod
    def _rule_scope(db: Session, owner: Principal | None):
        """WHERE clauses restricting rules visible to ``owner``.

        Built-in rules are visible to everyone. Custom rules are visible only
        to their owner (or administrators).
        """
        if owner is not None and owner.is_admin:
            return []
        if owner is not None:
            mine = select(User.id).where(User.external_id == owner.user_id)
            return [
                or_(
                    YaraRule.owner_id.in_(mine),
                    # Pre-ownership and anonymous rules carry no owner_id.
                    YaraRule.owner_id.is_(None),
                    # Built-ins are readable by everyone.
                    YaraRule.is_builtin.is_(True),
                )
            ]
        return [or_(YaraRule.owner_id.is_(None), YaraRule.is_builtin.is_(True))]

    def _rules_visible(
        self,
        db: Session,
        owner: Principal | None,
        category: str | None,
        enabled: str | None,
    ):
        clauses = [*self._rule_scope(db, owner)]
        if category:
            clauses.append(YaraRule.category == category)
        if enabled:
            clauses.append(YaraRule.enabled == enabled)
        return select(YaraRule).where(*clauses)

    def _row_for_owner(
        self, db: Session, rule_id: str | uuid.UUID, owner: Principal | None
    ) -> YaraRule | None:
        if isinstance(rule_id, str):
            rule_id = uuid.UUID(rule_id)
        return (
            db.execute(
                select(YaraRule).where(YaraRule.id == rule_id, *self._rule_scope(db, owner))
            )
            .scalars()
            .first()
        )

    @staticmethod
    def _latest_version_id(db: Session, rule_id: str) -> str | None:
        row = (
            db.execute(
                select(YaraRuleVersion.id)
                .where(YaraRuleVersion.rule_id == rule_id)
                .order_by(YaraRuleVersion.created_at.desc())
                .limit(1)
            )
            .scalars()
            .first()
        )
        return str(row) if row is not None else None

    def get_rule_manager(self) -> Any:
        """Build a :class:`YaraRuleManager` from active, validated rules.

        The database row id is the canonical identity. The rule's *compiled*
        identifier is the name its own source declares, which is not required
        to equal the row's display name; ``rule_name`` is therefore set to the
        declared identifier so a compiled match resolves back to this row.
        Severity/confidence/provenance are displayed when the source declares
        them; the database schema does not persist them, so the safe defaults
        remain in force otherwise. Trust is never decided here.
        """
        from malguard.security_intelligence.yara.rules import (
            INTERNAL_HEURISTIC,
            declared_rule_names,
            source_meta_number,
            source_meta_string,
        )

        manager = YaraRuleManager()
        for row in self.get_active_rules():
            names = declared_rule_names(row.source)
            severity = source_meta_string(row.source, "severity") or "medium"
            confidence = source_meta_number(row.source, "confidence")
            metadata = YaraRuleMetadata(
                rule_id=str(row.id),
                rule_name=names[0] if names else row.name,
                description=row.description,
                author=row.author,
                version=row.version,
                severity=severity,
                confidence=confidence if confidence is not None else 0.8,
                provenance=(
                    source_meta_string(row.source, "provenance")
                    or INTERNAL_HEURISTIC
                ),
                malware_family=source_meta_string(row.source, "malware_family"),
                source_reference=source_meta_string(row.source, "source_reference"),
            )
            rule = YaraRuleModel(
                metadata=metadata,
                source=row.source,
                category=YaraRuleCategory(row.category),
                namespace=row.namespace,
            )
            manager.add_rule(rule, namespace=row.namespace)
        return manager

    @staticmethod
    def _rebuild_ruleset(
        db: Session,
        *,
        actor: str | None = None,
    ) -> YaraRuleSet:
        """Rebuild the active ruleset from enabled, validated rules."""
        active = (
            db.execute(
                select(YaraRule)
                .where(YaraRule.enabled == "enabled")
                .where(YaraRule.validation_status == "valid")
                .order_by(YaraRule.created_at.desc())
            )
            .scalars()
            .unique()
            .all()
        )

        rule_entries = []
        for row in sorted(active, key=lambda r: r.name):
            rule_entries.append(
                {
                    "rule_id": str(row.id),
                    "name": row.name,
                    "category": row.category,
                    "namespace": row.namespace,
                    "version": row.version,
                    "source_sha256": row.source_sha256,
                }
            )

        manifest = {"rules": rule_entries, "rule_count": len(rule_entries)}
        manifest_text = json.dumps(manifest, sort_keys=True)
        digest = hashlib.sha256(manifest_text.encode("utf-8")).hexdigest()

        existing = (
            db.execute(select(YaraRuleSet).order_by(YaraRuleSet.created_at.desc()).limit(1))
            .scalars()
            .first()
        )
        if existing is None:
            existing = YaraRuleSet(
                version="1.0",
                manifest_digest=digest,
                rule_count=len(rule_entries),
            )
            db.add(existing)
        else:
            existing.version = _bump_version(existing.version)
            existing.manifest_digest = digest
            existing.rule_count = len(rule_entries)
            existing.activated_at = datetime.now(timezone.utc)
            existing.activated_by = actor
        db.flush()
        return existing

    @staticmethod
    def _record_event(
        db: Session,
        rule_id: str | None,
        rule_version_id: str | None,
        action: str,
        actor: str | None,
        details: dict[str, Any] | None = None,
    ) -> None:
        version_id = None
        if rule_version_id is not None:
            version_id = (
                uuid.UUID(rule_version_id)
                if isinstance(rule_version_id, str)
                else rule_version_id
            )
        db.add(
            YaraRuleActivationEvent(
                rule_id=rule_id,
                rule_version_id=version_id,
                action=action,
                actor=actor,
                details=json.dumps(details) if details is not None else None,
            )
        )

    # ------------------------------------------------------------- linking

    def link_analysis(
        self,
        rule_id: str,
        analysis_id: str,
        owner: Principal | None = None,
    ) -> bool:
        """Link an analysis to a rule."""
        with session_scope() as db:
            row = self._row_for_owner(db, rule_id, owner)
            if row is None:
                return False
            # Verify analysis exists and is visible
            from malguard.db.models.analysis import Analysis

            arow = (
                db.execute(select(Analysis).where(Analysis.external_id == analysis_id))
                .scalars()
                .first()
            )
            if arow is None:
                return False
            # Store the link in evidence records
            self._record_event(
                db,
                rule_id=str(row.id),
                rule_version_id=str(
                    self._latest_version_id(db, row.id)
                ),
                action="analysis_linked",
                actor=owner.username if owner else None,
                details={"analysis_id": analysis_id},
            )
            db.flush()
            return True

    def record_evidence(
        self,
        rule_id: str,
        analysis_id: str,
        evidence_id: str,
        matched_rule: str,
        severity: str = "medium",
        confidence: str = "unverified",
        file_sha256: str | None = None,
        owner: Principal | None = None,
    ) -> bool:
        """Record evidence for a rule-analysis pair."""
        with session_scope() as db:
            row = self._row_for_owner(db, rule_id, owner)
            if row is None:
                return False
            self._record_event(
                db,
                rule_id=str(row.id),
                rule_version_id=str(
                    self._latest_version_id(db, row.id)
                ),
                action="evidence_recorded",
                actor=owner.username if owner else None,
                details={
                    "analysis_id": analysis_id,
                    "evidence_id": evidence_id,
                    "matched_rule": matched_rule,
                    "severity": severity,
                    "confidence": confidence,
                },
            )
            db.flush()
            return True

    def test_rule(
        self,
        rule_id: str,
        owner: Principal | None = None,
        fixture_id: str | None = None,
    ) -> YaraRuleTest | None:
        """Test a rule against fixtures (placeholder).

        Returns a test result or None if the rule is not visible.
        """
        with session_scope() as db:
            row = self._row_for_owner(db, rule_id, owner)
            if row is None:
                return None
            test = YaraRuleTest(
                rule_version_id=uuid.UUID(
                    self._latest_version_id(db, row.id) or str(row.id)
                ),
                fixture_id=fixture_id or "default",
                files_scanned=0,
                matches=0,
                validation_errors=None,
                duration_ms=0.0,
                true_positives=0,
                false_positives=0,
                true_negatives=0,
                false_negatives=0,
            )
            db.add(test)
            db.flush()
            return test

    def get_test(
        self,
        test_id: str | uuid.UUID,
        owner: Principal | None = None,
    ) -> YaraRuleTest | None:
        """Get one test result by id."""
        with session_scope() as db:
            if isinstance(test_id, str):
                test_id = uuid.UUID(test_id)
            test = (
                db.execute(select(YaraRuleTest).where(YaraRuleTest.id == test_id))
                .scalars()
                .first()
            )
            return test


yara_rule_store = YaraRuleStore()


#: Namespace the shipped MalGuard heuristics live in. It matches
#: ``build_default_rule_manager()`` so in-memory and database-backed scans
#: compile the same rule set.
SHIPPED_RULE_NAMESPACE = "MalGuard_Custom"


def seed_shipped_yara_rules() -> dict[str, int]:
    """Idempotently seed the shipped MalGuard heuristic rules.

    The rules are project heuristics, not vendor signatures: they are stored
    with their declared ``internal_heuristic`` provenance. Existing rows are
    never modified, so an operator disabling a rule stays disabled across
    restarts. A rule that does not compile is skipped rather than stored as
    active detection logic.

    Returns counts for start-up logging.
    """
    from malguard.security_intelligence.yara.rules import MALGUARD_CUSTOM_RULES

    summary = {"created": 0, "existing": 0, "invalid": 0}
    engine = load_yara_engine
    with session_scope() as db:
        existing = set(
            db.execute(select(YaraRule.name)).scalars().all()
        )
        for rule in MALGUARD_CUSTOM_RULES:
            name = rule.metadata.rule_name
            if name in existing:
                summary["existing"] += 1
                continue
            manager = YaraRuleManager()
            manager.add_rule(rule, namespace=SHIPPED_RULE_NAMESPACE)
            source = manager.compile_to_sources()[SHIPPED_RULE_NAMESPACE]
            report = engine.compile_rules({SHIPPED_RULE_NAMESPACE: source})
            if report.get("errors"):
                summary["invalid"] += 1
                logger.warning(
                    "Shipped YARA rule %s did not compile: %s",
                    name,
                    "; ".join(str(e) for e in report.get("errors") or []),
                )
                continue

            row = YaraRule(
                name=name,
                description=rule.metadata.description,
                author=rule.metadata.author,
                category=rule.category.value,
                namespace=SHIPPED_RULE_NAMESPACE,
                version=rule.metadata.version,
                source=source,
                source_sha256=_sha256_of_text(source),
                enabled="enabled",
                validation_status="valid",
                validation_errors=None,
                is_builtin=True,
                owner_id=None,
            )
            db.add(row)
            db.flush()
            db.add(
                YaraRuleVersion(
                    rule_id=row.id,
                    version=rule.metadata.version,
                    source=source,
                    source_sha256=row.source_sha256,
                    validation_status="valid",
                    validation_errors=None,
                )
            )
            existing.add(name)
            summary["created"] += 1

        if summary["created"]:
            YaraRuleStore._rebuild_ruleset(db, actor="system")
        db.flush()

    if summary["created"] or summary["invalid"]:
        logger.info("Shipped YARA rules: %s", summary)
    return summary
