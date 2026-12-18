"""YARA scanner: ties the YARA engine and rule manager together.

Provides a safe, bounded scanning interface that:

* Respects file-size limits and per-file timeouts.
* Limits maximum matches and rule count.
* Produces :class:`Evidence` objects for every match.
* Reports engine status honestly (unavailable when YARA not installed).
* Never scans archive members recursively (only the uploaded file).
"""

from __future__ import annotations

import os
import threading
from collections import Counter
from dataclasses import dataclass
from typing import Any

from malguard.security_intelligence.evidence import EvidenceCollector
from malguard.security_intelligence.models import EngineStatus
from malguard.security_intelligence.yara.engine import (
    YaraEngineType,
    YaraScanResult,
    load_yara_engine,
)
from malguard.security_intelligence.yara.rules import (
    YaraRule,
    YaraRuleManager,
    build_default_rule_manager,
    declared_rule_names,
)
from malguard.security_intelligence.yara.trust import rule_source_sha256 as _source_digest


@dataclass
class YaraScanConfig:
    """Configuration for safe YARA scanning."""

    max_file_size_bytes: int = 50 * 1024 * 1024  # 50 MB
    timeout_seconds: float = 30.0
    max_matches: int = 100
    max_rules: int = 1000
    scan_archives_recursively: bool = False  # never in first implementation


class YaraScanner:
    """Safe YARA scanner with bounded resource usage."""

    def __init__(
        self,
        engine=None,
        rule_manager: YaraRuleManager | None = None,
        rule_store=None,
        config: YaraScanConfig | None = None,
    ) -> None:
        self.engine = engine or load_yara_engine
        self.rule_manager = rule_manager or build_default_rule_manager()
        self.rule_store = rule_store
        if config is None:
            timeout = 30.0
            try:
                raw_timeout = os.environ.get("MALGUARD_YARA_TIMEOUT_SECONDS")
                if raw_timeout is not None:
                    timeout = float(raw_timeout)
                else:
                    from config.settings import settings

                    timeout = float(
                        getattr(settings, "yara_timeout_seconds", 30.0)
                    )
            except (TypeError, ValueError):
                timeout = 30.0
            except Exception:  # pragma: no cover - optional import boundary
                timeout = 30.0
            config = YaraScanConfig(timeout_seconds=timeout if timeout > 0 else 30.0)
        self.config = config
        self._compiled = False
        self._last_compile_report: dict[str, Any] = {}
        self._source_digests: dict[str, str] = {}
        #: Digest of the ruleset the current compiled snapshot came from, used
        #: to invalidate the cache when the database ruleset changes.
        self._compiled_manifest: str | None = None
        #: Serializes (re)initialization so concurrent scans never observe a
        #: half-built snapshot.
        self._lock = threading.RLock()
        #: compiled YARA identifier -> canonical rule identity
        self._compiled_to_canonical: dict[str, str] = {}
        self._canonical_rules: dict[str, YaraRule] = {}
        self._active_manager: YaraRuleManager = self.rule_manager

    def initialize(self) -> dict[str, Any]:
        """Compile all rules and prepare the engine for scanning.

        Returns the compile report. Safe to call multiple times and from
        concurrent scans: initialization is serialized and the compiled
        snapshot is replaced as a whole.
        """
        with self._lock:
            return self._initialize_locked()

    def _initialize_locked(self) -> dict[str, Any]:
        self._compiled_to_canonical = {}
        self._canonical_rules = {}
        self._source_digests = {}
        errors: list[str] = []

        if self.rule_store is not None:
            # The database-backed manager is authoritative for both identity
            # and metadata. Never fall back to the default in-memory manager
            # for a database rule: a compiled match must resolve to the exact
            # row that produced it.
            self._active_manager = self.rule_store.get_rule_manager()
            active_rules = self.rule_store.get_active_rules()

            # A database row is the canonical unit. Its source is the complete
            # rule text (the same text validation compiled), so the compiled
            # identifier is whatever that source declares -- not necessarily
            # the row's display name. Count declared names first so a collision
            # across rows fails closed for every colliding rule.
            declared: dict[str, list[str]] = {}
            name_counts: Counter[str] = Counter()
            for rule in active_rules:
                names = declared_rule_names(rule.source)
                declared[str(rule.id)] = names
                name_counts.update(names)

            sources: dict[str, list[str]] = {}
            for rule in active_rules:
                canonical_id = str(rule.id)
                names = declared[canonical_id]
                if not names:
                    errors.append(
                        f"rule {canonical_id} declares no rule identifier"
                    )
                    continue
                if any(name_counts[name] > 1 for name in names):
                    errors.append(
                        f"rule {canonical_id} shares a compiled identifier "
                        "with another active rule"
                    )
                    continue
                digest = _source_digest(rule.source)
                stored = getattr(rule, "source_sha256", None)
                if stored and str(stored).lower() != digest:
                    errors.append(
                        f"rule {canonical_id} source digest does not match "
                        "the stored digest"
                    )
                    continue
                sources.setdefault(rule.namespace, []).append(rule.source)
                for name in names:
                    self._compiled_to_canonical[name] = canonical_id
                self._source_digests[canonical_id] = digest

            sources = {
                namespace: "\n".join(parts)
                for namespace, parts in sources.items()
            }
            self._canonical_rules = {
                rule.metadata.rule_id: rule
                for rule in self._active_manager.list_rules()
            }
        else:
            self._active_manager = self.rule_manager
            sources = self.rule_manager.compile_to_sources()
            for rule in self.rule_manager.list_rules():
                canonical_id = rule.metadata.rule_id
                # ``compile_to_sources`` uses the canonical id as the compiled
                # YARA identifier for in-memory rules.
                self._compiled_to_canonical[canonical_id] = canonical_id
                self._source_digests[canonical_id] = _source_digest(rule.source)
                self._canonical_rules[canonical_id] = rule

        report = self.engine.compile_rules(sources)
        if errors:
            report = dict(report)
            report["errors"] = list(report.get("errors") or []) + errors
        self._compiled = True
        self._last_compile_report = report
        self._compiled_manifest = report.get("digest")
        if self.rule_store is not None:
            try:
                ruleset = self.rule_store.get_ruleset()
                self._compiled_manifest = (
                    getattr(ruleset, "manifest_digest", None)
                    or self._compiled_manifest
                )
            except Exception:  # noqa: BLE001 - digest metadata only
                pass
        return report

    def _refresh_if_stale(self) -> None:
        """Recompile when the database-backed ruleset changed.

        Called under the lock before a scan. A store whose ruleset keeps the
        same manifest digest reuses the compiled snapshot rather than
        recompiling the whole ruleset for every file.
        """
        if self.rule_store is None or not self._compiled:
            return
        try:
            ruleset = self.rule_store.get_ruleset()
        except Exception:  # noqa: BLE001 - keep the last good snapshot
            return
        latest = getattr(ruleset, "manifest_digest", None) if ruleset else None
        if latest and latest != self._compiled_manifest:
            self.initialize()

    def is_enabled(self) -> bool:
        raw = os.environ.get("MALGUARD_YARA_ENABLED")
        if raw is not None:
            text = raw.strip().lower()
            if text in {"1", "true", "yes", "on"}:
                return True
            if text in {"0", "false", "no", "off"}:
                return False
        try:
            from config.settings import settings

            return bool(getattr(settings, "yara_enabled", True))
        except Exception:  # pragma: no cover - optional import boundary
            return True

    def is_available(self) -> bool:
        is_available = getattr(self.engine, "is_available", None)
        if not callable(is_available):
            # Test doubles that predate the availability probe keep the old
            # assumption that a supplied engine object can be asked to scan.
            return True
        try:
            return bool(is_available())
        except Exception:  # noqa: BLE001 - broken optional probe is unavailable
            return False

    def scan(
        self,
        file_path: str,
        analysis_id: str,
        file_sha256: str | None = None,
        collector: EvidenceCollector | None = None,
    ) -> dict[str, Any]:
        """Scan one file and return results plus evidence.

        Returns a dict with the scan result and a list of Evidence objects.
        """

        if collector is None:
            collector = EvidenceCollector(
                analysis_id=analysis_id, file_sha256=file_sha256
            )

        if not self.is_enabled():
            return {
                "result": {
                    "engine": "yara",
                    "engine_type": self.engine.engine_type
                    if hasattr(self.engine, "engine_type")
                    else "unknown",
                    "status": EngineStatus.DISABLED.value,
                    "error": "YARA integration is disabled",
                    "limitations": [
                        "YARA disabled by configuration; no signature scan performed"
                    ],
                    "matches": [],
                    "errors": [],
                },
                "evidence": [],
            }

        is_available = getattr(self.engine, "is_available", None)
        available = True
        if callable(is_available):
            try:
                available = bool(is_available())
            except Exception:  # noqa: BLE001 - broken optional probe is unavailable
                available = False
        if not available:
            return {
                "result": {
                    "engine": "yara",
                    "engine_type": getattr(
                        self.engine,
                        "engine_type",
                        YaraEngineType.UNAVAILABLE.value,
                    ),
                    "status": EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
                    "error": "YARA engine not installed: install yara-python or yara-x",
                    "limitations": [
                        "YARA scanning unavailable; no signature-based detection performed"
                    ],
                    "file_sha256": file_sha256,
                    "matches": [],
                    "errors": [],
                },
                "evidence": [],
            }

        # Safety: check file size before scanning.
        file_size = None
        try:
            file_size = os.path.getsize(file_path)
        except OSError:
            return {
                "result": {
                    "engine": "yara",
                    "engine_type": YaraEngineType.UNAVAILABLE.value,
                    "status": "error",
                    "error": "uploaded file is not available for YARA scanning",
                    "limitations": ["file not accessible"],
                },
                "evidence": [],
            }

        if file_size > self.config.max_file_size_bytes:
            return {
                "result": {
                    "engine": "yara",
                    "engine_type": self.engine.engine_type
                    if hasattr(self.engine, "engine_type")
                    else "unknown",
                    # A documented resource limit is a policy skip, not an
                    # engine failure or a clean scan.
                    "status": EngineStatus.SKIPPED_SIZE_LIMIT.value,
                    "error": (
                        f"file size {file_size} exceeds limit "
                        f"{self.config.max_file_size_bytes}"
                    ),
                    "limitations": ["scan refused: file too large"],
                    "file_size": file_size,
                    "file_sha256": file_sha256,
                    "matches": [],
                    "errors": [],
                },
                "evidence": [],
            }

        # Ensure rules are compiled and current for this database snapshot.
        with self._lock:
            self._refresh_if_stale()
            if not self._compiled:
                self.initialize()

        # Scan.
        result: YaraScanResult = self.engine.scan_file(
            file_path,
            timeout_seconds=self.config.timeout_seconds,
            max_matches=self.config.max_matches,
        )
        if result.error:
            # Engine diagnostics may echo the server-side temporary path.
            safe_name = os.path.basename(file_path.replace("\\", "/"))
            result.error = result.error.replace(file_path, safe_name)
            result.error = result.error.replace(os.path.abspath(file_path), safe_name)
        result.file_sha256 = file_sha256
        result.file_size = file_size
        # Surface rules that were refused at compile time so a dropped rule is
        # never silently mistaken for a clean scan.
        result.errors = list(self._last_compile_report.get("errors") or [])
        try:
            if self.rule_store is not None:
                rs = self.rule_store.get_ruleset()
                result.ruleset_manifest_digest = (
                    getattr(rs, "manifest_digest", None) if rs else None
                )
            else:
                result.ruleset_manifest_digest = self.engine.get_ruleset_digest()
        except Exception:
            pass

        # Enrich matches with the rule metadata the engine cannot see. The
        # compiled identifier is resolved through the explicit map built at
        # compile time; the canonical id is what travels into evidence.
        for match in result.matches:
            canonical_id = self._compiled_to_canonical.get(match.rule_id)
            if canonical_id is None and self.rule_store is None:
                # In-memory compatibility path: a rule may have been added
                # after compilation, so resolve by its declared name.
                fallback = self._active_manager.get_rule_by_name(match.rule_id)
                if fallback is None:
                    fallback = self._active_manager.get_rule(match.rule_id)
                if fallback is not None:
                    canonical_id = fallback.metadata.rule_id
            rule = (
                self._canonical_rules.get(canonical_id)
                if canonical_id is not None
                else None
            )
            if rule is None:
                # An unmapped database match has no authoritative identity.
                # Leaving ``canonical_rule_id`` empty makes evidence a nameless
                # heuristic instead of inventing one from the compiled name.
                if self.rule_store is not None:
                    match.canonical_rule_id = ""
                continue
            match.canonical_rule_id = canonical_id
            match.rule_source_sha256 = self._source_digests.get(canonical_id)
            meta = rule.metadata
            match.rule_namespace = rule.namespace
            match.rule_version = meta.version
            match.category = rule.category.value
            match.severity = meta.severity
            match.confidence = meta.confidence
            match.provenance = meta.provenance or "internal_heuristic"
            match.family = meta.malware_family or rule.category.value
            match.source_reference = meta.source_reference or match.source_reference
            match.tags = list(meta.tags)
            match.false_positive_notes = meta.false_positive_notes

        # Convert matches to evidence.
        evidence = result.to_evidence(collector, analysis_id, file_sha256)

        return {
            "result": result.to_dict(),
            "evidence": evidence,
        }


__all__ = [
    "YaraScanConfig",
    "YaraScanner",
]
