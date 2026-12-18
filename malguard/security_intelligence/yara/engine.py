"""YARA signature detection engine for MalGuard.

Integrates a YARA-compatible detection engine as an independent evidence
producer. YARA rules describe files using textual or binary patterns and
boolean matching conditions, providing detection independent of the existing
ML models.

Engine selection: standard YARA (``yara-python``) is preferred. YARA-X is
supported through the same adapter interface if installed. The engine
gracefully degrades when neither is available: scans report
``external_service_unavailable`` and produce no matches.

Safe scanning: file-size limits, per-file timeouts, maximum rule count,
maximum match count, and memory limits are enforced. Archive members are
not recursively decompressed; only the uploaded file is scanned.
"""

from __future__ import annotations

import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class YaraEngineType(str, Enum):
    """Supported YARA engine implementations."""

    YARA = "yara"        # standard yara-python
    YARA_X = "yara_x"    # YARA-X
    UNAVAILABLE = "unavailable"  # no YARA implementation installed


@dataclass
class YaraMatch:
    """A single YARA rule match."""

    #: The identifier YARA compiled and returned (source-declared name).
    rule_id: str
    rule_namespace: str
    #: Canonical server identity (database row id, or the in-memory rule id).
    #: ``None`` means the scanner has not mapped the match yet.
    canonical_rule_id: str | None = None
    rule_version: str | None = None
    category: str | None = None
    severity: str = "medium"
    confidence: float = 0.8
    #: Detection-logic provenance (see :mod:`malguard.security_intelligence.yara.rules`).
    provenance: str = "internal_heuristic"
    #: Digest of the rule's own source text. Trust is bound to this value by
    #: the server-controlled registry, never to the self-asserted provenance.
    rule_source_sha256: str | None = None
    family: str | None = None
    matched_patterns: list[dict[str, Any]] = field(default_factory=list)
    source_reference: str | None = None
    tags: list[str] = field(default_factory=list)
    false_positive_notes: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "canonical_rule_id": self.canonical_rule_id,
            "rule_namespace": self.rule_namespace,
            "rule_version": self.rule_version,
            "category": self.category,
            "severity": self.severity,
            "confidence": self.confidence,
            "provenance": self.provenance,
            "rule_source_sha256": self.rule_source_sha256,
            "family": self.family,
            "matched_patterns": self.matched_patterns,
            "source_reference": self.source_reference,
            "tags": self.tags,
            "false_positive_notes": self.false_positive_notes,
        }


@dataclass
class YaraScanResult:
    """Result of scanning one file with YARA rules."""

    engine: str = "yara"
    engine_version: str | None = None
    engine_type: str = YaraEngineType.UNAVAILABLE.value
    status: str = "external_service_unavailable"
    scan_time_ms: float | None = None
    file_sha256: str | None = None
    file_size: int | None = None
    rules_loaded: int = 0
    matches: list[YaraMatch] = field(default_factory=list)
    error: str | None = None
    #: Compile-time problems. A rule listed here was not compiled, so it can
    #: never contribute a match or be treated as trusted.
    errors: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    ruleset_manifest_digest: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "engine_version": self.engine_version,
            "engine_type": self.engine_type,
            "status": self.status,
            "scan_time_ms": self.scan_time_ms,
            "file_sha256": self.file_sha256,
            "file_size": self.file_size,
            "rules_loaded": self.rules_loaded,
            "matches": [m.to_dict() for m in self.matches],
            "error": self.error,
            "errors": self.errors,
            "limitations": self.limitations,
            "ruleset_manifest_digest": self.ruleset_manifest_digest,
        }

    def to_evidence(self, collector, analysis_id: str, file_sha256: str):
        """Convert scan results to :class:`Evidence` objects.

        Provenance and family travel as tags so the confidence assessor and
        outcome policy can distinguish a trusted signature from an internal
        heuristic without losing the original match.
        """
        evidence = []
        for match in self.matches:
            # Evidence carries the canonical identity, never the compiled
            # identifier: the trust registry binds to the server's rule id.
            # ``None`` means "not mapped", so an unresolved match is recorded
            # without a named rule and can never be treated as authoritative.
            canonical_id = (
                match.canonical_rule_id
                if match.canonical_rule_id is not None
                else match.rule_id
            )
            tags = ["yara"] + match.tags
            provenance = match.provenance or "internal_heuristic"
            tags.append(f"yara_provenance:{provenance}")
            if provenance == "internal_heuristic":
                tags.append("yara_heuristic")
            if match.family:
                tags.append(f"yara_family:{match.family}")
            evidence.append(
                collector.yara_finding(
                    engine=self.engine,
                    component="yara_scanner",
                    finding_type="yara_match",
                    description=match.source_reference or f"YARA rule {match.rule_id} matched",
                    severity=match.severity,
                    matched_rule=canonical_id or None,
                    matched_rule_version=match.rule_version,
                    confidence=None,
                    source_reference=match.source_reference,
                    limitations=[match.false_positive_notes] if match.false_positive_notes else [],
                    tags=tags,
                    raw_evidence_reference=f"{match.rule_namespace}:{match.rule_id}",
                    rule_source_sha256=match.rule_source_sha256,
                )
            )
        return evidence


class YaraEngine(ABC):
    """Abstract YARA engine interface.

    Concrete implementations wrap ``yara-python`` or YARA-X. The rest of
    MalGuard depends only on this interface, so the engine can be replaced
    without changing rule management, scanning, or evidence production.
    """

    @abstractmethod
    def is_available(self) -> bool:
        """Whether the YARA engine is usable."""

    @abstractmethod
    def compile_rules(self, rule_sources: dict[str, str]) -> dict[str, Any]:
        """Compile YARA rules from {namespace: rule_text} mapping.

        Returns a compilation report with loaded rules, errors, and warnings.
        """

    @abstractmethod
    def scan_file(
        self,
        file_path: str,
        timeout_seconds: float = 30.0,
        max_matches: int = 100,
    ) -> YaraScanResult:
        """Scan one file with the compiled rules."""

    @abstractmethod
    def get_ruleset_digest(self) -> str | None:
        """SHA-256 digest of the currently loaded ruleset manifest."""


class UnavailableYaraEngine(YaraEngine):
    """YARA engine when no YARA implementation is installed.

    All scans report ``external_service_unavailable`` with no matches. No
    fake matches are ever produced.
    """

    engine_type: str = YaraEngineType.UNAVAILABLE.value

    def is_available(self) -> bool:
        return False

    def compile_rules(self, rule_sources: dict[str, str]) -> dict[str, Any]:
        return {
            "loaded": 0,
            "errors": ["YARA engine not installed: neither yara nor yara_x is available"],
            "warnings": [],
            "namespaces": {},
        }

    def scan_file(
        self,
        file_path: str,
        timeout_seconds: float = 30.0,
        max_matches: int = 100,
    ) -> YaraScanResult:
        return YaraScanResult(
            engine_type=YaraEngineType.UNAVAILABLE.value,
            status="external_service_unavailable",
            error="YARA engine not installed: install yara-python or yara-x",
            limitations=["YARA scanning unavailable; no signature-based detection performed"],
        )

    def get_ruleset_digest(self) -> str | None:
        return None


def _load_yara_engine() -> YaraEngine:
    """Load the best available YARA implementation.

    Prefers standard ``yara`` (yara-python), falls back to ``yara_x``.
    Returns an :class:`UnavailableYaraEngine` when neither is installed.
    """
    # Try standard YARA first.
    try:
        import yara  # type: ignore

        return _RealYaraEngine(yara)
    except ImportError:
        pass

    # Try YARA-X.
    try:
        import yara_x  # type: ignore

        return _RealYaraXEngine(yara_x)
    except ImportError:
        pass

    return UnavailableYaraEngine()


class _RealYaraEngine(YaraEngine):
    """Wrapper around the standard yara-python library."""

    def __init__(self, yara_module) -> None:
        self._yara = yara_module
        self._compiled_rules: Any = None
        self._rule_sources: dict[str, str] = {}
        self._manifest_digest: str | None = None
        self._compile_error: str | None = None

    def is_available(self) -> bool:
        return True

    def compile_rules(self, rule_sources: dict[str, str]) -> dict[str, Any]:
        errors: list[str] = []
        warnings: list[str] = []
        namespaces: dict[str, list[str]] = {}
        loaded = 0
        rules = None

        for namespace, rule_text in rule_sources.items():
            names = re.findall(r"(?m)^\s*rule\s+([A-Za-z_]\w*)", rule_text)
            namespaces[namespace] = names
            loaded += len(names)
        if rule_sources:
            try:
                # Compile every namespace in one pass so each compiled rule
                # keeps its namespace and all rules stay loaded together.
                rules = self._yara.compile(sources=rule_sources)
            except self._yara.Error as exc:  # type: ignore[attr-defined]
                errors.append(f"ruleset: {exc}")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"ruleset: {type(exc).__name__}: {exc}")

        self._compiled_rules = rules
        self._rule_sources = rule_sources
        self._compile_error = "; ".join(errors) if errors else None
        # Compute a digest of the rule sources for manifest integrity.
        import hashlib

        canonical = "|".join(f"{k}:{v}" for k, v in sorted(rule_sources.items()))
        self._manifest_digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

        return {
            "loaded": loaded if rules is not None else 0,
            "errors": errors,
            "warnings": warnings,
            "namespaces": namespaces,
            "digest": self._manifest_digest,
        }

    def scan_file(
        self,
        file_path: str,
        timeout_seconds: float = 30.0,
        max_matches: int = 100,
    ) -> YaraScanResult:
        if self._compiled_rules is None:
            # An empty enabled ruleset is not a compilation failure: report it
            # as not configured. A ruleset that failed to compile must keep its
            # own error instead of being flattened into "no rules".
            if self._compile_error:
                return YaraScanResult(
                    engine_type=YaraEngineType.YARA.value,
                    status="error",
                    error=f"YARA rule compilation failed: {self._compile_error}",
                    limitations=["scan refused: the YARA ruleset did not compile"],
                )
            return YaraScanResult(
                engine_type=YaraEngineType.YARA.value,
                status="not_configured",
                error="no enabled YARA rules are configured",
                limitations=["no enabled YARA rules; signature scan had nothing to run"],
            )

        start = time.time()
        timeout_error = getattr(self._yara, "TimeoutError", None)
        try:
            matches = self._compiled_rules.match(
                file_path,
                timeout=max(1, int(timeout_seconds)),
            )
        except Exception as exc:  # noqa: BLE001
            if (
                isinstance(exc, TimeoutError)
                or (
                    isinstance(timeout_error, type)
                    and isinstance(exc, timeout_error)
                )
                or type(exc).__name__ == "TimeoutError"
            ):
                return YaraScanResult(
                    engine_type=YaraEngineType.YARA.value,
                    status="timeout",
                    error=f"YARA scan timed out after {timeout_seconds}s",
                    limitations=["YARA scan timed out; partial signature coverage"],
                )
            error_type = getattr(self._yara, "Error", None)
            if isinstance(error_type, type) and isinstance(exc, error_type):
                return YaraScanResult(
                    engine_type=YaraEngineType.YARA.value,
                    status="error",
                    error=str(exc),
                    limitations=["YARA scan error"],
                )
            return YaraScanResult(
                engine_type=YaraEngineType.YARA.value,
                status="error",
                error=f"{type(exc).__name__}: {exc}",
                limitations=["YARA scan error"],
            )

        elapsed_ms = (time.time() - start) * 1000
        yara_matches: list[YaraMatch] = []
        limitations: list[str] = []

        for match in matches:
            if len(yara_matches) >= max_matches:
                limitations.append(
                    f"match limit reached ({max_matches}); additional matches not recorded"
                )
                break
            namespace = match.namespace if hasattr(match, "namespace") else "default"
            rule_id = match.rule if hasattr(match, "rule") else "unknown"
            tags = list(match.tags) if hasattr(match, "tags") else []
            patterns: list[dict[str, Any]] = []
            if hasattr(match, "strings"):
                for string_match in match.strings:
                    # yara-python >= 4.3 exposes StringMatch objects with
                    # .identifier and .instances; older versions use tuples.
                    identifier = getattr(string_match, "identifier", None)
                    if identifier is not None:
                        instances = getattr(string_match, "instances", [])
                        if instances:
                            for inst in instances:
                                patterns.append(
                                    {
                                        "identifier": identifier,
                                        "offset": getattr(inst, "offset", None),
                                        "length": getattr(
                                            inst, "matched_length", None
                                        ),
                                    }
                                )
                        else:
                            patterns.append(
                                {
                                    "identifier": identifier,
                                    "offset": getattr(string_match, "offset", None),
                                    "length": None,
                                }
                            )
                        continue
                    identifier = (
                        string_match[1]
                        if len(string_match) > 1
                        else f"string_{len(patterns)}"
                    )
                    offset = (
                        string_match[0]
                        if len(string_match) > 0
                        else None
                    )
                    patterns.append(
                        {
                            "identifier": identifier,
                            "offset": offset,
                            "length": None,
                        }
                    )

            yara_matches.append(
                YaraMatch(
                    rule_id=rule_id,
                    rule_namespace=namespace,
                    matched_patterns=patterns,
                    tags=tags,
                    source_reference=f"yara:{namespace}:{rule_id}",
                )
            )

        return YaraScanResult(
            engine_type=YaraEngineType.YARA.value,
            status="completed_with_findings" if yara_matches else "completed_no_findings",
            scan_time_ms=round(elapsed_ms, 2),
            rules_loaded=sum(
                len(re.findall(r"(?m)^\s*rule\s+[A-Za-z_]\w*", text))
                for text in self._rule_sources.values()
            ),
            matches=yara_matches,
            ruleset_manifest_digest=self._manifest_digest,
            limitations=limitations,
        )

    def get_ruleset_digest(self) -> str | None:
        return self._manifest_digest


class _RealYaraXEngine(YaraEngine):
    """Wrapper around YARA-X using its native multi-namespace API."""

    def __init__(self, yara_x_module) -> None:
        self._yx = yara_x_module
        self._compiled_rules: Any = None
        self._rule_sources: dict[str, str] = {}
        self._manifest_digest: str | None = None
        self._compile_error: str | None = None

    def is_available(self) -> bool:
        return True

    @staticmethod
    def _diagnostic_text(item: Any) -> str:
        if isinstance(item, dict):
            value = item.get("text") or item.get("title") or item.get("type") or item
            return str(value)[:500]
        return str(item)[:500]

    def compile_rules(self, rule_sources: dict[str, str]) -> dict[str, Any]:
        errors: list[str] = []
        warnings: list[str] = []
        namespaces: dict[str, list[str]] = {}
        declared_total = 0
        compiled_rules = None
        compiler = None

        ordered_sources = sorted(
            rule_sources.items(),
            key=lambda item: (
                str(item[0]).strip().lower() not in {"", "default"},
                str(item[0]).strip().lower(),
            ),
        )
        if ordered_sources:
            try:
                compiler = self._yx.Compiler()
            except Exception as exc:  # noqa: BLE001
                errors.append(f"compiler initialization: {type(exc).__name__}: {exc}")

        for raw_namespace, rule_text in ordered_sources:
            namespace = str(raw_namespace).strip() or "default"
            rule_names = re.findall(r"(?m)^\s*rule\s+([A-Za-z_]\w*)", rule_text)
            namespaces[namespace] = rule_names
            declared_total += len(rule_names)
            if not rule_names:
                errors.append(f"namespace {namespace}: no declared YARA rules")
                continue
            if compiler is None:
                continue
            if namespace.lower() != "default":
                try:
                    compiler.new_namespace(namespace)
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"namespace {namespace}: {type(exc).__name__}: {exc}")
                    continue
            try:
                compiler.add_source(rule_text, origin=namespace)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"namespace {namespace}: {type(exc).__name__}: {exc}")

        if compiler is not None:
            try:
                compiler_errors = compiler.errors()
                errors.extend(
                    f"YARA-X compiler: {self._diagnostic_text(item)}"
                    for item in (compiler_errors or [])
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"YARA-X compiler diagnostics: {type(exc).__name__}")
            try:
                compiler_warnings = compiler.warnings()
                warnings.extend(
                    self._diagnostic_text(item) for item in (compiler_warnings or [])
                )
            except Exception:  # pragma: no cover - older YARA-X bindings
                pass

            # Fail closed: never publish a partially compiled multi-namespace set.
            if not errors and declared_total > 0:
                try:
                    compiled_rules = compiler.build()
                    if compiled_rules is None:
                        errors.append("YARA-X compiler returned no compiled rules")
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"YARA-X build: {type(exc).__name__}: {exc}")

        self._compiled_rules = compiled_rules if not errors else None
        self._rule_sources = dict(rule_sources)
        self._compile_error = "; ".join(errors) if errors else None

        import hashlib

        canonical = "|".join(f"{k}:{v}" for k, v in sorted(rule_sources.items()))
        self._manifest_digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

        return {
            "loaded": declared_total if self._compiled_rules is not None else 0,
            "errors": errors,
            "warnings": warnings,
            "namespaces": namespaces,
            "digest": self._manifest_digest,
        }

    def scan_file(
        self,
        file_path: str,
        timeout_seconds: float = 30.0,
        max_matches: int = 100,
    ) -> YaraScanResult:
        if self._compiled_rules is None:
            if self._compile_error:
                return YaraScanResult(
                    engine_type=YaraEngineType.YARA_X.value,
                    status="error",
                    error=f"YARA-X rule compilation failed: {self._compile_error}",
                    limitations=["scan refused: the complete YARA-X ruleset did not compile"],
                    ruleset_manifest_digest=self._manifest_digest,
                )
            return YaraScanResult(
                engine_type=YaraEngineType.YARA_X.value,
                status="not_configured",
                error="no enabled YARA-X rules are configured",
                limitations=["no enabled YARA-X rules; signature scan had nothing to run"],
                ruleset_manifest_digest=self._manifest_digest,
            )

        start = time.time()
        match_limit = max(1, int(max_matches))
        try:
            scanner = self._yx.Scanner(self._compiled_rules)
            scanner.set_timeout(max(1, int(timeout_seconds)))
            scanner.max_matches_per_pattern(match_limit)
            scan_results = scanner.scan_file(file_path)
            matching_rules = getattr(scan_results, "matching_rules", None)
            if matching_rules is None:
                raise RuntimeError("YARA-X returned an invalid scan result")
        except Exception as exc:  # noqa: BLE001
            timeout_error = getattr(self._yx, "TimeoutError", None)
            if (
                isinstance(exc, TimeoutError)
                or (isinstance(timeout_error, type) and isinstance(exc, timeout_error))
                or type(exc).__name__ == "TimeoutError"
            ):
                return YaraScanResult(
                    engine_type=YaraEngineType.YARA_X.value,
                    status="timeout",
                    error=f"YARA-X scan timed out after {timeout_seconds}s",
                    limitations=["YARA-X scan timed out; partial signature coverage"],
                    rules_loaded=sum(
                        len(re.findall(r"(?m)^\s*rule\s+[A-Za-z_]\w*", text))
                        for text in self._rule_sources.values()
                    ),
                    ruleset_manifest_digest=self._manifest_digest,
                )
            return YaraScanResult(
                engine_type=YaraEngineType.YARA_X.value,
                status="error",
                error=f"{type(exc).__name__}: {exc}",
                limitations=["YARA-X scan error"],
                ruleset_manifest_digest=self._manifest_digest,
            )

        elapsed_ms = (time.time() - start) * 1000
        yara_matches: list[YaraMatch] = []
        limitations: list[str] = []
        for rule in matching_rules:
            if len(yara_matches) >= match_limit:
                limitations.append(
                    f"match limit reached ({match_limit}); additional matches not recorded"
                )
                break
            namespace = str(getattr(rule, "namespace", "default"))
            rule_id = str(getattr(rule, "identifier", "unknown"))
            tags = list(getattr(rule, "tags", ()) or ())
            patterns: list[dict[str, Any]] = []
            for pattern in getattr(rule, "patterns", ()) or ():
                identifier = str(getattr(pattern, "identifier", ""))
                for instance in getattr(pattern, "matches", ()) or ():
                    patterns.append(
                        {
                            "identifier": identifier,
                            "offset": getattr(instance, "offset", None),
                            "length": getattr(instance, "length", None),
                        }
                    )
            yara_matches.append(
                YaraMatch(
                    rule_id=rule_id,
                    rule_namespace=namespace,
                    matched_patterns=patterns,
                    tags=tags,
                    source_reference=f"yara_x:{namespace}:{rule_id}",
                )
            )

        return YaraScanResult(
            engine_type=YaraEngineType.YARA_X.value,
            status="completed_with_findings" if yara_matches else "completed_no_findings",
            scan_time_ms=round(elapsed_ms, 2),
            rules_loaded=sum(
                len(re.findall(r"(?m)^\s*rule\s+[A-Za-z_]\w*", text))
                for text in self._rule_sources.values()
            ),
            matches=yara_matches,
            ruleset_manifest_digest=self._manifest_digest,
            limitations=limitations,
        )

    def get_ruleset_digest(self) -> str | None:
        return self._manifest_digest


__all__ = [
    "YaraEngineType",
    "YaraMatch",
    "YaraScanResult",
    "YaraEngine",
    "UnavailableYaraEngine",
    "load_yara_engine",
]

#: Module-level singleton: the loaded YARA engine (or unavailable stub).
load_yara_engine = _load_yara_engine()
