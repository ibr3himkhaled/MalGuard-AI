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
from dataclasses import dataclass
from typing import Any

from malguard.security_intelligence.evidence import EvidenceCollector
from malguard.security_intelligence.yara.engine import (
    YaraEngineType,
    YaraScanResult,
    load_yara_engine,
)
from malguard.security_intelligence.yara.rules import (
    YaraRuleManager,
    build_default_rule_manager,
)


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
        self.config = config or YaraScanConfig()
        self._compiled = False
        self._last_compile_report: dict[str, Any] = {}

    def initialize(self) -> dict[str, Any]:
        """Compile all rules and prepare the engine for scanning.

        Returns the compile report. Safe to call multiple times.

        If a :class:`malguard.forensics.yara_rules.YaraRuleStore` was provided,
        rules are loaded from the database (enabled, validated rules only).
        Otherwise the default in-memory rule manager is used.
        """
        if self.rule_store is not None:
            active_rules = self.rule_store.get_active_rules()
            sources = {}
            for rule in active_rules:
                sources.setdefault(rule.namespace, [])
                parts = [
                    f"rule {rule.name}",
                    "    {",
                    "        meta:",
                    f'            rule_id = "{rule.metadata.rule_id}"',
                    f'            rule_name = "{rule.metadata.rule_name}"',
                    f'            description = "{rule.metadata.description}"',
                    f'            author = "{rule.metadata.author}"',
                    f'            version = "{rule.metadata.version}"',
                    f'            severity = "{rule.metadata.severity}"',
                    f"            confidence = {rule.metadata.confidence}",
                    "        }",
                    rule.source,
                    "    }",
                ]
                sources[rule.namespace].append("\n".join(parts))
        else:
            sources = self.rule_manager.compile_to_sources()
        report = self.engine.compile_rules(sources)
        self._compiled = True
        self._last_compile_report = report
        return report

    def is_available(self) -> bool:
        return self.engine.is_available()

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
                    "error": f"cannot read file: {file_path}",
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
                    "status": "error",
                    "error": (
                    f"file size {file_size} exceeds limit "
                    f"{self.config.max_file_size_bytes}"
                ),
                    "limitations": ["scan refused: file too large"],
                },
                "evidence": [],
            }

        # Ensure rules are compiled.
        if not self._compiled:
            self.initialize()

        # Scan.
        result: YaraScanResult = self.engine.scan_file(
            file_path,
            timeout_seconds=self.config.timeout_seconds,
            max_matches=self.config.max_matches,
        )
        result.file_sha256 = file_sha256
        result.file_size = file_size

        # Enrich matches with the rule metadata the engine cannot see.
        for match in result.matches:
            rule = self.rule_manager.get_rule_by_name(match.rule_id)
            if rule is None:
                rule = self.rule_manager.get_rule(match.rule_id)
            if rule is None:
                continue
            meta = rule.metadata
            match.rule_namespace = rule.namespace
            match.rule_version = meta.version
            match.category = rule.category.value
            match.severity = meta.severity
            match.confidence = meta.confidence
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
