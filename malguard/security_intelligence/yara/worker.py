"""YARA ruleset snapshots and worker-confined scanning.

The API exports the active, validated ruleset as bounded JSON. The worker
validates each source digest and the ruleset manifest, then compiles and scans
inside its supervised process without importing or opening the API database.
"""

from __future__ import annotations

import hashlib
import json
import threading
from types import SimpleNamespace
from typing import Any

MAX_WORKER_YARA_RULES = 1000
MAX_WORKER_YARA_SNAPSHOT_BYTES = 8 * 1024 * 1024


class _SnapshotValidationError(ValueError):
    """A controlled, safe-to-report rejection of an active ruleset snapshot."""


def _is_sha256_digest(value: object) -> bool:
    """Return whether value is a 64-character hexadecimal SHA-256 digest."""
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdefABCDEF" for character in value)
    )


_SCANNER_LOCK = threading.RLock()
_SCANNER_CACHE_KEY: str | None = None
_SCANNER_CACHE: Any = None


def _manifest_digest(rules: list[dict[str, Any]]) -> str:
    """Recreate the canonical manifest used by YaraRuleStore._rebuild_ruleset."""
    entries = [
        {
            "rule_id": str(item["id"]),
            "name": str(item["name"]),
            "category": str(item["category"]),
            "namespace": str(item["namespace"]),
            "version": str(item["version"]),
            "source_sha256": str(item.get("source_sha256") or ""),
        }
        for item in sorted(rules, key=lambda item: str(item["name"]))
    ]
    manifest = {"rules": entries, "rule_count": len(entries)}
    text = json.dumps(manifest, sort_keys=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_yara_ruleset_snapshot() -> dict[str, Any]:
    """Export a stable, bounded snapshot of active validated DB rules."""
    try:
        # Import DB-backed stores only in the API process, at call time.
        # import_module also respects a test/deployment-supplied module already
        # installed in sys.modules, even when the package attribute was imported
        # earlier during application bootstrap.
        from importlib import import_module

        yara_rule_store = import_module("malguard.forensics.yara_rules").yara_rule_store
        rows = yara_rule_store.get_active_rules()
        if len(rows) > MAX_WORKER_YARA_RULES:
            raise _SnapshotValidationError("active ruleset exceeds worker rule-count limit")
        manager = yara_rule_store.get_rule_manager()
        ruleset = yara_rule_store.get_ruleset()
        exported: list[dict[str, Any]] = []

        for row in rows:
            rule_id = str(row.id)
            rule = manager.get_rule(rule_id)
            if rule is None:
                raise _SnapshotValidationError("active YARA rule metadata is incomplete")

            source = str(row.source or "")
            source_digest = str(row.source_sha256 or "")
            actual_digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
            if not _is_sha256_digest(source_digest):
                raise _SnapshotValidationError(
                    "active YARA rule source digest is missing or malformed"
                )
            if source_digest.lower() != actual_digest:
                raise _SnapshotValidationError("active YARA rule source digest mismatch")

            metadata = rule.metadata.to_dict()
            if str(metadata.get("rule_id") or "") != rule_id:
                raise _SnapshotValidationError("active YARA rule identity does not match metadata")
            if source != rule.source or str(row.namespace) != str(rule.namespace):
                raise _SnapshotValidationError("active YARA rule snapshot changed during export")

            exported.append(
                {
                    "id": rule_id,
                    "name": str(row.name),
                    "category": str(row.category),
                    "namespace": str(row.namespace),
                    "version": str(row.version),
                    "source": source,
                    "source_sha256": source_digest,
                    "metadata": metadata,
                }
            )

        raw_manifest_digest = (
            getattr(ruleset, "manifest_digest", None) if ruleset is not None else None
        )
        if rows and ruleset is None:
            raise _SnapshotValidationError("active YARA ruleset manifest is unavailable")
        if ruleset is not None and not _is_sha256_digest(raw_manifest_digest):
            raise _SnapshotValidationError(
                "active YARA ruleset manifest digest is missing or malformed"
            )
        manifest_digest = (
            str(raw_manifest_digest).lower()
            if _is_sha256_digest(raw_manifest_digest)
            else None
        )
        calculated_digest = _manifest_digest(exported)
        if manifest_digest is not None and calculated_digest != manifest_digest:
            raise _SnapshotValidationError(
                "active YARA ruleset changed while its snapshot was exported"
            )

        snapshot: dict[str, Any] = {
            "status": "ok",
            "manifest_digest": manifest_digest,
            "rules": exported,
        }
        encoded = json.dumps(
            snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        if len(encoded) > MAX_WORKER_YARA_SNAPSHOT_BYTES:
            raise _SnapshotValidationError("active ruleset exceeds worker snapshot size limit")
        return snapshot
    except _SnapshotValidationError as exc:
        return {
            "status": "error",
            "error": f"active YARA ruleset snapshot rejected: {exc}",
            "rules": [],
        }
    except Exception as exc:  # noqa: BLE001 - never silently substitute default rules
        return {
            "status": "error",
            "error": f"active YARA ruleset snapshot unavailable ({type(exc).__name__})",
            "rules": [],
        }


class _SnapshotRuleStore:
    """Read-only in-memory adapter implementing YaraScanner's store contract."""

    def __init__(self, snapshot: dict[str, Any]) -> None:
        from malguard.security_intelligence.yara.rules import (
            YaraRule,
            YaraRuleCategory,
            YaraRuleManager,
            YaraRuleMetadata,
        )

        raw_rules = snapshot.get("rules")
        if not isinstance(raw_rules, list) or len(raw_rules) > MAX_WORKER_YARA_RULES:
            raise ValueError("YARA snapshot rule list is malformed or too large")
        self._active: list[Any] = []
        self._manager = YaraRuleManager()
        for item in raw_rules:
            if not isinstance(item, dict):
                raise ValueError("YARA snapshot contains a malformed rule")
            rule_id = str(item.get("id") or "")
            name = item.get("name")
            category = item.get("category")
            namespace = item.get("namespace")
            version = item.get("version")
            source = item.get("source")
            metadata_payload = item.get("metadata")
            if (
                not rule_id
                or not isinstance(name, str)
                or not isinstance(category, str)
                or not isinstance(namespace, str)
                or not isinstance(version, str)
                or not isinstance(source, str)
                or not isinstance(metadata_payload, dict)
            ):
                raise ValueError("YARA snapshot contains incomplete rule fields")

            source_digest = str(item.get("source_sha256") or "")
            actual_digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
            if not _is_sha256_digest(source_digest):
                raise ValueError("YARA snapshot source digest is missing or malformed")
            if source_digest.lower() != actual_digest:
                raise ValueError("YARA snapshot source digest mismatch")

            metadata = YaraRuleMetadata(**metadata_payload)
            if metadata.rule_id != rule_id:
                raise ValueError("YARA snapshot identity does not match metadata")
            if metadata.version != version:
                raise ValueError("YARA snapshot version does not match metadata")

            rule = YaraRule(
                metadata=metadata,
                source=source,
                category=YaraRuleCategory(category),
                namespace=namespace,
            )
            self._manager.add_rule(rule, namespace=namespace)
            self._active.append(
                SimpleNamespace(
                    id=rule_id,
                    name=name,
                    category=category,
                    version=version,
                    source=source,
                    namespace=namespace,
                    source_sha256=source_digest or None,
                )
            )

        self._ruleset = SimpleNamespace(manifest_digest=snapshot.get("manifest_digest"))

    def get_active_rules(self) -> list[Any]:
        return list(self._active)

    def get_rule_manager(self):
        return self._manager

    def get_ruleset(self):
        return self._ruleset


def scan_yara_snapshot(
    file_path,
    snapshot: dict[str, Any] | None,
    *,
    analysis_id: str,
    file_sha256: str | None,
) -> dict[str, Any]:
    """Compile and scan the supplied immutable snapshot in the worker."""
    if not isinstance(snapshot, dict) or snapshot.get("status") != "ok":
        error = snapshot.get("error") if isinstance(snapshot, dict) else None
        return {
            "status": "error",
            "error": str(error or "active YARA ruleset snapshot was not supplied")[:1000],
            "runtime_ms": None,
            "evidence": [],
            "ruleset_manifest_digest": None,
        }

    try:
        encoded = json.dumps(
            snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        if len(encoded) > MAX_WORKER_YARA_SNAPSHOT_BYTES:
            raise ValueError("YARA snapshot exceeds worker size limit")

        rules = snapshot.get("rules")
        if not isinstance(rules, list) or len(rules) > MAX_WORKER_YARA_RULES:
            raise ValueError("YARA snapshot has no valid rule list")
        manifest_digest = snapshot.get("manifest_digest")
        if rules and not _is_sha256_digest(manifest_digest):
            raise ValueError("YARA ruleset manifest digest is missing or malformed")
        if manifest_digest is not None:
            if not _is_sha256_digest(manifest_digest):
                raise ValueError("YARA ruleset manifest digest is malformed")
            actual_manifest = _manifest_digest(rules)
            if actual_manifest != manifest_digest.lower():
                raise ValueError("YARA ruleset manifest digest mismatch")

        snapshot_key = hashlib.sha256(encoded).hexdigest()
        from malguard.security_intelligence.yara.scanner import YaraScanner

        global _SCANNER_CACHE_KEY, _SCANNER_CACHE
        with _SCANNER_LOCK:
            if _SCANNER_CACHE is None or _SCANNER_CACHE_KEY != snapshot_key:
                store = _SnapshotRuleStore(snapshot)
                _SCANNER_CACHE = YaraScanner(rule_store=store)
                _SCANNER_CACHE_KEY = snapshot_key
            scanner = _SCANNER_CACHE

        if not scanner.is_available():
            return {
                "status": "external_service_unavailable",
                "error": "YARA engine is not installed in the worker image",
                "runtime_ms": None,
                "evidence": [],
                "ruleset_manifest_digest": snapshot.get("manifest_digest"),
            }

        output = scanner.scan(
            str(file_path),
            analysis_id=analysis_id,
            file_sha256=file_sha256,
        )
        scan_result = output.get("result") if isinstance(output, dict) else None
        raw_evidence = output.get("evidence") if isinstance(output, dict) else None
        if not isinstance(scan_result, dict):
            raise ValueError("YARA scanner returned a malformed result")
        if not isinstance(raw_evidence, list) or len(raw_evidence) > 100:
            raise ValueError("YARA scanner returned an invalid evidence list")

        evidence: list[dict[str, Any]] = []
        for item in raw_evidence:
            if not hasattr(item, "to_dict"):
                raise ValueError("YARA scanner returned non-serializable evidence")
            evidence.append(item.to_dict())

        compile_errors = scan_result.get("errors") or []
        if not isinstance(compile_errors, list):
            raise ValueError("YARA compile-error list is malformed")
        status = str(scan_result.get("status") or "error")
        error = (
            str(scan_result["error"])[:1000]
            if scan_result.get("error") is not None
            else None
        )
        if compile_errors:
            # Matches from valid rules remain useful evidence, but an incomplete
            # active ruleset must never be reported as a complete clean scan.
            loaded_rules = int(scan_result.get("rules_loaded") or 0)
            status = "partial_analysis" if loaded_rules > 0 else "error"
            failure_label = (
                "one or more active YARA rules failed to compile"
                if loaded_rules > 0
                else "all active YARA rules failed to compile"
            )
            error = failure_label + ": " + "; ".join(
                str(item)[:200] for item in compile_errors[:10]
            )

        return {
            "status": status,
            "error": error,
            "runtime_ms": scan_result.get("scan_time_ms"),
            "evidence": evidence,
            "ruleset_manifest_digest": (
                scan_result.get("ruleset_manifest_digest")
                or snapshot.get("manifest_digest")
            ),
        }
    except Exception as exc:  # noqa: BLE001 - explicit failure, never a clean scan
        # Preserve the specific integrity failure without returning arbitrary
        # parser/OS exception text (which may disclose local paths).
        detail = (
            "YARA ruleset manifest digest mismatch"
            if isinstance(exc, ValueError)
            and str(exc) == "YARA ruleset manifest digest mismatch"
            else "YARA worker scan failed"
        )
        return {
            "status": "error",
            "error": f"{type(exc).__name__}: {detail}",
            "runtime_ms": None,
            "evidence": [],
            "ruleset_manifest_digest": snapshot.get("manifest_digest"),
        }
