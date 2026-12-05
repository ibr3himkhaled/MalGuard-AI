"""Server-controlled trust registry for YARA detection logic.

A YARA rule's ``provenance`` metadata and ``yara_provenance:`` tags are
self-asserted: a rule author (or a crafted evidence object) can write any value
there. They are display metadata and never a trust decision. Only a rule bound
to an operator-approved entry in this registry can independently confirm
malware, and the binding covers both the rule identity and a digest of the
rule's own source text -- changing the detection logic silently breaks the
binding.

The registry is deny-by-default. A missing file, malformed JSON, an entry with
an unknown provenance class, or a non-sha256 digest all leave the registry
empty; no code path falls back to trusting the rule's own labels.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from config.settings import settings
from malguard.common.utils.logger import get_logger
from malguard.security_intelligence.yara.rules import TRUSTED_PROVENANCE

logger = get_logger("yara_trust")

REPO_TRUST_PATH = Path(__file__).resolve().parents[3] / "config" / "yara_trusted_rules.json"


def rule_source_sha256(source: str) -> str:
    """Digest of a rule's own source text (the same value the manifest uses)."""
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class TrustedYaraRule:
    """One approved rule identity, bound to its source digest."""

    rule_id: str
    source_sha256: str
    provenance: str
    rule_name: str | None = None
    approved_by: str | None = None
    approved_at: str | None = None


class YaraTrustRegistry:
    """Immutable lookup of operator-approved YARA rules."""

    def __init__(self, rules: dict[str, TrustedYaraRule] | None = None) -> None:
        self._rules = dict(rules or {})

    def __len__(self) -> int:
        return len(self._rules)

    def rule(self, rule_id: str | None, source_sha256: str | None) -> TrustedYaraRule | None:
        """The approved entry, only when identity and digest both match."""
        if not rule_id or not source_sha256:
            return None
        entry = self._rules.get(rule_id)
        if entry is None:
            return None
        if not hmac.compare_digest(
            entry.source_sha256.lower(), str(source_sha256).lower()
        ):
            return None
        return entry

    def is_trusted(self, rule_id: str | None, source_sha256: str | None) -> bool:
        return self.rule(rule_id, source_sha256) is not None

    def trusted_provenance(
        self, rule_id: str | None, source_sha256: str | None
    ) -> str | None:
        entry = self.rule(rule_id, source_sha256)
        return entry.provenance if entry is not None else None


def _parse_entry(raw: Any) -> TrustedYaraRule | None:
    if not isinstance(raw, dict):
        return None
    rule_id = raw.get("rule_id")
    digest = raw.get("source_sha256")
    provenance = raw.get("provenance")
    if not isinstance(rule_id, str) or not rule_id.strip():
        return None
    if not isinstance(digest, str) or len(digest) != 64:
        return None
    try:
        int(digest, 16)
    except ValueError:
        return None
    if provenance not in TRUSTED_PROVENANCE:
        return None
    rule_name = raw.get("rule_name")
    approved_by = raw.get("approved_by")
    approved_at = raw.get("approved_at")
    return TrustedYaraRule(
        rule_id=rule_id.strip(),
        source_sha256=digest.lower(),
        provenance=provenance,
        rule_name=rule_name if isinstance(rule_name, str) else None,
        approved_by=approved_by if isinstance(approved_by, str) else None,
        approved_at=approved_at if isinstance(approved_at, str) else None,
    )


def load_trust_registry(path: str | Path | None) -> YaraTrustRegistry:
    """Load a registry file, failing closed on every error."""
    if not path:
        return YaraTrustRegistry()
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return YaraTrustRegistry()
    except Exception as exc:  # noqa: BLE001 - malformed policy is deny-all
        logger.error("YARA trust registry unreadable (%s): %s", path, exc)
        return YaraTrustRegistry()

    entries = raw.get("rules") if isinstance(raw, dict) else None
    if not isinstance(entries, list):
        logger.error("YARA trust registry has no rules list: %s", path)
        return YaraTrustRegistry()

    rules: dict[str, TrustedYaraRule] = {}
    for raw_entry in entries:
        entry = _parse_entry(raw_entry)
        if entry is None:
            logger.warning("YARA trust registry entry rejected: %r", raw_entry)
            continue
        rules[entry.rule_id] = entry
    return YaraTrustRegistry(rules)


_registry: YaraTrustRegistry | None = None
_registry_key: tuple[str, int, int] | None = None


def _configured_path() -> Path:
    configured = (settings.yara_trusted_rules_path or "").strip()
    return Path(configured) if configured else REPO_TRUST_PATH


def get_trust_registry() -> YaraTrustRegistry:
    """The active registry, reloaded when the configured file changes."""
    global _registry, _registry_key
    path = _configured_path()
    try:
        stat = path.stat()
        key: tuple[str, int, int] | None = (str(path), stat.st_mtime_ns, stat.st_size)
    except OSError:
        key = None
    if _registry is None or key != _registry_key:
        _registry = load_trust_registry(path if key is not None else None)
        _registry_key = key
    return _registry


def reset_trust_registry() -> None:
    """Drop the cached registry (tests and operator-driven reloads)."""
    global _registry, _registry_key
    _registry = None
    _registry_key = None


__all__ = [
    "TrustedYaraRule",
    "YaraTrustRegistry",
    "REPO_TRUST_PATH",
    "get_trust_registry",
    "load_trust_registry",
    "reset_trust_registry",
    "rule_source_sha256",
]
