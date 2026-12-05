"""YARA rule management for MalGuard.

Organizes rules by category, manages custom MalGuard rules in the
``MalGuard_Custom`` namespace, and provides rule validation, compilation
reporting, and ruleset manifest generation with SHA-256 digests.

Rule categories:
  ransomware, trojan, backdoor, downloader, rat, infostealer, rootkit,
  exploit_kit, malicious_document, malicious_script, suspicious_installer,
  generic_malware, file_format_anomalies
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

#: Provenance classes for YARA detection logic. Only explicitly trusted
#: signatures may independently confirm malware; MalGuard's own heuristic
#: rules are corroborating indicators, never vendor signatures.
INTERNAL_HEURISTIC = "internal_heuristic"
VENDOR_SIGNATURE = "vendor_signature"
CURATED_SIGNATURE = "curated_signature"
TRUSTED_PROVENANCE = frozenset({VENDOR_SIGNATURE, CURATED_SIGNATURE})

PROVENANCE_TAG_PREFIX = "yara_provenance:"
FAMILY_TAG_PREFIX = "yara_family:"


def provenance_from_tags(tags) -> str:
    """Return the declared YARA provenance, defaulting to internal heuristic."""
    for tag in tags or ():
        if isinstance(tag, str) and tag.startswith(PROVENANCE_TAG_PREFIX):
            value = tag.split(":", 1)[1].strip()
            if value:
                return value
    return INTERNAL_HEURISTIC


def family_from_tags(tags) -> str | None:
    """Return the declared YARA rule family, if any."""
    for tag in tags or ():
        if isinstance(tag, str) and tag.startswith(FAMILY_TAG_PREFIX):
            value = tag.split(":", 1)[1].strip()
            if value:
                return value
    return None


_DECLARED_RULE_RE = re.compile(r"(?m)^\s*rule\s+([A-Za-z_]\w*)")


def declared_rule_names(source: str) -> list[str]:
    """The rule identifiers a source text declares, in source order.

    The compiled YARA identifier is whatever the source says, not the name a
    database row happens to carry. Identity mapping must start here.
    """
    return _DECLARED_RULE_RE.findall(source or "")


def source_meta_string(source: str, key: str) -> str | None:
    """Read one string metadata value from a complete rule source, if present."""
    match = re.search(
        rf'(?m)^\s*{re.escape(key)}\s*=\s*"([^"]*)"', source or ""
    )
    return match.group(1) if match else None


def source_meta_number(source: str, key: str) -> float | None:
    """Read one numeric metadata value from a complete rule source."""
    match = re.search(
        rf"(?m)^\s*{re.escape(key)}\s*=\s*([0-9]+(?:\.[0-9]+)?)", source or ""
    )
    if match is None:
        return None
    try:
        return float(match.group(1))
    except ValueError:
        return None


class YaraRuleCategory(str, Enum):
    """YARA rule categories."""

    RANSOMWARE = "ransomware"
    TROJAN = "trojan"
    BACKDOOR = "backdoor"
    DOWNLOADER = "downloader"
    RAT = "rat"
    INFOSTEALER = "infostealer"
    ROOTKIT = "rootkit"
    EXPLOIT_KIT = "exploit_kit"
    MALICIOUS_DOCUMENT = "malicious_document"
    MALICIOUS_SCRIPT = "malicious_script"
    SUSPICIOUS_INSTALLER = "suspicious_installer"
    GENERIC_MALWARE = "generic_malware"
    FILE_FORMAT_ANOMALIES = "file_format_anomalies"


@dataclass
class YaraRuleMetadata:
    """Metadata for a YARA rule. All fields optional except rule_id and description."""

    rule_id: str
    rule_name: str
    description: str
    author: str = "MalGuard"
    version: str = "1.0"
    created_date: str | None = None
    updated_date: str | None = None
    license: str = "internal"
    source_reference: str | None = None
    threat_category: str | None = None
    malware_family: str | None = None
    severity: str = "medium"
    confidence: float = 0.8
    #: Where the detection logic came from. Defaults to the safe class:
    #: analyst/MalGuard-authored heuristics are not independently authoritative.
    provenance: str = INTERNAL_HEURISTIC
    false_positive_notes: str | None = None
    test_fixture_reference: str | None = None
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "description": self.description,
            "author": self.author,
            "version": self.version,
            "created_date": self.created_date,
            "updated_date": self.updated_date,
            "license": self.license,
            "source_reference": self.source_reference,
            "threat_category": self.threat_category,
            "malware_family": self.malware_family,
            "severity": self.severity,
            "confidence": self.confidence,
            "provenance": self.provenance,
            "false_positive_notes": self.false_positive_notes,
            "test_fixture_reference": self.test_fixture_reference,
            "tags": self.tags,
        }


@dataclass
class YaraRule:
    """A single YARA rule with metadata and source text.

    ``source`` holds the rule body only (the ``strings:`` and ``condition:``
    sections); the metadata block and rule header are generated from
    :attr:`metadata` at compile time so they cannot drift apart.
    """

    metadata: YaraRuleMetadata
    source: str
    category: YaraRuleCategory = YaraRuleCategory.GENERIC_MALWARE
    namespace: str = "MalGuard_Custom"

    def to_dict(self) -> dict[str, Any]:
        return {
            "metadata": self.metadata.to_dict(),
            "category": self.category.value,
            "namespace": self.namespace,
            "source": self.source,
        }


class YaraRuleManager:
    """Manages YARA rules: loading, organizing by category, and validation."""

    def __init__(self) -> None:
        self._rules: dict[str, YaraRule] = {}  # rule_id -> YaraRule
        self._rules_by_name: dict[str, YaraRule] = {}  # rule_name -> YaraRule
        self._categories: dict[YaraRuleCategory, list[str]] = {  # category -> [rule_id]
            cat: [] for cat in YaraRuleCategory
        }
        self._namespaces: dict[str, list[str]] = {}  # namespace -> [rule_id]

    def add_rule(self, rule: YaraRule, namespace: str = "MalGuard_Custom") -> None:
        """Add a rule to the manager."""
        rule.namespace = namespace
        self._rules[rule.metadata.rule_id] = rule
        self._rules_by_name[rule.metadata.rule_name] = rule
        self._categories[rule.category].append(rule.metadata.rule_id)
        self._namespaces.setdefault(namespace, []).append(rule.metadata.rule_id)

    def get_rule(self, rule_id: str) -> YaraRule | None:
        return self._rules.get(rule_id)

    def get_rule_by_name(self, rule_name: str) -> YaraRule | None:
        """Look up a rule by its YARA rule name (the name used in rule source)."""
        return self._rules_by_name.get(rule_name)

    def list_rules(self, category: YaraRuleCategory | None = None) -> list[YaraRule]:
        if category is None:
            return list(self._rules.values())
        ids = self._categories.get(category, [])
        return [self._rules[rid] for rid in ids]

    def list_namespaces(self) -> dict[str, list[str]]:
        return dict(self._namespaces)

    def compile_to_sources(self) -> dict[str, str]:
        """Compile all rules into {namespace: rule_text} for the YARA engine.

        Each rule's body (``strings:`` + ``condition:``) is embedded verbatim.
        A rule whose body lacks a ``condition:`` section is skipped rather
        than silently compiled as an always-true rule.
        """
        sources: dict[str, str] = {}
        for namespace, rule_ids in self._namespaces.items():
            parts = []
            for rid in rule_ids:
                rule = self._rules[rid]
                if "condition:" not in rule.source:
                    continue
                condition_body = rule.source.split("condition:", 1)[1].strip()
                if re.fullmatch(r"true\s*(?://.*)?", condition_body):
                    # Never compile an always-true placeholder.
                    continue
                meta = rule.metadata
                # Build a YARA rule with metadata block.
                meta_lines = [
                    f'rule_id = "{meta.rule_id}"',
                    f'rule_name = "{meta.rule_name}"',
                    f'description = "{meta.description}"',
                    f'author = "{meta.author}"',
                    f'version = "{meta.version}"',
                    f'severity = "{meta.severity}"',
                    f'confidence = {meta.confidence}',
                    f'provenance = "{meta.provenance}"',
                ]
                if meta.malware_family:
                    meta_lines.append(f'malware_family = "{meta.malware_family}"')
                if meta.source_reference:
                    meta_lines.append(f'source_reference = "{meta.source_reference}"')
                meta_block = "\n            ".join(meta_lines)
                body = "\n".join(
                    f"        {line}" if line.strip() else ""
                    for line in rule.source.strip("\n").splitlines()
                )

                rule_text = (
                    f"rule {meta.rule_id}\n"
                    f"    {{\n"
                    f"        meta:\n"
                    f"            {meta_block}\n"
                    f"{body}\n"
                    f"    }}\n"
                )
                parts.append(rule_text)
            sources[namespace] = "\n".join(parts)
        return sources

    def generate_manifest(self) -> dict[str, Any]:
        """Generate a ruleset manifest with SHA-256 digest.

        The manifest records every rule, its metadata, category, and the
        overall ruleset digest for integrity verification.
        """
        rule_entries = []
        for rid, rule in sorted(self._rules.items()):
            rule_entries.append(
                {
                    "rule_id": rid,
                    "rule_name": rule.metadata.rule_name,
                    "category": rule.category.value,
                    "namespace": rule.namespace,
                    "metadata": rule.metadata.to_dict(),
                    "source_hash": hashlib.sha256(
                        rule.source.encode("utf-8")
                    ).hexdigest(),
                }
            )

        manifest_text = json.dumps(
            {
                "rules": rule_entries,
                "rule_count": len(rule_entries),
                "categories": {
                    cat.value: len(ids)
                    for cat, ids in self._categories.items()
                    if ids
                },
            },
            sort_keys=True,
        )
        digest = hashlib.sha256(manifest_text.encode("utf-8")).hexdigest()

        return {
            "manifest": manifest_text,
            "digest": digest,
            "rule_count": len(rule_entries),
            "rules": rule_entries,
            "categories": {
                cat.value: len(ids)
                for cat, ids in self._categories.items()
                if ids
            },
        }

    def validate(self) -> dict[str, Any]:
        """Validate all rules: check metadata, duplicates, syntax placeholders.

        Returns a validation report. Does not compile with YARA (that is
        done by the engine); this checks rule structure and metadata.
        """
        import re

        errors: list[str] = []
        warnings: list[str] = []
        seen_ids: set = set()
        duplicate_ids: set = set()

        for rid, rule in self._rules.items():
            meta = rule.metadata
            if not meta.rule_id:
                errors.append("rule with empty rule_id")
            if rid in seen_ids:
                duplicate_ids.add(rid)
            seen_ids.add(rid)
            if not meta.description:
                warnings.append(f"rule {rid} has no description")
            if not meta.source_reference:
                warnings.append(f"rule {rid} has no source_reference")
            if "condition:" not in rule.source:
                errors.append(f"rule {rid} has no condition section")
                continue
            condition_body = rule.source.split("condition:", 1)[1].strip()
            if re.fullmatch(r"true\s*(?://.*)?", condition_body):
                errors.append(
                    f"rule {rid} uses a placeholder condition; "
                    "replace it with an actual pattern"
                )

        return {
            "valid": len(errors) == 0 and len(duplicate_ids) == 0,
            "rule_count": len(self._rules),
            "errors": errors,
            "warnings": warnings,
            "duplicate_ids": sorted(duplicate_ids),
        }


# ---------------------------------------------------------------------------
# Custom MalGuard YARA rules
#
# These are conservative, high-signal heuristic rules. Each requires the
# co-occurrence of two or more independent markers, so ordinary software that
# merely contains a URL or the word "eval" does not match. They are not
# vendor signatures and do not name a malware family; every match is an
# indicator that must be corroborated.
#
# Demo-only rules live separately in ``MALGUARD_DEMO_RULES`` and are never
# loaded by ``build_default_rule_manager()``.
# ---------------------------------------------------------------------------

MALGUARD_CUSTOM_RULES: list[YaraRule] = [
    YaraRule(
        metadata=YaraRuleMetadata(
            rule_id="MALGUARD_RANSOMWARE_001",
            rule_name="MalGuard Ransomware Note And Extension Marker",
            description=(
                "Detects a ransom-note marker co-occurring with a ransomware "
                "file-extension marker in the same file"
            ),
            author="MalGuard",
            version="1.0",
            source_reference="MalGuard internal heuristic (not a vendor signature)",
            threat_category=YaraRuleCategory.RANSOMWARE.value,
            severity="high",
            confidence=85,
            false_positive_notes=(
                "Backup, encryption and recovery tools may embed similar "
                "extension or note strings"
            ),
            tags=["ransomware", "file_extension"],
        ),
        source='''
        strings:
            $ext1 = ".encrypted" nocase
            $ext2 = ".locky" nocase
            $ext3 = ".crypt" nocase
            $note1 = "DECRYPT_INSTRUCTION" nocase
            $note2 = "YOUR FILES HAVE BEEN ENCRYPTED" nocase
        condition:
            any of ($note*) and any of ($ext*)
        ''',
        category=YaraRuleCategory.RANSOMWARE,
    ),
    YaraRule(
        metadata=YaraRuleMetadata(
            rule_id="MALGUARD_TROJAN_001",
            rule_name="MalGuard Download Cradle Pattern",
            description=(
                "Detects a programmatic download API or script download cradle "
                "co-occurring with an embedded HTTP URL"
            ),
            author="MalGuard",
            version="1.0",
            source_reference="MalGuard internal heuristic (not a vendor signature)",
            threat_category=YaraRuleCategory.TROJAN.value,
            severity="high",
            confidence=80,
            false_positive_notes=(
                "Legitimate installers and updaters commonly download over HTTP"
            ),
            tags=["trojan", "downloader", "network"],
        ),
        source='''
        strings:
            $dl1 = "DownloadString" nocase
            $dl2 = "DownloadFile" nocase
            $dl3 = "URLDownloadToFile" nocase
            $url1 = "http://" nocase
            $url2 = "https://" nocase
        condition:
            any of ($dl*) and any of ($url*)
        ''',
        category=YaraRuleCategory.TROJAN,
    ),
    YaraRule(
        metadata=YaraRuleMetadata(
            rule_id="MALGUARD_SCRIPT_001",
            rule_name="MalGuard Script Obfuscation Pattern",
            description=(
                "Detects base64 decoding combined with dynamic execution, or "
                "eval combined with document.write"
            ),
            author="MalGuard",
            version="1.0",
            source_reference="MalGuard internal heuristic (not a vendor signature)",
            threat_category=YaraRuleCategory.MALICIOUS_SCRIPT.value,
            severity="medium",
            confidence=70,
            false_positive_notes=(
                "Legitimate administrative and packaging scripts may use "
                "base64 or eval"
            ),
            tags=["script", "obfuscation"],
        ),
        source='''
        strings:
            $b64 = "FromBase64String" nocase
            $iex1 = "IEX(" nocase
            $iex2 = "Invoke-Expression" nocase
            $eval = "eval(" nocase
            $dw = "document.write(" nocase
        condition:
            ($b64 and any of ($iex*)) or ($eval and $dw)
        ''',
        category=YaraRuleCategory.MALICIOUS_SCRIPT,
    ),
]


#: Demo-only rules. They match reserved documentation markers placed in a
#: harmless fixture to prove the YARA path end to end. They are NOT malware
#: signatures and are never loaded by the default rule manager.
MALGUARD_DEMO_RULES: list[YaraRule] = [
    YaraRule(
        metadata=YaraRuleMetadata(
            rule_id="MALGUARD_DEMO_MARKER_001",
            rule_name="MalGuard Demo Marker Pair",
            description=(
                "Demo-only rule: matches the reserved domain and documentation "
                "IP used by the graduation demo fixture"
            ),
            author="MalGuard",
            version="1.0",
            source_reference="MalGuard graduation demo fixture (harmless, reserved markers)",
            threat_category=YaraRuleCategory.GENERIC_MALWARE.value,
            severity="low",
            confidence=100,
            false_positive_notes=(
                "Matches only the reserved documentation domain and TEST-NET-1 "
                "address; never a production detection"
            ),
            tags=["demo", "reserved-marker"],
        ),
        source='''
        strings:
            $domain = "malguard-test.invalid" nocase
            $ip = "192.0.2.10"
        condition:
            $domain and $ip
        ''',
        category=YaraRuleCategory.GENERIC_MALWARE,
    ),
]


def build_default_rule_manager() -> YaraRuleManager:
    """Build a rule manager with the default MalGuard production rules."""
    manager = YaraRuleManager()
    for rule in MALGUARD_CUSTOM_RULES:
        manager.add_rule(rule, namespace="MalGuard_Custom")
    return manager


def build_demo_rule_manager() -> YaraRuleManager:
    """Build a rule manager with production rules plus demo-only rules."""
    manager = build_default_rule_manager()
    for rule in MALGUARD_DEMO_RULES:
        manager.add_rule(rule, namespace="MalGuard_Demo")
    return manager


__all__ = [
    "INTERNAL_HEURISTIC",
    "VENDOR_SIGNATURE",
    "CURATED_SIGNATURE",
    "TRUSTED_PROVENANCE",
    "PROVENANCE_TAG_PREFIX",
    "FAMILY_TAG_PREFIX",
    "provenance_from_tags",
    "family_from_tags",
    "YaraRuleCategory",
    "YaraRuleMetadata",
    "YaraRule",
    "YaraRuleManager",
    "MALGUARD_CUSTOM_RULES",
    "MALGUARD_DEMO_RULES",
    "build_default_rule_manager",
    "build_demo_rule_manager",
]
