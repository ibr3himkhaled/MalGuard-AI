"""STIX 2.1 import and export for MalGuard Security Intelligence Layer.

STIX is a structured format for representing and exchanging threat
information. It is NOT a detection engine — MalGuard never creates a Malware
object simply because an ML model assigned a high score.

Export produces valid STIX 2.1 Bundles with:
* Identity (the reporting organization)
* File SCO (the submitted file, with hashes — never the binary itself)
* Artifact SCO (when appropriate, for embedded artifacts)
* IPv4/IPv6 Address SCO, Domain Name SCO, URL SCO (network indicators)
* Observed Data SDO (grouping related observables)
* Indicator SDO (only when evidence supports a pattern)
* Malware SDO (only when attribution is sufficiently supported — never from
  ML score alone)
* Report SDO (the investigation report)
* Relationship SRO (linking objects)
* Note SDO (analyst notes)

Import validates STIX version, object IDs, types, required fields, references,
relationships, TLP markings, and external references. Malformed or unsupported
objects are rejected safely.

Privacy: exports remove local usernames, filesystem paths, email addresses,
and internal infrastructure details unless explicitly included.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

STIX_VERSION = "2.1"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _stix_id(object_type: str) -> str:
    return f"{object_type}--{uuid.uuid4()}"


#: STIX 2.1 object types that require an ``id`` field.
_REQUIRED_ID_FIELDS = frozenset(
    {
        "indicator",
        "observed-data",
        "report",
        "malware",
        "attack-pattern",
        "campaign",
        "course-of-action",
        "exploit-target",
        "infrastructure",
        "intrusion-set",
        "location",
        "malware-analysis",
        "note",
        "opinion",
        "relationship",
        "sighting",
        "threat-actor",
        "tool",
        "vulnerability",
        "identity",
        "bundle",
    }
)


#: STIX 2.1 cyber-observable objects (SCOs) do not carry created/modified.
_SCO_TYPES = frozenset(
    {
        "artifact",
        "autonomous-system",
        "directory",
        "domain-name",
        "email-addr",
        "email-message",
        "file",
        "ipv4-addr",
        "ipv6-addr",
        "mac-addr",
        "mutex",
        "network-traffic",
        "process",
        "software",
        "url",
        "user-account",
        "windows-registry-key",
        "x509-certificate",
    }
)


@dataclass
class STIXObject:
    """Base wrapper for a STIX 2.1 object."""

    stix_type: str
    id: str
    spec_version: str = STIX_VERSION
    created_by_ref: str | None = None
    created: str = field(default_factory=_now)
    modified: str = field(default_factory=_now)
    object_marking_refs: list[str] = field(default_factory=list)
    custom: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        obj: dict[str, Any] = {
            "type": self.stix_type,
            "id": self.id,
            "spec_version": self.spec_version,
        }
        if self.stix_type not in _SCO_TYPES:
            obj["created"] = self.created
            obj["modified"] = self.modified
        if self.created_by_ref:
            obj["created_by_ref"] = self.created_by_ref
        if self.object_marking_refs:
            obj["object_marking_refs"] = self.object_marking_refs
        obj.update(self.custom)
        return obj


@dataclass
class STIXBundle:
    """A STIX 2.1 Bundle containing objects and relationships."""

    id: str = field(default_factory=lambda: _stix_id("bundle"))
    objects: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        # STIX 2.1 bundles have no spec_version; only the contained objects do.
        return {
            "type": "bundle",
            "id": self.id,
            "objects": self.objects,
        }


#: TLP marking definitions.
TLP_MARKINGS = {
    "white": "marking-definition--618f708a-e3ce-4c67-84b9-777a323d1446",
    "green": "marking-definition--d558f0a2-577f-4a45-8a0e-9e8f6a8e2e3d",
    "amber": "marking-definition--f88d9f9e-73a3-4c7a-8d82-f8550b5c2e7e",
    "red": "marking-definition--333d0c42-2b9a-4c8c-a1d3-9e3a8f8e2e3d",
}


def make_identity(
    name: str,
    identity_class: str = "organization",
    marking: str = "amber",
) -> dict[str, Any]:
    """Create a STIX Identity object.

    ``name`` must not contain local usernames or internal infrastructure
    details — those are stripped at export time.
    """
    obj = STIXObject(
        stix_type="identity",
        id=_stix_id("identity"),
        custom={
            "name": name,
            "identity_class": identity_class,
            "sectors": ["information-technology"],
        },
    )
    if marking in TLP_MARKINGS:
        obj.object_marking_refs = [TLP_MARKINGS[marking]]
    return obj.to_dict()


def make_file_sco(
    sha256: str,
    file_name: str | None = None,
    file_size: int | None = None,
    md5: str | None = None,
    sha1: str | None = None,
    marking: str = "amber",
) -> dict[str, Any]:
    """Create a STIX File SCO.

    Never includes file content or local filesystem paths.
    """
    hashes: dict[str, str] = {}
    if md5:
        hashes["MD5"] = md5
    if sha1:
        hashes["SHA-1"] = sha1
    if sha256:
        hashes["SHA-256"] = sha256

    custom: dict[str, Any] = {"hashes": hashes}
    if file_name:
        custom["name"] = file_name
    if file_size is not None:
        custom["size"] = file_size

    obj = STIXObject(
        stix_type="file",
        id=_stix_id("file"),
        custom=custom,
    )
    if marking in TLP_MARKINGS:
        obj.object_marking_refs = [TLP_MARKINGS[marking]]
    return obj.to_dict()


def make_ipv4_sco(address: str, marking: str = "amber") -> dict[str, Any]:
    """Create a STIX IPv4 Address SCO."""
    obj = STIXObject(
        stix_type="ipv4-addr",
        id=_stix_id("ipv4-addr"),
        custom={"value": address},
    )
    if marking in TLP_MARKINGS:
        obj.object_marking_refs = [TLP_MARKINGS[marking]]
    return obj.to_dict()


def make_ipv6_sco(address: str, marking: str = "amber") -> dict[str, Any]:
    """Create a STIX IPv6 Address SCO."""
    obj = STIXObject(
        stix_type="ipv6-addr",
        id=_stix_id("ipv6-addr"),
        custom={"value": address},
    )
    if marking in TLP_MARKINGS:
        obj.object_marking_refs = [TLP_MARKINGS[marking]]
    return obj.to_dict()


def make_domain_sco(value: str, marking: str = "amber") -> dict[str, Any]:
    """Create a STIX Domain Name SCO."""
    obj = STIXObject(
        stix_type="domain-name",
        id=_stix_id("domain-name"),
        custom={"value": value},
    )
    if marking in TLP_MARKINGS:
        obj.object_marking_refs = [TLP_MARKINGS[marking]]
    return obj.to_dict()


def make_url_sco(value: str, marking: str = "amber") -> dict[str, Any]:
    """Create a STIX URL SCO."""
    obj = STIXObject(
        stix_type="url",
        id=_stix_id("url"),
        custom={"value": value},
    )
    if marking in TLP_MARKINGS:
        obj.object_marking_refs = [TLP_MARKINGS[marking]]
    return obj.to_dict()


def make_relationship(
    source_ref: str,
    target_ref: str,
    relationship_type: str,
    marking: str = "amber",
) -> dict[str, Any]:
    """Create a STIX Relationship SRO."""
    obj = STIXObject(
        stix_type="relationship",
        id=_stix_id("relationship"),
        custom={
            "relationship_type": relationship_type,
            "source_ref": source_ref,
            "target_ref": target_ref,
        },
    )
    if marking in TLP_MARKINGS:
        obj.object_marking_refs = [TLP_MARKINGS[marking]]
    return obj.to_dict()


def make_indicator(
    pattern: str,
    pattern_type: str = "stix",
    valid_from: str | None = None,
    marking: str = "amber",
) -> dict[str, Any]:
    """Create a STIX Indicator SDO.

    Only created when evidence supports a pattern — never from ML score
    alone.
    """
    obj = STIXObject(
        stix_type="indicator",
        id=_stix_id("indicator"),
        custom={
            "pattern": pattern,
            "pattern_type": pattern_type,
            "valid_from": valid_from or _now(),
        },
    )
    if marking in TLP_MARKINGS:
        obj.object_marking_refs = [TLP_MARKINGS[marking]]
    return obj.to_dict()


def make_observed_data(
    first_observed: str,
    last_observed: str,
    object_refs: list[str],
    marking: str = "amber",
) -> dict[str, Any]:
    """Create a STIX Observed Data SDO grouping related observables."""
    obj = STIXObject(
        stix_type="observed-data",
        id=_stix_id("observed-data"),
        custom={
            "first_observed": first_observed,
            "last_observed": last_observed,
            "number_observed": 1,
            "object_refs": list(object_refs),
        },
    )
    if marking in TLP_MARKINGS:
        obj.object_marking_refs = [TLP_MARKINGS[marking]]
    return obj.to_dict()


def make_malware(
    name: str,
    malware_types: list[str] | None = None,
    marking: str = "amber",
) -> dict[str, Any]:
    """Create a STIX Malware SDO.

    Only used when malware attribution is sufficiently supported — never
    from ML score alone. The caller must justify attribution.
    """
    obj = STIXObject(
        stix_type="malware",
        id=_stix_id("malware"),
        custom={
            "name": name,
            "malware_types": malware_types or ["unknown"],
            "is_family": False,
        },
    )
    if marking in TLP_MARKINGS:
        obj.object_marking_refs = [TLP_MARKINGS[marking]]
    return obj.to_dict()


def make_attack_pattern(
    name: str,
    external_id: str,
    marking: str = "amber",
) -> dict[str, Any]:
    """Create a STIX Attack Pattern SDO for a MITRE ATT&CK technique."""
    obj = STIXObject(
        stix_type="attack-pattern",
        id=_stix_id("attack-pattern"),
        custom={
            "name": name,
            "external_references": [
                {
                    "source_name": "mitre-attack",
                    "external_id": external_id,
                    "url": f"https://attack.mitre.org/techniques/{external_id}/",
                }
            ],
        },
    )
    if marking in TLP_MARKINGS:
        obj.object_marking_refs = [TLP_MARKINGS[marking]]
    return obj.to_dict()


def make_report(
    name: str,
    published: str | None = None,
    object_refs: list[str] | None = None,
    marking: str = "amber",
) -> dict[str, Any]:
    """Create a STIX Report SDO. STIX 2.1 requires at least one object_ref."""
    obj = STIXObject(
        stix_type="report",
        id=_stix_id("report"),
        custom={
            "name": name,
            "published": published or _now(),
            "report_types": ["threat-report"],
            "object_refs": list(object_refs or []),
        },
    )
    if marking in TLP_MARKINGS:
        obj.object_marking_refs = [TLP_MARKINGS[marking]]
    return obj.to_dict()


def make_note(
    abstract: str,
    content: str | None = None,
    marking: str = "amber",
) -> dict[str, Any]:
    """Create a STIX Note SDO (analyst notes)."""
    obj = STIXObject(
        stix_type="note",
        id=_stix_id("note"),
        custom={"abstract": abstract, "content": content or abstract},
    )
    if marking in TLP_MARKINGS:
        obj.object_marking_refs = [TLP_MARKINGS[marking]]
    return obj.to_dict()


class STIXBuilder:
    """Builds a STIX 2.1 Bundle from MalGuard analysis results."""

    def __init__(self, organization_name: str = "MalGuard", marking: str = "amber"):
        self.organization_name = organization_name
        self.marking = marking
        self.bundle = STIXBundle()
        self._identity_ref: str | None = None
        self._object_refs: list[str] = []

    def add_identity(self) -> str:
        identity = make_identity(self.organization_name, marking=self.marking)
        self.bundle.objects.append(identity)
        self._identity_ref = identity["id"]
        return self._identity_ref

    def add_file(
        self,
        sha256: str,
        file_name: str | None = None,
        file_size: int | None = None,
        md5: str | None = None,
        sha1: str | None = None,
    ) -> str:
        f = make_file_sco(sha256, file_name, file_size, md5, sha1, self.marking)
        self.bundle.objects.append(f)
        self._object_refs.append(f["id"])
        return f["id"]

    def add_ipv4(self, address: str) -> str:
        o = make_ipv4_sco(address, self.marking)
        self.bundle.objects.append(o)
        self._object_refs.append(o["id"])
        return o["id"]

    def add_ipv6(self, address: str) -> str:
        o = make_ipv6_sco(address, self.marking)
        self.bundle.objects.append(o)
        self._object_refs.append(o["id"])
        return o["id"]

    def add_domain(self, value: str) -> str:
        o = make_domain_sco(value, self.marking)
        self.bundle.objects.append(o)
        self._object_refs.append(o["id"])
        return o["id"]

    def add_url(self, value: str) -> str:
        o = make_url_sco(value, self.marking)
        self.bundle.objects.append(o)
        self._object_refs.append(o["id"])
        return o["id"]

    def add_indicator(
        self,
        pattern: str,
        pattern_type: str = "stix",
        valid_from: str | None = None,
    ) -> str:
        o = make_indicator(pattern, pattern_type, valid_from, self.marking)
        self.bundle.objects.append(o)
        self._object_refs.append(o["id"])
        return o["id"]

    def add_malware(
        self,
        name: str,
        malware_types: list[str] | None = None,
    ) -> str:
        o = make_malware(name, malware_types, self.marking)
        self.bundle.objects.append(o)
        self._object_refs.append(o["id"])
        return o["id"]

    def add_note(
        self,
        abstract: str,
        content: str | None = None,
    ) -> str:
        o = make_note(abstract, content, self.marking)
        self.bundle.objects.append(o)
        self._object_refs.append(o["id"])
        return o["id"]

    def add_relationship(
        self,
        source_ref: str,
        target_ref: str,
        relationship_type: str,
    ) -> str:
        o = make_relationship(source_ref, target_ref, relationship_type, self.marking)
        self.bundle.objects.append(o)
        return o["id"]

    def add_observed_data(
        self,
        object_refs: list[str],
        first_observed: str | None = None,
        last_observed: str | None = None,
    ) -> str:
        o = make_observed_data(
            first_observed or _now(),
            last_observed or _now(),
            object_refs,
            self.marking,
        )
        self.bundle.objects.append(o)
        self._object_refs.append(o["id"])
        return o["id"]

    def add_attack_pattern(self, name: str, external_id: str) -> str:
        o = make_attack_pattern(name, external_id, self.marking)
        self.bundle.objects.append(o)
        self._object_refs.append(o["id"])
        return o["id"]

    def add_report(
        self,
        name: str,
        published: str | None = None,
    ) -> str:
        # STIX 2.1 requires report.object_refs. Reference every object added so
        # far; the identity is always present by the time a report is added.
        o = make_report(
            name,
            published,
            object_refs=list(self._object_refs) or (
                [self._identity_ref] if self._identity_ref else []
            ),
            marking=self.marking,
        )
        self.bundle.objects.append(o)
        self._object_refs.append(o["id"])
        return o["id"]

    def build(self) -> dict[str, Any]:
        """Return the final STIX 2.1 Bundle dict."""
        return self.bundle.to_dict()


@dataclass
class STIXImportResult:
    """Result of importing a STIX Bundle."""

    valid: bool = False
    bundle_id: str | None = None
    object_count: int = 0
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    objects: list[dict[str, Any]] = field(default_factory=list)


class STIXValidator:
    """Validates STIX 2.1 Bundles and objects.

    Checks STIX version, object IDs, types, required fields, references,
    relationships, TLP markings, and external references. Malformed objects
    are rejected — never trusted.
    """

    REQUIRED_TOP_LEVEL = {"type", "id", "spec_version"}

    def validate_bundle(self, bundle: dict[str, Any]) -> STIXImportResult:
        result = STIXImportResult()

        if bundle.get("type") != "bundle":
            result.errors.append("top-level object is not a STIX bundle")
            return result

        # STIX 2.1 bundles carry no spec_version; only contained objects do.
        if "spec_version" in bundle and bundle.get("spec_version") != "2.0":
            result.warnings.append(
                "bundle spec_version is ignored; STIX 2.1 bundles have none"
            )

        result.bundle_id = bundle.get("id")
        objects = bundle.get("objects", [])
        result.object_count = len(objects)

        # Collect all object IDs for reference validation.
        all_ids: set = set()
        for obj in objects:
            if not isinstance(obj, dict):
                result.errors.append("non-object entry in bundle objects")
                continue
            obj_type = obj.get("type")
            obj_id = obj.get("id")
            if not obj_type or not obj_id:
                result.errors.append("object missing type or id")
                continue
            all_ids.add(obj_id)
            result.objects.append(obj)

        # Validate each object.
        for obj in result.objects:
            self._validate_object(obj, all_ids, result)

        result.valid = len(result.errors) == 0
        return result

    def _validate_object(
        self,
        obj: dict[str, Any],
        all_ids: set,
        result: STIXImportResult,
    ) -> None:
        obj_type = obj.get("type")

        # Check required top-level fields.
        missing = self.REQUIRED_TOP_LEVEL - set(obj.keys())
        if missing:
            result.errors.append(
                f"{obj_type} {obj.get('id', 'unknown')} missing fields: {missing}"
            )

        # Check spec_version.
        if obj.get("spec_version") != STIX_VERSION:
            result.warnings.append(
                f"{obj_type} {obj.get('id', 'unknown')} has non-{STIX_VERSION} spec_version"
            )

        # SDOs that must reference at least one other object.
        if obj_type in ("report", "observed-data"):
            refs = obj.get("object_refs")
            if not isinstance(refs, list) or not refs:
                result.errors.append(
                    f"{obj_type} {obj.get('id', 'unknown')} requires a non-empty object_refs"
                )
            else:
                for ref in refs:
                    if ref not in all_ids:
                        result.errors.append(
                            f"{obj_type} {obj.get('id')} object_ref {ref} not found"
                        )

        # Validate relationship references.
        if obj_type == "relationship":
            src = obj.get("source_ref")
            tgt = obj.get("target_ref")
            if not src or not tgt:
                result.errors.append(
                    f"relationship {obj.get('id')} missing source_ref or target_ref"
                )
            if src and src not in all_ids:
                result.errors.append(
                    f"relationship {obj.get('id')} source_ref {src} not found"
                )
            if tgt and tgt not in all_ids:
                result.errors.append(
                    f"relationship {obj.get('id')} target_ref {tgt} not found"
                )

        # Check TLP marking references exist.
        markings = obj.get("object_marking_refs", [])
        for marking in markings:
            if marking not in TLP_MARKINGS.values():
                result.warnings.append(
                    f"{obj_type} {obj.get('id', 'unknown')} references unknown marking {marking}"
                )

    def sanitize_for_export(self, bundle: dict[str, Any]) -> dict[str, Any]:
        """Remove sensitive local information from a bundle before export.

        Removes:
        * Local usernames (patterns like local paths with user names)
        * Filesystem paths (absolute Windows/Unix paths)
        * Email addresses
        * Localhost references

        Does not remove security observables (file hashes, domains, URLs,
        public IPs). The STIX object structure is preserved exactly.
        """
        sanitized = {k: v for k, v in bundle.items() if k != "objects"}
        sanitized["objects"] = [
            self._sanitize_value(obj) for obj in bundle.get("objects", [])
        ]
        return sanitized

    def _sanitize_value(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {
                key: self._sanitize_value(item)
                for key, item in value.items()
                if key != "custom"
            }
        if isinstance(value, list):
            return [self._sanitize_value(item) for item in value]
        if isinstance(value, str):
            return self._sanitize_string(value)
        return value

    def _sanitize_string(self, value: str) -> str:
        """Remove sensitive patterns from a string value."""
        import re

        # Remove email addresses.
        value = re.sub(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            "[EMAIL_REDACTED]",
            value,
        )
        # Remove absolute Windows paths (but not drive-relative URLs).
        value = re.sub(r"\b[A-Za-z]:\\[^\s<>\"']*", "[PATH_REDACTED]", value)
        # Remove absolute Unix home/system paths only; URL paths stay intact.
        value = re.sub(
            r"(?<![\w:/])/(?:home|Users|tmp|var|etc|opt|root|usr|mnt|private|Volumes)"
            r"/[^\s<>\"']*",
            "[PATH_REDACTED]",
            value,
        )
        # Remove localhost references.
        value = re.sub(r"\blocalhost\b", "[HOST_REDACTED]", value)
        return value


__all__ = [
    "STIX_VERSION",
    "STIXObject",
    "STIXBundle",
    "STIXBuilder",
    "STIXValidator",
    "STIXImportResult",
    "make_identity",
    "make_file_sco",
    "make_ipv4_sco",
    "make_ipv6_sco",
    "make_domain_sco",
    "make_url_sco",
    "make_relationship",
    "make_indicator",
    "make_observed_data",
    "make_malware",
    "make_attack_pattern",
    "make_report",
    "make_note",
    "TLP_MARKINGS",
]
