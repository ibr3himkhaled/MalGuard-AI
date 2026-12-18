"""What counts as a model sidecar, and what a model directory therefore contains.

The defect this module exists to prevent
---------------------------------------
A model directory is a *directory*, not a registry. ``experiments/`` in this
repository holds roughly thirty JSON files: sidecars, ``metrics.json``,
``evaluation.json``, ``provenance.json``, ``corpus-audit.json``, paired-comparison
files, and CI output. Reading ``*.json`` and asking "does this look like a model?"
turned every one of those into a phantom model labelled ``None vNone``, which then
appeared in routing refusal messages as a model "contract-bound to ''". An
operator debugging why a Win64 upload was refused was being shown noise generated
by the debug tool.

A third failure mode is worse than noise. Three sidecars in ``experiments/`` are
real, well-shaped, hash-bound models named ``pe_opt``, ``pe_partial`` and
``pe_unit`` from earlier sprints, whose artifacts are 320-byte and 3.8 KB stubs.
``pe_opt`` is marked ``is_active: true`` for the ``pe`` contract. Every one of them
passes a shape check, so a shape check alone would put a stub in the routing path.
The rules below are ordered so a stub is *rejected with a reason* rather than
either silently accepted or silently ignored: it is present enough to be worth an
explanation, and the explanation is the point.

The rules, in order
------------------
#. **Name.** The file must be ``<name>_v<version>.json`` beside a ``.joblib`` of
   the same stem. This alone rejects ``metrics.json``, ``corpus-audit.json`` and
   every other record in the directory -- and it is checked *first*, before the
   contents are parsed, so an unrelated file is never even opened as a model.
#. **Shape.** The registry's own keys must be present, with the right types.
#. **Artifact.** The ``.joblib`` must exist. A sidecar naming a missing artifact is
   a broken registration, not an inactive model.
#. **Binding.** The sidecar's ``provenance.artifact_sha256`` must match the
   artifact on disk. This is what makes a sidecar a statement *about a specific
   file*; without it, an artifact swapped underneath a sidecar is undetectable.
#. **Capability.** ``supported_pe_subtypes`` must parse into real subtypes. A
   ``pe``-scoped model with no subtype declaration is refused, because an
   unmeasured model that answers every PE upload is the original defect.

Nothing here loads a model. The random forest in this repository is 1.4 GB and a
capability audit must never pay for a tree load.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from malguard.ml.pe_subtypes import SubtypeRoutingError, parse_supported_subtypes
from malguard.ml.provenance import sha256_file

logger = logging.getLogger(__name__)

__all__ = [
    "DiscoveredModel",
    "DiscoveryResult",
    "SIDECAR_KEYS",
    "discover",
    "is_sidecar_name",
    "read_sidecar",
    "sidecar_violations",
]

#: Keys the registry itself writes. Presence of all of them is what distinguishes a
#: sidecar from the other records stored in a model directory.
SIDECAR_KEYS = frozenset(
    {"name", "version", "model_type", "target_analyzer", "feature_names"}
)

#: ``<name>_v<version>``, the naming rule :meth:`ModelRegistry.register` writes.
#: Anchored at both ends and required to be followed by a digit, so the roughly
#: thirty non-sidecar JSON records in ``experiments/`` are rejected on sight:
#:
#: ``metrics.json``, ``corpus-audit.json``
#:     No ``_v`` separator at all.
#: ``arm-v1_0_0.json``, ``paired-control-vs-v1_0_0.json``
#:     Contain ``-v1``, not ``_v1``. The separator must be an underscore, and
#:     because the name part may not contain a hyphen, the match cannot start
#:     anywhere but the beginning of the stem.
#: ``win32_candidate_v0.1.0.json``
#:     Accepted. Underscores are legal in a model name, and a multi-part version is
#:     written by the registry as-is -- restricting the name to alphanumerics would
#:     have excluded the one real PE sidecar in the repository.
#: A leading digit is legal: the 7Z candidate is named ``7z_candidate``.
_SIDECAR_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_]*_v[0-9][0-9A-Za-z.]*$")

#: Dedicated candidates (APK, PowerShell) live in ``models/`` too, but their
#: sidecars are validated by their dedicated adapters and are not generic
#: registry models: they carry no ``provenance.artifact_sha256`` binding.
_DEDICATED_SIDECAR_NAME = re.compile(r"^(?:apk_candidate|powershell_candidate)_v[0-9]")

#: Rejection reasons, as stable strings. Callers and tests match on these, so they
#: are part of this module's contract rather than free-form prose.
NOT_SIDECAR_NAME = "not-a-sidecar-name"
INVALID_SHAPE = "invalid-sidecar-shape"
MISSING_ARTIFACT = "missing-artifact"
HASH_MISMATCH = "artifact-hash-mismatch"
UNBOUND_ARTIFACT = "artifact-not-bound"
INVALID_CAPABILITY = "invalid-capability-declaration"


@dataclass(frozen=True)
class DiscoveredModel:
    """One accepted sidecar and the capability record its own file supports."""

    path: Path
    sidecar: Mapping[str, Any]
    artifact: Path
    artifact_sha256: str
    directory_kind: str

    @property
    def name(self) -> str:
        return str(self.sidecar.get("name") or "")

    @property
    def version(self) -> str:
        return str(self.sidecar.get("version") or "")

    @property
    def label(self) -> str:
        """``name vversion``.

        Used as the routing identity rather than a path or a filename, so two
        versions of one family are distinguishable and a model found in a different
        directory selects identically.
        """
        return f"{self.name} v{self.version}"

    @property
    def contract(self) -> str:
        return str(self.sidecar.get("target_analyzer") or "")

    def capability(self):
        """This model's capability record, read from this sidecar only."""
        from malguard.ml.capability import ModelCapability

        return ModelCapability.from_sidecar(self.sidecar, artifact_state="verified")


@dataclass(frozen=True)
class DiscoveryResult:
    """Accepted models and the reason every rejected file was rejected."""

    models: tuple[DiscoveredModel, ...] = ()
    rejected: tuple[tuple[Path, str, str], ...] = ()

    @property
    def labels(self) -> tuple[str, ...]:
        return tuple(m.label for m in self.models)

    def rejected_paths(self) -> tuple[Path, ...]:
        return tuple(path for path, _, _ in self.rejected)

    def reasons_for(self, path: Path) -> tuple[str, ...]:
        return tuple(reason for p, reason, _ in self.rejected if p == path)

    def by_label(self, label: str) -> DiscoveredModel | None:
        for model in self.models:
            if model.label == label:
                return model
        return None


def is_sidecar_name(path: Path) -> bool:
    """Whether ``path`` is named like a model sidecar at all.

    Checked before the file is opened. This is the rule that makes
    ``experiments/metrics.json`` cheap to ignore rather than expensive to
    misclassify. Dedicated APK/PowerShell sidecars are discovered by their
    dedicated adapters, not the generic registry.
    """
    return (
        path.suffix == ".json"
        and not _DEDICATED_SIDECAR_NAME.match(path.name)
        and bool(_SIDECAR_NAME.match(path.stem))
    )


def read_sidecar(path: Path) -> Mapping[str, Any] | None:
    """Parse a sidecar, or ``None`` if it is unreadable or not a JSON object.

    Never raises: a corrupt file in a model directory must not take down the
    inference service. The reason is recorded by the caller as
    :data:`INVALID_SHAPE`.
    """
    try:
        meta = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return meta if isinstance(meta, dict) else None


def sidecar_violations(
    meta: Mapping[str, Any],
    *,
    artifact: Path | None = None,
    verify_digest: bool = True,
) -> tuple[str, ...]:
    """Every reason ``meta`` is not an acceptable model sidecar. Empty is a pass.

    Split out from :func:`discover` so the rules are testable one at a time, and so
    a caller holding a sidecar in memory (a registration, an API response) can ask
    the same question without inventing a filename for it.
    """
    problems: list[str] = []

    missing = SIDECAR_KEYS - set(meta)
    if missing:
        problems.append(f"{INVALID_SHAPE}: missing {sorted(missing)}")
    if not isinstance(meta.get("feature_names"), list):
        problems.append(f"{INVALID_SHAPE}: feature_names is not a list")
    for key in ("name", "version", "model_type", "target_analyzer"):
        value = meta.get(key)
        if not isinstance(value, str) or not value.strip():
            problems.append(f"{INVALID_SHAPE}: {key} is not a non-empty string")

    contract = str(meta.get("target_analyzer") or "").lower()
    declared = meta.get("supported_pe_subtypes")
    if declared is not None:
        try:
            parsed = parse_supported_subtypes(declared)
        except (ValueError, SubtypeRoutingError) as exc:
            problems.append(f"{INVALID_CAPABILITY}: {exc}")
        else:
            # An explicit empty list and an absent key are the same claim -- "this
            # model covers no PE subtype" -- so they are refused the same way.
            # Distinguishing them would mean a stub could join the routing path by
            # writing ``supported_pe_subtypes: []`` instead of leaving the key out,
            # which is a way to defeat the rule rather than to satisfy it.
            if not parsed:
                problems.append(
                    f"{INVALID_CAPABILITY}: a pe-scoped model declares no subtype; "
                    "an empty declaration is not a coverage claim"
                )
    elif contract == "pe":
        # A PE-scoped model with no subtype declaration cannot be routed: there is
        # no subtype it has been shown to cover. Refusing at discovery means the
        # reason appears in the audit rather than as a silent abstention later.
        problems.append(
            f"{INVALID_CAPABILITY}: a pe-scoped model must declare "
            "supported_pe_subtypes; undeclared means unmeasured"
        )

    if artifact is not None:
        if not artifact.exists():
            problems.append(f"{MISSING_ARTIFACT}: {artifact.name} does not exist")
        elif verify_digest:
            recorded = (meta.get("provenance") or {}).get("artifact_sha256")
            if not recorded:
                problems.append(
                    f"{UNBOUND_ARTIFACT}: the sidecar records no "
                    "provenance.artifact_sha256, so it is not bound to this artifact"
                )
            elif recorded != sha256_file(artifact):
                problems.append(
                    f"{HASH_MISMATCH}: the sidecar records {str(recorded)[:16]}... "
                    f"but {artifact.name} is {sha256_file(artifact)[:16]}..."
                )

    return tuple(problems)


def discover(
    directories: "list[Path] | tuple[Path, ...]",
    *,
    verify_digests: bool = True,
    kinds: Mapping[Path, str] | None = None,
) -> DiscoveryResult:
    """Read every model sidecar in ``directories``.

    ``kinds`` maps a directory to a label recorded on each model (``"production"``,
    ``"experimental"``), used for reporting. Directories are visited in the order
    given and results are sorted by ``(name, version)``, so the same directories
    always yield the same order regardless of filesystem enumeration order --
    ordering is a property of the models, not of the disk.
    """
    accepted: list[DiscoveredModel] = []
    rejected: list[tuple[Path, str, str]] = []
    seen_artifacts: set[Path] = set()
    claimed: dict[str, Path] = {}

    for directory in directories:
        directory = Path(directory)
        kind = (kinds or {}).get(directory, directory.name)
        if not directory.is_dir():
            logger.warning("model directory %s does not exist; skipped", directory)
            continue
        for meta_path in sorted(directory.glob("*.json")):
            if not is_sidecar_name(meta_path):
                # The cheap rule. Recorded at debug level because it is the normal
                # outcome for the ~25 non-sidecar JSON files in experiments/.
                logger.debug("not a model sidecar by name, ignored: %s", meta_path)
                continue
            meta = read_sidecar(meta_path)
            if meta is None:
                rejected.append((meta_path, INVALID_SHAPE, "unreadable or not a JSON object"))
                continue
            artifact = meta_path.with_suffix(".joblib")
            problems = sidecar_violations(
                meta, artifact=artifact, verify_digest=verify_digests
            )
            if problems:
                for problem in problems:
                    code, _, detail = problem.partition(": ")
                    rejected.append((meta_path, code, detail))
                logger.info(
                    "model sidecar %s rejected: %s", meta_path.name, "; ".join(problems)
                )
                continue

            resolved = artifact.resolve()
            if resolved in seen_artifacts:
                other = claimed.get(str(resolved), meta_path)
                rejected.append((
                    meta_path,
                    INVALID_SHAPE,
                    f"the same artifact is already registered by {other.name}",
                ))
                continue

            model = DiscoveredModel(
                path=meta_path,
                sidecar=meta,
                artifact=artifact,
                artifact_sha256=sha256_file(artifact),
                directory_kind=kind,
            )
            # Two sidecars claiming one label is ambiguous by construction, since
            # the label is the routing identity. Refuse the later one rather than
            # let discovery order decide which wins.
            if model.label in claimed:
                rejected.append((
                    meta_path,
                    INVALID_SHAPE,
                    f"model id {model.label!r} is already registered by "
                    f"{claimed[model.label].name}",
                ))
                continue
            claimed[model.label] = meta_path
            seen_artifacts.add(resolved)
            accepted.append(model)

    accepted.sort(key=lambda m: (m.name, m.version))
    rejected.sort(key=lambda item: (str(item[0]), item[1]))
    return DiscoveryResult(models=tuple(accepted), rejected=tuple(rejected))
