from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast

import joblib

from config.settings import settings
from malguard.common.utils.file_utils import safe_ensure_dir
from malguard.core.exceptions import ModelIntegrityError
from malguard.ml.capability import InvalidActivationMetadata, parse_is_active
from malguard.ml.enforcement import EnforcementDecision, decide_enforcement
from malguard.ml.pe_subtypes import parse_supported_subtypes
from malguard.ml.provenance import sha256_bytes, sha256_file, verify_binding
from malguard.ml.threshold import calibration_status, resolve_threshold


class ModelRegistrationError(RuntimeError):
    """A registration was refused. Never caught silently by callers."""


#: Fields a production registration must carry. A model whose provenance cannot
#: answer "which data, which config, which evaluation" cannot be audited, and an
#: unauditable model in the production directory is worse than no model: it looks
#: like evidence.
REQUIRED_PROVENANCE = (
    "dataset_manifest_digest",
    "training_config",
    "evaluation_report",
    "trained_at",
    "random_seed",
    "feature_schema_sha256",
)

#: Registration refuses to write here unless explicitly told it may. Keeps
#: experiment output out of the directory the inference service reads from.
PRODUCTION_DIRNAME = "models"
EXPERIMENT_DIRNAME = "experiments"

#: Parsed sidecar listings, keyed by resolved model directory. Shared by every
#: registry instance on purpose: ``/api/v1/models/`` and ``/api/v1/health`` each
#: build their own registry, and both must see the same cached listing rather
#: than re-reading twenty sidecars apiece.
_INVENTORY_CACHE: dict[str, tuple[tuple[float, int], list[dict[str, Any]]]] = {}
_INVENTORY_LOCK = threading.Lock()

#: A model name or version becomes part of a filename. Reject anything that is not
#: a plain identifier so a request cannot walk out of the registry directory with
#: ``../`` or a path separator. This is a boundary check, not an identity check.
_SAFE_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

#: Values that may be requested as a PE subtype. Kept here rather than importing
#: the taxonomy so this module's identity checks stay independent of routing.
_MAX_SUBTYPE_LEN = 64


class ModelLifecycleError(RuntimeError):
    """A lifecycle operation was refused or could not be verified.

    ``code`` and ``http_status`` exist so the API can map a refusal to an honest
    status without parsing a message. ``identity`` is the request that failed, not
    a claim about what changed: by the time this is raised no successful transition
    is being reported.
    """

    code = "model_lifecycle_error"
    http_status = 400

    def __init__(self, detail: str, *, identity: "ModelIdentity | None" = None) -> None:
        super().__init__(detail)
        self.detail = detail
        self.identity = identity

    def as_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "detail": self.detail,
            "identity": self.identity.as_dict() if self.identity else None,
        }


class ModelPathError(ModelLifecycleError):
    code = "unsafe_model_path"
    http_status = 400


class ModelNotFoundError(ModelLifecycleError):
    code = "model_not_found"
    http_status = 404


class ModelIdentityMismatchError(ModelLifecycleError):
    code = "model_identity_mismatch"
    http_status = 409


class ModelIntegrityVerificationError(ModelLifecycleError):
    code = "model_integrity_failed"
    http_status = 422


class ModelDeactivationAmbiguousError(ModelLifecycleError):
    code = "ambiguous_deactivation"
    http_status = 409


class ModelPersistenceError(ModelLifecycleError):
    code = "model_persistence_failed"
    http_status = 500


@dataclass(frozen=True)
class ModelIdentity:
    """The exact model a lifecycle operation is allowed to touch.

    Every field except ``name``/``version``/``target_analyzer`` is optional so the
    caller can assert exactly as much identity as it has evidence for. When a field
    *is* supplied it must agree with the sidecar and the artifact; a disagreement is
    a refusal, never a silent fallback to another version.
    """

    name: str
    version: str
    target_analyzer: str | None = None
    artifact_sha256: str | None = None
    sidecar_sha256: str | None = None
    schema_id: str | None = None
    contract_schema_id: str | None = None
    feature_count: int | None = None
    supported_pe_subtypes: tuple[str, ...] = ()

    def normalised(self) -> "ModelIdentity":
        return ModelIdentity(
            name=self.name.strip(),
            version=self.version.strip(),
            target_analyzer=(
                self.target_analyzer.strip().lower()
                if self.target_analyzer is not None
                else None
            ),
            artifact_sha256=(
                self.artifact_sha256.strip().lower()
                if self.artifact_sha256 is not None
                else None
            ),
            sidecar_sha256=(
                self.sidecar_sha256.strip().lower()
                if self.sidecar_sha256 is not None
                else None
            ),
            schema_id=self.schema_id.strip() if self.schema_id is not None else None,
            contract_schema_id=(
                self.contract_schema_id.strip()
                if self.contract_schema_id is not None
                else None
            ),
            feature_count=self.feature_count,
            supported_pe_subtypes=tuple(
                sorted({s.strip().lower() for s in self.supported_pe_subtypes if s.strip()})
            ),
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "target_analyzer": self.target_analyzer,
            "artifact_sha256": self.artifact_sha256,
            "sidecar_sha256": self.sidecar_sha256,
            "schema_id": self.schema_id,
            "contract_schema_id": self.contract_schema_id,
            "feature_count": self.feature_count,
            "supported_pe_subtypes": list(self.supported_pe_subtypes),
        }


@dataclass(frozen=True)
class ModelLifecycleResult:
    """What actually happened, after reading the persisted state back."""

    action: str
    status: str
    identity: ModelIdentity
    active: bool
    verified: bool
    changed: tuple[str, ...] = field(default_factory=tuple)
    detail: str = ""
    sidecar_path: str | None = None
    previous_active: bool | None = None

    @property
    def ok(self) -> bool:
        return self.verified and self.status in {
            "activated",
            "already_active",
            "deactivated",
            "already_inactive",
            "staged",
            "already_staged",
        }

    def as_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "status": self.status,
            "ok": self.ok,
            "identity": self.identity.as_dict(),
            "active": self.active,
            "previous_active": self.previous_active,
            "verified": self.verified,
            "changed": list(self.changed),
            "detail": self.detail,
            "sidecar_path": self.sidecar_path,
        }


def _safe_identifier(value: Any, field_name: str) -> str:
    text = str(value or "").strip()
    if (
        not text
        or not _SAFE_IDENTIFIER.match(text)
        or ".." in text
        or "/" in text
        or "\\" in text
    ):
        raise ModelPathError(
            f"{field_name} {value!r} is not a safe model identifier; expected a "
            "name or version containing only letters, digits, '.', '_' or '-'"
        )
    return text


def _normalise_subtype(value: Any) -> str:
    text = str(value or "").strip().lower()
    if (
        not text
        or len(text) > _MAX_SUBTYPE_LEN
        or not _SAFE_IDENTIFIER.match(text)
    ):
        raise ModelIdentityMismatchError(
            f"PE subtype {value!r} is not a plain identifier"
        )
    return text


def _sidecar_digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Replace ``path`` atomically with ``payload``.

    The temporary file is created in the same directory so ``os.replace`` is a
    rename rather than a cross-device copy. ``fsync`` before the replace means a
    crash leaves the old *or* the new file, never a half-written one. Windows has no
    directory fsync; that residual limitation is documented in the remediation
    report rather than silently assumed away.
    """
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(payload, indent=2))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


class ModelRecord:
    def __init__(
        self,
        name: str,
        version: str,
        model_type: str,
        target_analyzer: str,
        model: Any,
        feature_names: list[str],
        metrics: dict[str, float] | None = None,
        file_path: str = "",
        provenance: dict[str, Any] | None = None,
        supported_pe_subtypes: tuple[str, ...] = (),
        sidecar: dict[str, Any] | None = None,
    ) -> None:
        self.name = name
        self.version = version
        self.model_type = model_type
        self.target_analyzer = target_analyzer
        self.model = model
        self.feature_names = feature_names
        self.metrics = metrics or {}
        self.file_path = file_path
        #: M8 evidence metadata: schema id, artifact digest, per-metric
        #: evidence class. Absent on sidecars written before M8.
        self.provenance = provenance or {}
        #: The sidecar's own serving declarations. ``sidecar`` is the full
        #: metadata block; the fields below are the subset every serving path
        #: needs, read once here so they cannot drift between callers.
        meta = sidecar or {}
        declaration = resolve_threshold(meta, provenance=self.provenance)
        self.threshold: float | None = declaration.value
        self.threshold_source: str = declaration.source
        self.calibration_status: str = calibration_status(self.provenance)
        self.is_active: bool = False
        if meta:
            try:
                self.is_active = bool(parse_is_active(meta))
            except InvalidActivationMetadata:
                # Invalid activation metadata is not "active". Serving will
                # still refuse; this flag only feeds the enforcement decision.
                self.is_active = False
        self.report_only: bool = meta.get("report_only") is True
        self.experimental: bool = bool(
            meta.get("experimental") or meta.get("experimental_candidate")
        )
        self.evidence_class: str = str(
            self.provenance.get("worst_evidence_class") or ""
        )
        self.enforcement: EnforcementDecision = decide_enforcement(
            meta,
            evidence_class=self.evidence_class,
            is_active=self.is_active,
        )
        #: PE subtypes this model was trained and measured on (PE Sprint 2).
        #:
        #: **Empty means "not declared", which routing treats as "supports
        #: nothing"** -- not as "supports everything". A PE model registered
        #: without this is a PE model nobody measured, and the safe default for
        #: an unmeasured model is the one that refuses rather than the one that
        #: guesses. Non-PE models (the universal contract) carry no subtypes and
        #: are exempt from the check.
        self.supported_pe_subtypes: tuple[str, ...] = tuple(supported_pe_subtypes)

    @property
    def declares_pe_capability(self) -> bool:
        """Whether this model carries a PE subtype declaration at all."""
        return bool(self.supported_pe_subtypes)

    @property
    def worst_evidence_class(self) -> str:
        """The weakest evidence class among this model's metrics."""
        return self.provenance.get("worst_evidence_class", "unprovenanced")

    def metric_evidence(self, metric: str) -> str | None:
        """Evidence class for one metric, or None if unrecorded."""
        entry = (self.provenance.get("metrics") or {}).get(metric)
        return entry.get("evidence_class") if entry else None

    def get_feature_importance(self) -> dict[str, float]:
        """Global feature importances, named by this record's contract.

        Two artifact shapes reach here. The three shipped production models are
        **raw** estimators (``XGBClassifier``, ``RandomForestClassifier``, ...),
        which carry ``feature_importances_``/``coef_`` themselves. A model trained
        through this repository's wrappers is a ``BaseModelWrapper`` holding its
        estimator on ``.model``, and carries neither attribute.

        Introspecting the wrapper directly returned ``{}`` for every wrapped model.
        That is not an empty-importance result, it is a reader looking in the wrong
        place -- and it reads as one, so a model with strong feature signal would
        have been published with no key explanation at all. Unwrapping first is the
        same idiom :meth:`MLEngine.predict` already uses for the local explainer,
        so there is one rule for "where does the estimator live" rather than two.
        """
        estimator = getattr(self.model, "model", self.model)
        if hasattr(estimator, "feature_importances_"):
            importances = estimator.feature_importances_
        elif hasattr(estimator, "coef_"):
            coef = estimator.coef_
            importances = coef[0] if getattr(coef, "ndim", 1) > 1 else coef
        else:
            return {}
        return {
            name: float(imp)
            for name, imp in zip(self.feature_names, importances)
        }

    def predict(self, X):
        return self.model.predict(X)

    def predict_proba(self, X):
        return self.model.predict_proba(X)


class ModelRegistry:
    def __init__(
        self,
        model_dir: Path | None = None,
        *,
        production: bool | None = None,
        create: bool = True,
    ) -> None:
        self.model_dir = model_dir or settings.model_path
        #: ``create=False`` is for read-only roots (the experimental mount). A
        #: missing root must become a precise availability error at the call site,
        #: not a failed ``mkdir`` during service construction.
        if create:
            safe_ensure_dir(self.model_dir)
        self._cache: dict[str, ModelRecord] = {}
        #: Whether this registry writes where the inference service reads. When
        #: None, inferred from the directory name - which is a guess, so callers
        #: that know better should say so explicitly rather than relying on it.
        self._production = production

    def is_production_dir(self) -> bool:
        """True when this registry writes where the inference service reads."""
        if self._production is not None:
            return bool(self._production)
        try:
            return self.model_dir.resolve().name.lower() == PRODUCTION_DIRNAME
        except OSError:  # pragma: no cover - unresolvable path
            return False

    def _clear_caches(self) -> None:
        """Drop the loaded records and the cached sidecar listing together.

        Every lifecycle change goes through here, because the listing is keyed
        on the directory: a write that changes a sidecar's contents without
        adding or removing a file would otherwise keep serving the old copy.
        """
        self._cache.clear()
        self._invalidate_inventory()

    def _invalidate_inventory(self) -> None:
        try:
            root = str(self.model_dir.resolve())
        except OSError:  # pragma: no cover - unresolvable root
            return
        with _INVENTORY_LOCK:
            _INVENTORY_CACHE.pop(root, None)

    def _inventory_key(self) -> tuple[str, tuple[float, int]] | None:
        """The directory this registry reads, plus a cheap fingerprint of it.

        The fingerprint is the directory's mtime and its JSON file count:
        creating, deleting or renaming a sidecar changes both, so a sidecar
        added by hand still appears on the next request. Editing a sidecar in
        place changes neither, which is why every write this registry makes
        clears the cached listing explicitly, and why a restart is still the
        reliable way to pick up a sidecar edited by hand.
        """
        try:
            root = str(self.model_dir.resolve())
            stat = self.model_dir.stat()
            count = sum(1 for _ in self.model_dir.glob("*.json"))
        except OSError:
            return None
        return (root, (stat.st_mtime, count))

    def refresh(self) -> None:
        """Drop this registry's loaded-model cache.

        Only the *loaded records* are cached here; capability and activation are
        read from the sidecars on every scan. Clearing this is therefore necessary
        but not sufficient to make a running ``InferenceService`` observe a
        lifecycle change -- :meth:`InferenceService.refresh` clears the routing
        snapshot too. Both are documented as a pair.
        """
        self._clear_caches()

    def validate_registration(
        self,
        *,
        name: str,
        version: str,
        feature_names: list[str],
        provenance: dict[str, Any],
    ) -> list[str]:
        """What is missing before this model may be registered. Empty is a pass.

        Returned as a list rather than raised so a caller can print the gaps
        and a training script can choose to stop; :meth:`register` raises.
        """
        gaps: list[str] = []
        if not name.strip():
            gaps.append("name is empty")
        if not version.strip():
            gaps.append("version is empty")
        if not feature_names:
            gaps.append("feature_names is empty")
        if len(set(feature_names)) != len(feature_names):
            gaps.append("feature_names contains duplicates")

        for field_name in REQUIRED_PROVENANCE:
            if not provenance.get(field_name):
                gaps.append(f"provenance.{field_name} not recorded")

        # A schema digest that disagrees with the names it claims to describe
        # means the sidecar and the vectoriser disagree about the input shape.
        declared = provenance.get("feature_schema_sha256")
        actual = hashlib.sha256("\n".join(feature_names).encode("utf-8")).hexdigest()
        if declared and declared not in (actual, actual[:16]):
            gaps.append(
                f"provenance.feature_schema_sha256 {declared!r} does not match the "
                f"feature_names digest {actual[:16]!r}"
            )

        eval_report = provenance.get("evaluation_report")
        if isinstance(eval_report, dict) and not eval_report.get("dataset_identity"):
            gaps.append(
                "provenance.evaluation_report has no dataset_identity, so the "
                "metrics cannot be tied to the data they were measured on"
            )
        return gaps

    def register(
        self,
        model: Any,
        name: str,
        version: str,
        model_type: str,
        target_analyzer: str,
        feature_names: list[str],
        metrics: dict[str, float] | None = None,
        activate: bool = False,
        *,
        provenance: dict[str, Any] | None = None,
        overwrite: bool = False,
        require_full_provenance: bool = True,
        supported_pe_subtypes: Any = None,
    ) -> ModelRecord:
        """Write a model and its sidecar. Refuses to clobber what already exists.

        Three protections, each of which exists because its absence has already
        cost this project something:

        1. **No silent overwrite.** An existing ``<name>_v<version>`` pair is
           never replaced unless ``overwrite=True``, and even then a model that
           is currently active is refused outright - the inference service is
           reading it. A retrained model gets a new version.
        2. **Provenance or nothing.** In the production directory a registration
           must carry every field in :data:`REQUIRED_PROVENANCE`. Recording a
           metric with nothing tying it to a dataset is how the current
           sidecars ended up quoting figures nobody can reproduce.
        3. **No activation here.** ``activate=True`` is rejected; activation is a
           separate, explicit call. Registering and going live are different
           decisions and should not share one flag.
        """
        filename = f"{name}_v{version}.joblib"
        model_path = self.model_dir / filename
        metadata_path = model_path.with_suffix(".json")

        if model_path.exists() or metadata_path.exists():
            if not overwrite:
                raise ModelRegistrationError(
                    f"{filename} already exists in {self.model_dir}. Registering "
                    f"would replace an artifact whose metrics are published in the "
                    f"API and dashboard. Use a new version, or pass overwrite=True "
                    f"if you are certain this is the same model lineage."
                )
            if self._is_active(name, version):
                raise ModelRegistrationError(
                    f"{name} v{version} is currently active for its analyzer. "
                    f"Overwriting it would change served predictions without any "
                    f"record of the change. Activate a different version first."
                )

        prov = dict(provenance or {})
        if self.is_production_dir() and require_full_provenance:
            gaps = self.validate_registration(
                name=name, version=version,
                feature_names=feature_names, provenance=prov,
            )
            if gaps:
                raise ModelRegistrationError(
                    f"refusing to register {name} v{version} into the production "
                    f"model directory with incomplete provenance: "
                    + "; ".join(gaps)
                    + ". Register into an experimental directory instead, or "
                    "record the missing fields."
                )

        if activate:
            raise ModelRegistrationError(
                "register(activate=True) is refused: activation is a separate "
                "decision. Call activate(name, version, target_analyzer) "
                "explicitly once the model has been reviewed."
            )

        # Normalise and range-check the PE capability declaration before anything
        # is written, so a typo like "Win64" or "dotnet64" fails at registration
        # rather than silently producing a model that refuses every PE upload.
        subtype_values: tuple[str, ...] = ()
        if supported_pe_subtypes is not None or target_analyzer == "pe":
            try:
                parsed = parse_supported_subtypes(supported_pe_subtypes)
            except ValueError as exc:
                raise ModelRegistrationError(
                    f"refusing to register {name} v{version}: {exc}"
                ) from exc
            if target_analyzer == "pe" and not parsed:
                raise ModelRegistrationError(
                    f"refusing to register PE model {name} v{version} with no "
                    "supported_pe_subtypes. A PE model must declare which PE "
                    "subtypes it was trained and evaluated on, otherwise routing "
                    "cannot tell a Win64 upload from a .NET one and will either "
                    "misroute it or refuse every PE. Pass the subtypes your "
                    "evaluation actually covered."
                )
            subtype_values = tuple(s.value for s in parsed)

        joblib.dump(model, str(model_path))

        # Provenance is recorded at write time, not bolted on later. The digest
        # is of the artifact we just wrote, so a freshly registered model is
        # bound from birth; without this, `register()` produces a sidecar that
        # quotes metrics with nothing tying them to the file beside them.
        #
        # Metrics supplied by the caller are class C by definition: they are a
        # training-time record nobody has independently reproduced. Saying so up
        # front is what stops them silently reading as verified.
        recorded = metrics or {}
        ev_report = prov.get("evaluation_report")
        artifact_digest = sha256_file(model_path)

        # Fields this method owns. A caller's provenance block may *add* to the
        # record, but it may not restate what the registry just measured: the
        # digest of the artifact beside the sidecar, the feature count read off
        # the column list, and the schema digest of that same list.
        #
        # This was not hypothetical. `register_win32_candidate.py` re-registers a
        # training bundle as a servable wrapper, so it legitimately carries the
        # *source* artifact's digest in its provenance. Because `artifact_sha256`
        # was not in the exclusion set, the caller's stale digest overwrote the
        # freshly computed one through `**extra`, and the live Win32 candidate was
        # left failing `verify_binding` -- the one check that makes a sidecar
        # trustworthy. A conflicting claim is now an error naming both digests
        # rather than a silent overwrite.
        computed: dict[str, str | int] = {
            "artifact_sha256": artifact_digest,
            "n_features": len(feature_names),
            "schema_id": hashlib.sha256(
                "\n".join(feature_names).encode("utf-8")
            ).hexdigest()[:16],
        }
        claimed_artifact = prov.get("artifact_sha256")
        if claimed_artifact and claimed_artifact != artifact_digest:
            raise ModelRegistrationError(
                f"refusing to register {name} v{version}: the provenance block "
                f"records artifact_sha256 {str(claimed_artifact)[:16]}... but the "
                f"artifact just written is {artifact_digest[:16]}... . Those are "
                f"different files. If the caller's digest describes a *source* "
                f"artifact this one was derived from, record it as "
                f"source_artifact_sha256 instead; provenance.artifact_sha256 names "
                f"the file next to this sidecar and nothing else."
            )

        extra = {k: v for k, v in prov.items()
                 if k not in ("metrics", "defects", "to_reach_a",
                              "evaluation_report", "split_description",
                              "worst_evidence_class", *computed)}
        provenance_block: dict[str, Any] = {
            "artifact_sha256": artifact_digest,
            "n_features": computed["n_features"],
            "schema_id": computed["schema_id"],
            "split_description": prov.get("split_description", "not recorded"),
            "worst_evidence_class": prov.get(
                "worst_evidence_class", "D" if not recorded else "C"
            ),
            "defects": prov.get("defects") or [
                "metrics recorded at registration time; never independently "
                "reproduced"
            ],
            "to_reach_a": prov.get("to_reach_a") or [
                "run scripts/evaluation/evaluate_model.py against a split "
                "whose definition and digest are recorded in-repo"
            ],
            "metrics": prov.get("metrics") or {
                key: {
                    "value": value,
                    "evidence_class": "C",
                    "scope": "not recorded",
                    "evidence": None,
                    "note": "recorded at registration; not independently reproduced",
                }
                for key, value in recorded.items()
            },
            **extra,
        }
        if ev_report:
            provenance_block["evaluation_report"] = ev_report

        metadata: dict[str, Any] = {
            "name": name,
            "version": version,
            "model_type": model_type,
            "target_analyzer": target_analyzer,
            "feature_names": feature_names,
            "metrics": recorded,
            "is_active": False,
            "provenance": provenance_block,
        }
        # PE subtype capability is top level, not nested in provenance, because
        # routing reads it on every prediction and an operator debugging a
        # misrouted upload should not have to know that provenance also holds it.
        # Absent for non-PE models, which is how a reader tells "supports no PE"
        # from "supports every PE".
        if subtype_values:
            metadata["supported_pe_subtypes"] = list(subtype_values)
        metadata_path.write_text(json.dumps(metadata, indent=2))
        # Re-registering a version rewrites the file without changing the
        # directory's mtime, so the listing is dropped here explicitly.
        self._invalidate_inventory()

        record = ModelRecord(
            name=name,
            version=version,
            model_type=model_type,
            target_analyzer=target_analyzer,
            model=model,
            feature_names=feature_names,
            metrics=recorded,
            file_path=str(model_path),
            provenance=cast("dict[str, Any]", metadata["provenance"]),
            # Must match what was just written to the sidecar. This is not
            # cosmetic: the record returned here is cached, so a later ``load()``
            # in the *same process* returns this object rather than re-reading
            # the file. Omitting it made the declaration visible only after a
            # restart -- a PE model that refused every upload in the process that
            # registered it, and worked fine in the next one.
            supported_pe_subtypes=subtype_values,
            sidecar=metadata,
        )
        cache_key = f"{name}:{version}"
        self._cache[cache_key] = record
        return record

    def register_experimental(
        self,
        model: Any,
        name: str,
        version: str,
        model_type: str,
        target_analyzer: str,
        feature_names: list[str],
        metrics: dict[str, float] | None = None,
        *,
        provenance: dict[str, Any] | None = None,
        supported_pe_subtypes: Any = None,
    ) -> ModelRecord:
        """Register into ``experiments/`` next to the production directory.

        Same guarantees, relaxed provenance: an experiment is allowed to be
        under-documented, but it is not allowed to be *served*. The artifact
        lands outside the directory the inference service reads, and it is
        never active.

        ``supported_pe_subtypes`` is forwarded verbatim. It has to be, because
        :meth:`register` refuses any ``target_analyzer='pe'`` model whose
        declaration is empty -- so without the passthrough a PE candidate could
        only be registered by dropping the guard that exists to stop an
        unmeasured PE model from answering for every PE upload. Experimental
        status relaxes *provenance completeness*, not the subtype contract.
        """
        exp_dir = self.model_dir.parent / EXPERIMENT_DIRNAME
        safe_ensure_dir(exp_dir)
        sub = ModelRegistry(exp_dir)
        prov = dict(provenance or {})
        prov.setdefault("registered_utc", datetime.now(timezone.utc).isoformat(
            timespec="seconds"))
        prov.setdefault("experimental", True)
        prov.setdefault("worst_evidence_class", "D")
        return sub.register(
            model, name, version, model_type, target_analyzer, feature_names,
            metrics, False,
            provenance=prov,
            overwrite=False,
            require_full_provenance=False,
            supported_pe_subtypes=supported_pe_subtypes,
        )

    def _is_active(self, name: str, version: str) -> bool:
        meta_path = self.model_dir / f"{name}_v{version}.json"
        if not meta_path.exists():
            return False
        try:
            sidecar = json.loads(meta_path.read_text())
            return parse_is_active(sidecar)
        except (json.JSONDecodeError, OSError, InvalidActivationMetadata):
            return False

    def _verify_artifact_integrity(
        self, model_path: Path, metadata: dict
    ) -> tuple[bytes, str]:
        """Verify the model artifact integrity against its sidecar declaration.

        Returns the verified artifact bytes and the expected digest.
        Raises ModelIntegrityError if the artifact digest is missing, malformed,
        or does not match the actual artifact content.
        """
        # Resolve the expected sidecar path from the model path
        sidecar_path = model_path.with_suffix(".json")
        if not sidecar_path.exists():
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason=f"sidecar missing: {sidecar_path.name}"
            )

        # Read the artifact bytes ONCE into an immutable snapshot
        try:
            artifact_bytes = model_path.read_bytes()
        except OSError as e:
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason=f"artifact unreadable: {e}"
            )

        # Calculate SHA-256 over the exact bytes that will be deserialized
        actual_digest = sha256_bytes(artifact_bytes)

        # Extract the authoritative expected digest from the sidecar metadata
        expected_digest = (metadata.get("provenance") or {}).get("artifact_sha256")

        # Validate expected digest format
        if not expected_digest:
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason=f"{sidecar_path.name} has no provenance.artifact_sha256"
            )
        if not isinstance(expected_digest, str):
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason=(
                    f"provenance.artifact_sha256 is not a string: "
                    f"{type(expected_digest).__name__}"
                )
            )
        if len(expected_digest) != 64:
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason=(
                    f"provenance.artifact_sha256 has invalid length "
                    f"{len(expected_digest)} (expected 64)"
                )
            )
        try:
            int(expected_digest, 16)
        except ValueError:
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason="provenance.artifact_sha256 contains non-hexadecimal characters"
            )

        # Constant-time comparison
        if not hmac.compare_digest(expected_digest.lower(), actual_digest):
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason=(
                    f"artifact digest mismatch: sidecar records "
                    f"{expected_digest[:16]}..., artifact is {actual_digest[:16]}..."
                )
            )

        self._verify_external_manifest(model_path, actual_digest)
        return artifact_bytes, actual_digest

    def _verify_external_manifest(self, model_path: Path, actual_digest: str) -> None:
        """Verify model bytes against an optional externally pinned manifest."""
        pinned = str(settings.model_manifest_sha256 or "").strip().lower()
        if not pinned:
            return
        if len(pinned) != 64:
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason="MALGUARD_MODEL_MANIFEST_SHA256 must be a 64-character SHA-256 digest",
            )
        try:
            int(pinned, 16)
        except ValueError as exc:
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason="MALGUARD_MODEL_MANIFEST_SHA256 is not hexadecimal",
            ) from exc

        manifest_path = self.model_dir / "model-manifest.json"
        try:
            manifest_bytes = manifest_path.read_bytes()
        except OSError as exc:
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason=f"trusted model manifest is unavailable: {exc}",
            ) from exc
        manifest_digest = hashlib.sha256(manifest_bytes).hexdigest()
        if not hmac.compare_digest(pinned, manifest_digest):
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason="trusted model manifest digest does not match deployment pin",
            )
        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason="trusted model manifest is not valid UTF-8 JSON",
            ) from exc
        if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason="trusted model manifest has an unsupported schema",
            )
        artifacts = manifest.get("artifacts")
        declared = artifacts.get(model_path.name) if isinstance(artifacts, dict) else None
        if not isinstance(declared, str) or len(declared) != 64:
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason=f"trusted model manifest has no valid digest for {model_path.name}",
            )
        try:
            int(declared, 16)
        except ValueError as exc:
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason=f"trusted model manifest digest for {model_path.name} is malformed",
            ) from exc
        if not hmac.compare_digest(declared.lower(), actual_digest):
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason=(
                    f"model artifact {model_path.name} does not match "
                    "the trusted model manifest"
                ),
            )

        sidecar_path = model_path.with_suffix(".json")
        sidecars = manifest.get("sidecars")
        declared_sidecar = (
            sidecars.get(sidecar_path.name) if isinstance(sidecars, dict) else None
        )
        if not isinstance(declared_sidecar, str) or len(declared_sidecar) != 64:
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason=(
                    "trusted model manifest has no valid sidecar digest for "
                    f"{sidecar_path.name}"
                ),
            )
        try:
            int(declared_sidecar, 16)
            sidecar_bytes = sidecar_path.read_bytes()
        except (ValueError, OSError) as exc:
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason=f"trusted model sidecar is unavailable or malformed: {sidecar_path.name}",
            ) from exc
        actual_sidecar = hashlib.sha256(sidecar_bytes).hexdigest()
        if not hmac.compare_digest(declared_sidecar.lower(), actual_sidecar):
            raise ModelIntegrityError(
                model_name="unknown", version="unknown",
                reason=(
                    f"model sidecar {sidecar_path.name} does not match "
                    "the trusted model manifest"
                ),
            )

    def load(self, name: str, version: str = "latest") -> ModelRecord | None:
        # Validate identities before using request-derived strings in globbing,
        # cache keys or filesystem paths. Exact loads also reject symlinks that
        # resolve outside the configured model directory.
        name = _safe_identifier(name, "model name")
        if version == "latest":
            return self._load_latest(name)

        version = _safe_identifier(version, "model version")
        cache_key = f"{name}:{version}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        _, model_path = self._model_paths(ModelIdentity(name=name, version=version))
        if not model_path.is_file():
            return None

        metadata = self._load_metadata(model_path)

        # Verify artifact integrity and get verified bytes before deserialization
        artifact_bytes, _ = self._verify_artifact_integrity(model_path, metadata)

        # Deserialize from the exact verified bytes (no hash-then-reopen race)
        raw_model = joblib.load(io.BytesIO(artifact_bytes))
        # The training pipeline saves a payload dict with the estimator under
        # the "estimator" key. The registry must expose the estimator directly
        # so that MLEngine can call .predict() and .predict_proba() on it.
        model = raw_model.get("estimator", raw_model) if isinstance(raw_model, dict) else raw_model
        provenance = metadata.get("provenance")
        # A sidecar written before PE Sprint 2 has no declaration. It is read as
        # the empty tuple -- "undeclared" -- not as a permissive default, so a
        # legacy PE model that somehow reaches routing is refused rather than
        # trusted to cover subtypes it was never measured on.
        declared = metadata.get("supported_pe_subtypes") or ()
        record = ModelRecord(
            name=name,
            version=version,
            model_type=metadata.get("model_type", ""),
            target_analyzer=metadata.get("target_analyzer", ""),
            model=model,
            feature_names=metadata.get("feature_names", []),
            metrics=metadata.get("metrics"),
            file_path=str(model_path),
            provenance=provenance if isinstance(provenance, dict) else None,
            supported_pe_subtypes=tuple(str(s) for s in declared),
            sidecar=metadata,
        )
        self._cache[cache_key] = record
        return record

    def provenance_report(self) -> list[dict[str, Any]]:
        """Provenance for every sidecar, **without loading any model**.

        Deliberately reads the JSON sidecars directly. ``load()`` deserializes
        the artifact, and the random forest in this repo is 1.4 GB, so a
        provenance listing must never call it. The digest is recomputed from
        disk, which is I/O over the artifact but stays far cheaper than
        unpickling a tree of estimators.
        """
        report: list[dict[str, Any]] = []
        for meta_path in self._iter_sidecar_paths():
            metadata = json.loads(meta_path.read_text())
            prov = metadata.get("provenance") or {}
            artifact = meta_path.with_suffix(".joblib")
            entry: dict[str, Any] = {
                "name": metadata.get("name", meta_path.stem),
                "version": str(metadata.get("version", "")),
                "schema_id": prov.get("schema_id"),
                "n_features": prov.get("n_features") or len(
                    metadata.get("feature_names") or []
                ),
                "worst_evidence_class": prov.get("worst_evidence_class", "unprovenanced"),
                "defects": prov.get("defects") or [],
                "artifact_present": artifact.exists(),
            }
            if artifact.exists():
                ok, detail = verify_binding(meta_path, artifact)
                entry["artifact_bound"] = ok
                entry["binding_detail"] = detail
            report.append(entry)
        return report

    def verify_bindings(self) -> dict[str, bool]:
        """Map of sidecar name -> whether its artifact digest still matches."""
        out: dict[str, bool] = {}
        for meta_path in self._iter_sidecar_paths():
            artifact = meta_path.with_suffix(".joblib")
            if not artifact.exists():
                out[meta_path.name] = False
                continue
            ok, _ = verify_binding(meta_path, artifact)
            out[meta_path.name] = ok
        return out

    def get_active_for_analyzer(self, target_analyzer: str) -> ModelRecord | None:
        """The incumbent active model for ``target_analyzer``.

        Filesystem order is not a selection policy: adding the three-algorithm
        comparison candidates changed which active sidecar was returned first.
        Incumbents take precedence over the report-only ``*_unified_candidate``
        comparisons, and full-enforcement models over report-only ones, so the
        served model never changes merely because a comparison model was added.
        """
        active: list[dict] = []
        for meta_path in self._iter_sidecar_paths():
            metadata = json.loads(meta_path.read_text())
            if (
                metadata.get("target_analyzer") == target_analyzer
                and metadata.get("is_active")
            ):
                active.append(metadata)
        if not active:
            return None
        incumbents = [
            m for m in active
            if not str(m.get("name") or "").endswith("_unified_candidate")
        ]
        pool = incumbents or active
        full = [
            m for m in pool
            if not (m.get("report_only") or m.get("experimental"))
        ]
        candidates = full or pool

        def version_key(meta: dict) -> tuple[int, ...]:
            return tuple(
                int(part) if part.isdigit() else 0
                for part in str(meta.get("version") or "").split(".")
            )

        chosen = max(candidates, key=version_key)
        return self.load(chosen["name"], chosen["version"])

    # ------------------------------------------------------- identity helpers

    def _model_paths(self, identity: ModelIdentity) -> tuple[Path, Path]:
        """Resolve one exact ``name``/``version`` pair inside this registry."""
        name = _safe_identifier(identity.name, "model name")
        version = _safe_identifier(identity.version, "model version")
        try:
            root = self.model_dir.resolve()
        except OSError as exc:  # pragma: no cover - unresolvable root
            raise ModelPathError(f"model directory is unresolvable: {exc}") from exc
        sidecar = self.model_dir / f"{name}_v{version}.json"
        artifact = self.model_dir / f"{name}_v{version}.joblib"
        for path, role in ((sidecar, "sidecar"), (artifact, "artifact")):
            try:
                resolved = path.resolve(strict=False)
            except OSError as exc:
                raise ModelPathError(f"{role} path is unresolvable: {exc}") from exc
            # A symlink planted in the model directory must not make the
            # operation act on a file outside it. Fail closed rather than follow.
            if resolved.parent != root:
                raise ModelPathError(
                    f"{role} for {name} v{version} resolves outside {root}"
                )
        return sidecar, artifact

    def _read_model_sidecar(
        self, identity: ModelIdentity
    ) -> tuple[Path, Path, dict[str, Any]]:
        sidecar_path, artifact_path = self._model_paths(identity)
        if not sidecar_path.is_file():
            raise ModelNotFoundError(
                f"{identity.name} v{identity.version} has no sidecar in "
                f"{self.model_dir}",
                identity=identity,
            )
        try:
            meta = json.loads(sidecar_path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ModelIntegrityVerificationError(
                f"{sidecar_path.name} is unreadable or not valid JSON: {exc}",
                identity=identity,
            ) from exc
        if not isinstance(meta, dict):
            raise ModelIntegrityVerificationError(
                f"{sidecar_path.name} is not a JSON object", identity=identity
            )
        if not artifact_path.is_file():
            raise ModelIntegrityVerificationError(
                f"{artifact_path.name} does not exist beside its sidecar",
                identity=identity,
            )
        return sidecar_path, artifact_path, meta

    def _declared_subtypes(self, meta: dict[str, Any]) -> tuple[str, ...]:
        try:
            parsed = parse_supported_subtypes(meta.get("supported_pe_subtypes"))
        except (ValueError, TypeError) as exc:
            raise ModelIntegrityVerificationError(
                f"supported_pe_subtypes is invalid: {exc}"
            ) from exc
        return tuple(sorted(subtype.value for subtype in parsed))

    def _identity_mismatches(
        self,
        requested: ModelIdentity,
        sidecar_path: Path,
        artifact_path: Path,
        meta: dict[str, Any],
    ) -> list[str]:
        """Every way ``meta``/``artifact`` disagrees with ``requested``.

        Empty means the exact identity was proved. The artifact is always hashed,
        even when the caller did not supply a digest: the binding recorded in the
        sidecar is what makes the sidecar a statement about *this* file.
        """
        req = requested.normalised()
        mismatches: list[str] = []

        if str(meta.get("name") or "") != req.name:
            mismatches.append(
                f"name: requested {req.name!r}, sidecar declares "
                f"{meta.get('name')!r}"
            )
        if str(meta.get("version") or "") != req.version:
            mismatches.append(
                f"version: requested {req.version!r}, sidecar declares "
                f"{meta.get('version')!r}"
            )

        declared_analyzer = str(meta.get("target_analyzer") or "").strip().lower()
        if req.target_analyzer is not None and declared_analyzer != req.target_analyzer:
            mismatches.append(
                f"target_analyzer: requested {req.target_analyzer!r}, sidecar "
                f"declares {declared_analyzer!r}"
            )

        provenance = meta.get("provenance")
        if not isinstance(provenance, dict):
            provenance = {}
        recorded_digest = provenance.get("artifact_sha256")
        actual_digest = sha256_file(artifact_path)
        if not recorded_digest:
            mismatches.append(
                "sidecar records no provenance.artifact_sha256, so it is not "
                "bound to the artifact beside it"
            )
        elif str(recorded_digest).strip().lower() != actual_digest:
            mismatches.append(
                f"artifact digest: sidecar records {str(recorded_digest)[:16]}..., "
                f"artifact is {actual_digest[:16]}..."
            )
        if req.artifact_sha256 is not None and req.artifact_sha256 != actual_digest:
            mismatches.append(
                f"artifact digest: requested {req.artifact_sha256[:16]}..., "
                f"artifact is {actual_digest[:16]}..."
            )

        if req.sidecar_sha256 is not None:
            actual_sidecar = _sidecar_digest(sidecar_path)
            if req.sidecar_sha256 != actual_sidecar:
                mismatches.append(
                    f"sidecar digest: requested {req.sidecar_sha256[:16]}..., "
                    f"sidecar is {actual_sidecar[:16]}..."
                )

        feature_names = meta.get("feature_names")
        if not isinstance(feature_names, list):
            mismatches.append("feature_names is not a list")
        else:
            feature_count = len(feature_names)
            recorded_count = provenance.get("n_features")
            if isinstance(recorded_count, int) and recorded_count != feature_count:
                mismatches.append(
                    f"feature count: provenance records {recorded_count}, "
                    f"feature_names has {feature_count}"
                )
            if (
                req.feature_count is not None
                and req.feature_count != feature_count
            ):
                mismatches.append(
                    f"feature count: requested {req.feature_count}, "
                    f"model has {feature_count}"
                )

        if req.schema_id is not None:
            recorded_schema = provenance.get("schema_id")
            if str(recorded_schema or "") != req.schema_id:
                mismatches.append(
                    f"schema id: requested {req.schema_id!r}, sidecar records "
                    f"{recorded_schema!r}"
                )

        if req.contract_schema_id is not None:
            recorded_contract = provenance.get("contract_schema_id") or meta.get(
                "contract_schema_id"
            )
            if str(recorded_contract or "") != req.contract_schema_id:
                mismatches.append(
                    f"contract schema id: requested {req.contract_schema_id!r}, "
                    f"sidecar records {recorded_contract!r}"
                )

        if req.supported_pe_subtypes:
            declared = set(self._declared_subtypes(meta))
            if declared != set(req.supported_pe_subtypes):
                mismatches.append(
                    f"supported subtypes: requested "
                    f"{sorted(req.supported_pe_subtypes)}, sidecar declares "
                    f"{sorted(declared)}"
                )

        return mismatches

    def _iter_sidecar_paths(self):
        """Yield only paths named like model sidecars, never config JSON."""
        from malguard.ml.discovery import is_sidecar_name

        for meta_path in sorted(self.model_dir.glob("*.json")):
            if is_sidecar_name(meta_path):
                yield meta_path

    def _iter_model_sidecars(self):
        """Yield ``(path, metadata)`` for readable sidecars, skipping non-model JSON."""
        for meta_path in self._iter_sidecar_paths():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            if isinstance(meta, dict):
                yield meta_path, meta

    def _persist_is_active(
        self,
        sidecar_path: Path,
        *,
        identity: ModelIdentity,
        desired: bool,
    ) -> dict[str, Any]:
        """Change only the top-level ``is_active`` field, then prove it stuck.

        The write is a same-directory ``os.replace`` (see
        :func:`_atomic_write_json`). Everything else in the sidecar -- including
        nested legacy activation metadata and the ``experimental`` flags -- is
        compared before and after; a changed unrelated field is reported as a
        persistence failure rather than accepted as a side effect.
        """
        try:
            original = json.loads(sidecar_path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ModelPersistenceError(
                f"cannot read {sidecar_path.name} before writing: {exc}",
                identity=identity,
            ) from exc
        if not isinstance(original, dict):
            raise ModelPersistenceError(
                f"{sidecar_path.name} is not a JSON object", identity=identity
            )
        if (
            str(original.get("name") or "") != identity.name.strip()
            or str(original.get("version") or "") != identity.version.strip()
        ):
            raise ModelIdentityMismatchError(
                f"{sidecar_path.name} no longer describes "
                f"{identity.name} v{identity.version}",
                identity=identity,
            )

        updated = dict(original)
        updated["is_active"] = bool(desired)
        try:
            _atomic_write_json(sidecar_path, updated)
        except OSError as exc:
            raise ModelPersistenceError(
                f"cannot persist is_active={desired} to {sidecar_path.name}: {exc}",
                identity=identity,
            ) from exc

        try:
            persisted = json.loads(sidecar_path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ModelPersistenceError(
                f"read-back of {sidecar_path.name} failed: {exc}",
                identity=identity,
            ) from exc
        if not isinstance(persisted, dict):
            raise ModelPersistenceError(
                f"read-back of {sidecar_path.name} is not a JSON object",
                identity=identity,
            )
        if set(persisted) != set(original):
            raise ModelPersistenceError(
                f"read-back of {sidecar_path.name} changed the sidecar's field set",
                identity=identity,
            )
        for key, value in original.items():
            if key == "is_active":
                continue
            if persisted.get(key) != value:
                raise ModelPersistenceError(
                    f"read-back of {sidecar_path.name} changed unrelated field "
                    f"{key!r}",
                    identity=identity,
                )
        try:
            observed = parse_is_active(persisted)
        except InvalidActivationMetadata as exc:
            raise ModelIntegrityVerificationError(
                f"{sidecar_path.name} has invalid activation metadata after "
                f"writing: {exc}",
                identity=identity,
            ) from exc
        if observed != bool(desired):
            raise ModelPersistenceError(
                f"read-back of {sidecar_path.name} shows is_active={observed}, "
                f"expected {bool(desired)}",
                identity=identity,
            )
        return persisted


    def inspect_exact(self, identity: ModelIdentity) -> dict[str, Any]:
        """Read-only inspection of one exact candidate. Never writes."""
        req = identity.normalised()
        sidecar_path, artifact_path, meta = self._read_model_sidecar(req)
        mismatches = self._identity_mismatches(req, sidecar_path, artifact_path, meta)
        provenance = meta.get("provenance")
        if not isinstance(provenance, dict):
            provenance = {}
        try:
            is_active = parse_is_active(meta)
        except InvalidActivationMetadata as exc:
            is_active = None
            mismatches.append(f"activation metadata invalid: {exc}")
        try:
            declared_subtypes = list(self._declared_subtypes(meta))
        except ModelIntegrityVerificationError as exc:
            declared_subtypes = []
            mismatches.append(exc.detail)
        return {
            "found": True,
            "registry_root": str(self.model_dir),
            "registry_kind": (
                "production" if self.is_production_dir() else "experimental"
            ),
            "sidecar_path": str(sidecar_path),
            "artifact_path": str(artifact_path),
            "requested": req.as_dict(),
            "identity": ModelIdentity(
                name=str(meta.get("name") or ""),
                version=str(meta.get("version") or ""),
                target_analyzer=str(meta.get("target_analyzer") or ""),
                artifact_sha256=sha256_file(artifact_path),
                sidecar_sha256=_sidecar_digest(sidecar_path),
                schema_id=provenance.get("schema_id"),
                contract_schema_id=(
                    provenance.get("contract_schema_id")
                    or meta.get("contract_schema_id")
                ),
                feature_count=len(meta.get("feature_names") or []),
                supported_pe_subtypes=tuple(declared_subtypes),
            ).as_dict(),
            "identity_matches": not mismatches,
            "mismatches": mismatches,
            "experimental": bool(meta.get("experimental")),
            "experimental_candidate": bool(meta.get("experimental_candidate")),
            "is_active": is_active,
            "feature_count": len(meta.get("feature_names") or []),
            "schema_id": provenance.get("schema_id"),
            "contract_schema_id": (
                provenance.get("contract_schema_id") or meta.get("contract_schema_id")
            ),
            "artifact_bound": bool(provenance.get("artifact_sha256"))
            and str(provenance.get("artifact_sha256")).lower()
            == sha256_file(artifact_path),
            "eligible": not mismatches,
        }

    def activate_exact(self, identity: ModelIdentity) -> ModelLifecycleResult:
        """Activate one exact model, or refuse with a typed reason.

        Success means all of: the exact name/version existed, the requested
        analyzer matched, the artifact binding verified, the target's own sidecar
        was read back with ``is_active=true``, and every overlapping model that had
        to be stood down was read back with ``is_active=false``.
        """
        req = identity.normalised()
        if not req.target_analyzer:
            raise ModelIdentityMismatchError(
                "target_analyzer is required for activation; an activation "
                "without one cannot decide which models overlap",
                identity=req,
            )
        sidecar_path, artifact_path, meta = self._read_model_sidecar(req)
        mismatches = self._identity_mismatches(req, sidecar_path, artifact_path, meta)
        if mismatches:
            raise ModelIdentityMismatchError(
                f"refusing to activate {req.name} v{req.version}: "
                + "; ".join(mismatches),
                identity=req,
            )

        target_subtypes = set(self._declared_subtypes(meta))
        if req.target_analyzer == "pe" and not target_subtypes:
            raise ModelIntegrityVerificationError(
                f"{req.name} v{req.version} is pe-scoped but declares no PE "
                "subtypes; activating it would let it answer every PE upload",
                identity=req,
            )
        try:
            previous_active = parse_is_active(meta)
        except InvalidActivationMetadata as exc:
            raise ModelIntegrityVerificationError(
                f"{sidecar_path.name} has invalid activation metadata: {exc}",
                identity=req,
            ) from exc

        changed: list[str] = []
        for other_path, other in self._iter_model_sidecars():
            if other_path == sidecar_path:
                continue
            label = f"{other.get('name')} v{other.get('version')}"
            if target_subtypes:
                other_subtypes = set(self._declared_subtypes(other))
                if not (other_subtypes & target_subtypes):
                    continue
            elif (
                str(other.get("target_analyzer") or "").strip().lower()
                != req.target_analyzer
            ):
                continue
            try:
                other_active = parse_is_active(other)
            except InvalidActivationMetadata as exc:
                raise ModelIntegrityVerificationError(
                    f"cannot stand down overlapping model {label}: its activation "
                    f"metadata is invalid ({exc})",
                    identity=req,
                ) from exc
            if other_active:
                self._persist_is_active(
                    other_path,
                    identity=ModelIdentity(
                        name=str(other.get("name") or ""),
                        version=str(other.get("version") or ""),
                    ),
                    desired=False,
                )
                changed.append(label)

        if not previous_active:
            self._persist_is_active(sidecar_path, identity=req, desired=True)
            changed.append(f"{req.name} v{req.version}")

        # Independent read-back of the requested model's persisted state.
        try:
            persisted = json.loads(sidecar_path.read_text(encoding="utf-8-sig"))
            active = parse_is_active(persisted)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError,
                InvalidActivationMetadata) as exc:
            raise ModelPersistenceError(
                f"activation of {req.name} v{req.version} could not be verified: "
                f"{exc}",
                identity=req,
            ) from exc
        if not active:
            raise ModelPersistenceError(
                f"activation of {req.name} v{req.version} did not persist",
                identity=req,
            )

        self._clear_caches()
        return ModelLifecycleResult(
            action="activate_exact",
            status="already_active" if previous_active else "activated",
            identity=req,
            active=True,
            verified=True,
            changed=tuple(changed),
            sidecar_path=str(sidecar_path),
            previous_active=previous_active,
        )

    def deactivate_exact(self, identity: ModelIdentity) -> ModelLifecycleResult:
        """Deactivate exactly one model. Never touches a sibling."""
        req = identity.normalised()
        sidecar_path, artifact_path, meta = self._read_model_sidecar(req)
        mismatches = self._identity_mismatches(req, sidecar_path, artifact_path, meta)
        if mismatches:
            raise ModelIdentityMismatchError(
                f"refusing to deactivate {req.name} v{req.version}: "
                + "; ".join(mismatches),
                identity=req,
            )
        try:
            previous_active = parse_is_active(meta)
        except InvalidActivationMetadata as exc:
            raise ModelIntegrityVerificationError(
                f"{sidecar_path.name} has invalid activation metadata: {exc}",
                identity=req,
            ) from exc

        if previous_active:
            self._persist_is_active(sidecar_path, identity=req, desired=False)
        else:
            # Idempotent request: do not rewrite a sidecar that is already in the
            # desired state, but still prove the state by reading it back.
            try:
                persisted = json.loads(sidecar_path.read_text(encoding="utf-8-sig"))
                observed = parse_is_active(persisted)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError,
                    InvalidActivationMetadata) as exc:
                raise ModelPersistenceError(
                    f"could not verify {req.name} v{req.version} is inactive: {exc}",
                    identity=req,
                ) from exc
            if observed:
                raise ModelPersistenceError(
                    f"{req.name} v{req.version} was expected inactive but reads "
                    "active",
                    identity=req,
                )

        self._clear_caches()
        return ModelLifecycleResult(
            action="deactivate_exact",
            status="deactivated" if previous_active else "already_inactive",
            identity=req,
            active=False,
            verified=True,
            changed=(f"{req.name} v{req.version}",) if previous_active else (),
            sidecar_path=str(sidecar_path),
            previous_active=previous_active,
        )

    def deactivate_subtype(self, subtype: str) -> ModelLifecycleResult:
        """Deactivate every model whose metadata explicitly declares ``subtype``.

        This is the WIN64-safe rollback path. It deliberately does *not* infer a
        subtype from a filename or from ``target_analyzer``: a legacy model is
        included only because its own ``supported_pe_subtypes`` says ``win64``.
        Models with missing or unparseable subtype metadata are skipped, never
        treated as Win64.
        """
        wanted = _normalise_subtype(subtype)
        matched: list[tuple[Path, str, bool]] = []
        changed: list[str] = []
        skipped: list[str] = []

        # Read and validate every matched sidecar before writing any of them. A
        # malformed activation declaration in the second model must not leave the
        # first already deactivated: the operator asked for one rollback, not a
        # partial one with a raised exception.
        for meta_path, meta in self._iter_model_sidecars():
            try:
                declared = set(self._declared_subtypes(meta))
            except ModelIntegrityVerificationError:
                skipped.append(meta_path.name)
                continue
            if wanted not in declared:
                continue
            label = f"{meta.get('name')} v{meta.get('version')}"
            try:
                active = parse_is_active(meta)
            except InvalidActivationMetadata as exc:
                raise ModelIntegrityVerificationError(
                    f"cannot deactivate {label} for subtype {wanted!r}: invalid "
                    f"activation metadata ({exc})"
                ) from exc
            matched.append((meta_path, label, active))

        if not matched:
            raise ModelNotFoundError(
                f"no model in {self.model_dir} declares PE subtype {wanted!r}; "
                "nothing was deactivated"
            )

        for meta_path, label, active in matched:
            if not active:
                continue
            meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
            self._persist_is_active(
                meta_path,
                identity=ModelIdentity(
                    name=str(meta.get("name") or ""),
                    version=str(meta.get("version") or ""),
                ),
                desired=False,
            )
            changed.append(label)

        # Verify every matched model, not just the ones we wrote.
        still_active: list[str] = []
        for meta_path, meta in self._iter_model_sidecars():
            try:
                declared = set(self._declared_subtypes(meta))
            except ModelIntegrityVerificationError:
                continue
            if wanted not in declared:
                continue
            try:
                if parse_is_active(meta):
                    still_active.append(f"{meta.get('name')} v{meta.get('version')}")
            except InvalidActivationMetadata:
                still_active.append(f"{meta.get('name')} v{meta.get('version')}")
        if still_active:
            raise ModelPersistenceError(
                f"deactivation of subtype {wanted!r} did not persist for "
                f"{sorted(still_active)}"
            )

        self._clear_caches()
        detail = (
            f"skipped {len(skipped)} sidecar(s) with invalid subtype metadata"
            if skipped
            else ""
        )
        return ModelLifecycleResult(
            action="deactivate_subtype",
            status="deactivated" if changed else "already_inactive",
            identity=ModelIdentity(
                name="*",
                version="*",
                supported_pe_subtypes=(wanted,),
            ),
            active=False,
            verified=True,
            changed=tuple(changed),
            detail=detail,
        )

    def stage_exact(
        self,
        identity: ModelIdentity,
        destination_dir: Path,
        *,
        allow_production: bool = False,
    ) -> ModelLifecycleResult:
        """Copy one verified candidate into an isolated destination, inactive.

        Staging is not activation: the destination sidecar is forced to
        ``is_active=false`` and every ``experimental`` flag is preserved. The
        source candidate is never modified. Writing into the live production
        directory is refused unless the caller opts in explicitly.
        """
        req = identity.normalised()
        source_sidecar, source_artifact, meta = self._read_model_sidecar(req)
        mismatches = self._identity_mismatches(
            req, source_sidecar, source_artifact, meta
        )
        if mismatches:
            raise ModelIdentityMismatchError(
                f"refusing to stage {req.name} v{req.version}: "
                + "; ".join(mismatches),
                identity=req,
            )

        destination_dir = Path(destination_dir)
        if not allow_production:
            try:
                production = destination_dir.resolve() == settings.model_path.resolve()
            except OSError:  # pragma: no cover - unresolvable path
                production = False
            if production or destination_dir.name.lower() == PRODUCTION_DIRNAME:
                raise ModelPathError(
                    "refusing to stage into the production model directory; "
                    "staging and activation are separate reviewed steps"
                )

        safe_ensure_dir(destination_dir)
        destination_sidecar = destination_dir / source_sidecar.name
        destination_artifact = destination_dir / source_artifact.name
        try:
            root = destination_dir.resolve()
        except OSError as exc:  # pragma: no cover - unresolvable destination
            raise ModelPathError(f"staging directory is unresolvable: {exc}") from exc
        for path in (destination_sidecar, destination_artifact):
            if path.resolve(strict=False).parent != root:
                raise ModelPathError(f"staging destination for {path.name} escapes {root}")

        if destination_sidecar.exists() or destination_artifact.exists():
            if destination_sidecar.exists() and destination_artifact.exists():
                try:
                    existing = json.loads(
                        destination_sidecar.read_text(encoding="utf-8-sig")
                    )
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    existing = {}
                same_artifact = (
                    sha256_file(destination_artifact)
                    == sha256_file(source_artifact)
                )
                same_identity = (
                    str(existing.get("name") or "") == req.name
                    and str(existing.get("version") or "") == req.version
                )
                if same_artifact and same_identity:
                    self._persist_is_active(
                        destination_sidecar, identity=req, desired=False
                    )
                    return ModelLifecycleResult(
                        action="stage_exact",
                        status="already_staged",
                        identity=req,
                        active=False,
                        verified=True,
                        sidecar_path=str(destination_sidecar),
                        previous_active=None,
                    )
            raise ModelIdentityMismatchError(
                f"refusing to overwrite existing different model at "
                f"{destination_sidecar} / {destination_artifact}",
                identity=req,
            )

        # Copy the artifact bytes atomically, then prove the copy is identical.
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{destination_artifact.name}.",
            suffix=".tmp",
            dir=str(destination_dir),
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as out, source_artifact.open("rb") as src:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp_path, destination_artifact)
        except BaseException:
            try:
                tmp_path.unlink()
            except OSError:
                pass
            raise
        if (
            sha256_file(destination_artifact)
            != sha256_file(source_artifact)
        ):
            raise ModelPersistenceError(
                f"staged artifact at {destination_artifact} does not match its "
                "source digest",
                identity=req,
            )

        staged_meta = dict(meta)
        staged_meta["is_active"] = False
        _atomic_write_json(destination_sidecar, staged_meta)

        staged_registry = ModelRegistry(
            destination_dir, production=False, create=False
        )
        inspection = staged_registry.inspect_exact(
            ModelIdentity(
                name=req.name,
                version=req.version,
                target_analyzer=req.target_analyzer,
                artifact_sha256=req.artifact_sha256,
                sidecar_sha256=None,
                schema_id=req.schema_id,
                contract_schema_id=req.contract_schema_id,
                feature_count=req.feature_count,
                supported_pe_subtypes=req.supported_pe_subtypes,
            )
        )
        if not inspection["identity_matches"] or inspection["is_active"] is not False:
            raise ModelPersistenceError(
                f"staged candidate at {destination_dir} failed verification: "
                f"{inspection['mismatches']}",
                identity=req,
            )

        self._clear_caches()
        return ModelLifecycleResult(
            action="stage_exact",
            status="staged",
            identity=req,
            active=False,
            verified=True,
            changed=(f"{req.name} v{req.version}",),
            sidecar_path=str(destination_sidecar),
            previous_active=False,
        )

    def activate(self, name: str, version: str, target_analyzer: str) -> bool:
        """Backwards-compatible Boolean activation.

        ``True`` means :meth:`activate_exact` verified the requested persisted
        state. It is never returned merely because a sidecar exists, and a
        mismatched analyzer/hash now returns ``False`` instead of silently doing
        nothing and claiming success. Callers that need to distinguish
        "not found" from "identity mismatch" or a persistence failure must call
        :meth:`activate_exact`, which raises a typed error.
        """
        try:
            result = self.activate_exact(
                ModelIdentity(
                    name=name,
                    version=version,
                    target_analyzer=target_analyzer,
                )
            )
        except ModelLifecycleError:
            return False
        return result.ok

    def deactivate_all(self, target_analyzer: str) -> tuple[str, ...]:
        """Deactivate models for one analyzer, refusing an ambiguous PE scope.

        ``deactivate_all("pe")`` used to disable every PE model, including Win32
        production, even when the caller only meant to roll back Win64. It now
        fails closed when the registry's PE models span more than one declared
        subtype; use :meth:`deactivate_subtype` or :meth:`deactivate_exact`.
        Returns the labels whose persisted state was verified inactive.
        """
        target = str(target_analyzer or "").strip().lower()
        if not target:
            raise ModelIdentityMismatchError("target_analyzer is required")

        matching: list[tuple[Path, dict[str, Any]]] = []
        for meta_path, meta in self._iter_model_sidecars():
            if str(meta.get("target_analyzer") or "").strip().lower() == target:
                matching.append((meta_path, meta))
        if not matching:
            raise ModelNotFoundError(
                f"no model in {self.model_dir} targets analyzer {target!r}; "
                "nothing was deactivated"
            )

        if target == "pe":
            union: set[str] = set()
            undeclared: list[str] = []
            multi: list[str] = []
            for _meta_path, meta in matching:
                label = f"{meta.get('name')} v{meta.get('version')}"
                declared = set(self._declared_subtypes(meta))
                if not declared:
                    undeclared.append(label)
                if len(declared) > 1:
                    multi.append(label)
                union |= declared
            if undeclared:
                raise ModelDeactivationAmbiguousError(
                    "pe analyzer includes model(s) with no explicit subtype "
                    f"declaration ({sorted(undeclared)}); refine to "
                    "deactivate_exact or deactivate_subtype"
                )
            if multi or len(union) > 1:
                raise ModelDeactivationAmbiguousError(
                    f"pe analyzer spans subtypes {sorted(union)}"
                    + (f" and model(s) {sorted(multi)} declare more than one" if multi else "")
                    + "; refusing a broad deactivation. Use deactivate_subtype "
                    "with an explicit subtype, or deactivate_exact."
                )

        # Validate every matched sidecar before writing any of them, so a malformed
        # declaration cannot leave a partially deactivated analyzer scope.
        states: list[tuple[Path, str, bool]] = []
        for meta_path, meta in matching:
            label = f"{meta.get('name')} v{meta.get('version')}"
            try:
                active = parse_is_active(meta)
            except InvalidActivationMetadata as exc:
                raise ModelIntegrityVerificationError(
                    f"cannot deactivate {label}: invalid activation metadata "
                    f"({exc})"
                ) from exc
            states.append((meta_path, label, active))

        changed: list[str] = []
        for meta_path, label, active in states:
            if not active:
                continue
            meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
            self._persist_is_active(
                meta_path,
                identity=ModelIdentity(
                    name=str(meta.get("name") or ""),
                    version=str(meta.get("version") or ""),
                ),
                desired=False,
            )
            changed.append(label)

        # Verify the entire analyzer scope is inactive, not only what we wrote.
        still_active: list[str] = []
        for meta_path, _meta in matching:
            try:
                persisted = json.loads(meta_path.read_text(encoding="utf-8-sig"))
                if parse_is_active(persisted):
                    still_active.append(
                        f"{persisted.get('name')} v{persisted.get('version')}"
                    )
            except (OSError, UnicodeDecodeError, json.JSONDecodeError,
                    InvalidActivationMetadata):
                still_active.append(meta_path.name)
        if still_active:
            raise ModelPersistenceError(
                f"deactivation of analyzer {target!r} did not persist for "
                f"{sorted(still_active)}"
            )

        self._clear_caches()
        return tuple(changed)

    def get_active_name(self, target_analyzer: str) -> str | None:
        """Name of the active model for ``target_analyzer``, parsed strictly.

        ``metadata.get("is_active")`` is truthy for the string ``"false"``. The
        routing gate uses :func:`parse_is_active`; this lookup now does too, so a
        malformed declaration cannot make an inventory endpoint report a model as
        active while routing refuses to score it. Invalid or missing metadata is
        inactive, not an error: the audit/discovery path is where the reason is
        reported.
        """
        target = str(target_analyzer or "").strip().lower()
        if not target:
            return None
        for _meta_path, meta in self._iter_model_sidecars():
            if str(meta.get("target_analyzer") or "").strip().lower() != target:
                continue
            try:
                if parse_is_active(meta):
                    return meta.get("name")
            except InvalidActivationMetadata:
                continue
        return None

    def list_models(self, target_analyzer: str | None = None) -> list[dict[str, Any]]:
        """Every registered model's sidecar metadata.

        The listing is cached against the directory's mtime and JSON file count,
        so a warm call reads and parses nothing. Each caller gets its own shallow
        copies: callers add display data to the dictionaries they receive, and
        that must not leak into the cache or into another caller.
        """
        key = self._inventory_key()
        listing: list[dict[str, Any]] | None = None
        if key is not None:
            root, fingerprint = key
            with _INVENTORY_LOCK:
                cached = _INVENTORY_CACHE.get(root)
                if cached is not None and cached[0] == fingerprint:
                    listing = cached[1]
        if listing is None:
            listing = [
                json.loads(meta_path.read_text()) for meta_path in self._iter_sidecar_paths()
            ]
            if key is not None:
                root, fingerprint = key
                with _INVENTORY_LOCK:
                    _INVENTORY_CACHE[root] = (fingerprint, listing)
        return [
            dict(metadata)
            for metadata in listing
            if not target_analyzer or metadata.get("target_analyzer") == target_analyzer
        ]

    def _load_latest(self, name: str) -> ModelRecord | None:
        """Resolve the latest version without following untrusted sidecar links."""
        versions: list[tuple[str, Path]] = []
        try:
            root = self.model_dir.resolve()
        except OSError as exc:  # pragma: no cover - unresolvable root
            raise ModelPathError(f"model directory is unresolvable: {exc}") from exc

        for meta_path in self.model_dir.glob(f"{name}_v*.json"):
            try:
                resolved = meta_path.resolve(strict=False)
            except OSError as exc:
                raise ModelPathError(f"model sidecar path is unresolvable: {exc}") from exc
            if resolved.parent != root:
                raise ModelPathError(
                    f"sidecar {meta_path.name!r} resolves outside model directory"
                )
            try:
                metadata = json.loads(meta_path.read_text(encoding="utf-8-sig"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ModelIntegrityVerificationError(
                    f"{meta_path.name} is unreadable or not valid JSON"
                ) from exc
            if not isinstance(metadata, dict):
                raise ModelIntegrityVerificationError(
                    f"{meta_path.name} is not a JSON object"
                )
            version = _safe_identifier(metadata.get("version"), "model version")
            # Verify sidecar filename identity before using its version to
            # construct the artifact path.
            expected_sidecar = f"{name}_v{version}.json"
            if meta_path.name != expected_sidecar:
                raise ModelIdentityMismatchError(
                    f"sidecar {meta_path.name!r} declares identity {expected_sidecar!r}"
                )
            versions.append((version, meta_path))

        if not versions:
            return None
        versions.sort(key=lambda item: item[0], reverse=True)
        return self.load(name, versions[0][0])

    def _load_metadata(self, model_path: Path) -> dict[str, Any]:
        meta_path = model_path.with_suffix(".json")
        if meta_path.exists():
            return json.loads(meta_path.read_text())
        return {}


def resolve_experimental_root(
    production_model_dir: Path | None = None,
    *,
    configured: str | None = None,
) -> Path:
    """Where experimental candidates live, without allowing an arbitrary scan.

    Precedence is explicit configuration (``MALGUARD_EXPERIMENTAL_MODEL_DIR``)
    then the historical ``<model_dir>/../experiments``. A relative configured path
    is interpreted the same way ``MALGUARD_MODEL_DIR`` is -- relative to the
    process working directory -- so a deployment and a local run agree. This is an
    operator setting, never a request parameter; callers cannot pass a path here.
    """
    raw = configured if configured is not None else settings.experimental_model_dir
    text = str(raw or "").strip()
    base = Path(production_model_dir or settings.model_path)
    #: The directory that contains the production model directory is the
    #: deployment root. The experimental root must stay inside it. Resolve
    #: before comparing so ``..`` segments and Windows junctions/symlinks are
    #: normalised away; the check is on the final target, not the spelling.
    permitted_root = base.parent.resolve()
    if text:
        candidate = Path(text).expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        resolved = candidate.resolve()
        if resolved == permitted_root or permitted_root not in resolved.parents:
            raise ValueError(
                "experimental model directory must stay inside the deployment "
                f"root {str(permitted_root)!r}; refused {str(resolved)!r}"
            )
        return resolved
    return (permitted_root / EXPERIMENT_DIRNAME).resolve()


def experimental_registry(
    production_model_dir: Path | None = None,
    *,
    configured: str | None = None,
) -> ModelRegistry:
    """A **read-only** view of the experimental root.

    ``create=False`` is important in a container: if the mount is missing the
    caller gets a precise availability error at the operation, rather than the
    service failing to start (or, worse, creating an empty directory on a writable
    layer and reporting "no candidates found").
    """
    return ModelRegistry(
        resolve_experimental_root(production_model_dir, configured=configured),
        production=False,
        create=False,
    )
