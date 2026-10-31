from __future__ import annotations

import hashlib
import hmac
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast

import joblib

from config.settings import settings
from malguard.common.utils.file_utils import safe_ensure_dir
from malguard.core.exceptions import ModelIntegrityError
from malguard.ml.pe_subtypes import parse_supported_subtypes
from malguard.ml.provenance import sha256_bytes, sha256_file, verify_binding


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
    ) -> None:
        self.model_dir = model_dir or settings.model_path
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
            return bool(json.loads(meta_path.read_text()).get("is_active"))
        except (json.JSONDecodeError, OSError):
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

        return artifact_bytes, actual_digest

    def load(self, name: str, version: str = "latest") -> ModelRecord | None:
        cache_key = f"{name}:{version}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        if version == "latest":
            return self._load_latest(name)

        model_path = self.model_dir / f"{name}_v{version}.joblib"
        if not model_path.exists():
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
        for meta_path in sorted(self.model_dir.glob("*.json")):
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
        for meta_path in sorted(self.model_dir.glob("*.json")):
            artifact = meta_path.with_suffix(".joblib")
            if not artifact.exists():
                out[meta_path.name] = False
                continue
            ok, _ = verify_binding(meta_path, artifact)
            out[meta_path.name] = ok
        return out

    def get_active_for_analyzer(self, target_analyzer: str) -> ModelRecord | None:
        for meta_path in self.model_dir.glob("*.json"):
            metadata = json.loads(meta_path.read_text())
            if (
                metadata.get("target_analyzer") == target_analyzer
                and metadata.get("is_active")
            ):
                return self.load(
                    metadata["name"], metadata["version"]
                )
        return None

    def activate(self, name: str, version: str, target_analyzer: str) -> bool:
        """Activate a model for a target analyzer.

        For universal analyzers, only one model may be active at a time.
        For PE analyzers, multiple models may be active simultaneously,
        one per supported subtype. Activation deactivates only models
        whose declared subtypes overlap with the model being activated.
        """
        target_path = self.model_dir / f"{name}_v{version}.json"
        if not target_path.exists():
            return False

        target_meta = json.loads(target_path.read_text())
        target_subtypes = set(target_meta.get("supported_pe_subtypes") or [])

        # For non-PE analyzers, enforce single active model (legacy behavior)
        if target_analyzer != "pe" or not target_subtypes:
            for meta_path in self.model_dir.glob("*.json"):
                metadata = json.loads(meta_path.read_text())
                if metadata.get("target_analyzer") == target_analyzer:
                    metadata["is_active"] = (meta_path == target_path)
                    meta_path.write_text(json.dumps(metadata, indent=2))
            self._cache.clear()
            return True

        # For PE analyzer with subtypes: deactivate only overlapping subtypes
        for meta_path in self.model_dir.glob("*.json"):
            metadata = json.loads(meta_path.read_text())
            if metadata.get("target_analyzer") != target_analyzer:
                continue
            existing_subtypes = set(metadata.get("supported_pe_subtypes") or [])
            # Deactivate if this model shares any subtype with the target
            if existing_subtypes & target_subtypes:
                metadata["is_active"] = (meta_path == target_path)
                meta_path.write_text(json.dumps(metadata, indent=2))

        self._cache.clear()
        return True

    def deactivate_all(self, target_analyzer: str) -> None:
        for meta_path in self.model_dir.glob("*.json"):
            metadata = json.loads(meta_path.read_text())
            if (
                metadata.get("target_analyzer") == target_analyzer
                and metadata.get("is_active")
            ):
                metadata["is_active"] = False
                meta_path.write_text(json.dumps(metadata, indent=2))
        self._cache.clear()

    def get_active_name(self, target_analyzer: str) -> str | None:
        for meta_path in self.model_dir.glob("*.json"):
            metadata = json.loads(meta_path.read_text())
            if (
                metadata.get("target_analyzer") == target_analyzer
                and metadata.get("is_active")
            ):
                return metadata.get("name")
        return None

    def list_models(self, target_analyzer: str | None = None) -> list[dict[str, Any]]:
        models = []
        for meta_path in self.model_dir.glob("*.json"):
            metadata = json.loads(meta_path.read_text())
            if target_analyzer and metadata.get("target_analyzer") != target_analyzer:
                continue
            models.append(metadata)
        return models

    def _load_latest(self, name: str) -> ModelRecord | None:
        versions = []
        for meta_path in self.model_dir.glob(f"{name}_v*.json"):
            metadata = json.loads(meta_path.read_text())
            versions.append((metadata["version"], meta_path))
        if not versions:
            return None
        versions.sort(key=lambda x: x[0], reverse=True)
        return self.load(name, versions[0][0])

    def _load_metadata(self, model_path: Path) -> dict[str, Any]:
        meta_path = model_path.with_suffix(".json")
        if meta_path.exists():
            return json.loads(meta_path.read_text())
        return {}
