"""Persisted proof that each route x algorithm candidate can actually execute.

A verification record is a *technical* statement: the artifact loaded, its
feature schema bound, and one prediction ran. It never measures detection
quality and never upgrades evidence class.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MANIFEST_SCHEMA_VERSION = 1
MANIFEST_PATH = (
    Path(__file__).resolve().parents[2]
    / "docs"
    / "reports"
    / "ROUTE_ALGORITHM_VERIFICATION_MANIFEST.json"
)
FALLBACK_AUDIT_NAME = "selection_fallback_audit.jsonl"


@dataclass
class VerificationRecord:
    route: str
    algorithm: str
    candidate_id: str
    candidate_version: str
    artifact_sha256: str
    schema_id: str
    feature_count: int
    schema_match: bool
    load_success: bool
    inference_success: bool
    verified_at: str
    failure_reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VerificationRecord:
        return cls(**{k: data.get(k) for k in cls.__dataclass_fields__})


class VerificationManifest:
    def __init__(self, records: list[VerificationRecord], generated_at: str) -> None:
        self.records = records
        self.generated_at = generated_at
        self._by_key = {(r.route, r.algorithm): r for r in records}

    def record(self, route: str, algorithm: str) -> VerificationRecord | None:
        return self._by_key.get((route, algorithm))

    def is_stale(self, matrix: Any) -> bool:
        """True when any cell lacks proof, or its artifact/schema identity changed."""
        for cell in matrix.cells:
            if not cell.candidate_id:
                continue
            proof = self.record(cell.route, cell.algorithm)
            if proof is None:
                return True
            if proof.candidate_id != cell.candidate_id:
                return True
            if proof.artifact_sha256 != cell.artifact_sha256:
                return True
            if proof.schema_id != cell.feature_schema_hash:
                return True
            if not (proof.load_success and proof.schema_match and proof.inference_success):
                return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": MANIFEST_SCHEMA_VERSION,
            "generated_at": self.generated_at,
            "records": [r.to_dict() for r in self.records],
        }


def load_manifest(path: Path | None = None) -> VerificationManifest | None:
    target = Path(path or MANIFEST_PATH)
    try:
        payload = json.loads(target.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, TypeError):
        return None
    if payload.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        return None
    records = payload.get("records")
    if not isinstance(records, list):
        return None
    return VerificationManifest(
        [VerificationRecord.from_dict(r) for r in records if isinstance(r, dict)],
        str(payload.get("generated_at") or ""),
    )


def save_manifest(
    records: list[VerificationRecord], path: Path | None = None
) -> Path:
    target = Path(path or MANIFEST_PATH)
    target.parent.mkdir(parents=True, exist_ok=True)
    manifest = VerificationManifest(
        records, datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(manifest.to_dict(), indent=2) + "\n", encoding="utf-8")
    tmp.replace(target)
    return target


def verify_candidate_execution(cell: dict[str, Any], model_dir: Path) -> VerificationRecord:
    """Load one candidate, bind its schema, and run one inference smoke test.

    The input is neutral and schema-shaped. A pass says nothing about accuracy.
    """
    from malguard.ml.registry.model_registry import ModelRegistry

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    base = VerificationRecord(
        route=str(cell.get("route") or ""),
        algorithm=str(cell.get("algorithm") or ""),
        candidate_id=str(cell.get("candidate_id") or ""),
        candidate_version=str(cell.get("candidate_version") or ""),
        artifact_sha256=str(cell.get("artifact_sha256") or ""),
        schema_id=str(cell.get("feature_schema_hash") or ""),
        feature_count=0,
        schema_match=False,
        load_success=False,
        inference_success=False,
        verified_at=now,
        failure_reason="",
    )  # type: ignore[arg-type]
    name = str(cell.get("candidate_name") or "")
    version = str(cell.get("candidate_version") or "")
    if not name or not version:
        base.failure_reason = "no candidate registered for this cell"
        return base
    if str(cell.get("route") or "") == "apk":
        return _verify_apk_cell(cell, Path(model_dir), base)
    if str(cell.get("route") or "") == "powershell":
        return _verify_powershell_cell(cell, Path(model_dir), base)
    try:
        record = ModelRegistry(Path(model_dir)).load(name, version)
        if record is None:
            base.failure_reason = f"artifact for {name} v{version} could not be loaded"
            return base
        base.load_success = True
        names = list(record.feature_names or [])
        base.feature_count = len(names)
        estimator = record.model
        if isinstance(estimator, dict):
            estimator = estimator.get("estimator") or estimator
        bound = getattr(estimator, "feature_names", None)
        if not bound:
            bound = getattr(estimator, "n_features_in_", None)
        if isinstance(bound, (list, tuple)):
            base.schema_match = list(bound) == names
        else:
            base.schema_match = bound is None or int(bound) == len(names)
        if not base.schema_match:
            base.failure_reason = (
                f"schema mismatch: estimator expects {bound!r}, "
                f"sidecar declares {len(names)} features"
            )
            return base
        if not names:
            base.failure_reason = "sidecar declares no feature names"
            return base
        import pandas as pd

        smoke = pd.DataFrame([[0.0] * len(names)], columns=names)
        record.predict(smoke)
        if hasattr(estimator, "predict_proba"):
            record.predict_proba(smoke)
        base.inference_success = True
    except Exception as exc:  # noqa: BLE001 - exact failure is the evidence
        base.failure_reason = f"{type(exc).__name__}: {exc}"
    return base


def _verify_apk_cell(
    cell: dict[str, Any], model_dir: Path, record: VerificationRecord
) -> VerificationRecord:
    """Verify the selected APK artifact with a real CSR smoke inference.

    APK is not a registry model: it is a raw XGBoost ``Booster`` with duplicate
    LAMDA feature names, so the pandas smoke frame used for registry models
    cannot be built and must not be used. The selected artifact is located
    through the central discovery, its digest must equal the one the matrix
    recorded, and the smoke matrix is a CSR ``DMatrix`` with name validation
    disabled -- the same representation serving uses.
    """
    from malguard.ml.apk_candidate import discover_apk_candidates

    name = str(cell.get("candidate_name") or "")
    version = str(cell.get("candidate_version") or "")
    expected = str(cell.get("artifact_sha256") or "")
    match = next(
        (
            meta
            for meta in discover_apk_candidates(model_dir)
            if str(meta.get("name")) == name and str(meta.get("version")) == version
        ),
        None,
    )
    if match is None:
        record.failure_reason = (
            f"no verified APK artifact/profile for {name} v{version}"
        )
        return record
    artifact_path = Path(str(match.get("_artifact_path") or ""))
    if not artifact_path.is_file():
        record.failure_reason = f"APK artifact missing at {artifact_path}"
        return record
    actual = str(match.get("_artifact_sha256") or "")
    if expected and actual != expected:
        record.failure_reason = (
            f"artifact hash mismatch: matrix records {expected[:16]}..., "
            f"discovered {actual[:16]}..."
        )
        return record
    record.artifact_sha256 = actual or expected
    try:
        from malguard.mobile.apk_model_loader import load_v030_model

        sidecar_path = artifact_path.with_suffix(".json")
        handle = load_v030_model(
            artifact_dir=artifact_path.parent,
            artifact_name=artifact_path.name,
            sidecar_name=sidecar_path.name,
        )
        record.load_success = True
        names = list(handle.sidecar.get("feature_names") or [])
        record.feature_count = len(names)
        record.schema_match = bool(names) and handle.n_features == len(names)
        if not record.schema_match:
            record.failure_reason = (
                f"schema mismatch: sidecar declares n_features={handle.n_features}, "
                f"{len(names)} feature names"
            )
            return record
        import numpy as np
        import xgboost as xgb
        from scipy.sparse import csr_matrix

        smoke = csr_matrix(np.zeros((1, len(names)), dtype=np.float32))
        handle.model.predict(
            xgb.DMatrix(smoke), output_margin=True, validate_features=False
        )
        record.inference_success = True
    except Exception as exc:  # noqa: BLE001 - exact failure is the evidence
        record.failure_reason = f"{type(exc).__name__}: {exc}"
    return record


def _verify_powershell_cell(
    cell: dict[str, Any], model_dir: Path, record: VerificationRecord
) -> VerificationRecord:
    """Verify the selected PowerShell artifact against its exact contract.

    The candidate is not a generic registry model: it consumes the dedicated
    55-feature script schema, so a shape check is the real proof. Verification
    confirms the pinned artifact digest, the sidecar's feature list *in order*,
    the contract schema id, and one real ``predict_proba`` smoke inference.
    The uploaded sample is never executed; only the model is loaded.
    """
    from malguard.ml.powershell_candidate import discover_powershell_candidates
    from malguard.ml.script_schema import FEATURE_COUNT, FEATURE_NAMES, SCHEMA_ID

    name = str(cell.get("candidate_name") or "")
    version = str(cell.get("candidate_version") or "")
    expected = str(cell.get("artifact_sha256") or "")
    match = next(
        (
            meta
            for meta in discover_powershell_candidates(model_dir)
            if str(meta.get("name")) == name and str(meta.get("version")) == version
        ),
        None,
    )
    if match is None:
        record.failure_reason = (
            f"no reviewed PowerShell artifact/schema for {name} v{version}"
        )
        return record
    artifact_path = Path(str(match.get("_artifact_path") or ""))
    sidecar_path = Path(str(match.get("_sidecar_path") or ""))
    if not artifact_path.is_file():
        record.failure_reason = f"PowerShell artifact missing at {artifact_path}"
        return record
    actual = str(match.get("_artifact_sha256") or "")
    if expected and actual != expected:
        record.failure_reason = (
            f"artifact hash mismatch: matrix records {expected[:16]}..., "
            f"discovered {actual[:16]}..."
        )
        return record
    record.artifact_sha256 = actual or expected
    try:
        from malguard.mobile.script_inference import _load_script_model

        model, sidecar, _threshold = _load_script_model(
            artifact_path=artifact_path,
            sidecar_path=sidecar_path,
            expected_sha256=actual or None,
        )
        record.load_success = True
        record.feature_count = FEATURE_COUNT
        names = [str(item) for item in sidecar.get("feature_names") or []]
        record.schema_match = (
            names == [str(item) for item in FEATURE_NAMES]
            and str(sidecar.get("schema_id") or "") == SCHEMA_ID
            and int(getattr(model, "n_features_in_", 0)) == FEATURE_COUNT
        )
        if not record.schema_match:
            record.failure_reason = (
                "schema mismatch: the sidecar/estimator does not consume the "
                f"{FEATURE_COUNT}-feature script contract in order"
            )
            return record
        import numpy as np

        smoke = np.zeros((1, FEATURE_COUNT), dtype=np.float64)
        model.predict_proba(smoke)
        record.inference_success = True
    except Exception as exc:  # noqa: BLE001 - exact failure is the evidence
        record.failure_reason = f"{type(exc).__name__}: {exc}"
    return record


def record_fallback_event(event: dict[str, Any]) -> Path:
    """Append a transparent runtime fallback event to the JSONL audit trail."""
    from config.settings import settings

    target = settings.data_path / FALLBACK_AUDIT_NAME
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = dict(event)
    payload.setdefault("recorded_at", datetime.now(timezone.utc).isoformat(timespec="seconds"))
    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, sort_keys=True) + "\n")
    return target
