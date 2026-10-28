"""Read-only provenance diagnostic for MalGuard AI model artifacts (M38).

Inspects the configured model artifact, sidecar, contract descriptor, and
available provenance records without modifying any of them.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from malguard.eval.model_contract import CURRENT_CONTRACT
from malguard.ml.registry.model_registry import REQUIRED_PROVENANCE, ModelRegistry
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA


@dataclass(frozen=True)
class ProvenanceFieldStatus:
    field: str
    status: str  # "verified", "missing", "null", "unverified", "mismatch"
    source: str = ""
    value: str = ""
    note: str = ""


@dataclass(frozen=True)
class ProvenanceDiagnostic:
    artifact_path: str
    artifact_exists: bool
    artifact_size: int
    artifact_sha256: str
    sidecar_path: str
    sidecar_exists: bool
    sidecar_sha256: str
    sidecar_parsed: bool
    sidecar_artifact_sha256: str | None
    sidecar_feature_schema_sha256: str | None
    sidecar_schema_id: str | None
    contract_descriptor_version: str
    contract_descriptor_digest: str
    universal_schema_names_id: str
    universal_schema_full_id: str
    provenance_fields: list[ProvenanceFieldStatus] = field(default_factory=list)
    registry_load_status: str = ""
    registry_refusal_reason: str = ""
    schema_compatibility: str = ""
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_path": self.artifact_path,
            "artifact_exists": self.artifact_exists,
            "artifact_size": self.artifact_size,
            "artifact_sha256": self.artifact_sha256,
            "sidecar_path": self.sidecar_path,
            "sidecar_exists": self.sidecar_exists,
            "sidecar_sha256": self.sidecar_sha256,
            "sidecar_parsed": self.sidecar_parsed,
            "sidecar_artifact_sha256": self.sidecar_artifact_sha256,
            "sidecar_feature_schema_sha256": self.sidecar_feature_schema_sha256,
            "sidecar_schema_id": self.sidecar_schema_id,
            "contract_descriptor_version": self.contract_descriptor_version,
            "contract_descriptor_digest": self.contract_descriptor_digest,
            "universal_schema_names_id": self.universal_schema_names_id,
            "universal_schema_full_id": self.universal_schema_full_id,
            "provenance_fields": [
                {
                    "field": f.field,
                    "status": f.status,
                    "source": f.source,
                    "value": f.value,
                    "note": f.note,
                }
                for f in self.provenance_fields
            ],
            "registry_load_status": self.registry_load_status,
            "registry_refusal_reason": self.registry_refusal_reason,
            "schema_compatibility": self.schema_compatibility,
            "notes": self.notes,
        }


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_provenance_diagnostic(model_dir: Path | None = None) -> ProvenanceDiagnostic:
    repo_root = Path(__file__).resolve().parents[3]
    model_dir = model_dir or (repo_root / "models")
    artifact_path = model_dir / "xgboost_v1.0.joblib"
    sidecar_path = model_dir / "xgboost_v1.0.json"

    # Artifact
    artifact_exists = artifact_path.exists()
    artifact_size = artifact_path.stat().st_size if artifact_exists else 0
    artifact_sha256 = _sha256_file(artifact_path) if artifact_exists else ""

    # Sidecar
    sidecar_exists = sidecar_path.exists()
    sidecar_sha256 = _sha256_file(sidecar_path) if sidecar_exists else ""
    sidecar_parsed = False
    sidecar_artifact_sha256 = None
    sidecar_feature_schema_sha256 = None
    sidecar_schema_id = None
    sidecar_data = {}

    if sidecar_exists:
        try:
            sidecar_data = json.loads(sidecar_path.read_text())
            sidecar_parsed = True
            prov = sidecar_data.get("provenance", {})
            sidecar_artifact_sha256 = prov.get("artifact_sha256")
            sidecar_feature_schema_sha256 = prov.get("feature_schema_sha256")
            sidecar_schema_id = prov.get("schema_id")
        except Exception:
            pass

    # Contract & Universal Schema
    contract_version = CURRENT_CONTRACT.contract_version
    contract_digest_val = CURRENT_CONTRACT.digest
    names_id = UNIVERSAL_SCHEMA.names_id
    full_id = UNIVERSAL_SCHEMA.schema_id

    # Provenance field statuses
    provenance_fields: list[ProvenanceFieldStatus] = []
    prov = sidecar_data.get("provenance", {}) if sidecar_parsed else {}

    for field_name in REQUIRED_PROVENANCE:
        value = prov.get(field_name)
        if value is None:
            provenance_fields.append(ProvenanceFieldStatus(
                field=field_name,
                status="missing",
                source="sidecar.provenance",
                note="Required by ModelRegistry.REQUIRED_PROVENANCE"
            ))
        elif value == "" or value is None:
            provenance_fields.append(ProvenanceFieldStatus(
                field=field_name,
                status="null",
                source="sidecar.provenance",
                value=repr(value),
                note="Explicit None/empty treated as missing by registry"
            ))
        else:
            provenance_fields.append(ProvenanceFieldStatus(
                field=field_name,
                status="verified",
                source="sidecar.provenance",
                value=repr(value)[:200],
                note="Present in sidecar"
            ))

    # Schema ID cross-check
    schema_id_status = "verified" if sidecar_schema_id == names_id else "mismatch"
    provenance_fields.append(ProvenanceFieldStatus(
        field="schema_id (names_id)",
        status=schema_id_status,
        source="sidecar.provenance vs UNIVERSAL_SCHEMA.names_id",
        value=sidecar_schema_id or "",
        note=f"Expected {names_id}, got {sidecar_schema_id or 'None'}"
    ))

    # Feature schema SHA256 cross-check
    expected_full = hashlib.sha256(
        "\n".join(sorted(UNIVERSAL_SCHEMA.feature_names)).encode("utf-8")
    ).hexdigest()
    schema_sha_status = "verified" if sidecar_feature_schema_sha256 == expected_full else "mismatch"
    provenance_fields.append(ProvenanceFieldStatus(
        field="feature_schema_sha256",
        status=schema_sha_status,
        source="sidecar.provenance vs computed from UNIVERSAL_SCHEMA",
        value=sidecar_feature_schema_sha256 or "",
        note=f"Expected {expected_full}, got {sidecar_feature_schema_sha256 or 'None'}"
    ))

    # Artifact SHA256 cross-check
    artifact_sha_status = "verified" if sidecar_artifact_sha256 == artifact_sha256 else "mismatch"
    provenance_fields.append(ProvenanceFieldStatus(
        field="artifact_sha256",
        status=artifact_sha_status,
        source="sidecar.provenance vs actual artifact",
        value=sidecar_artifact_sha256 or "",
        note=f"Expected {artifact_sha256}, got {sidecar_artifact_sha256 or 'None'}"
    ))

    # Registry load test
    registry_load_status = "unknown"
    registry_refusal_reason = ""
    try:
        registry = ModelRegistry(model_dir=model_dir)
        # Use version="1.0" (not "v1.0") - the registry expects the version without the "v" prefix
        record = registry.load("xgboost", version="1.0")
        if record is not None:
            registry_load_status = "loaded"
        else:
            registry_load_status = "refused"
            # Check validation gaps
            gaps = registry.validate_registration(
                name="xgboost",
                version="1.0",
                feature_names=list(UNIVERSAL_SCHEMA.feature_names),
                provenance=prov,
            )
            registry_refusal_reason = "; ".join(gaps) if gaps else "Unknown refusal"
    except Exception as exc:
        registry_load_status = "error"
        registry_refusal_reason = str(exc)

    # Schema compatibility assessment
    if sidecar_feature_schema_sha256 == expected_full:
        schema_compatibility = "compatible (names_id matches UNIVERSAL_SCHEMA)"
    elif sidecar_schema_id == names_id:
        schema_compatibility = "names_id matches; full schema SHA256 mismatch"
    else:
        schema_compatibility = "incompatible (sidecar schema_id does not match current contract)"

    # Notes
    notes = []
    if not artifact_exists:
        notes.append("Model artifact missing from production directory")
    if not sidecar_exists:
        notes.append("Sidecar missing from production directory")
    if registry_load_status == "refused":
        notes.append(f"Registry refusal: {registry_refusal_reason}")
    if schema_compatibility != "compatible (names_id matches UNIVERSAL_SCHEMA)":
        notes.append(f"Schema compatibility: {schema_compatibility}")
    notes.append(
        "Sidecar stores order-insensitive names_id (d0382dd831d6348a) as provenance.schema_id. "
        "Full contract schema_id (order-sensitive) is 9e8169dd826762ec per UNIVERSAL_SCHEMA."
    )
    notes.append(
        "M33 contract descriptor 'thrember-0.1.0-flat-v1' is a higher-level descriptor "
        "including model identity and component list; its digest differs from schema IDs."
    )

    return ProvenanceDiagnostic(
        artifact_path=str(artifact_path),
        artifact_exists=artifact_exists,
        artifact_size=artifact_size,
        artifact_sha256=artifact_sha256,
        sidecar_path=str(sidecar_path),
        sidecar_exists=sidecar_exists,
        sidecar_sha256=sidecar_sha256,
        sidecar_parsed=sidecar_parsed,
        sidecar_artifact_sha256=sidecar_artifact_sha256,
        sidecar_feature_schema_sha256=sidecar_feature_schema_sha256,
        sidecar_schema_id=sidecar_schema_id,
        contract_descriptor_version=contract_version,
        contract_descriptor_digest=contract_digest_val,
        universal_schema_names_id=names_id,
        universal_schema_full_id=full_id,
        provenance_fields=provenance_fields,
        registry_load_status=registry_load_status,
        registry_refusal_reason=registry_refusal_reason,
        schema_compatibility=schema_compatibility,
        notes=notes,
    )


def main() -> int:
    """CLI entry point for the diagnostic."""
    import argparse
    parser = argparse.ArgumentParser(description="M38 Provenance Diagnostic")
    parser.add_argument("--model-dir", type=Path, help="Model directory to inspect")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    diag = run_provenance_diagnostic(args.model_dir)
    if args.json:
        print(json.dumps(diag.to_dict(), indent=2))
    else:
        print(f"Artifact: {diag.artifact_path}")
        print(
            f"  Exists: {diag.artifact_exists}, Size: {diag.artifact_size}, "
            f"SHA256: {diag.artifact_sha256}"
        )
        print(f"Sidecar: {diag.sidecar_path}")
        print(f"  Exists: {diag.sidecar_exists}, SHA256: {diag.sidecar_sha256}")
        print(f"  Parsed: {diag.sidecar_parsed}")
        print(f"  artifact_sha256: {diag.sidecar_artifact_sha256}")
        print(f"  feature_schema_sha256: {diag.sidecar_feature_schema_sha256}")
        print(f"  schema_id (names_id): {diag.sidecar_schema_id}")
        print(
            f"Contract: {diag.contract_descriptor_version} "
            f"(digest: {diag.contract_descriptor_digest})"
        )
        print(f"UNIVERSAL_SCHEMA names_id: {diag.universal_schema_names_id}")
        print(f"UNIVERSAL_SCHEMA full schema_id: {diag.universal_schema_full_id}")
        print(f"Registry load: {diag.registry_load_status}")
        if diag.registry_refusal_reason:
            print(f"  Refusal: {diag.registry_refusal_reason}")
        print(f"Schema compatibility: {diag.schema_compatibility}")
        print("\nProvenance fields:")
        for pf in diag.provenance_fields:
            print(f"  {pf.field}: {pf.status} (source: {pf.source})")
            if pf.note:
                print(f"    Note: {pf.note}")
        print("\nNotes:")
        for n in diag.notes:
            print(f"  - {n}")
    return 0 if diag.registry_load_status == "loaded" else 1


if __name__ == "__main__":
    raise SystemExit(main())
