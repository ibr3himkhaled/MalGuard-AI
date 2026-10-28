"""M38 — Provenance diagnostic tests (read-only, no artifact modification).

Covers:
- Artifact and sidecar existence and digests.
- Provenance field status classification (verified, missing, null, mismatch).
- Schema ID cross-check (names_id vs full schema_id).
- Registry load behavior and refusal reason.
- Contract compatibility assessment.
- No fabrication of provenance.
"""
from __future__ import annotations

from pathlib import Path

from malguard.eval.provenance_diagnostic import (
    run_provenance_diagnostic,
)
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def test_diagnostic_artifact_and_sidecar_exist() -> None:
    model_dir = _repo_root() / "models"
    diag = run_provenance_diagnostic(model_dir)
    assert diag.artifact_exists is True
    assert diag.artifact_size > 0
    assert len(diag.artifact_sha256) == 64
    assert diag.sidecar_exists is True
    assert diag.sidecar_sha256 is not None and len(diag.sidecar_sha256) == 64


def test_diagnostic_sidecar_parsing() -> None:
    model_dir = _repo_root() / "models"
    diag = run_provenance_diagnostic(model_dir)
    assert diag.sidecar_parsed is True
    assert diag.sidecar_artifact_sha256 == diag.artifact_sha256
    assert diag.sidecar_schema_id == "d0382dd831d6348a"
    assert diag.sidecar_feature_schema_sha256 == (
        "d0382dd831d6348adf52bf8e1dae08833855e71d5a1393b11f48c8f72cf778db"
    )


def test_diagnostic_provenance_fields_missing() -> None:
    model_dir = _repo_root() / "models"
    diag = run_provenance_diagnostic(model_dir)
    missing_fields = [pf.field for pf in diag.provenance_fields if pf.status == "missing"]
    assert "dataset_manifest_digest" in missing_fields
    assert "training_config" in missing_fields
    assert "evaluation_report" in missing_fields
    assert "trained_at" in missing_fields
    assert "random_seed" in missing_fields


def test_diagnostic_schema_id_names_id_verified() -> None:
    model_dir = _repo_root() / "models"
    diag = run_provenance_diagnostic(model_dir)
    schema_field = next(
        pf for pf in diag.provenance_fields if pf.field == "schema_id (names_id)"
    )
    assert schema_field.status == "verified"
    assert schema_field.value == UNIVERSAL_SCHEMA.names_id


def test_diagnostic_feature_schema_sha256_verified() -> None:
    model_dir = _repo_root() / "models"
    diag = run_provenance_diagnostic(model_dir)
    sha_field = next(
        pf for pf in diag.provenance_fields if pf.field == "feature_schema_sha256"
    )
    assert sha_field.status == "verified"
    assert sha_field.value.strip("'\"") == (
        "d0382dd831d6348adf52bf8e1dae08833855e71d5a1393b11f48c8f72cf778db"
    )


def test_diagnostic_artifact_sha256_verified() -> None:
    model_dir = _repo_root() / "models"
    diag = run_provenance_diagnostic(model_dir)
    artifact_field = next(
        pf for pf in diag.provenance_fields if pf.field == "artifact_sha256"
    )
    assert artifact_field.status == "verified"
    assert artifact_field.value == diag.artifact_sha256


def test_diagnostic_registry_refusal_named() -> None:
    model_dir = _repo_root() / "models"
    diag = run_provenance_diagnostic(model_dir)
    assert diag.registry_load_status == "refused"
    assert "dataset_manifest_digest" in diag.registry_refusal_reason
    assert "training_config" in diag.registry_refusal_reason
    assert "evaluation_report" in diag.registry_refusal_reason
    assert "trained_at" in diag.registry_refusal_reason
    assert "random_seed" in diag.registry_refusal_reason


def test_diagnostic_schema_compatibility_names_id_match() -> None:
    model_dir = _repo_root() / "models"
    diag = run_provenance_diagnostic(model_dir)
    assert "compatible (names_id matches UNIVERSAL_SCHEMA)" in diag.schema_compatibility


def test_diagnostic_distinguishes_names_id_vs_full_schema_id() -> None:
    model_dir = _repo_root() / "models"
    diag = run_provenance_diagnostic(model_dir)
    assert diag.universal_schema_names_id == "d0382dd831d6348a"
    assert diag.universal_schema_full_id == "9e8169dd826762ec"
    # The sidecar stores names_id as provenance.schema_id
    assert diag.sidecar_schema_id == diag.universal_schema_names_id
    # The full contract schema_id is different
    assert diag.universal_schema_full_id != diag.universal_schema_names_id


def test_diagnostic_notes_explain_distinction() -> None:
    model_dir = _repo_root() / "models"
    diag = run_provenance_diagnostic(model_dir)
    notes_text = "\n".join(diag.notes)
    assert "order-insensitive names_id" in notes_text
    assert "order-sensitive" in notes_text
    assert "9e8169dd826762ec" in notes_text


def test_diagnostic_contract_descriptor_separate_from_schema_id() -> None:
    model_dir = _repo_root() / "models"
    diag = run_provenance_diagnostic(model_dir)
    # M33 contract descriptor is a higher-level artifact
    assert diag.contract_descriptor_version == "thrember-0.1.0-flat-v1"
    assert len(diag.contract_descriptor_digest) == 64
    # Its digest is different from both schema IDs
    assert diag.contract_descriptor_digest != diag.universal_schema_names_id
    assert diag.contract_descriptor_digest != diag.universal_schema_full_id


def test_diagnostic_json_output_structured() -> None:
    model_dir = _repo_root() / "models"
    diag = run_provenance_diagnostic(model_dir)
    d = diag.to_dict()
    assert d["artifact_exists"] is True
    assert d["sidecar_exists"] is True
    assert d["registry_load_status"] == "refused"
    assert len(d["provenance_fields"]) >= 8  # 5 required + 3 cross-checks
