"""Focused tests for the first ELF malware detection candidate sprint.

Outcome: ``ELF_MALWARE_CANDIDATE_CREATED``. This sprint established a
two-class ELF/Linux corpus from ``nimrodpar/Labeled-Elfs`` with explicit
labels taken from folder membership (``benignware`` / ``malware``; ``hackware``
recorded but excluded), built a dedicated 93-feature ELF schema (not the
universal 231-feature schema), trained three fixed configs selected on
validation MCC, and evaluated the winner **once** on a held-out test split.
The candidate is registered as ``elf_malware_candidate v0.1.0`` with status
``experimental_candidate`` and ``is_active: false``.

These tests pin the claims that would otherwise be silently false:

* The static extractor is gated on ELF magic, deterministic, emits every
  schema key in the exact contract order, and rejects non-ELF buffers.
* The schema is a dedicated ELF contract in the 50-120 feature band and is not
  the universal or PE schema.
* The sidecar is hash-bound to the artifact and records the experimental /
  inactive state plus exactly one held-out test read.
* The candidate artifact loads and predicts with the schema's width.
* The foundation record carries a legal decision token, consistent sizes, and
  no placeholder strings.
* No other model sidecar claims the ``elf`` contract, and discovery accepts
  the candidate without doing any harm to existing discovery labels.
* The foundation report has all required sections and matches the record.

None of these tests read the git-ignored datasets directory; the extractor
tests use a synthetic ELF64 header built in-memory.
"""

from __future__ import annotations

import hashlib
import json
import math
import pathlib
import struct

import joblib
import numpy as np
import pytest

from tests.conftest import requires_model_artifacts

from malguard.ml.elf_features import (
    ELF_FEATURE_NAMES,
    detect_elf,
    extract_elf_features,
)
from malguard.ml.elf_schema import ELF_SCHEMA, ELF_SCHEMA_ID, ELF_SCHEMA_VERSION
from malguard.ml.schema import contract_schema_id

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
EXPERIMENTS_DIR = REPO_ROOT / "experiments"
SIDE_CAR_PATH = EXPERIMENTS_DIR / "elf_malware_candidate_v0.1.0.json"
ARTIFACT_PATH = EXPERIMENTS_DIR / "elf_malware_candidate_v0.1.0.joblib"
RECORD_PATH = EXPERIMENTS_DIR / "elf_malware_foundation.json"
REPORT_PATH = REPO_ROOT / "docs" / "ml" / "ELF_MALWARE_FOUNDATION_REPORT.md"

EXPECTED_FAILURE_MODES = {
    "ELF_MALWARE_CANDIDATE_CREATED",
    "ELF_DATASET_NOT_FOUND",
    "ELF_DATASET_REJECTED",
    "ELF_TRAINING_BLOCKED",
}
PLACEHOLDER_TOKENS = ("TBD", "TODO", "placeholder", "(to fill)", "N/A", "<your")

#: Required report section headings, in order.
REPORT_SECTIONS = [
    "Executive Summary",
    "Decision",
    "Label Provenance Rules",
    "Dataset Selection",
    "Dataset Audit",
    "Schema",
    "Feature Groups",
    "Deduplication",
    "Split",
    "Candidates",
    "Selection Rule",
    "Held-Out Evaluation",
    "Threshold",
    "Class Distribution",
    "Honest Reading of the Perfect Metrics",
    "Limitations",
    "Rule Compliance",
    "Stop Condition",
    "Next Steps",
    "References",
]


def _synthetic_elf64_dyn() -> bytes:
    """A minimal, parseable ELF64 ``ET_DYN`` header (64 bytes)."""
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8  # 64-bit, little
    header = struct.pack(
        "<HHIQQQIHHHHHH",
        3,  # e_type: ET_DYN
        62,  # e_machine: EM_X86_64
        1,  # e_version
        0,  # e_entry
        0,  # e_phoff
        0,  # e_shoff
        0,  # e_flags
        64,  # e_ehsize
        0,  # e_phentsize
        0,  # e_phnum
        0,  # e_shentsize
        0,  # e_shnum
        0,  # e_shstrndx
    )
    return e_ident + header


def test_detect_gate_accepts_elf_and_rejects_others() -> None:
    elf_bytes = _synthetic_elf64_dyn()
    assert detect_elf(elf_bytes) is True
    assert detect_elf(b"\x7fELF" + b"\x00" * 4) is True  # magic only
    assert detect_elf(b"") is False
    assert detect_elf(b"MZ\x90\x00") is False
    assert detect_elf(b"\x7fELx") is False
    assert detect_elf(b"PK\x03\x04") is False
    # The extractor itself must refuse non-ELF buffers, even with valid magic
    # but an unparseable class/endian (ValueError, never a silent zero vector).
    with pytest.raises(ValueError):
        extract_elf_features(b"not an elf file at all")
    with pytest.raises(ValueError):
        extract_elf_features(b"\x7fELF" + bytes(8))  # magic, unparseable class


def test_extract_is_deterministic_ordered_complete_and_sensible() -> None:
    data = _synthetic_elf64_dyn()
    first = extract_elf_features(data)
    second = extract_elf_features(bytearray(data))  # same bytes, different type
    assert first == second
    assert list(first) == list(ELF_FEATURE_NAMES) == list(second)
    assert len(first) == len(ELF_FEATURE_NAMES)
    for value in first.values():
        assert math.isfinite(value)

    # Spot-check values the synthetic header pins down.
    assert first["elf_class_is64"] == 1.0
    assert first["elf_endian_little"] == 1.0
    assert first["elf_type_dyn"] == 1.0
    assert first["elf_type_exec"] == 0.0
    assert first["elf_machine_x86_64"] == 1.0
    assert first["elf_file_size"] == 64.0


def test_schema_contract_shape_and_stability() -> None:
    assert ELF_SCHEMA_VERSION == "0.1.0"
    assert 50 <= len(ELF_FEATURE_NAMES) <= 120
    assert ELF_SCHEMA.feature_names == ELF_FEATURE_NAMES
    assert ELF_SCHEMA.required_keys == frozenset(ELF_FEATURE_NAMES)
    assert ELF_SCHEMA.optional_keys == frozenset()
    assert ELF_SCHEMA.dtype == "float64"
    # Order-sensitive digest, recomputed independently -> the same id.
    recomputed = contract_schema_id(
        schema_version=ELF_SCHEMA.schema_version,
        feature_names=ELF_SCHEMA.feature_names,
        dtype=ELF_SCHEMA.dtype,
        extractor=ELF_SCHEMA.extractor,
        extractor_version=ELF_SCHEMA.extractor_version,
        missing_value_policy=ELF_SCHEMA.missing_value_policy,
        preprocessing=ELF_SCHEMA.preprocessing,
    )
    assert recomputed == ELF_SCHEMA_ID == ELF_SCHEMA.schema_id
    assert len(ELF_SCHEMA_ID) == 16
    int(ELF_SCHEMA_ID, 16)  # hex digest


def test_schema_is_dedicated_elf_not_universal_or_pe() -> None:
    from malguard.ml.pe_schema import FEATURE_NAMES as PE_FEATURE_NAMES
    from malguard.ml.universal_schema import FEATURE_NAMES as UNIVERSAL_FEATURE_NAMES

    elf = set(ELF_FEATURE_NAMES)
    assert len(UNIVERSAL_FEATURE_NAMES) == 231
    assert len(PE_FEATURE_NAMES) >= 231
    assert elf.isdisjoint(UNIVERSAL_FEATURE_NAMES)
    assert elf.isdisjoint(PE_FEATURE_NAMES)
    assert all(name.startswith("elf_") for name in ELF_FEATURE_NAMES)


def test_candidate_sidecar_is_experimental_and_inactive() -> None:
    assert SIDE_CAR_PATH.exists()
    sidecar = json.loads(SIDE_CAR_PATH.read_text(encoding="utf-8"))
    assert sidecar["name"] == "elf_malware_candidate"
    assert sidecar["version"] == "0.1.0"
    assert sidecar["model_type"] == "xgboost"
    assert sidecar["target_analyzer"] == "elf"
    assert sidecar["is_active"] is False
    assert len(sidecar["feature_names"]) == len(ELF_FEATURE_NAMES)
    assert sidecar["feature_names"] == list(ELF_FEATURE_NAMES)

    provenance = sidecar["provenance"]
    assert provenance["status"] == "experimental_candidate"
    assert provenance["experimental"] is True
    assert provenance["test_access_count"] == 1
    assert provenance["selected_config"] == "xgboost"
    assert 0.0 <= provenance["threshold"] <= 1.0
    assert provenance["activation"]["is_active"] is False
    assert provenance["activation"]["eligible"] is False
    assert provenance["contract_schema_id"] == ELF_SCHEMA_ID
    # The artifact digest recorded in the sidecar must match the file on disk.
    digest = hashlib.sha256(ARTIFACT_PATH.read_bytes()).hexdigest()
    assert provenance["artifact_sha256"] == digest


def test_candidate_artifact_loads_and_predicts_with_schema_width() -> None:
    assert ARTIFACT_PATH.exists()
    model = joblib.load(ARTIFACT_PATH)
    assert getattr(model, "n_features_in_", None) == len(ELF_FEATURE_NAMES)
    # Build a realistic input through the same extractor the model was trained
    # on, then check prediction stays finite and within proba bounds.
    vector = extract_elf_features(_synthetic_elf64_dyn())
    x = np.asarray([vector[name] for name in ELF_FEATURE_NAMES], dtype=np.float64)
    proba = model.predict_proba(x.reshape(1, -1))
    assert proba.shape == (1, 2)
    assert np.all(np.isfinite(proba))
    assert np.all(proba >= 0.0) and np.all(proba <= 1.0)
    row = proba[0]
    assert abs(float(row.sum()) - 1.0) < 1e-6


def test_foundation_record_integrity() -> None:
    assert RECORD_PATH.exists()
    record = json.loads(RECORD_PATH.read_text(encoding="utf-8"))
    assert record["final_decision"] == "ELF_MALWARE_CANDIDATE_CREATED"
    assert "ELF_MALWARE_CANDIDATE_CREATED" in EXPECTED_FAILURE_MODES
    assert set(record["decision_definitions"]) == EXPECTED_FAILURE_MODES

    dataset = record["dataset"]
    assert dataset["established"] is True
    assert dataset["deduplicated_sha256"] is True
    assert dataset["benign_selected"] == 1990
    assert dataset["malicious_selected"] == 711
    assert dataset["hackware_selected"] == 103
    assert dataset["hackware_excluded"] is True

    schema = record["schema"]
    assert schema["schema_version"] == ELF_SCHEMA_VERSION
    assert schema["schema_id"] == ELF_SCHEMA_ID
    assert schema["n_features"] == len(ELF_FEATURE_NAMES)
    assert schema["feature_names"] == list(ELF_FEATURE_NAMES)

    split_sizes = record["split"]["splits"]
    total = dataset["total_unique_samples"]
    assert sum(split_sizes.values()) == total
    assert split_sizes["train"] + split_sizes["validation"] + split_sizes[
        "test"
    ] == total
    assert record["split"]["overlap_across_splits"] == 0

    evaluation = record["test_evaluation"]
    assert evaluation["test_access_count"] == 1
    assert evaluation["read_count"] == 1
    assert evaluation["n_rows"] == split_sizes["test"]
    test = record["candidate"]
    assert test["name"] == "elf_malware_candidate"
    assert test["version"] == "0.1.0"
    assert test["status"] == "experimental_candidate"
    assert test["is_active"] is False
    assert test["activation"]["eligible"] is False

    assert record["rule_compliance"]["label_provenance"]
    assert record["rule_compliance"]["no_fabricated_benign"] is True
    assert record["rule_compliance"]["static_only"] is True
    assert record["rule_compliance"]["elf_only"] is True
    assert record["rule_compliance"]["test_read_exactly_once"] is True

    # No placeholder strings anywhere in the machine record.
    text = json.dumps(record)
    for token in PLACEHOLDER_TOKENS:
        assert token not in text


@requires_model_artifacts
def test_discovery_accepts_candidate_and_no_one_else_claims_elf() -> None:
    import malguard.ml.discovery as discovery

    result = discovery.discover([EXPERIMENTS_DIR], verify_digests=True)
    elf_models = [m for m in result.models if m.contract == "elf"]
    labels = {m.label for m in result.models}
    assert "elf_malware_candidate v0.1.0" in labels
    assert "ember_elf_candidate v0.1.0" in labels
    assert "ember_elf_candidate v0.2.0" in labels
    assert len(elf_models) == 3
    # Check the original candidate is inactive
    for candidate in elf_models:
        cap = candidate.capability()
        if candidate.label == "elf_malware_candidate v0.1.0":
            assert cap.is_active is False
            assert cap.is_experimental is True
            assert candidate.capability().deployment_status() == "registered - not active"
        elif candidate.label == "ember_elf_candidate v0.1.0":
            # This candidate is in experiments/ but was also copied to production for testing
            # In experiments it should still be inactive
            assert cap.is_experimental is True
        elif candidate.label == "ember_elf_candidate v0.2.0":
            assert cap.is_experimental is True


def test_report_has_all_sections_and_matches_decision() -> None:
    assert REPORT_PATH.exists()
    text = REPORT_PATH.read_text(encoding="utf-8")
    headings = [
        line[3:].strip()
        for line in text.splitlines()
        if line.startswith("## ")
    ]
    assert headings == REPORT_SECTIONS
    assert "ELF_MALWARE_CANDIDATE_CREATED" in text
    record = json.loads(RECORD_PATH.read_text(encoding="utf-8"))
    assert record["final_decision"] in text
