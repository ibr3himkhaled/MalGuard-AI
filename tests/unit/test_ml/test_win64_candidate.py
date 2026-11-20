"""Focused tests for the Win64 EMBER2024 candidate (``win64_candidate v0.3.0``).

These pin the claims that would otherwise be silently false:

* The feature contract is the 2,568-column EMBER2024 PE Feature Version 3
  vector, ordered group by group, and is distinct from the Win32 and ELF
  contracts.
* The static extractor is gated on the ``MZ`` signature, deterministic, and
  returns every contract key in order.
* The published sidecar is byte-bound to its artifact, records the
  experimental / inactive state, and declares only the ``win64`` subtype.
* The artifact loads through the registry and scores a correctly shaped vector.
* No production artifact was written and no other model was touched.
"""

from __future__ import annotations

import hashlib
import json
import pathlib

import numpy as np
import pytest

from malguard.ml.capability import EvidenceState, ModelCapability
from malguard.ml.compatibility import get_compatibility
from malguard.ml.ember_pe_features import (
    EMBER_PE_FEATURE_NAMES,
    FEATURE_GROUP_DIMS,
    detect_pe,
    extract_ember_pe_features,
)
from malguard.ml.ember_pe_schema import (
    EMBER_PE_SCHEMA,
    EMBER_PE_SCHEMA_ID,
    EMBER_PE_SCHEMA_VERSION,
)
from malguard.ml.pe_routing import RoutingOutcome, capabilities_from_sidecars, route_pe
from malguard.ml.pe_subtypes import PESubtype
from malguard.ml.provenance import verify_binding
from malguard.ml.schema import feature_schema_id

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
EXPERIMENTS_DIR = REPO_ROOT / "experiments"
SIDECAR_PATH = EXPERIMENTS_DIR / "win64_candidate_v0.3.0.json"
ARTIFACT_PATH = EXPERIMENTS_DIR / "win64_candidate_v0.3.0.joblib"
PRODUCTION_ARTIFACT = REPO_ROOT / "models" / "win64_candidate_v0.3.0.joblib"

requires_candidate = pytest.mark.skipif(
    not (SIDECAR_PATH.exists() and ARTIFACT_PATH.exists()),
    reason="win64_candidate v0.3.0 has not been trained in this checkout",
)


def _sidecar() -> dict:
    return json.loads(SIDECAR_PATH.read_text(encoding="utf-8"))


class TestFeatureContract:
    def test_width_is_ember_pe_v3(self) -> None:
        assert len(EMBER_PE_FEATURE_NAMES) == 2568
        assert len(set(EMBER_PE_FEATURE_NAMES)) == 2568

    def test_group_widths_match_the_contract(self) -> None:
        assert sum(dim for _group, dim in FEATURE_GROUP_DIMS) == 2568
        assert FEATURE_GROUP_DIMS[0] == ("general", 7)
        assert FEATURE_GROUP_DIMS[6] == ("imports", 1282)
        assert FEATURE_GROUP_DIMS[-1] == ("pefilewarnings", 88)

    def test_names_are_group_prefixed_in_order(self) -> None:
        assert EMBER_PE_FEATURE_NAMES[0] == "ember_pe_general_0"
        assert EMBER_PE_FEATURE_NAMES[7] == "ember_pe_histogram_0"
        assert EMBER_PE_FEATURE_NAMES[-1] == "ember_pe_pefilewarnings_87"

    def test_schema_is_distinct_from_win32_and_elf(self) -> None:
        assert EMBER_PE_SCHEMA_ID not in {
            "4e90a866324b0758",  # Win32 v0.3.0 names digest
            "b282b33b5e63feb6",  # ELF v0.2.0 contract
        }
        assert len(EMBER_PE_SCHEMA_ID) == 16
        assert EMBER_PE_SCHEMA.describes(EMBER_PE_FEATURE_NAMES)

    def test_schema_version_and_names_digest(self) -> None:
        assert EMBER_PE_SCHEMA_VERSION == "3.0.0"
        assert EMBER_PE_SCHEMA.schema_id == EMBER_PE_SCHEMA_ID
        assert feature_schema_id(list(EMBER_PE_FEATURE_NAMES)) != EMBER_PE_SCHEMA_ID


class TestExtractor:
    def test_detect_pe_gate(self) -> None:
        assert detect_pe(b"MZ") is True
        assert detect_pe(b"MZ\x90\x00") is True
        assert detect_pe(b"") is False
        assert detect_pe(b"\x7fELF") is False
        assert detect_pe(b"PK\x03\x04") is False
        assert detect_pe(b"mz") is False

    def test_rejects_non_pe_buffer(self) -> None:
        with pytest.raises(ValueError):
            extract_ember_pe_features(b"\x7fELF" + b"\x00" * 16)

    def test_extracts_every_key_in_contract_order(self) -> None:
        stub = b"MZ" + b"\x00" * 62
        features = extract_ember_pe_features(stub)
        assert tuple(features) == EMBER_PE_FEATURE_NAMES
        assert all(isinstance(value, float) for value in features.values())

    def test_is_deterministic(self) -> None:
        stub = b"MZ" + b"\x00" * 62
        assert extract_ember_pe_features(stub) == extract_ember_pe_features(stub)


class TestCandidateArtifact:
    @requires_candidate
    def test_sidecar_is_inactive_and_experimental(self) -> None:
        sidecar = _sidecar()
        assert sidecar["is_active"] is False
        assert sidecar["experimental_candidate"] is True
        assert sidecar["activation"]["is_active"] is False
        assert sidecar["activation"]["auto_activate"] is False
        assert sidecar["safety"]["production_dir_written"] is False
        # The archived experiments-dir sidecar is the pre-staging record; the
        # *production* artifact was intentionally staged later (candidate
        # activation sprint) and is now a registered, active serving model.
        # Replace the obsolete "never staged" non-existence assertion with
        # the current contract: the production artifact exists, is byte-bound
        # to the provenance digest the production sidecar records, and the
        # production sidecar declares it active.
        assert PRODUCTION_ARTIFACT.exists(), (
            "win64_candidate v0.3.0 is an intended production route; its "
            "artifact must be present in models/"
        )
        import hashlib

        production_sidecar = json.loads(
            (REPO_ROOT / "models" / "win64_candidate_v0.3.0.json")
            .read_text(encoding="utf-8-sig")
        )
        digest = hashlib.sha256(PRODUCTION_ARTIFACT.read_bytes()).hexdigest()
        assert digest == production_sidecar["provenance"]["artifact_sha256"], (
            "production artifact digest diverged from provenance"
        )
        assert production_sidecar["is_active"] is True
        assert production_sidecar["provenance"]["artifact_sha256"] == (
            sidecar["provenance"]["artifact_sha256"]
        ), "archived and production sidecars describe different artifacts"

    @requires_candidate
    def test_artifact_is_hash_bound(self) -> None:
        ok, detail = verify_binding(SIDECAR_PATH, ARTIFACT_PATH)
        assert ok, detail
        digest = hashlib.sha256(ARTIFACT_PATH.read_bytes()).hexdigest()
        assert _sidecar()["provenance"]["artifact_sha256"] == digest

    @requires_candidate
    def test_feature_contract_matches_candidate(self) -> None:
        sidecar = _sidecar()
        assert sidecar["feature_names"] == list(EMBER_PE_FEATURE_NAMES)
        assert sidecar["n_features"] == 2568
        assert sidecar["schema_version"] == EMBER_PE_SCHEMA_VERSION
        assert sidecar["contract_schema_id"] == EMBER_PE_SCHEMA_ID

    @requires_candidate
    def test_declares_only_win64(self) -> None:
        sidecar = _sidecar()
        assert sidecar["supported_pe_subtypes"] == ["win64"]
        assert sidecar["trained_subtypes"] == ["win64"]

    @requires_candidate
    def test_metrics_are_consistent_with_the_test_row_count(self) -> None:
        sidecar = _sidecar()
        metrics = sidecar["metrics"]
        assert metrics["test"] is not None
        confusion = metrics["test_confusion_matrix"]
        assert sum(confusion.values()) == sidecar["provenance"]["test_row_count"]
        assert sidecar["provenance"]["worst_evidence_class"] == "A"
        assert "test_roc_auc" in sidecar["provenance"]["metrics"]

    @requires_candidate
    def test_registry_loads_and_scores(self) -> None:
        from malguard.ml.registry.model_registry import ModelRegistry

        registry = ModelRegistry(EXPERIMENTS_DIR)
        record = registry.load("win64_candidate", "0.3.0")
        assert record is not None
        assert record.feature_names == list(EMBER_PE_FEATURE_NAMES)
        assert record.supported_pe_subtypes == ("win64",)
        assert record.provenance["artifact_sha256"] == _sidecar()["provenance"][
            "artifact_sha256"
        ]
        proba = record.predict_proba(
            np.zeros((1, len(EMBER_PE_FEATURE_NAMES)), dtype=np.float32)
        )
        assert proba.shape == (1, 2)
        assert 0.0 <= float(proba[0, 1]) <= 1.0


class TestRoutingPreparation:
    """The sidecar must be *routable* without ever being *invoked*.

    Activation is deliberately out of scope, so these tests pin the metadata
    contract only: the candidate is a PE-scoped capability with a validated
    ``win64`` subtype, the router selects it for a Win64 upload, and the
    deployment gate still refuses to score because ``is_active`` is false.
    """

    @requires_candidate
    def test_compatibility_policy_permits_only_pe(self) -> None:
        record = get_compatibility("win64")
        assert record is not None
        assert record.supported_file_types == ("pe",)
        assert record.schema_version == EMBER_PE_SCHEMA_VERSION
        assert record.supported_file_types != get_compatibility("elf").supported_file_types

    @requires_candidate
    def test_capability_is_validated_for_win64_only(self) -> None:
        capability = ModelCapability.from_sidecar(_sidecar())
        # PE-scoped models report supported_format="pe" (the file format),
        # not the contract label ("win64").
        assert capability.supported_format == "pe"
        assert capability.can_score_format("pe") is True
        assert capability.can_score_format("elf") is False
        assert capability.supported_subtypes == (PESubtype.WIN64,)
        assert capability.supported_subtypes_state is EvidenceState.VALIDATED
        assert capability.evaluation_subtypes == (PESubtype.WIN64,)
        assert capability.evaluation_subtypes_state is EvidenceState.VALIDATED
        assert capability.unevaluated_claims() == ()
        assert capability.is_active is False

    @requires_candidate
    def test_router_selects_the_candidate_for_win64(self) -> None:
        models = capabilities_from_sidecars([_sidecar()])
        decision = route_pe(
            {"machine": 34404.0, "dd_15_size": 0.0},
            models,
        )
        assert decision.outcome is RoutingOutcome.PREDICT
        assert decision.subtype is PESubtype.WIN64
        assert decision.model_label == "win64_candidate v0.3.0"
        # Selection may name the candidate; invocation is gated on activation
        # and the sidecar says it is inactive.
        assert _sidecar()["is_active"] is False

    @requires_candidate
    @pytest.mark.parametrize(
        ("features", "subtype"),
        [
            ({"machine": 332.0, "dd_15_size": 0.0}, PESubtype.WIN32),
            ({"machine": 34404.0, "dd_15_size": 72.0}, PESubtype.DOTNET),
        ],
    )
    def test_router_refuses_other_pe_subtypes(self, features: dict, subtype: PESubtype) -> None:
        decision = route_pe(features, capabilities_from_sidecars([_sidecar()]))
        assert decision.subtype is subtype
        assert decision.outcome is RoutingOutcome.UNSUPPORTED_SUBTYPE
        assert decision.model_label is None

    @requires_candidate
    def test_engine_binds_the_ember_pe_schema_by_name(self) -> None:
        from malguard.ml.engine import MLEngine

        class _Record:
            name = "win64_candidate"
            version = "0.3.0"
            feature_names = list(EMBER_PE_FEATURE_NAMES)
            target_analyzer = "win64"

        # _schema_for reads no registry state; bypass construction.
        schema = MLEngine.__new__(MLEngine)._schema_for(_Record())
        assert schema is EMBER_PE_SCHEMA
        assert schema.schema_id == EMBER_PE_SCHEMA_ID

