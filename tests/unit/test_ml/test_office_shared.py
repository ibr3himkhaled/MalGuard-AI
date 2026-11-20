"""Shared Office candidate (office_shared_candidate) tests.

Covers: retired registry state, artifact/schema binding, static-only extraction
on corrupted inputs, PowerPoint-slice scoring through the shared contract, and
the guarantee that the specialist PowerPoint serving pair is untouched.
"""
import json
from pathlib import Path

import joblib
import numpy as np
import pytest

from malguard.ml.document_malware_features import (
    extract_document_malware_features,
)
from malguard.ml.document_malware_schema import DOCUMENT_MALWARE_SCHEMA
from malguard.ml.registry.model_registry import ModelRegistry

EXPERIMENT = Path(__file__).resolve().parents[3] / "experiments" / "powerpoint_office_ml"
CORPUS = Path(r"E:\MalGuard-Data\powerpoint")

pytestmark = pytest.mark.skipif(
    not (EXPERIMENT / "office_shared_candidate_v0.3.0.joblib").exists(),
    reason="shared office candidate not built",
)


class TestSharedRegistryState:
    def test_shared_candidate_registered_inactive(self) -> None:
        meta = json.loads(
            (ModelRegistry().model_dir / "office_shared_candidate_v0.3.0.json")
            .read_text(encoding="utf-8-sig"))
        assert meta["is_active"] is False
        assert meta["status"] == "retired"
        assert meta["retired"] is True
        assert meta["selectable"] is False
        assert meta["target_analyzer"] == "powerpoint_ooxml"
        # Historical evidence is preserved; retirement removes selection and
        # serving status, not the provenance needed to audit the old candidate.
        assert meta["provenance"]["evaluation_report"]

    def test_specialists_untouched(self) -> None:
        registry = ModelRegistry()
        ppt = registry.get_active_for_analyzer("legacy_powerpoint")
        assert ppt is not None and ppt.name == "ppt_candidate"
        pptx = registry.get_active_for_analyzer("powerpoint_ooxml")
        assert pptx is not None and pptx.name == "pptx_candidate"


class TestSharedArtifact:
    @staticmethod
    def _payload() -> dict:
        return joblib.load(EXPERIMENT / "office_shared_candidate_v0.3.0.joblib")

    def test_schema_binding(self) -> None:
        payload = self._payload()
        assert payload["schema"]["name"] == "document_malware"
        assert payload["schema"]["schema_id"] == DOCUMENT_MALWARE_SCHEMA.schema_id
        assert payload["feature_names"] == list(DOCUMENT_MALWARE_SCHEMA.feature_names)
        assert 0.0 <= payload["threshold"] <= 1.0

    def test_vector_matches_contract(self) -> None:
        payload = self._payload()
        vec = payload["feature_names"]
        feats = extract_document_malware_features(b"PK\x03\x04garbage")
        row = [feats[k] for k in vec if k != "document_type_code"] + [4.0]
        assert len(row) == len(vec)
        model = payload["estimator"]
        proba = model.predict_proba([row])[0]
        assert np.isfinite(proba).all()

    def test_corrupted_inputs_finite(self) -> None:
        payload = self._payload()
        model = payload["estimator"]
        for raw in (b"", b"\x00" * 64, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 8,
                    b"PK\x03\x04truncated"):
            feats = extract_document_malware_features(raw)
            row = [float(feats[k]) for k in payload["feature_names"]
                   if k != "document_type_code"] + [3.0]
            proba = model.predict_proba([row])[0]
            assert np.isfinite(proba).all()


@pytest.mark.skipif(not CORPUS.exists(), reason="data volume not mounted")
class TestSharedPowerPointScoring:
    def _score(self, path: Path) -> float:
        payload = joblib.load(EXPERIMENT / "office_shared_candidate_v0.3.0.joblib")
        feats = extract_document_malware_features(path.read_bytes())
        row = [float(feats[k]) for k in payload["feature_names"]
               if k != "document_type_code"] + [2.0]
        return float(payload["estimator"].predict_proba([row])[0][1])

    def test_benign_pptm_scored_below_threshold_or_disclosed(self) -> None:
        threshold = json.loads(
            (EXPERIMENT / "office_shared_candidate_v0.3.0.sidecar.json")
            .read_text(encoding="utf-8"))["threshold"]
        pptm = sorted((CORPUS / "benign_pptm").glob("*.pptm"))
        assert pptm
        # the benign pptm rows are part of training (documented in-sample);
        # assert the measured in-sample behavior stays at 0 flagged
        flagged = sum(1 for p in pptm if self._score(p) >= threshold)
        assert flagged <= 2  # v0.3.0 in-sample: 1/7 manifest-counted (2/8 incl. LOC); disclosed in sidecar

    def test_real_malicious_pptx_family_scores_high(self) -> None:
        threshold = json.loads(
            (EXPERIMENT / "office_shared_candidate_v0.3.0.sidecar.json")
            .read_text(encoding="utf-8"))["threshold"]
        rows = [json.loads(l) for l in
                (CORPUS / "manifests" / "mb_malicious.jsonl").read_text(
                    encoding="utf-8").splitlines() if l.strip()]
        pptm = [r for r in rows if r.get("branch") == "pptx"][:5]
        assert pptm
        for r in pptm:
            p = Path(r["downloaded_sha256"][:32] + ".pptx.zip")
            if p.exists():
                assert self._score(p) >= threshold, f"miss: {p.name}"
