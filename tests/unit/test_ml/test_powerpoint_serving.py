"""Dedicated tests for the PowerPoint serving branches.

Covers: real benign/malicious .ppt scoring, pptx withholding (no active
model), PresentationML sniff (word/xl withheld, pptx recognized), misleading
extensions, corrupted/encrypted/malformed inputs, legacy Office routing
guarantees, and fail-closed threshold handling.
"""
from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

import io
import json
import zipfile
from pathlib import Path

import pytest

from malguard.execution.executor import _is_presentationml_package, _LEGACY_PPT_SUFFIXES
from malguard.ml.powerpoint_features import extract_ppt_features, extract_pptx_features
from malguard.ml.powerpoint_schema import (
    PPTX_SCHEMA,
    PPTX_SCHEMA_ID,
    PPT_SCHEMA,
    PPT_SCHEMA_ID,
)
from malguard.ml.registry.model_registry import ModelRegistry

DATA = Path(r"E:\MalGuard-Data\powerpoint")


def _zip(parts: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in parts:
            zf.writestr(name, content)
    return buf.getvalue()


def _content_types(overrides: str) -> bytes:
    return (
        '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org'
        '/package/2006/content-types">' + overrides + "</Types>"
    ).encode("utf-8")


PPTX_CT = _content_types(
    '<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.'
    'openxmlformats-officedocument.presentationml.presentation.main+xml"/>'
)
DOCX_CT = _content_types(
    '<Override PartName="/word/document.xml" ContentType="application/vnd.'
    'openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
)
XLSX_CT = _content_types(
    '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.'
    'openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
)


class TestSchemas:
    def test_schema_ids_are_frozen(self) -> None:
        assert PPT_SCHEMA_ID == "d0d9715316cf790d"
        assert PPTX_SCHEMA_ID == "88111e69cad47b76"

    def test_feature_counts(self) -> None:
        assert len(PPT_SCHEMA.feature_names) == 45
        assert len(PPTX_SCHEMA.feature_names) == 62

    def test_extractors_cover_the_contract_on_garbage(self) -> None:
        for raw in (b"", b"\x00" * 64, b"PK\x03\x04garbage", b"\xd0\xcf\x11\xe0" + b"\x00" * 8):
            assert set(extract_ppt_features(raw)) == set(PPT_SCHEMA.feature_names)
            assert set(extract_pptx_features(raw)) == set(PPTX_SCHEMA.feature_names)


class TestPresentationMlSniff:
    def test_real_pptx_package_recognized(self) -> None:
        raw = _zip([("[Content_Types].xml", PPTX_CT), ("ppt/presentation.xml", b"<p/>")])
        assert _is_presentationml_package(raw) is True

    def test_part_layout_fallback_recognizes_pptx(self) -> None:
        raw = _zip([("[Content_Types].xml", _content_types("")), ("ppt/slides/slide1.xml", b"<s/>")])
        assert _is_presentationml_package(raw) is True

    def test_docx_and_xlsx_are_withheld(self) -> None:
        assert _is_presentationml_package(
            _zip([("[Content_Types].xml", DOCX_CT), ("word/document.xml", b"<w/>")])) is False
        assert _is_presentationml_package(
            _zip([("[Content_Types].xml", XLSX_CT), ("xl/workbook.xml", b"<w/>")])) is False

    def test_non_zip_and_broken_zip_are_withheld(self) -> None:
        assert _is_presentationml_package(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") is False
        assert _is_presentationml_package(b"PK\x03\x04truncated") is False
        assert _is_presentationml_package(b"") is False

    def test_ole_bytes_never_sniff_as_presentationml(self) -> None:
        if not DATA.exists():
            pytest.skip("PowerPoint data volume not mounted")
        for line in (DATA / "manifests" / "mb_malicious.jsonl").read_text(
            encoding="utf-8").splitlines()[:40]:
            rec = json.loads(line)
            if rec.get("branch") != "ppt":
                continue
            p = DATA / "malicious" / f"{rec['downloaded_sha256'][:32]}.ppt.ole"
            if p.exists():
                assert _is_presentationml_package(p.read_bytes()) is False
                return
        pytest.skip("no OLE ppt sample available")


class TestLegacyRoutingGuarantees:
    def test_legacy_ppt_suffix_set(self) -> None:
        assert _LEGACY_PPT_SUFFIXES == frozenset({".ppt", ".pps", ".ppa", ".ppam", ".pot"})
        assert ".docx" not in _LEGACY_PPT_SUFFIXES
        assert ".xls" not in _LEGACY_PPT_SUFFIXES


class TestRegistryState:
    def test_active_legacy_powerpoint_model(self) -> None:
        registry = ModelRegistry()
        record = registry.get_active_for_analyzer("legacy_powerpoint")
        assert record is not None
        assert record.name == "ppt_candidate"
        assert record.version == "0.1.0"
        assert record.target_analyzer == "legacy_powerpoint"

    def test_pptx_branch_active_in_enforcement_mode(self) -> None:
        record = ModelRegistry().get_active_for_analyzer("powerpoint_ooxml")
        assert record is not None
        assert record.name == "pptx_candidate"
        assert record.version == "0.6.0"

    def test_pptx_candidate_is_active_full_enforcement(self) -> None:
        meta = json.loads(
            (ModelRegistry().model_dir / "pptx_candidate_v0.6.0.json")
            .read_text(encoding="utf-8-sig"))
        assert meta["is_active"] is True
        assert meta["report_only"] is False
        assert meta["target_analyzer"] == "powerpoint_ooxml"
        assert abs(meta["threshold"] - 0.9958878221541306) < 1e-12

    def test_legacy_powerpoint_sidecar_is_not_report_only(self) -> None:
        meta = json.loads(
            (ModelRegistry().model_dir / "ppt_candidate_v0.1.0.json")
            .read_text(encoding="utf-8-sig"))
        assert meta.get("report_only") is not True

    def test_sidecar_threshold_is_frozen_and_usable(self) -> None:
        meta = json.loads(
            (ModelRegistry().model_dir / "ppt_candidate_v0.1.0.json")
            .read_text(encoding="utf-8-sig"))
        threshold = meta["threshold"]
        assert isinstance(threshold, float) and 0.0 <= threshold <= 1.0
        assert meta["threshold_objective"] == "validation MCC"
        # binding to the artifact is intact
        import hashlib
        digest = hashlib.sha256(
            (ModelRegistry().model_dir / "ppt_candidate_v0.1.0.joblib").read_bytes()
        ).hexdigest()
        assert meta["provenance"]["artifact_sha256"] == digest

    def test_legacy_models_still_active(self) -> None:
        registry = ModelRegistry()
        assert registry.get_active_for_analyzer("legacy_office").name == "excel_candidate"
        assert registry.get_active_for_analyzer("legacy_word").name == "word_candidate"


@pytest.mark.skipif(not DATA.exists(), reason="PowerPoint data volume not mounted")
class TestRealSampleScoring:
    """End-to-end: real bytes -> extractor -> active model -> frozen threshold."""

    @staticmethod
    def _score(path: Path, branch: str) -> dict:
        from malguard.ml.engine import MLEngine

        raw = path.read_bytes()
        feats = extract_ppt_features(raw) if branch == "ppt" else extract_pptx_features(raw)
        registry = ModelRegistry()
        target = "legacy_powerpoint" if branch == "ppt" else "powerpoint_ooxml"
        record = registry.get_active_for_analyzer(target)
        assert record is not None, f"no active model for {target}"
        meta = json.loads(Path(record.file_path).with_suffix(".json")
                          .read_text(encoding="utf-8-sig"))
        threshold = float(meta["threshold"])
        engine = MLEngine(registry)
        result = engine.predict(feats, model_name=record.name, model_version=record.version,
                                enforce_pe_subtypes=False)
        return {"prob": result.confidence, "prediction": int(result.confidence >= threshold)}

    def _corpus_pick(self, manifest: str, branch: str, label: str, limit: int):
        out = []
        for line in (DATA / "manifests" / manifest).read_text(
            encoding="utf-8").splitlines():
            rec = json.loads(line)
            if rec.get("branch") != branch or rec.get("label") != label:
                continue
            if branch == "ppt" and label == "benign":
                name = (f"{rec['sha256']}.ole" if rec.get("actual_format") != "zip"
                        else f"{rec['sha256']}.olezip")
                p = DATA / "dike" / name
            elif branch == "ppt" and label == "malicious":
                p = DATA / "malicious" / f"{rec['downloaded_sha256'][:32]}.ppt.ole"
            elif branch == "pptx" and label == "benign":
                p = DATA / "benign" / f"zenodo_{rec['sha256'][:32]}.pptx"
            else:
                p = DATA / "malicious" / f"{rec['downloaded_sha256'][:32]}.pptx.zip"
            if p.exists():
                out.append(p)
            if len(out) >= limit:
                break
        return out

    def test_real_benign_ppt_never_flagged(self) -> None:
        samples = self._corpus_pick("dike_manifest.jsonl", "ppt", "benign", 3)
        samples += sorted((DATA / "loc" / "dot-gov" / "powerpoint_data").rglob("*.ppt"))[:3]
        assert samples, "no benign .ppt samples available"
        for p in samples:
            s = self._score(p, "ppt")
            assert s["prediction"] == 0, f"benign sample flagged: {p.name} -> {s}"

    def test_real_malicious_ppt_recall_on_real_slice(self) -> None:
        samples = self._corpus_pick("mb_malicious.jsonl", "ppt", "malicious", 20)
        assert len(samples) >= 10
        hits = sum(self._score(p, "ppt")["prediction"] == 1 for p in samples)
        recall = hits / len(samples)
        # test-split recall was 0.8846; a real-slice recall below 0.70 would
        # mean the serving path diverges from the validated pipeline.
        assert recall >= 0.70, f"real-sample recall {recall:.3f} ({hits}/{len(samples)})"

    def test_benign_pptx_feature_extraction_stable(self) -> None:
        samples = self._corpus_pick("zenodo_manifest.jsonl", "pptx", "benign", 3)
        assert samples
        for p in samples:
            raw = p.read_bytes()
            assert extract_pptx_features(raw) == extract_pptx_features(raw)


class TestCorruptedInputs:
    """Fail-closed behavior: corrupted/encrypted/malformed never crash ML."""

    CASES = {
        "empty": b"",
        "garbage": b"\x00\x01\x02\xff" * 100,
        "encrypted_ppt_magic": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
                                + b"\x53\x74\x61\x6e\x64\x61\x72\x64" + b"\x00" * 512),
        "truncated_zip": b"PK\x03\x04" + b"\x00" * 10,
        "not_a_zip_after_magic": b"PK\x03\x04" + b"garbage-not-central-directory" * 8,
    }

    @pytest.mark.parametrize("name", sorted(CASES))
    def test_no_exception_and_finite(self, name: str) -> None:
        raw = self.CASES[name]
        for feats in (extract_ppt_features(raw), extract_pptx_features(raw)):
            assert all(v == v and abs(v) != float("inf") for v in feats.values())
