"""Dedicated Word/Excel OOXML candidates: architecture and serving tests.

The mission contract is one file format -> one dedicated ML candidate -> one
serving route. These tests cover, as separate sections:

1. structural identification (extension is never the selector),
2. single selection per structural subtype,
3. no cross-format selection,
4. no shared Office fallback,
5. no legacy .doc/.xls fallback,
6. no PresentationML leakage into a Word/Excel contract,
7. real inference through the production executor path,
8. malformed/ambiguous package handling,
9. preservation of ``pptx_candidate v0.6.0``,
10. removal of the two stale umbrella AI/ML inventory rows while OOXML static
    analysis stays wired.

Synthetic packages here are inert structural shells; no macro is executed and
no real-world malware claim is made about them. Real-sample tests are skipped
when the local corpus volume is not mounted.
"""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

import hashlib
import io
import json
import zipfile
from pathlib import Path

import pytest

from malguard.analyzers.ooxml.package import inspect_package
from malguard.core.analyzer_router import AnalyzerRouter
from malguard.execution.executor import AnalysisExecutor
from malguard.ml.inference import InferenceService
from malguard.ml.model_selection import ModelSelectionManager
from malguard.ml.ooxml_document_schema import (
    SCHEMA_BY_SUBTYPE,
    SUBTYPE_BY_TARGET,
    TARGET_BY_SUBTYPE,
)
from malguard.ml.registry.model_registry import ModelRegistry
from malguard.ml.routing import RoutingOutcome

REPO = Path(__file__).resolve().parents[3]
EXPERIMENT = REPO / "experiments" / "office_dedicated_candidates"
MANIFESTS = EXPERIMENT / "manifests"
PPTX_DATA = Path(r"E:\MalGuard-Data\powerpoint")
INVENTORY_REPORT = REPO / "docs" / "reports" / "MALGUARD_MODEL_NAMING_STANDARDIZATION_REPORT.md"
COVERAGE_AUDIT = (
    REPO / "experiments" / "model_naming_standardization" / "coverage_audit.json"
)


# --------------------------------------------------------------------- fixtures
def _zip(parts: list[tuple[str, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in parts:
            archive.writestr(name, content)
    return buffer.getvalue()


def _content_types(overrides: str) -> bytes:
    return (
        '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org'
        '/package/2006/content-types">' + overrides + "</Types>"
    ).encode("utf-8")


DOCX_CT = _content_types(
    '<Override PartName="/word/document.xml" ContentType="application/vnd.'
    "openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>"
)
DOCM_CT = _content_types(
    '<Override PartName="/word/document.xml" ContentType="application/vnd.'
    "ms-word.document.macroEnabled.12\"/>"
)
XLSX_CT = _content_types(
    '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.'
    "openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>"
)
XLSM_CT = _content_types(
    '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.'
    "ms-excel.sheet.macroEnabled.12\"/>"
)
PPTX_CT = _content_types(
    '<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.'
    "openxmlformats-officedocument.presentationml.presentation.main+xml\"/>"
)

XLM_CT = XLSX_CT  # macro-free declaration; the macro evidence is the macro sheet

PACKAGES = {
    "docx": _zip(
        [
            ("[Content_Types].xml", DOCX_CT),
            ("word/document.xml", b"<w:document/>"),
        ]
    ),
    "docm": _zip(
        [
            ("[Content_Types].xml", DOCM_CT),
            ("word/document.xml", b"<w:document/>"),
            ("word/vbaProject.bin", b"inert fixture, never executed"),
        ]
    ),
    "xlsx": _zip(
        [
            ("[Content_Types].xml", XLSX_CT),
            ("xl/workbook.xml", b"<workbook/>"),
            ("xl/worksheets/sheet1.xml", b"<worksheet/>"),
        ]
    ),
    "xlsm": _zip(
        [
            ("[Content_Types].xml", XLSM_CT),
            ("xl/workbook.xml", b"<workbook/>"),
            ("xl/vbaProject.bin", b"inert fixture, never executed"),
        ]
    ),
    "xlm_only": _zip(
        [
            ("[Content_Types].xml", XLM_CT),
            ("xl/workbook.xml", b"<workbook/>"),
            ("xl/macrosheets/sheet1.xml", b"<macrosheet/>"),
        ]
    ),
    "pptx": _zip(
        [
            ("[Content_Types].xml", PPTX_CT),
            ("ppt/presentation.xml", b"<p:presentation/>"),
        ]
    ),
}


def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def _executor() -> AnalysisExecutor:
    executor = AnalysisExecutor.__new__(AnalysisExecutor)
    executor.inference_service = InferenceService()
    executor.selection_manager = ModelSelectionManager()
    return executor


def _first_existing_sample(fmt: str, *, label_class: str = "benign") -> Path | None:
    manifest_path = MANIFESTS / f"{fmt}_manifest.json"
    if not manifest_path.exists():
        return None
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for row in manifest.get("samples", []):
        if row.get("label_class") != label_class:
            continue
        if row.get("split") != "test":
            continue
        # NapierOne rows are ZIP members materialised only during the audit; the
        # stored source_path is the archive, not an openable Office document.
        if "NapierOne" in str(row.get("dataset", "")):
            continue
        path = Path(row["source_path"])
        if path.exists():
            return path
    return None


# ------------------------------------------------------- 1. identification
class TestStructuralIdentification:
    def test_each_structural_shell_gets_its_own_subtype(self, tmp_path: Path) -> None:
        for fmt in ("docx", "docm", "xlsx", "xlsm", "pptx"):
            path = _write(tmp_path, f"sample-{fmt}.bin", PACKAGES[fmt])
            assert inspect_package(path).subtype == fmt

    def test_xlm_only_workbook_is_macro_enabled_by_structure(self, tmp_path: Path) -> None:
        # A macro-free content-type declaration plus an XLM macro sheet is still
        # macro-enabled. Routing it to XLSX would hide the executable content.
        path = _write(tmp_path, "xlm-only.xlsx", PACKAGES["xlm_only"])
        summary = inspect_package(path)
        assert summary.has_vba_project is False
        assert summary.macrosheet_part_count == 1
        assert summary.subtype == "xlsm"

    def test_extension_cannot_override_package_structure(self, tmp_path: Path) -> None:
        # DOCX bytes named .xlsx must still be DOCX to the inspector.
        path = _write(tmp_path, "disguised.xlsx", PACKAGES["docx"])
        assert inspect_package(path).subtype == "docx"
        # DOCM bytes named .docx must still be DOCM.
        path = _write(tmp_path, "also-disguised.docx", PACKAGES["docm"])
        assert inspect_package(path).subtype == "docm"

    def test_executor_routes_a_disguised_docx_to_the_docx_candidate(
        self, tmp_path: Path
    ) -> None:
        path = _write(tmp_path, "disguised.xlsx", PACKAGES["docx"])
        result, error, outcome = _executor()._predict(
            {}, "ooxml", "disguised.xlsx", str(path)
        )
        assert error is None
        assert outcome == "predicted"
        # The route is decided by package structure, and the candidate is chosen
        # automatically per route by the backend; only the docx family matters.
        assert result.model_name.startswith("docx")


# ------------------------------------------------------ 2. single selection
class TestSingleSelection:
    @pytest.mark.parametrize("fmt", sorted(SCHEMA_BY_SUBTYPE))
    def test_dedicated_production_candidate_wins_per_subtype(self, fmt: str) -> None:
        decision = InferenceService().route(
            {}, file_type="ooxml", structural_subtype=fmt
        )
        assert decision.outcome is RoutingOutcome.PREDICT
        assert decision.structural_subtype == fmt
        assert decision.candidate is not None
        # Report-only unified candidates may also declare this contract, but the
        # active production candidate still wins the documented rule and no
        # enforcement changes.
        assert len(decision.eligible) >= 1
        assert decision.candidate.name == f"{fmt}_candidate"
        assert decision.candidate.capability.supported_format == f"{fmt}_ooxml"

    def test_undetermined_subtype_is_inconclusive_not_guessed(self) -> None:
        decision = InferenceService().route({}, file_type="ooxml")
        assert decision.outcome is RoutingOutcome.INCONCLUSIVE_SUBTYPE
        assert decision.candidate is None
        assert decision.eligible == ()

    def test_unknown_subtype_is_inconclusive(self) -> None:
        decision = InferenceService().route(
            {}, file_type="ooxml", structural_subtype="not-a-subtype"
        )
        assert decision.outcome is RoutingOutcome.INCONCLUSIVE_SUBTYPE
        assert decision.candidate is None


# ------------------------------------------------------- 3. no cross-format
class TestNoCrossFormat:
    @pytest.mark.parametrize("fmt", sorted(TARGET_BY_SUBTYPE))
    def test_selected_model_is_the_contract_for_that_subtype(self, fmt: str) -> None:
        decision = InferenceService().route(
            {}, file_type="ooxml", structural_subtype=fmt
        )
        assert decision.candidate is not None
        target = decision.candidate.capability.supported_format
        assert target == TARGET_BY_SUBTYPE[fmt]
        assert SUBTYPE_BY_TARGET[target] == fmt
        assert decision.candidate.name == f"{fmt}_candidate"

    def test_no_candidate_claims_two_structural_subtypes(self) -> None:
        targets = [schema.extractor for schema in SCHEMA_BY_SUBTYPE.values()]
        assert len(targets) == len(set(targets)), "extractor paths must be distinct"
        assert len({schema.schema_id for schema in SCHEMA_BY_SUBTYPE.values()}) == 4


# --------------------------------------------------------- 4. no shared model
class TestNoSharedFallback:
    def test_office_shared_is_retired_from_selection(self) -> None:
        registry = ModelRegistry()
        for version in ("0.2.0", "0.3.0"):
            meta = json.loads(
                (registry.model_dir / f"office_shared_candidate_v{version}.json")
                .read_text(encoding="utf-8-sig")
            )
            assert meta["status"] == "retired"
            assert meta["retired"] is True
            assert meta["selectable"] is False
            assert meta["is_active"] is False
            # Historical evidence is preserved, not deleted.
            assert meta.get("provenance")

    def test_no_routing_candidate_is_eligible_for_a_word_excel_subtype(self) -> None:
        from malguard.ml.inference import routing_candidates

        service = InferenceService()
        candidates = routing_candidates(service.engine, service._experimental_engine)
        # The retired shared model may still appear in the on-disk scan as an
        # inactive record; it must never be eligible to answer.
        dedicated_targets = {f"{fmt}_ooxml" for fmt in SCHEMA_BY_SUBTYPE}
        for candidate in candidates:
            if "office_shared" not in candidate.label:
                continue
            assert candidate.is_active is False
            assert candidate.capability.supported_format not in dedicated_targets
        for fmt in SCHEMA_BY_SUBTYPE:
            decision = service.route({}, file_type="ooxml", structural_subtype=fmt)
            assert not any("office_shared" in label for label in decision.eligible)
            assert decision.candidate is not None
            assert "office_shared" not in decision.candidate.label

    def test_no_candidate_declares_the_old_shared_target(self) -> None:
        registry = ModelRegistry()
        for metadata in registry.list_models():
            assert metadata.get("target_analyzer") != "office_shared_candidate"


# --------------------------------------------------------- 5. no legacy fallback
class TestNoLegacyFallback:
    @pytest.mark.parametrize("name", ["a.docx", "a.docm", "a.xlsx", "a.xlsm"])
    def test_legacy_office_branch_refuses_ooxml_extensions(self, name: str) -> None:
        result, error, outcome = _executor()._predict_legacy_office(None, name)
        assert result is None
        assert outcome == "withheld"
        assert "legacy Office models score" in (error or "")
        assert "statically analysed only" in (error or "")
        assert Path(name).suffix in (error or "")

    def test_legacy_targets_are_not_compatible_with_ooxml(self) -> None:
        from malguard.ml.compatibility import get_compatibility

        assert get_compatibility("legacy_word").supports("ooxml") is False
        assert get_compatibility("legacy_office").supports("ooxml") is False

    def test_docx_routing_never_resolves_a_legacy_target(self) -> None:
        for fmt in ("docx", "docm", "xlsx", "xlsm"):
            decision = InferenceService().route(
                {}, file_type="ooxml", structural_subtype=fmt
            )
            assert decision.candidate is not None
            if fmt == "docx":
                assert decision.candidate.capability.supported_format == "docx_ooxml"
            assert decision.candidate.capability.supported_format not in {
                "legacy_word",
                "legacy_office",
                "legacy_powerpoint",
            }


# ------------------------------------------------------ 6. no PPTX leakage
class TestNoPresentationMLLeak:
    def test_word_excel_subtypes_never_select_the_pptx_candidate(self) -> None:
        for fmt in ("docx", "docm", "xlsx", "xlsm"):
            decision = InferenceService().route(
                {}, file_type="ooxml", structural_subtype=fmt
            )
            assert decision.model_label != "pptx_candidate v0.6.0"

    def test_pptx_package_is_delegated_to_the_unchanged_branch(
        self, tmp_path: Path
    ) -> None:
        path = _write(tmp_path, "deck.pptx", PACKAGES["pptx"])
        result, error, outcome = _executor()._predict(
            {}, "ooxml", "deck.pptx", str(path)
        )
        # A synthetic PresentationML shell has no usable presentation features
        # but the branch must still be the one that answered, never docx/xlsx.
        assert outcome in {"predicted", "withheld", "unavailable"}
        if result is not None:
            assert result.model_name == "pptx_candidate"

    def test_pptx_package_renamed_docx_still_goes_to_pptx(
        self, tmp_path: Path
    ) -> None:
        path = _write(tmp_path, "deck.docx", PACKAGES["pptx"])
        result, error, outcome = _executor()._predict(
            {}, "ooxml", "deck.docx", str(path)
        )
        assert outcome in {"predicted", "withheld", "unavailable"}
        if result is not None:
            assert result.model_name == "pptx_candidate"


# ----------------------------------------------------------- 7. real inference
class TestRealInference:
    @pytest.mark.parametrize("fmt", ["docx", "docm", "xlsx", "xlsm"])
    def test_test_split_sample_scores_with_its_dedicated_model(self, fmt: str) -> None:
        path = _first_existing_sample(fmt) or _first_existing_sample(
            fmt, label_class="high_malicious"
        )
        if path is None:
            pytest.skip(f"no mounted {fmt} test-split sample")
        target = f"{fmt}_ooxml"
        selection = ModelSelectionManager().get_route_selection(target)
        result, error, outcome = _executor()._predict({}, "ooxml", path.name, str(path))
        if selection is None:
            # Evidence-gated selection may find no eligible candidate (e.g. the
            # tiny docm split where every model has FPR 1.0). ML is withheld;
            # static analysis still stands. This is an honest unavailable state.
            assert result is None
            assert outcome == "withheld"
            return
        assert error is None, error
        assert outcome == "predicted"
        assert result.model_name == selection.selected_candidate
        assert result.model_version == selection.version
        assert result.confidence is not None and 0.0 <= result.confidence <= 1.0
        assert result.threshold is not None
        sidecar = json.loads(
            (
                ModelRegistry().model_dir
                / f"{selection.selected_candidate}_v{selection.version}.json"
            ).read_text(encoding="utf-8-sig")
        )
        assert result.threshold == sidecar["threshold"]
        would_be = int(result.confidence >= result.threshold)
        if sidecar["report_only"]:
            # Report-only: the enforced prediction is always 0 and the would-be
            # verdict is carried in the shadow field.
            assert result.report_only is True
            assert result.prediction == 0
            assert result.shadow_prediction == would_be
        else:
            assert result.report_only is False
            assert result.prediction == would_be

    def test_active_models_are_visible_to_the_serving_registry(self) -> None:
        registry = ModelRegistry()
        for fmt, target in TARGET_BY_SUBTYPE.items():
            record = registry.get_active_for_analyzer(target)
            assert record is not None
            assert record.name == f"{fmt}_candidate"
            assert record.version == "0.1.0"


# ------------------------------------------------------ 8. malformed packages
class TestMalformedAndAmbiguousPackages:
    def test_unreadable_zip_is_withheld(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "broken.docx", b"PK\x03\x04" + b"\xff" * 80)
        result, error, outcome = _executor()._predict(
            {}, "ooxml", "broken.docx", str(path)
        )
        assert result is None
        assert outcome == "withheld"
        assert "not readable" in (error or "")

    def test_no_content_types_is_withheld(self, tmp_path: Path) -> None:
        path = _write(
            tmp_path,
            "missing-declaration.docx",
            _zip([("word/document.xml", b"<w:document/>")]),
        )
        result, error, outcome = _executor()._predict(
            {}, "ooxml", "missing-declaration.docx", str(path)
        )
        assert result is None
        assert outcome == "withheld"
        assert "[Content_Types].xml" in (error or "")

    def test_declared_but_missing_main_part_is_withheld(self, tmp_path: Path) -> None:
        path = _write(
            tmp_path,
            "missing-main-part.docx",
            _zip([("[Content_Types].xml", DOCX_CT), ("word/styles.xml", b"<styles/>")]),
        )
        result, error, outcome = _executor()._predict(
            {}, "ooxml", "missing-main-part.docx", str(path)
        )
        assert result is None
        assert outcome == "withheld"
        assert "canonical docx main part" in (error or "")

    def test_family_without_a_word_excel_contract_is_withheld(
        self, tmp_path: Path
    ) -> None:
        # An OPC package whose structure names no supported family. The executor
        # must not hand it to the nearest model.
        path = _write(
            tmp_path,
            "undetermined.docx",
            _zip(
                [
                    ("[Content_Types].xml", _content_types("")),
                    ("custom/x.xml", b"<x/>"),
                ]
            ),
        )
        result, error, outcome = _executor()._predict(
            {}, "ooxml", "undetermined.docx", str(path)
        )
        assert result is None
        assert outcome == "withheld"
        assert "no dedicated Word/Excel model" in (error or "")

    def test_ole_bytes_cannot_reach_a_word_excel_contract(self, tmp_path: Path) -> None:
        path = _write(
            tmp_path,
            "actually-ole.docx",
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64,
        )
        result, error, outcome = _executor()._predict(
            {}, "ooxml", "actually-ole.docx", str(path)
        )
        assert result is None
        assert outcome == "withheld"


# ------------------------------------------------- 9. pptx preservation
class TestPresentationPreservation:
    def test_pptx_artifact_schema_and_threshold_are_untouched(self) -> None:
        registry = ModelRegistry()
        sidecar = registry.model_dir / "pptx_candidate_v0.6.0.json"
        meta = json.loads(sidecar.read_text(encoding="utf-8-sig"))
        artifact = registry.model_dir / "pptx_candidate_v0.6.0.joblib"
        assert meta["name"] == "pptx_candidate"
        assert meta["version"] == "0.6.0"
        assert meta["target_analyzer"] == "powerpoint_ooxml"
        assert meta["is_active"] is True
        assert meta["report_only"] is False
        assert meta["n_features"] == 62
        assert abs(meta["threshold"] - 0.9958878221541306) < 1e-12
        assert hashlib.sha256(artifact.read_bytes()).hexdigest() == (
            "9fd6055a7bf3198f4661853a38ff1d2adb201dce2095daf13e274c940835cf09"
        )
        assert meta["provenance"]["artifact_sha256"] == (
            "9fd6055a7bf3198f4661853a38ff1d2adb201dce2095daf13e274c940835cf09"
        )

    def test_pptx_route_is_still_the_only_presentation_route(self) -> None:
        registry = ModelRegistry()
        assert registry.get_active_for_analyzer("powerpoint_ooxml").name == "pptx_candidate"
        from malguard.ml.compatibility import get_compatibility

        assert get_compatibility("powerpoint_ooxml").supports("ooxml") is True

    @pytest.mark.skipif(
        not (PPTX_DATA / "benign").exists(), reason="PowerPoint data volume not mounted"
    )
    def test_real_pptx_still_scores_with_pptx_candidate(self) -> None:
        sample = next((PPTX_DATA / "benign").glob("*.pptx"), None)
        if sample is None:
            pytest.skip("no benign pptx sample")
        result, error, outcome = _executor()._predict(
            {}, "ooxml", sample.name, str(sample)
        )
        assert error is None, error
        assert outcome == "predicted"
        assert result.model_name == "pptx_candidate"
        assert result.model_version == "0.6.0"


# ------------------------------------------------- 10. umbrella-row removal
class TestUmbrellaInventoryRemoval:
    def test_stale_static_only_rows_are_gone_from_the_report(self) -> None:
        text = INVENTORY_REPORT.read_text(encoding="utf-8")
        assert "| OOXML Word/Excel" not in text
        assert "OOXML Word/Excel packages (.docx, .docm, .xlsx, .xlsm)" not in text

    def test_unrelated_inventory_rows_remain(self) -> None:
        text = INVENTORY_REPORT.read_text(encoding="utf-8")
        assert "| RTF |" in text
        assert "| Windows Installer (.msi) |" in text
        assert "| Archives (.zip/.rar/.7z/.tar/.gz) |" in text
        assert "OOXML PresentationML (.pptx/.pptm)" in text

    def test_coverage_audit_drops_the_umbrella_routes(self) -> None:
        audit = json.loads(COVERAGE_AUDIT.read_text(encoding="utf-8"))
        routes = {row["route"] for row in audit["routes"]}
        assert "OOXML Office" not in routes
        assert "RTF" in routes
        assert "Windows Installer" in routes

