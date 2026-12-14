"""Validation sprint: OOXML real-file validation and risk calibration.

End-to-end checks that the OOXML static-analysis path behaves the way the
product claims it does, exercised through the real application (HTTP upload,
detection gate, analyzer, risk engine, persistence, detail page):

* subtype routing and safe refusals (generic/malformed/masqueraded packages),
* structural indicators that map into the risk engine (VBA, external
  relationships, embedded objects) and the proportions they produce,
* honest result presentation: a single +12 VBA observation lands as a LOW
  ``inconclusive`` score with an explicit "not a verdict" description, and ML
  withholding for ``ooxml`` is stated rather than hidden,
* PDF/APK/PE/script regression through the same live workflow, using the
  local real-sample corpus when it exists (each test skips with
  ``REAL_SAMPLE_NOT_AVAILABLE`` otherwise).

The synthetic Office packages here are deterministic structural fixtures
labelled as such. They are never executed, and they do not represent
real-world malware; assertions on them cover routing, scoring and honesty,
not malware biology.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from tests.conftest import (
    drain_in_flight_analyses,
    requires_model_artifacts,
    selected_model,
    wait_for_analysis,
)


@pytest.fixture(autouse=True)
def _no_leftover_jobs() -> None:  # type: ignore[misc]
    yield
    drain_in_flight_analyses()


REAL_SAMPLES_DIR = Path(r"E:\MalGuard-data\real_file_validation\samples")


def _real_sample(name: str) -> Path:
    """Reuse the on-disk real-sample corpus when this machine has it."""
    path = REAL_SAMPLES_DIR / name
    if not path.is_file():
        pytest.skip(f"REAL_SAMPLE_NOT_AVAILABLE: {name}")
    return path


XML_DECL = '<?xml version="1.0"?>'
RELS_NS = ('xmlns="http://schemas.openxmlformats.org/'
           'package/2006/relationships"')
CT = "[Content_Types].xml"
DOC_CONTENT_TYPE = (
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
)
DOC_MACRO_CONTENT_TYPE = "application/vnd.ms-word.document.macroEnabled.12"

SYNTHETIC_VBA_BLOB = (
    # Labelled, inert marker bytes standing in for a vbaProject.bin member.
    b"SYNTHETIC FIXTURE: inert vbaProject stand-in; never executed"
)


def _office_package(
    content_type: str,
    *,
    rels: str | None = None,
    extra: dict[str, bytes | str] | None = None,
) -> bytes:
    """A minimal, structurally valid WordprocessingML package."""
    entries: dict[str, bytes | str] = {
        CT: f"{XML_DECL}<Types><Override PartName=\"/word/document.xml\" "
            f"ContentType=\"{content_type}\"/></Types>",
        "word/document.xml": f"{XML_DECL}<w:document/>",
        "word/_rels/document.xml.rels": (
            f"{XML_DECL}<Relationships {RELS_NS}>"
            "<Relationship Id=\"r1\" Type=\"t\" Target=\"styles.xml\"/>"
            "</Relationships>"
        ),
        "word/styles.xml": f"{XML_DECL}<w:styles/>",
    }
    if rels is not None:
        entries["word/_rels/document.xml.rels"] = f"{XML_DECL}{rels}"
    if extra:
        entries.update(extra)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _rels(*relationship_tags: str) -> str:
    body = "".join(relationship_tags)
    return f"<Relationships {RELS_NS}>{body}</Relationships>"


def _upload(
    client, filename: str, data: bytes, content_type: str = "application/octet-stream"
) -> dict:
    response = client.post(
        "/api/v1/analyze/upload",
        files={"file": (filename, data, content_type)},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _analyze(client, filename: str, data: bytes) -> tuple[dict, dict]:
    """Drive one full analysis through the real workflow and poll it."""
    submitted = _upload(client, filename, data)
    return submitted, wait_for_analysis(client, submitted["analysis_id"])


class TestRoutingAndSafeRefusals:
    """Detection decides the family; extensions cannot talk it out of it."""

    def test_generic_zip_renamed_docx_is_never_office(self, client) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.txt", "plain")
        submitted, done = _analyze(client, "renamed.docx", buf.getvalue())
        assert submitted["file_type"] == "archive"
        assert done["file_type"] == "archive"
        assert done["status"] == "completed"

    def test_malformed_container_is_not_analysed_as_ooxml(self, client) -> None:
        submitted, done = _analyze(
            client, "broken.docx", b"PK\x03\x04" + b"\xff" * 80
        )
        # A ZIP signature alone establishes nothing: the detector must refuse
        # the Office family and route the whole thing somewhere honest.
        assert submitted["file_type"] == "archive"
        assert done["file_type"] == "archive"

    def test_text_disguised_as_docx_is_refused(self, client) -> None:
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("notes.docx", b"This is not a ZIP archive.\n")},
        )
        assert response.status_code == 422, response.text
        assert "content is not a ZIP package" in response.json()["detail"]

    def test_empty_docx_is_refused(self, client) -> None:
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("empty.docx", b"")},
        )
        assert response.status_code == 422, response.text

    @requires_model_artifacts
    def test_valid_docx_is_detected_and_analysed(self, client) -> None:
        data = _office_package(DOC_CONTENT_TYPE)
        submitted, done = _analyze(client, "report.docx", data)
        expected_name, expected_version = selected_model("docx_ooxml")
        assert submitted["file_type"] == "ooxml"
        assert done["status"] == "completed"
        assert done["model_name"] == expected_name
        assert done["model_version"] == expected_version
        assert done["ml_prediction"] == 0
        assert done["ml_stored_prediction"] == 0


@requires_model_artifacts
class TestVbaPlusTwelveProportionality:
    """One +12 observation: not a malicious verdict, not hidden either."""

    def test_vba_only_docm_scores_the_single_declared_factor(
        self, client
    ) -> None:
        data = _office_package(
            DOC_MACRO_CONTENT_TYPE,
            extra={"word/vbaProject.bin": SYNTHETIC_VBA_BLOB},
        )
        submitted, done = _analyze(client, "macros.docm", data)
        assert submitted["file_type"] == "ooxml"
        assert done["status"] == "completed"
        # Static scoring contract: exactly the one declared factor.
        assert done["risk_score"] == 12.0
        assert done["is_scored"] is True
        assert done["risk_level"] == "low"
        assert done["risk_score_basis"] == (
            "static analysis indicators only; the model score is report-only "
            "and was not enforced"
        )
        assert done["ml_enforcement_eligible"] is False
        assert done["verdict"] == "inconclusive"
        assert done["is_malicious"] is None
        breakdown = done["breakdown"]
        assert len(breakdown) == 1
        finding = breakdown[0]
        assert finding["factor_name"] == "Office Macro Project (VBA)"
        assert finding["contribution"] == 12.0
        assert finding["severity"] == "medium"
        assert "not a verdict of malicious behaviour" in finding["description"]
        # The dedicated DOCM candidate scored it in report-only mode: the score
        # is real, the enforcement is withheld, and the API says which model.
        # ``ml_prediction`` is the model's actual (advisory) answer; the stored
        # enforcement-safe placeholder stays visible as a separate field.
        assert done["ml_prediction"] == 1
        assert done["ml_predicted_class"] == "malicious"
        assert done["ml_prediction_status"] == "advisory"
        assert done["ml_stored_prediction"] == 0
        assert done["model_name"] == selected_model("docm_ooxml")[0]
        assert done["ml_error"] is None
    def test_vba_only_detail_page_states_evidence_and_report_only_model(
        self, client
    ) -> None:
        data = _office_package(
            DOC_MACRO_CONTENT_TYPE,
            extra={"word/vbaProject.bin": SYNTHETIC_VBA_BLOB},
        )
        _submitted, done = _analyze(client, "macros.docm", data)
        html = client.get(f"/dashboard/analysis/{done['analysis_id']}").text
        assert "Office Macro Project (VBA)" in html
        assert "not a verdict of malicious behaviour" in html
        # The model attribution is present, and the page never upgrades the
        # experimental score into a confirmed verdict.
        expected_name, expected_version = selected_model("docm_ooxml")
        assert f"{expected_name} v{expected_version}" in html
        assert "Confirmed malicious" not in html
        assert "No model verdict for this file." not in html


@requires_model_artifacts
class TestIndicatorProportions:
    """Indicators add up the way the risk contract says they do."""

    def test_external_relationships_measured_and_scored(self, client) -> None:
        rels = _rels(
            "<Relationship Id=\"r1\" Type=\"t\" Target=\"styles.xml\"/>",
            "<Relationship Id=\"r2\" Type=\"t\" Target=\"https://a.example/x\""
            " TargetMode=\"External\"/>",
            "<Relationship Id=\"r3\" Type=\"t\" Target=\"mailto:b@example\""
            " TargetMode=\"External\"/>",
        )
        data = _office_package(DOC_CONTENT_TYPE, rels=rels)
        _submitted, done = _analyze(client, "phoned-home.docx", data)
        assert done["status"] == "completed"
        # 2 external targets on top of no other indicator: 2 x 4.0, LOW.
        assert done["risk_score"] == 8.0
        assert done["risk_level"] == "low"
        assert done["model_name"] == selected_model("docx_ooxml")[0]
        names = [f["factor_name"] for f in done["breakdown"]]
        assert names == ["Network Indicators"]
        contributions = [f["contribution"] for f in done["breakdown"]]
        assert contributions == [8.0]

    def test_combined_findings_accumulate_deterministically(
        self, client
    ) -> None:
        rels = _rels(
            "<Relationship Id=\"r1\" Type=\"t\" Target=\"https://a.example/x\""
            " TargetMode=\"External\"/>",
        )
        data = _office_package(
            DOC_MACRO_CONTENT_TYPE,
            rels=rels,
            extra={
                "word/vbaProject.bin": SYNTHETIC_VBA_BLOB,
                "word/embeddings/oleObject1.bin": (
                    b"\xd0\xcf\x11\xe0 SYNTHETIC inert OLE stand-in"
                ),
                "word/activeX/activeX1.bin": b"SYNTHETIC inert ActiveX stand-in",
            },
        )
        first, body = _analyze(client, "stacked.docm", data)
        second, replay = _analyze(client, "stacked.docm", data)
        assert body["status"] == "completed"
        # 12 (VBA) + 4 (1 external) + 6 (embedded OLE + ActiveX) = 22.0, LOW.
        assert body["risk_score"] == 22.0
        assert body["risk_level"] == "low"
        assert body["model_name"] == selected_model("docm_ooxml")[0]
        names = sorted(f["factor_name"] for f in body["breakdown"])
        assert names == [
            "Embedded Objects",
            "Network Indicators",
            "Office Macro Project (VBA)",
        ]
        assert body["sha256"] == second["sha256"], "same bytes, same upload"
        assert replay["risk_score"] == body["risk_score"]
        assert replay["breakdown"] == body["breakdown"]
        assert replay["verdict"] == body["verdict"]

    def test_macro_free_package_scores_zero_without_factors(self, client) -> None:
        data = _office_package(DOC_CONTENT_TYPE)
        _submitted, done = _analyze(client, "clean.docx", data)
        assert done["status"] == "completed"
        assert done["risk_score"] == 0.0
        assert done["is_scored"] is True
        assert done["risk_level"] == "low"
        assert done["breakdown"] == []
        assert done["model_name"] == selected_model("docx_ooxml")[0]
        assert done["ml_prediction"] == 0


class TestRealFileRegression:
    """The validated PDF/APK/PE/script behaviours, through the live workflow."""

    @requires_model_artifacts
    def test_real_pdf_follows_production_contract(self, client) -> None:
        data = _real_sample("0001-pdf.pdf").read_bytes()
        submitted, done = _analyze(client, "0001-pdf.pdf", data)
        assert submitted["file_type"] == "pdf"
        assert done["status"] == "completed"
        assert done["ml_prediction"] is not None
        # The dedicated pdf family serves PDF since the pdf pipeline split.
        assert done["model_name"] == selected_model("pdf")[0]
        assert done["is_scored"] is True

    def test_real_apk_keeps_production_inference(self, client) -> None:
        data = _real_sample("app-release.apk").read_bytes()
        submitted, done = _analyze(client, "app-release.apk", data)
        assert submitted["file_type"] == "apk"
        assert done["status"] == "completed"
        assert done["ml_prediction"] is not None
        assert done["model_name"] == "apk_candidate_v0.3.0"

    def test_real_pe_scores_with_the_active_subtype_candidate(
        self, client
    ) -> None:
        data = _real_sample("where.exe").read_bytes()
        submitted, done = _analyze(client, "where.exe", data)
        assert submitted["file_type"] == "pe"
        assert done["status"] == "completed"
        assert done["ml_prediction"] is not None
        assert done["model_name"] in {"win32_candidate", "win64_candidate"}
        assert done["ml_error"] is None
        assert done["pe_subtype"], "a genuine PE must name its subtype"

    def test_real_text_as_pdf_is_refused(self, client) -> None:
        data = _real_sample("notreally.pdf").read_bytes()
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("notreally.pdf", data, "application/pdf")},
        )
        assert response.status_code == 422, response.text
        assert "content does not begin with a PDF header" in response.json()["detail"]
