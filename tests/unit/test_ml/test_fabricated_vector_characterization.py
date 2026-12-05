"""Stage-by-stage characterization of structurally invalid PDF/APK inputs.

M9.2 WS-B. The M9.1 sprint demonstrated that a ``%PDF``-magic upload with a
garbage body can fabricate a contract-shaped universal vector and be scored.
This module characterizes *where* that happens, stage by stage, with small
deterministic fixtures, and separates the layers that structural validity
actually lives in from the layers that silently accept it.

These are synthetic behavior tests. The model predictions observed here are
outputs produced when a fabricated vector reaches an active model; they are
not malware-detection performance and carry no real-world meaning.

Measured mechanism (verified live, 2026-10-22; see
docs/ml/FABRICATED_VECTOR_CHARACTERIZATION.md):

* ``extract_raw_features`` returns an empty dict only for empty bytes or when
  ``thrember`` raises. For any non-PE non-empty bytes it succeeds and emits
  the raw blocks: honest byte-level statistics (histogram, byteentropy,
  strings, ``general`` -- which even records the true leading bytes in
  ``start_bytes``) plus *empty* PE-structural blocks (``header``, ``section``,
  ``imports``, ``exports``, ``datadirectories``, ``richheader``,
  ``authenticode``).
* ``flatten_features`` turns those 13 blocks into the 193-key flattened
  vector (55 required + 138 optional it produces), which the universal
  schema accepts at 0.835 coverage; the remaining 38 optional keys are
  zero-filled at vectorisation, reproducing the training convention.
* Nothing downstream -- schema guard, compatibility record, model -- can
  distinguish "thrember measured a real pdf" from "thrember measured a
  garbage claim": for non-PE rows the PE-structural blocks are legitimately
  empty either way.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from tests.conftest import requires_model_artifacts

from malguard.analyzers.apk.analyzer import APKAnalyzer
from malguard.analyzers.apk.features import extract_apk_features
from malguard.analyzers.pdf.analyzer import PDFAnalyzer
from malguard.core.file_type_detector import file_type_detector
from malguard.ml.compatibility import get_compatibility
from malguard.ml.inference import InferenceService, UnsupportedFileType
from malguard.ml.schema import check_feature_schema
from malguard.ml.universal_features import (
    extract_raw_features,
    flatten_features,
    required_feature_keys,
)
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA

REQUIRED = frozenset(UNIVERSAL_SCHEMA.required_keys)
FLATTENED_UNIVERSAL = set(UNIVERSAL_SCHEMA.feature_names)

#: The raw blocks ``thrember.PEFeatureExtractor.raw_features`` emits for
#: non-PE bytes (pinned with the extractor, ``thrember-0.1.0``).
RAW_BLOCKS = (
    "authenticode",
    "byteentropy",
    "datadirectories",
    "exports",
    "general",
    "header",
    "histogram",
    "imports",
    "pefilewarnings",
    "richheader",
    "section",
    "sha256",
    "strings",
)

PE_STRUCTURAL_BLOCKS = (
    "header",
    "section",
    "imports",
    "exports",
    "datadirectories",
    "richheader",
    "authenticode",
)


def minimal_valid_pdf() -> bytes:
    """A structurally complete (if tiny) single-page PDF, all regex-visible."""
    return (
        "%PDF-1.4\n"
        "1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
        "2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
        "3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\n"
        "xref\n0 4\ntrailer<</Size 4/Root 1 0 R>>\n%%EOF"
    ).encode()


GARBAGE = b"completely unstructured filler \x00\x01\x02 not a document " * 8


def manifest_zip(manifest: bytes, *extra: tuple[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        for name, payload in extra:
            zf.writestr(name, payload)
    return buf.getvalue()


def ooxxml_confirmed_package() -> bytes:
    """A package the detector's OOXML confirm accepts: content types + family root."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "[Content_Types].xml",
            b'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/'
            b'package/2006/content-types"><Default Extension="xml" '
            b'ContentType="application/xml"/></Types>',
        )
        zf.writestr(
            "word/document.xml",
            b"<?xml version='1.0'?><w:document xmlns:w='http://schemas.openxmlformats."
            b"org/wordprocessingml/2006/main'/>",
        )
    return buf.getvalue()


def _write(tmp_path: Path, blob: bytes, name: str) -> Path:
    path = tmp_path / name
    path.write_bytes(blob)
    return path


def _universal_state(features: dict) -> tuple[int, int]:
    """(required coverage, optional present) of a features dict in the
    flattened universal alphabet."""
    present = {k for k in features if k in FLATTENED_UNIVERSAL}
    return len(REQUIRED & present), len(present - REQUIRED)


@pytest.fixture(scope="module")
def service() -> InferenceService:
    return InferenceService()


@pytest.fixture()
def scored(tmp_path: Path, service: InferenceService):
    """The worker's stage sequence: detect -> validate -> extract -> predict."""

    def _run(blob: bytes, name: str, family: str = "pdf") -> dict:
        detect = file_type_detector.detect_from_bytes(blob, name)
        assert detect.valid, f"fixture must pass detection: {name}"
        path = _write(tmp_path, blob, name)
        analyzer: PDFAnalyzer | APKAnalyzer
        if family == "pdf":
            analyzer = PDFAnalyzer()
        elif family == "apk":
            analyzer = APKAnalyzer()
        else:  # pragma: no cover - only known families used below
            raise AssertionError(family)
        features = analyzer.extract_features(path)
        return {
            "detect": detect.file_type,
            "validate": analyzer.validate(path),
            "features": features,
            "predict": service.predict(
                features, file_type=detect.file_type, target_analyzer=detect.file_type
            ),
        }

    return _run


# ------------------------------------------------- the extractor's promise


def test_raw_features_are_empty_only_when_the_extractor_refuses() -> None:
    """``extract_raw_features``' empty-dict promise fires for empty bytes; any
    other non-empty byte body succeeds and emits the 13 documented blocks.
    The empty promise therefore cannot enforce structural validity: it is
    unreachable for non-empty garbage."""
    assert extract_raw_features(b"") == {}
    raw = extract_raw_features(b"%PDF-1.7" + GARBAGE)
    assert set(raw) == set(RAW_BLOCKS)
    # Honest byte statistics plus empty PE-structural blocks: the claims of a
    # PE-shaped feature space are *not* invented for non-PE bytes, they are
    # simply defaults.
    for block in PE_STRUCTURAL_BLOCKS:
        assert raw[block] in ({}, [], None), f"{block} unexpectedly populated"


def test_flatten_produces_a_contract_shaped_vector_from_any_nonempty_raw() -> None:
    """For a garbage-only raw dict, ``flatten_features`` still emits every
    required key -- the schema guard's 'all 55 required present' clone is a
    property of the flattener, not evidence the input was parseable."""
    for blob in (b"%PDF-1.7", b"%PDF-1.7\n" + GARBAGE, b"<manifest/>" + b"\x00" * 32):
        flat = flatten_features(extract_raw_features(blob))
        assert len(flat) == 193
        assert required_feature_keys().issubset(flat), (
            "a non-PE raw dict must still produce the required contract keys"
        )


# ------------------------------------------- the pipeline stages, per case


@pytest.mark.parametrize(
    "blob",
    [
        b"%PDF-1.7",
        b"%PDF-1.7\n" + GARBAGE,
        b"%PDF-1.7\n1 0 obj<</Type/Catalog",  # signature + truncated body
        minimal_valid_pdf(),
    ],
)
@requires_model_artifacts
def test_every_pdf_signature_claim_reaches_inference(
    scored, blob: bytes
) -> None:
    """All four signature-bearing PDF-shaped inputs travel the same path:
    detected pdf, analyzer-validate passages (the pdf validate layer checks
    the same signature the detector did), a contract-shaped vector the schema
    accepts, and the active model's prediction. Prediction here means 'the
    pipeline scored a fabricated vector', nothing more."""
    outcome = scored(blob, "case.pdf")
    assert outcome["detect"] == "pdf"
    assert outcome["validate"].valid
    features = outcome["features"]
    required, optional = _universal_state(features)
    assert (required, optional) == (55, 176)
    report = check_feature_schema(
        features,
        list(FLATTENED_UNIVERSAL),
        model_label="universal v1.0",
        required_names=list(REQUIRED),
    )
    assert report.compatible
    assert outcome["predict"].prediction in (0, 1)


def test_the_static_layer_sees_structural_emptiness_the_contract_hides(
    tmp_path: Path,
) -> None:
    """The measurable structural facts live in the *static* layer, and only
    for PDF: the fabricated four cases all produce vectors of identical
    contract shape (231 universal keys) while the static layer separates
    'no objects at all' from 'a parseable document'."""
    signature_only = PDFAnalyzer().extract_features(_write(tmp_path, b"%PDF-1.7", "a.pdf"))
    valid = PDFAnalyzer().extract_features(_write(tmp_path, minimal_valid_pdf(), "b.pdf"))
    assert signature_only["num_objects"] == 0
    assert valid["num_objects"] >= 3 and valid["num_pages"] >= 1
    # Identical universal coverage in the vectors that the model actually
    # consumes: schema shape cannot carry the distinction the static layer sees.
    required_only = {k for k in signature_only if k in FLATTENED_UNIVERSAL}
    required_valid = {k for k in valid if k in FLATTENED_UNIVERSAL}
    assert len(required_only) == len(required_valid) == len(FLATTENED_UNIVERSAL) == 231


def test_apk_confirmation_checks_entry_presence_not_manifest_meaning(
    tmp_path: Path, service: InferenceService
) -> None:
    """The detector's APK confirm reads the ZIP central directory only: a
    manifest *entry* (any bytes) declares the family. The static APK layer
    then fails closed to its defaults when the package cannot actually be
    parsed, so 'incomplete parse' and 'malformed input' are not
    distinguishable through the analyzer's public output."""
    malformed = manifest_zip(b"<manifest breaking garbage \x00\x01" * 8, ("res/x", GARBAGE))
    detect = file_type_detector.detect_from_bytes(malformed, "f.apk")
    assert detect.valid and detect.file_type == "apk"
    path = _write(tmp_path, malformed, "f.apk")
    assertion = APKAnalyzer().validate(path)
    assert assertion.valid  # the validate layer re-runs the same detection
    static = extract_apk_features(path)
    assert all(
        static[key] == default
        for key, default in (
            ("num_permissions", 0),
            ("has_dex", False),
            ("num_activities", 0),
            ("suspicious_api_count", 0),
        )
    )
    missing = file_type_detector.detect_from_bytes(zip_bytes_no_manifest(), "g.apk")
    assert not missing.valid or missing.file_type == "archive"


def zip_bytes_no_manifest() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("meta.txt", b"not an apk " * 40)
    return buf.getvalue()


# --------------------------------------------------------------- controls


def test_a_structurally_confirmed_out_of_scope_family_is_refused_before_inference(
    service: InferenceService, tmp_path: Path
) -> None:
    """Control: an OOXML package is *structurally confirmed* (content types +
    family root), yet the universal compatibility record refuses the type --
    which is exactly what keeps this family out of the fabricated-vector
    path. Declared scope of the universal model is pe (pdf moved to its own
    dedicated family); APK is served
    by its own contract and is equally outside this one."""
    record = get_compatibility("universal")
    # PE model separation task: universal supports no file type at all.
    assert set(record.supported_file_types) == set()
    assert not record.supports("apk")
    assert set(get_compatibility("apk").supported_file_types) == {"apk"}
    assert not record.supports("ooxml")
    path = _write(tmp_path, ooxxml_confirmed_package(), "doc.docx")
    from malguard.analyzers.ooxml.analyzer import OOXMLAnalyzer

    features = OOXMLAnalyzer().extract_features(path)
    with pytest.raises(UnsupportedFileType):
        service.predict(features, file_type="ooxml", target_analyzer="universal")


def test_signatureless_inputs_are_refused_before_extraction() -> None:
    """The cheap refusal lives at detection: no offset-0 signature, no family,
    no extraction. Empty bytes additionally hit the extractor's empty promise
    if ever passed to it directly."""
    for blob, name in ((b"", "empty.pdf"), (b"plain text " * 10, "notes.pdf")):
        detect = file_type_detector.detect_from_bytes(blob, name)
        assert not detect.valid
        assert detect.file_type == "unknown"
    assert extract_raw_features(b"") == {}
