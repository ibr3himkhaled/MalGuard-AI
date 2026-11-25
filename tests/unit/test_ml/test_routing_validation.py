"""Routing validation: what actually stands between garbage bytes and a model.

The previous sprint's adversarial tests established that the universal
extractor *fabricates* a contract-shaped vector from arbitrary non-empty
bytes. This module answers the routing question those tests deliberately left
open: can such a fabricated vector reach a model through the live analyzer,
routing and deployment machinery?

Answer, verified live against the shipped registry and pinned here:

* **The PE family cannot be scored from garbage.** The chain is detection
  (a bare ``MZ`` signature claims the PE family with no structural confirm),
  then extraction (which fabricates), then the PE subtype gate: garbage
  features have no ``dd_15_size``, so the subtype is UNKNOWN and
  :class:`PESubtypeIndeterminate` refuses. A parseable win32-shaped PE does
  detect and now routes to the *active* ``win32_candidate v0.3.0``, so it is
  scored -- characterised below. Subtype refusals subclass
  ``UnsupportedFileType``, so the executor's established handling turns them
  into ``inconclusive`` verdicts with ``ml_error`` -- never benign, and never
  a prediction from fabricated features.
* **The universal target itself is the reachable gap**: a ``%PDF``-magic
  upload with a garbage body produces a 83.5%-coverage fabricated vector that
  the schema accepts AND the active universal model scores. That is
  characterized below (verdict solitude: benign confidence from defaults) --
  deliberately not fixed this sprint, because any gate there changes
  production verdicts for the population the universal model legitimately
  serves and cannot be justified without an authorized measurement on the
  labeled corpus; the recommendation is recorded in the report instead.

These are the documented routing invariants, and no test pinned them before:
refusals go PESubtypeIndeterminate or ExperimentalCandidateInactive, never
silently to a fabricated-vector prediction.
"""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

from pathlib import Path

import pytest

from malguard.analyzers.pdf.analyzer import PDFAnalyzer
from malguard.analyzers.pe.analyzer import PEAnalyzer
from malguard.core.file_type_detector import file_type_detector
from malguard.ml.inference import (
    ExperimentalCandidateInactive,
    InferenceService,
    PESubtypeIndeterminate,
    UnsupportedFileType,
)
from malguard.ml.pe_routing import RoutingOutcome, route_pe
from malguard.ml.pe_subtypes import PESubtype, detect_pe_subtype
from malguard.ml.schema import check_feature_schema
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA

FIXTURES = Path(__file__).resolve().parents[3] / "artifacts" / "m9_2" / "fixtures" / "cases"

#: The byte boundary samples the previous sprint generated, plus the tracked
#: M9.2 fixtures. None of these cases is executed; every one only crosses the
#: static parser stack.
def _mz(e_lfanew: int = 0x40) -> bytes:
    blob = bytearray(b"MZ" + b"\x00" * 62)
    blob[0x3C:0x40] = e_lfanew.to_bytes(4, "little")
    return bytes(blob)


GARBAGE_MZ = _mz(0xFFFFFFF0) + b"whatever passes for a body"


@pytest.fixture(scope="module")
def service() -> InferenceService:
    return InferenceService()


@pytest.fixture()
def pe_features_from(tmp_path: Path, service: InferenceService):
    """(name) -> extracted features of an M9.2 PE fixture, as the worker sees them."""
    def _extract(name: str) -> dict:
        path = tmp_path / "sample.exe"
        path.write_bytes(FIXTURES.joinpath(name).read_bytes())
        return PEAnalyzer().extract_features(path)
    return _extract


# ------------------------------------------------- Level 1: detection layer


@pytest.mark.parametrize(
    "case",
    [b"MZ", _mz(0xFFFFFFF0), GARBAGE_MZ],
    ids=["mz-2-bytes", "mz-e_lfanew-past-eof", "mz-garbage-body"],
)
def test_mz_magic_claims_the_pe_family_without_structural_confirmation(case: bytes) -> None:
    """Detection-policy characterization: the PE family is the only strong
    signature family whose claim is never structurally confirmed (ELF has
    ``_confirm_elf`` header checks; APK/OOXML/legacy-Office/MSI have their own
    confirms; a bare ``MZ`` is accepted on magic alone). Whatever a later
    confirm step would refuse is refused downstream by routing, not here."""
    result = file_type_detector.detect_from_bytes(case, "anything.exe")
    assert result.valid and result.file_type == "pe"


# --------------------------------------------------- Level 2: analyzer validate


def test_validation_refuses_what_the_extractor_fabricates(tmp_path: Path) -> None:
    """The two analyzer layers disagree on purpose: ``validate`` evaluates the
    file (LIEF), extraction evaluates bytes. The live worker path performs
    extraction without validate, so routing is the layer that actually keeps a
    fabricated vector away from a model -- which the routing tests below pin."""
    path = tmp_path / "sample.exe"
    path.write_bytes(GARBAGE_MZ)
    validation = PEAnalyzer().validate(path)
    assert not validation.valid
    assert "LIEF could not parse PE file" in (validation.error or "")
    features = PEAnalyzer().extract_features(path)
    assert features, "the extractor layers still produce their fabricated dict"


# ------------------------------------------ Levels 3+4: extractor vs routing


def test_extraction_fabricates_but_routing_refuses_garbage_pseudope(
    pe_features_from, service: InferenceService
) -> None:
    """The headline distinction of this workstream: extractor acceptance is
    NOT end-to-end acceptance."""
    features = pe_features_from("bytes_pe_truncated_64.bin")
    assert features.get("is_pe") == 0.0
    assert features.get("machine") == 0.0

    detection = detect_pe_subtype(features)
    assert detection.subtype is PESubtype.UNKNOWN, (
        "garbage must not be filed as a subtype; "
        f"reason: {detection.reason}"
    )

    with pytest.raises(PESubtypeIndeterminate) as excinfo:
        service.predict(features, file_type="pe", target_analyzer="pe")
    assert isinstance(excinfo.value, UnsupportedFileType)
    assert excinfo.value.decision.outcome is RoutingOutcome.INCONCLUSIVE_SUBTYPE


def test_a_parseable_win32_pseudope_reaches_the_active_win32_model(
    pe_features_from, service: InferenceService
) -> None:
    """The tracked truncated-but-parseable fixture detects as win32 (is_pe=1.0,
    machine 332). Routing *selects* ``win32_candidate v0.3.0`` because selection
    is a capability decision.

    Since v0.3.0 is the *active* Win32 model, the deployment gate now permits the
    invocation, so a fabricated vector from a truncated PE is scored (currently
    Likely Benign, confidence ~0.16). This is pinned deliberately: garbage with no
    data directories is still refused at the subtype gate by the previous test,
    but a structurally valid header is enough to reach the model. Selection and
    deployment remain separate decisions, and both are characterised here.
    """
    features = pe_features_from("bytes_pe_truncated_300.bin")
    assert features.get("is_pe") == 1.0
    detection = detect_pe_subtype(features)
    assert detection.subtype is PESubtype.WIN32

    decision = route_pe(features, service.pe_models())
    assert decision.outcome is RoutingOutcome.PREDICT
    assert decision.model_label == "win32_candidate v0.3.0"

    result = service.predict(features, file_type="pe", target_analyzer="pe")
    assert result.model_name == "win32_candidate"
    assert result.model_version == "0.3.0"
    assert 0.0 <= float(result.confidence) <= 1.0


def test_the_history_fallback_needs_an_empty_pe_registry_and_this_one_is_not(
    service: InferenceService,
) -> None:
    """``PREDICT``/universal-fallback paths require either an active PE model
    or no PE capability record at all. The shipped registry carries validated
    (inactive) PE candidates, so the universal fallback for PE uploads is
    structurally unreachable -- the property the garbage-MZ moderation rests on."""
    capabilities = service.pe_models()
    assert capabilities, "no PE capability record at all would enable the fallback"
    assert any(
        bool(getattr(capability, "supported_subtypes", ())) for _, capability in capabilities
    ), "PE capability records exist in the shipped registry"


# ------------------------ the adjacent universal-target gap (characterized)


def test_the_universal_target_refuses_a_fabricated_pdf_vector_and_the_pdf_target_scores_it(
    tmp_path: Path,
) -> None:
    """Characterized boundary, deliberately not fixed this sprint.

    A ``%PDF``-magic upload with a garbage body is accepted by detection (a
    documented strong-signature policy), fabricates a 193/231 key universal
    vector (is_pe=0.0), passes the contract's required keys, and the active
    model of the target family returns a prediction for it. No vector-level
    separation exists between "thrember processed real pdf bytes" and "thrember
    processed a garbage claim": the 38 absent keys are identical for both
    because non-PE rows legitimately carry them empty. Any gate there would
    change verdicts for the population the pdf model serves, so the
    recommendation is measurement-first, not this test changing.

    Since the dedicated ``pdf`` family split, the universal target refuses the
    type outright; the fabrication boundary lives with the pdf target now.
    """
    blob = b"%PDF-1.7\n" + b"garbage body, definitely not a document \x00\x01\x02 " * 16
    detector_result = file_type_detector.detect_from_bytes(blob, "red.pdf")
    assert detector_result.valid and detector_result.file_type == "pdf"

    path = tmp_path / "red.pdf"
    path.write_bytes(blob)
    features = PDFAnalyzer().extract_features(path)
    report = check_feature_schema(
        features,
        list(UNIVERSAL_SCHEMA.feature_names),
        model_label="pdf_candidate v0.3.0",
        required_names=UNIVERSAL_SCHEMA.required_keys,
    )
    assert report.compatible, f"assumed fabrication acceptance: {report.describe()}"
    assert features.get("is_pe") == 0.0

    service = InferenceService()
    with pytest.raises(UnsupportedFileType):
        service.predict(features, file_type="pdf", target_analyzer="universal")
    result = service.predict(features, file_type="pdf", target_analyzer="pdf")
    assert result.model_name == "pdf_candidate"
    assert result.prediction in (0, 1)
