"""WS-M (M15): detection-behavior parity -- identity work changed nothing.

Constraint for every M15 commit: the same input must produce the same
feature vector, the same risk score and the same verdict as before the
identity model existed. This module proves it along five independent
axes, each checked against a value recorded at the M14 gate:

1. **Feature contracts themselves** -- the universal schema and the PE
   contract keep their exact name order (the "ordered" digest pins order
   *and* set, so a reordering cannot slip through), their dimension
   counts and their schema ids. Pinned here to the values in
   ``docs/audit/M14_COMPLETION_REPORT.md`` 7.2.
2. **Extraction determinism** -- the real PE analyzer on a real, valid
   PE image yields the identical vector (values *and* key order) on
   every run; every name the extractor must always produce is present,
   and both declared contracts are wholly derivable from the vector.
3. **Identity neutrality of the whole execution** -- the same file run
   through the full executor pipeline under deliberately different
   durable identities (one minimal-length, one maximal-length) yields
   identical vectors, risk scores, breakdowns and verdicts. An identity
   that influenced any of these would be a detection-behavior regression.
4. **Model invocation surface** -- inference is invoked exactly once per
   execution, receives exactly the same vector, and none of the call
   arguments mentions the execution's identity.
5. **Artifact parity note** -- the ordered digests M15 re-verifies for
   the completion report are derived by the same ``sha256("|".join(...))``
   method the M14 gate used.

The PE image comes from ``build_valid_pe`` (the shared validation-suite
fixture, also used by the provenance inventory), so the sample is a real,
well-formed PE rather than a hand-rolled stub.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from malguard.api.analysis_store import analysis_store
from malguard.common.types import MLResult
from malguard.evidence.identity import MAX_EXECUTION_ID_LENGTH
from malguard.execution.contracts import AnalysisJob, WorkerOutcome
from malguard.execution.executor import AnalysisExecutor, JobContext
from malguard.ml.pe_schema import PE_SCHEMA
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA


def _build_valid_pe_bytes() -> bytes:
    from tests.unit.test_validation.test_pe_validator import build_valid_pe

    return build_valid_pe()


#: Ordered digests recorded at the M14 audit gate (M14_COMPLETION_REPORT 7.2).
UNIVERSAL_ORDERED_DIGEST = (
    "987870080e6f4eb4b334a6992feca0b5fb89e2f86926383b6f83f992690cc863"
)
PE_ORDERED_DIGEST = (
    "46a2031601597a4f346a21d249e1ec1224b858c4a84f1b45daf4dc136fa227bf"
)


def _ordered_digest(names) -> str:
    return hashlib.sha256("|".join(names).encode("utf-8")).hexdigest()


def test_contract_ordering_and_ids_are_unchanged() -> None:
    assert UNIVERSAL_SCHEMA.schema_id == "9e8169dd826762ec"
    assert len(UNIVERSAL_SCHEMA.feature_names) == 231
    assert _ordered_digest(UNIVERSAL_SCHEMA.feature_names) == UNIVERSAL_ORDERED_DIGEST
    assert PE_SCHEMA.schema_id == "4e90a866324b0758"
    assert len(PE_SCHEMA.feature_names) == 373
    assert _ordered_digest(PE_SCHEMA.feature_names) == PE_ORDERED_DIGEST


def _extract_pe_vector(storage_path: str) -> dict[str, float]:
    from malguard.core.analyzer_router import analyzer_router

    analyzer = analyzer_router.get_analyzer("pe")
    defaults_out: set[str] = set()
    contract_defaults_out: set[str] = set()
    return analyzer.extract_features(
        Path(storage_path),
        defaults_out=defaults_out,
        contract_defaults_out=contract_defaults_out,
    )


# ------------------------------------------------- extraction-level determinism


@pytest.fixture()
def valid_pe_image(tmp_path: Path) -> Path:
    image = tmp_path / "valid.exe"
    # build_valid_pe declares a 0x200-byte raw section at file offset 0x200.
    # Pad the test image through the end of that section so pefile receives a
    # complete PE rather than a truncated raw-data range.
    image.write_bytes(_build_valid_pe_bytes().ljust(0x400, b"\x00"))
    return image


def test_authenticode_bootstraps_signify_compatibility_before_thrember(
    valid_pe_image: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from signify.authenticode.signed_file import SignedPEFile

    from malguard.analyzers.pe.raw_record import _authenticode

    # Simulate the cold-start state: current Signify has the renamed iterator,
    # and no previous universal/thrember extraction has installed the alias.
    monkeypatch.setattr(SignedPEFile, "iter_signed_datas", None, raising=False)
    result = _authenticode(
        valid_pe_image,
        coff_timestamp=0,
        data=valid_pe_image.read_bytes(),
    )

    assert callable(SignedPEFile.iter_signed_datas)
    assert result["parse_error"] == 0
    assert result["num_certs"] == 0


def test_real_pe_extraction_is_deterministic_per_run(
    valid_pe_image: Path, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    caplog.set_level(logging.INFO, logger="malguard.analyzers.pe.analyzer")
    first = _extract_pe_vector(str(valid_pe_image))
    second = _extract_pe_vector(str(valid_pe_image))
    assert first == second, (
        "Repeated PE extraction changed its feature contract. Analyzer diagnostics:\\n"
        f"{caplog.text}"
    )
    assert list(first) == list(second)  # value *and* key order stable
    assert first, "a valid PE produced an empty vector"


def test_real_pe_vector_contracts_to_the_pe_contract(valid_pe_image: Path) -> None:
    vector = _extract_pe_vector(str(valid_pe_image))
    assert vector, "a valid PE produced an empty vector"
    # The shipped extractor contract: every name the extractor must always
    # produce is measured on a valid PE image (the integration-level worker
    # rejection rule), and both declared contracts remain wholly derivable
    # from it. Raw-extractor keys beyond them (e.g. the byte-histogram
    # family) are part of the shipped feed and are not asserted away.
    from malguard.ml.universal_features import required_feature_keys

    missing = required_feature_keys() - set(vector)
    assert not missing, (
        f"required extractor keys absent from a valid PE: {sorted(missing)}"
    )
    vector_names = set(vector)
    contract_names = set(PE_SCHEMA.feature_names)
    universal_names = set(UNIVERSAL_SCHEMA.feature_names)
    assert contract_names <= vector_names, (
        "the PE contract is not wholly derivable from the analyzer's vector"
    )
    assert universal_names <= vector_names, (
        "the universal schema is not wholly derivable from the analyzer's vector"
    )


# ----------------------------------------------------- execution-level parity


class _FixedPool:
    def __init__(self, outcome: WorkerOutcome) -> None:
        self.outcome = outcome

    def run_job(self, job, on_stage=None):
        return self.outcome


@pytest.fixture()
def model_invocations(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Record every InferenceService.predict call, stripped of the receiver.

    The stub returns the fixed benign prediction the pre-M15 executor
    contract produces for this model family; what parity needs recorded is
    the call surface, not the prediction itself.
    """
    import malguard.execution.executor as executor_module

    calls: list[dict[str, Any]] = []

    def _predict(*args, **kwargs):
        calls.append({"args": list(args[1:]), "kwargs": dict(kwargs)})
        return MLResult(
            prediction=0,
            confidence=0.6,
            model_name="universal_rf",
            model_version="1",
            feature_importance={},
            feature_importance_kind="none",
            feature_importance_scope="global",
            feature_schema_id=PE_SCHEMA.names_id,
            schema_id=PE_SCHEMA.schema_id,
        )

    monkeypatch.setattr(executor_module.InferenceService, "predict", _predict)
    return calls


@pytest.fixture()
def durable_row() -> Callable[[str, str, int], None]:
    def make(analysis_id: str, file_hash: str, size: int) -> None:
        analysis_store.create(
            analysis_id,
            file_name=f"{analysis_id}.exe",
            file_type="pe",
            sha256=file_hash,
            file_size=size,
        )

    return make


def _context(analysis_id: str, file_hash: str, size: int) -> JobContext:
    return JobContext(
        safe_name=f"{analysis_id}.exe",
        file_hash=file_hash,
        size=size,
        started_at=datetime.now(timezone.utc),
    )


def _job_frame(analysis_id: str, image: Path, file_hash: str) -> AnalysisJob:
    return AnalysisJob(
        analysis_id=analysis_id,
        storage_path=str(image),
        file_name=f"{analysis_id}.exe",
        file_type="pe",
        sha256=file_hash,
        file_size=image.stat().st_size,
    )


def test_same_file_two_executions_two_identities_identical_outcomes(
    valid_pe_image: Path,
    model_invocations: list[dict[str, Any]],
    durable_row: Callable[[str, str, int], None],
) -> None:
    vector = _extract_pe_vector(str(valid_pe_image))
    file_hash = "e" * 64
    pe_outcome = WorkerOutcome(
        ok=True,
        features=vector,
        stages=["feature_extraction"],
        error=None,
        error_kind=None,
        elapsed_seconds=0.1,
        worker_pid=7,
        structural={
            "contract_version": "1.0.0",
            "file_type": "pe",
            "status": "valid",
            "complete": True,
            "checks": [],
        },
        extraction={
            "envelope_version": "1",
            "analyzer": "pe",
            "status": "complete",
            "observed_names": sorted(vector),
            "observed_count": len(vector),
            "defaulted_names": [],
            "unavailable_names": [],
            "extra_names": [],
            "default_value_names": [],
            "default_value_count": 0,
            "contract_default_value_names": [],
            "contract_default_value_count": 0,
            "extraction_error": None,
            "validation_ref": None,
            "contract_id": PE_SCHEMA.schema_id,
            "contract_version": PE_SCHEMA.schema_version,
        },
    )
    # -- each submitted analysis owns its physical upload copy (production
    #    deletes the file after consuming it, ``cleanup_upload``)
    short_id, long_id = "7", "a" * MAX_EXECUTION_ID_LENGTH
    images = {
        identity: valid_pe_image.parent
        / f"valid-{identity}.exe"
        for identity in (short_id, long_id)
    }
    for path in images.values():
        path.write_bytes(valid_pe_image.read_bytes())

    executor = AnalysisExecutor(pool=_FixedPool(pe_outcome))
    records: dict[str, Any] = {}
    for analysis_id in (short_id, long_id):
        image = images[analysis_id]
        # the outcome evaluated in test parity runs against one fixed
        # vector; the extraction rebuilding this vector is proven identical
        # by the extraction-level tests above
        durable_row(analysis_id, file_hash, image.stat().st_size)
        payload = executor._execute(
            _job_frame(analysis_id, image, file_hash),
            _context(analysis_id, file_hash, image.stat().st_size),
            _queue(),
        )
        assert payload["status"] == "completed", payload.get("error")
        records[analysis_id] = analysis_store.get(analysis_id)

    short, long = records[short_id], records[long_id]
    assert short is not None and long is not None

    # -- risk arithmetic and the verdict ignore the execution identity
    assert short.risk_result.score == long.risk_result.score
    assert short.risk_result.level == long.risk_result.level
    assert short.risk_result.breakdown == long.risk_result.breakdown
    # The fixture is a 1,024-byte synthetic PE: outside the model's validated
    # domain, so ML is withheld and both identities get the same honest
    # ``inconclusive`` outcome. The point is that the identity does not change
    # the result, not that the result is clean.
    assert short.verdict == long.verdict == "inconclusive"

    # -- extraction provenance classes identical
    assert (
        short.extraction_provenance["observed_count"]
        == long.extraction_provenance["observed_count"]
        == len(vector)
    )

    # -- inference ran exactly once per execution, on exactly the same vector
    #    (repr comparison is order-sensitive: same values, same order), and
    #    the call surface never carries a durable identity
    assert len(model_invocations) == 2
    call_short, call_long = model_invocations
    assert repr(call_short["args"]) == repr(call_long["args"])
    assert call_short["kwargs"] == call_long["kwargs"]
    surface = f"{repr(call_short['args'])} {str(call_short['kwargs'])}"
    assert "analysis_id" not in surface
    # a 1-char id echoes nothing; the maximal id cannot hide inside floats
    assert long_id not in surface
    assert set(call_short["kwargs"]) == set(call_long["kwargs"])

    # -- production consumed each upload file (cleanup_upload)
    for path in images.values():
        assert not path.exists()


def _queue():
    import queue as queue_module

    return queue_module.SimpleQueue()


# ---------------------------------------------------------- artifact note (5)


def test_artifact_digest_note_records_the_m15_recheck() -> None:
    """The completion report's parity section re-verifies both ordered
    digests with the same sha256 method the M14 gate used."""
    assert (
        hashlib.sha256(
            "|".join(UNIVERSAL_SCHEMA.feature_names).encode("utf-8")
        ).hexdigest()
        == UNIVERSAL_ORDERED_DIGEST
    )
    assert (
        hashlib.sha256("|".join(PE_SCHEMA.feature_names).encode("utf-8")).hexdigest()
        == PE_ORDERED_DIGEST
    )
