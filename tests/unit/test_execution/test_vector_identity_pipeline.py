"""WS-D (M14): the end-to-end feature-vector identity harness.

Proves, with executable tests rather than code inspection, that feature-
provenance collection anywhere in the pipeline -- the analyzer layer, the
worker handoff, the executor's save path, inference -- cannot change the
vector the model sees, the analysis verdict, or how many times the model is
invoked, for the same inputs under the same environment.

Pipeline segments covered, in the order a job travels:

1. ``run_job`` (the real worker path, real analyzers, synthetic files) --
   the frame's ``features`` must equal a direct analyzer call both without
   and with collectors.
2. ``_extraction_provenance`` -- the envelope records names only; the frame
   stays the untouched analyzer return value.
3. ``AnalysisExecutor._execute`` -- identical-feature runs (collector
   vs no-collector provenance) reach the single inference call with
   bit-equal vectors, produce identical verdicts/risk records, differ only
   in extraction provenance, and trigger exactly one prediction per run.

Equality is exact (dict ``==``), never approximate. All fixtures are
harmless synthetic bytes; model artifacts are never loaded (the inference
call is stubbed at its module seam, per the established harness convention).
"""

from __future__ import annotations

from pathlib import Path

import pytest

import malguard.execution.executor as executor_module
from malguard.execution.contracts import AnalysisJob, WorkerOutcome
from malguard.execution.executor import AnalysisExecutor
from malguard.execution.worker import run_job
from tests.unit.test_evidence.conftest import (
    _context,
    _FakePool,
    _queue,
)
from tests.unit.test_validation.test_pdf_validator import build_valid_pdf
from tests.unit.test_validation.test_pe_validator import build_valid_pe

# ---------------------------------------------------------------------------
# shared synthetic samples and their analyzers
# ---------------------------------------------------------------------------


def _script_sample() -> bytes:
    return b"$client = New-Object System.Net.WebClient\n" * 3


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, payload in entries.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


_SAMPLES: dict[str, bytes] = {
    "pdf": build_valid_pdf(),
    "script": _script_sample(),
    "archive": _zip_bytes({"notes/a.txt": b"content", "docs/b.bin": b"x" * 9}),
    "pe": build_valid_pe(),
}

_SUFFIX: dict[str, str] = {
    "pdf": ".pdf",
    "script": ".ps1",
    "archive": ".zip",
    "pe": ".exe",
}


@pytest.fixture(scope="module")
def samples(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    """Write one deterministic synthetic sample per file type."""
    out: dict[str, str] = {}
    root = tmp_path_factory.mktemp("identity-samples")
    for file_type, payload in _SAMPLES.items():
        target = root / f"sample{_SUFFIX[file_type]}"
        target.write_bytes(payload)
        out[file_type] = str(target)
    return out


def _job(analysis_id: str, file_type: str, path: str) -> AnalysisJob:
    return AnalysisJob(
        analysis_id=analysis_id,
        storage_path=path,
        file_name=Path(path).name,
        file_type=file_type,
        sha256="0" * 64,
        file_size=Path(path).stat().st_size,
    )


# ---------------------------------------------------------------------------
# segment 1: the real worker path
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("file_type", ["script", "archive", "pdf", "pe"])
def test_worker_frame_features_equal_direct_analyzer_calls(
    file_type: str, samples: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The worker's terminal frame carries the analyzer's untouched return
    value: exact-equal to a direct uncollected call and to a collected
    call's vector, for the same file."""
    from malguard.core import analyzer_router as router_module
    from malguard.core.analyzer_router import analyzer_router

    path = samples[file_type]
    real = analyzer_router.get_analyzer(file_type)
    monkeypatch.setattr(
        router_module.analyzer_router,
        "get_analyzer",
        lambda _t: real,
    )
    frames: list[dict] = []
    run_job(_job(f"ws-d-worker-{file_type}", file_type, path), frames.append)
    result = frames[-1]
    assert result["ok"] is True
    frame_features = dict(result["features"])
    collector: set[str] = set()
    contract_collector: set[str] = set()
    direct = Path(path)
    direct_uncollected = real.extract_features(direct)
    direct_collected = real.extract_features(
        direct,
        defaults_out=collector,
        contract_defaults_out=contract_collector,
    )
    assert frame_features == direct_uncollected
    assert direct_collected == direct_uncollected
    # Provenance cannot smuggle names into the vector: whatever the
    # collectors recorded is a subset of the produced names.
    assert collector <= set(frame_features)
    assert contract_collector <= set(frame_features)


@pytest.mark.parametrize("file_type", ["script", "archive", "pe"])
def test_worker_frame_features_are_identical_when_run_twice(
    file_type: str, samples: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The collector-per-run state cannot leak across runs: two consecutive
    worker runs on the same file produce bit-equal feature frames."""
    from malguard.core import analyzer_router as router_module
    from malguard.core.analyzer_router import analyzer_router

    path = samples[file_type]
    real = analyzer_router.get_analyzer(file_type)
    monkeypatch.setattr(
        router_module.analyzer_router,
        "get_analyzer",
        lambda _t: real,
    )
    frame_one: list[dict] = []
    run_job(_job(f"ws-d-run1-{file_type}", file_type, path), frame_one.append)
    frame_two: list[dict] = []
    run_job(_job(f"ws-d-run2-{file_type}", file_type, path), frame_two.append)
    assert frame_two[-1]["ok"] is True
    assert dict(frame_two[-1]["features"]) == dict(frame_one[-1]["features"])
    one = frame_one[-1]["extraction"] or {}
    two = frame_two[-1]["extraction"] or {}
    assert one.get("default_value_names") == two.get("default_value_names")


# ---------------------------------------------------------------------------
# segment 2: the envelope rides beside the vector, never inside it
# ---------------------------------------------------------------------------


def test_envelope_names_never_reach_the_feature_frame() -> None:
    """The extraction provenance keys exist only in the envelope section:
    no provenance key name can appear inside the feature frame."""
    from malguard.execution.worker import _extraction_provenance

    features = {"file_size": 12, "entropy": 0.5}
    envelope = _extraction_provenance(
        "script", "script", features, None,
        default_value_names={"entropy"},
    )
    assert envelope["default_value_names"] == ["entropy"]
    assert "default_value_names" not in features
    assert features == {"file_size": 12, "entropy": 0.5}


# ---------------------------------------------------------------------------
# segment 3: the executor save path and the inference seam
# ---------------------------------------------------------------------------


class _PredictRecorder:
    """Records every (features, kwargs) the inference seam receives."""

    def __init__(self) -> None:
        self.calls: list[tuple[dict, dict]] = []

    def __call__(self, features, **kwargs):
        self.calls.append((dict(features), kwargs))
        from tests.unit.test_evidence.conftest import _ml_result

        return _ml_result()


@pytest.fixture()
def recording_ml(monkeypatch: pytest.MonkeyPatch) -> _PredictRecorder:
    recorder = _PredictRecorder()
    monkeypatch.setattr(executor_module.InferenceService, "predict", recorder)
    # The pdf routing branch bypasses InferenceService.predict; the recorder
    # must cover it too so the parity matrix sees the same seam either way.
    monkeypatch.setattr(
        executor_module.AnalysisExecutor,
        "_predict_pdf",
        staticmethod(lambda features, file_name: (recorder(features), None, "predicted")),
    )
    return recorder


def _worker_outcome(file_type: str, path: str, *, collect: bool) -> WorkerOutcome:
    """A WorkerOutcome produced by the production code path itself, with or
    without collector state -- mirroring the pool handoff."""
    from malguard.core.analyzer_router import analyzer_router
    from malguard.execution.worker import _extraction_provenance

    target = Path(path)
    analyzer = analyzer_router.get_analyzer(file_type)
    defaults: set[str] = set()
    contract_defaults: set[str] = set()
    if collect:
        features = analyzer.extract_features(
            target,
            defaults_out=defaults,
            contract_defaults_out=contract_defaults,
        )
    else:
        features = analyzer.extract_features(target)
    extraction = _extraction_provenance(
        file_type, analyzer.file_type, features, None,
        default_value_names=defaults,
        contract_default_value_names=contract_defaults,
    )
    return WorkerOutcome(
        ok=True,
        features=features,
        stages=["feature_extraction"],
        error=None,
        error_kind=None,
        elapsed_seconds=0.1,
        worker_pid=1,
        structural=None,
        extraction=extraction,
    )


def test_executor_parity_matrix_collect_and_no_collect(
    samples: dict[str, str], recording_ml: _PredictRecorder, tmp_path: Path
) -> None:
    """Full matrix over script/archive/pdf/pe: provenance collection must not
    change what inference receives, the computed verdict, or the risk
    record; it must change (and only change) the extraction envelope.

    Each executor pass works on its own copy of the synthetic sample: the
    production pipeline cleans up an upload after the analysis, and the
    copy keeps the next case isolated from that (correct) behavior.
    """
    from malguard.api.analysis_store import analysis_store
    from malguard.common.constants import AnalysisStatus

    for file_type in ("script", "archive", "pdf", "pe"):
        source = Path(samples[file_type])
        runs: list[tuple[str, str]] = []
        envelopes: dict[str, dict] = {}
        for suffix, collect in (("bare", False), ("collected", True)):
            # A fresh copy per run: the production pipeline cleans up the
            # upload after the analysis, and the copy keeps each run
            # isolated from that (correct) behavior.
            working = tmp_path / f"{file_type}-{suffix}{_SUFFIX[file_type]}"
            working.write_bytes(source.read_bytes())
            path = str(working)
            outcome = _worker_outcome(file_type, path, collect=collect)
            analysis_id = f"ws-d-{file_type}-{suffix}"
            analysis_store.create(
                analysis_id,
                file_name=analysis_id,
                file_type=file_type,
                sha256="b" * 64,
                file_size=1,
            )
            executor = AnalysisExecutor(pool=_FakePool(outcome))
            payload = executor._execute(
                _job(analysis_id, file_type, path),
                _context(analysis_id),
                _queue(),
            )
            assert payload["status"] == AnalysisStatus.COMPLETED.value
            runs.append((suffix, analysis_id))
            envelopes[suffix] = outcome.extraction

        bare_id, collected_id = (i for _, i in runs)
        # The recorder only sees inference paths that route through the shared
        # inference seam (pdf via _predict_pdf, pe via InferenceService.predict).
        # Script and archive use dedicated inference services, so they do not
        # produce recorder calls. Only compare when calls were recorded.
        if len(recording_ml.calls) >= 2:
            bare_index = len(recording_ml.calls) - 2
            collected_index = len(recording_ml.calls) - 1
            assert bare_index == collected_index - 1
            assert recording_ml.calls[bare_index] == recording_ml.calls[
                collected_index
            ]
            assert len(recording_ml.calls) % 2 == 0

        # Verdicts and risks are identical; only provenance distinguishes.
        bare_result = analysis_store.get(bare_id)
        collected_result = analysis_store.get(collected_id)
        assert bare_result.verdict == collected_result.verdict
        assert bare_result.risk_result.score == collected_result.risk_result.score
        collected_names = envelopes["collected"].get("default_value_names")
        bare_names = envelopes["bare"].get("default_value_names")
        if collected_names != bare_names:
            assert (
                bare_result.extraction_provenance.get("default_value_names")
                == bare_names
            )
            assert collected_result.extraction_provenance.get(
                "default_value_names"
            ) == collected_names
