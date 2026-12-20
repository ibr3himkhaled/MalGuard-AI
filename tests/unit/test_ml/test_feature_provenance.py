"""M13 WS-C: feature provenance and default-value integrity.

Pins the additive origin-collector contract threaded from
``flatten_features`` through the analyzers and into the extraction envelope:

* the model input vector is bit-identical with or without a collector,
* ``required_feature_keys()`` is untouched,
* a genuine observed zero is never recorded as policy default,
* names recorded as policy defaults are a subset of the produced keys,
* a required key whose value is policy-filled bounds the envelope at
  ``PARTIAL`` -- it may not claim ``COMPLETE``,
* legacy analyzers without provenance support leave the origin unknown,
* the worker forwards the collectors into the envelope frame.

Provenance records feature names, never values: nothing here leaks the
numeric vector.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from malguard.execution.contracts import AnalysisJob
from malguard.execution.worker import run_job
from malguard.ml.universal_features import (
    extract_universal_features_from_path,
    flatten_features,
    required_feature_keys,
)
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA
from malguard.validation.extraction import (
    ExtractionRecord,
    ExtractionStatus,
    build_extraction_record,
)

# -- flatten_features collector ----------------------------------------------


def test_vector_is_identical_with_and_without_collector() -> None:
    raw = {
        "general": {"size": 1024, "entropy": 4.2, "is_pe": 1, "start_bytes": [77]},
        "histogram": [1.0, 2.0],
        "byteentropy": [0.5],
        "strings": {"numstrings": 3, "string_counts": {"url": 1}},
        "datadirectories": [],
        "header": {"coff": {"machine": 8664, "number_of_sections": 2}},
        "section": {"sections": [{"size": 10}], "overlay": {"size": 5}},
        "imports": {"kernel32.dll": ["ExitProcess"]},
        "exports": ["func"],
        "authenticode": {"num_certs": 1},
        "richheader": [1, 2],
        "pefilewarnings": [],
    }
    without = flatten_features(raw)
    collected: set[str] = set()
    with_collector = flatten_features(raw, defaults_out=collected)
    assert with_collector == without
    # What this raw record lacks is honestly recorded; what it carries is not.
    assert collected <= set(without)
    assert "string_entropy" in collected


def test_required_feature_keys_unchanged() -> None:
    assert frozenset(flatten_features({})) == required_feature_keys()


def test_empty_raw_records_every_required_name() -> None:
    collected: set[str] = set()
    flat = flatten_features({}, defaults_out=collected)
    assert collected == set(flat) & set(required_feature_keys())
    assert required_feature_keys() <= collected


def test_genuine_observed_zero_is_not_a_default() -> None:
    collected: set[str] = set()
    flat = flatten_features(
        {"general": {"entropy": 0.0, "size": 1}, "strings": {"numstrings": 0}},
        defaults_out=collected,
    )
    assert flat["entropy"] == 0.0
    assert "entropy" not in collected
    assert "num_strings" not in collected
    # numstrings present but printable stats absent: those ARE defaults.
    assert "printable_count" in collected
    assert "num_strings" not in collected


def test_absent_container_defaults_are_recorded_but_empty_container_is_observed(
    tmp_path: Path,
) -> None:
    absent: set[str] = set()
    flatten_features({}, defaults_out=absent)
    assert "num_datadirs" in absent
    assert "num_imports" in absent
    assert "num_sections_real" in absent
    assert "hist_mean" in absent

    observed_empty: set[str] = set()
    flatten_features(
        {"histogram": [], "datadirectories": [], "section": {"sections": []}},
        defaults_out=observed_empty,
    )
    assert "hist_mean" not in observed_empty
    assert "num_datadirs" not in observed_empty
    assert "num_sections_real" not in observed_empty


def test_present_but_uncoercible_is_not_recorded_as_default() -> None:
    collected: set[str] = set()
    flatten_features({"general": {"entropy": "junk-string"}}, defaults_out=collected)
    # A present-but-uncoercible value routes through the documented stable
    # string fallback; its origin is a measurement attempt, not policy.
    assert "entropy" not in collected


def test_collector_records_names_not_values() -> None:
    collected: set[str] = set()
    flatten_features(
        {"general": {"size": b"\x89\x50\x4e\x47 dammitbytes"}}, defaults_out=collected
    )
    for name in collected:
        assert isinstance(name, str)
        # Contract feature vocabulary only -- no paths, no raw content.
        assert name.isidentifier() or name.startswith(("str_", "hist_", "bent_"))


# -- top-level extraction threading ------------------------------------------


def test_extract_universal_features_bit_identical(tmp_path: Path) -> None:
    from tests.unit.test_validation.test_pe_validator import build_valid_pe

    target = tmp_path / "minimal.exe"
    target.write_bytes(build_valid_pe())
    without = extract_universal_features_from_path(target)
    collected: set[str] = set()
    with_collector = extract_universal_features_from_path(
        target, defaults_out=collected
    )
    assert with_collector == without
    # Whatever was policy-filled must be part of the produced vector.
    assert collected <= set(with_collector)
    required = set(required_feature_keys())
    # The recorded names use the contract's own naming -- no static-layer
    # keys can leak in through the universal chain.
    assert collected <= required | (
        set(with_collector) - required
    )


def test_extract_universal_features_unreadable_yields_empty_and_no_defaults(
    tmp_path: Path,
) -> None:
    gone = tmp_path / "ghost.pdf"
    collected: set[str] = set()
    assert extract_universal_features_from_path(gone, defaults_out=collected) == {}
    assert collected == set()


# -- analyzer-level threading -------------------------------------------------


def test_pdf_analyzer_signature_matches_base_contract() -> None:
    import inspect

    from malguard.analyzers.pdf.analyzer import PDFAnalyzer

    signature = inspect.getsource(PDFAnalyzer.extract_features)
    assert "defaults_out" in signature
    assert "contract_defaults_out" in signature


def test_non_universal_analyzer_accepts_collectors(tmp_path: Path) -> None:
    """M14 WS-C upgraded the script layer from ``unknown-origin`` to honest
    fallback-fill collection: a fully-measured .ps1 run records no policy fill
    at all, the one reserve name no scan branch ever writes is recorded as not
    applicable instead of as a fill, and the vector stays identical whether or
    not collectors were supplied."""
    from malguard.analyzers.script.analyzer import ScriptAnalyzer

    script = tmp_path / "sample.ps1"
    script.write_bytes(b"Get-Process\n" * 4)
    analyzer = ScriptAnalyzer()
    without = analyzer.extract_features(script)
    collected: set[str] = set()
    contract_collected: set[str] = set()
    not_applicable: set[str] = set()
    with_collector = analyzer.extract_features(
        script,
        defaults_out=collected,
        contract_defaults_out=contract_collected,
        not_applicable_out=not_applicable,
    )
    assert with_collector == without
    # A fill would bound this run at partial. There is none: every name the
    # PowerShell branch can measure was measured.
    assert collected == set()
    # The reserve name no scan branch writes is not a measurement waiting to
    # happen, so it is recorded as not applicable, on its own line.
    assert not_applicable == {"dangerous_function_count"}
    # No contract layer exists: the contract collector stays empty.
    assert contract_collected == set()


def test_pe_analyzer_contract_zero_fills_are_recorded(tmp_path: Path) -> None:
    from malguard.analyzers.pe.analyzer import PEAnalyzer
    from tests.unit.test_validation.test_pe_validator import build_valid_pe

    target = tmp_path / "minimal.exe"
    target.write_bytes(build_valid_pe())
    analyzer = PEAnalyzer()
    without = analyzer.extract_features(target)
    defaults: set[str] = set()
    contract_defaults: set[str] = set()
    with_collector = analyzer.extract_features(
        target, defaults_out=defaults, contract_defaults_out=contract_defaults
    )
    assert with_collector == without
    assert contract_defaults <= set(with_collector)
    from malguard.ml.pe_schema import FEATURE_NAMES as PE_FEATURE_NAMES

    assert contract_defaults <= set(PE_FEATURE_NAMES)


# -- envelope integration ------------------------------------------------------


def _observed_full_contract_features() -> dict[str, float]:
    return {name: 0.0 for name in UNIVERSAL_SCHEMA.required_keys}


def test_default_filled_required_key_forbids_complete() -> None:
    produced = dict(_observed_full_contract_features())
    record = build_extraction_record(
        "pdf",
        produced,
        contract=UNIVERSAL_SCHEMA,
        default_value_names=["file_size"],
    )
    assert record.status is ExtractionStatus.PARTIAL
    assert record.default_value_names == ("file_size",)
    assert "file_size" in record.numerically_unbacked_names


def test_default_filled_optional_keys_keep_complete() -> None:
    produced = dict(_observed_full_contract_features())
    for key in UNIVERSAL_SCHEMA.optional_keys:
        produced.setdefault(str(key), 0.0)
    record = build_extraction_record(
        "pdf",
        produced,
        contract=UNIVERSAL_SCHEMA,
        default_value_names=["hist_0"],
    )
    assert record.status is ExtractionStatus.COMPLETE
    assert record.default_value_names == ("hist_0",)
    assert record.unavailable_names == ()


def test_default_fill_without_contract_is_partial() -> None:
    record = build_extraction_record(
        "script",
        {"risk_extra_key": 0.0},
        default_value_names=["risk_extra_key"],
    )
    assert record.status is ExtractionStatus.PARTIAL


def test_contract_zero_fill_forbids_complete() -> None:
    produced = dict(_observed_full_contract_features())
    record = build_extraction_record(
        "pe",
        produced,
        contract=UNIVERSAL_SCHEMA,
        contract_default_value_names=["entropy"],
    )
    assert record.status is ExtractionStatus.PARTIAL


def test_default_fill_claims_must_be_observed_names() -> None:
    produced = dict(_observed_full_contract_features())
    with pytest.raises(ValueError, match="among the observed feature names"):
        build_extraction_record(
            "pdf",
            produced,
            contract=UNIVERSAL_SCHEMA,
            default_value_names=["not_in_the_vector_at_all"],
        )


def test_record_defaults_must_be_subset_of_observed() -> None:
    with pytest.raises(ValueError, match="among the observed feature names"):
        ExtractionRecord(
            analyzer="pdf",
            status=ExtractionStatus.PARTIAL,
            observed_names=("entropy",),
            default_value_names=("file_size",),
        )


def test_payload_round_trip_preserves_provenance() -> None:
    produced = dict(_observed_full_contract_features())
    produced["hist_1"] = 1.0
    record = build_extraction_record(
        "pdf",
        produced,
        contract=UNIVERSAL_SCHEMA,
        default_value_names=["hist_1"],
        contract_default_value_names=["entropy"],
    )
    rebuilt = ExtractionRecord.from_dict(record.as_dict())
    assert rebuilt is not None
    assert rebuilt.default_value_names == ("hist_1",)
    assert rebuilt.contract_default_value_names == ("entropy",)


def test_payload_counts_without_values_leak() -> None:
    produced = dict(_observed_full_contract_features())
    record = build_extraction_record(
        "pdf",
        produced,
        contract=UNIVERSAL_SCHEMA,
        default_value_names=["file_size"],
    )
    payload = record.as_dict()
    assert payload["default_value_count"] == 1
    assert payload["contract_default_value_count"] == 0
    # Names only: no numeric feature value may appear under a provenance key.
    for key, value in payload.items():
        if "value" in key or "names" in key or "observed" in key or "extra" in key:
            assert not isinstance(value, float)


def test_legacy_payload_without_provenance_rebuilds_empty() -> None:
    legacy = {
        "analyzer": "pdf",
        "status": "complete",
        "observed_names": sorted(UNIVERSAL_SCHEMA.required_keys),
    }
    rebuilt = ExtractionRecord.from_dict(legacy)
    assert rebuilt is not None
    assert rebuilt.default_value_names == ()
    assert rebuilt.contract_default_value_names == ()


# -- worker forwarding ---------------------------------------------------------


def _job(file_type: str, path: Path) -> AnalysisJob:
    return AnalysisJob(
        analysis_id="a-prov",
        storage_path=str(path),
        file_name=path.name,
        file_type=file_type,
        sha256="0" * 64,
        file_size=path.stat().st_size if path.exists() else 0,
    )


def _run(job: AnalysisJob) -> list[dict[str, object]]:
    frames: list[dict[str, object]] = []
    run_job(job, frames.append)
    return frames


def test_worker_forwards_collectors_into_envelope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _StubAnalyzer:
        file_type = "pe"

        def extract_features(
            self,
            file_path: Path,
            *,
            defaults_out: set[str] | None = None,
            contract_defaults_out: set[str] | None = None,
        ) -> dict[str, float]:
            assert defaults_out is not None
            assert contract_defaults_out is not None
            produced = dict(_observed_full_contract_features())
            produced["pe_only_extra"] = 2.0
            defaults_out.add("file_size")  # required key, policy-filled
            contract_defaults_out.add("entropy")
            return produced

    from malguard.core import analyzer_router as router_module

    monkeypatch.setattr(
        router_module.analyzer_router,
        "get_analyzer",
        lambda _file_type: _StubAnalyzer(),
    )
    target = tmp_path / "t.exe"
    target.write_bytes(b"MZ")
    frames = _run(_job("pe", target))
    assert frames[-1]["ok"] is True
    extraction = frames[-1]["extraction"]
    assert isinstance(extraction, dict)
    assert extraction["default_value_names"] == ["file_size"]
    assert extraction["contract_default_value_names"] == ["entropy"]
    assert extraction["status"] == "partial"
    # The numeric vector is the analyzer's untouched return value.
    features = frames[-1]["features"]
    assert isinstance(features, dict)
    assert features["pe_only_extra"] == 2.0
    assert features["file_size"] == 0.0
