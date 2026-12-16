"""Per-finding evidence snapshots captured by the risk engine.

Pinned properties:

* the capability matrix covers exactly the 9 families / 33 extensions;
* finding identity is deterministic and not an array index;
* a finding cites the observed analyzer values that produced it, with running
  score totals, and never a reconstructed claim;
* one observed value can support more than one finding;
* model-signal findings cite the model output, not the static features;
* an empty breakdown yields a recorded-but-empty snapshot.
"""

from __future__ import annotations

import importlib

from malguard.common.constants import ALL_EXTENSIONS
from malguard.common.types import MLResult, RiskFinding, Severity
from malguard.evidence.capabilities import (
    capability_for,
    capability_matrix,
)
from malguard.evidence.findings import build_finding_evidence, finding_id_for
from malguard.ml.compatibility import MODEL_COMPATIBILITY, permitted_formats
from malguard.ml.model_selection import (
    PE_SUBTYPE_ROUTES,
    PRODUCTION_ROUTES,
    ROUTE_FILE_TYPES,
    pe_route_for_subtype,
)
from malguard.risk.engine import RiskEngine


def test_capability_matrix_covers_all_33_extensions_once() -> None:
    rows = capability_matrix()
    assert len(rows) == 33
    extensions = [row["extension"] for row in rows]
    assert len(set(extensions)) == 33
    assert {".exe", ".ps1", ".pdf", ".docm", ".xls", ".so", ".msi", ".7z", ".apk"} <= set(
        extensions
    )
    # The matrix is the evidence-side view of the same gate the upload
    # sanitizer uses; a drifted set would silently claim coverage.
    assert set(extensions) == ALL_EXTENSIONS
    assert len({row["family"] for row in rows}) == 9


def test_every_capability_names_a_real_analyzer_module() -> None:
    for row in capability_matrix():
        module = importlib.import_module(str(row["analyzer"]))
        assert module is not None, row["extension"]
        assert row["family"]
        assert row["parser"]
        assert row["evidence"]
        assert row["ml_availability"]


def test_every_capability_names_real_model_routes() -> None:
    pe_routes = set(PE_SUBTYPE_ROUTES.values())
    for row in capability_matrix():
        routes = row["ml_routes"]
        assert isinstance(routes, list) and routes, row["extension"]
        for route in routes:
            if route in pe_routes:
                # PE contracts name their own format and are subtype-gated;
                # they deliberately have no MODEL_COMPATIBILITY row.
                assert row["file_type"] == "pe", (row["extension"], route)
                assert route in PRODUCTION_ROUTES, (row["extension"], route)
            else:
                assert route in MODEL_COMPATIBILITY, (row["extension"], route)
                assert row["file_type"] in permitted_formats(route), (
                    row["extension"],
                    route,
                )
        assert all(route in str(row["ml_availability"]) for route in routes)


def test_pe_capabilities_name_both_pe_routes() -> None:
    assert set(PE_SUBTYPE_ROUTES) == {"win32", "win64", "dotnet"}
    assert pe_route_for_subtype("win32") == "pe"
    assert pe_route_for_subtype("win64") == "win64"
    assert pe_route_for_subtype("dotnet") == "pe"
    assert pe_route_for_subtype("unknown") is None
    assert ROUTE_FILE_TYPES["pe"] == "pe"
    assert ROUTE_FILE_TYPES["win64"] == "pe"
    assert set(PE_SUBTYPE_ROUTES.values()) <= set(PRODUCTION_ROUTES)
    for extension in (".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".com"):
        row = capability_for(f"sample{extension}")
        assert row is not None
        assert row["ml_routes"] == ["pe", "win64"], extension
        assert row["ml_availability"] == "central model route(s): pe, win64"
    assert capability_for("sample.ps1")["ml_routes"] == ["script"]


def test_capability_for_resolves_only_the_extension() -> None:
    pe = capability_for("sample.EXE")
    assert pe is not None
    assert pe["analyzer"] == "malguard.analyzers.pe"
    assert pe["ml_availability"] != pe["ml_selection"]
    assert capability_for("probe") is None
    assert capability_for("not-supported.xyz") is None


def test_finding_id_is_stable_and_not_an_index() -> None:
    first = finding_id_for("High Entropy")
    assert first == finding_id_for("High Entropy")
    assert first != finding_id_for("Suspicious API Imports")
    assert first.startswith("f_")
    assert first not in {"0", "1", "2"}


def test_pe_entropy_finding_cites_only_observed_values() -> None:
    result = RiskEngine().compute(
        {
            "entropy": 7.5,
            "section_max_entropy": 7.9,
            "suspicious_api_count": 3,
        },
        None,
        pe_evidence={"section_entropy": [{"name": ".text", "entropy": 7.9}]},
        file_type="pe",
    )
    record = result.finding_evidence["findings"][finding_id_for("High Entropy")]

    assert record["contribution"] == 15.0
    assert record["score_before"] == 0.0
    assert record["score_after"] == 15.0
    features = {item["feature"] for item in record["evidence"]}
    assert {"entropy", "section_max_entropy", "section_entropy"} == features
    assert record["provenance"]["analyzer"] == "malguard.analyzers.pe"
    assert all(item["limitations"] for item in record["evidence"])


def test_one_observed_value_can_support_multiple_findings() -> None:
    snapshot = build_finding_evidence(
        breakdown=[
            RiskFinding(
                factor_name="High Entropy",
                contribution=10.0,
                description="entropy",
                severity=Severity.HIGH,
                category="structural",
            ),
            RiskFinding(
                factor_name="Compressed PDF Content",
                contribution=0.0,
                description="compressed",
                severity=Severity.LOW,
                category="structural",
            ),
        ],
        features={"entropy": 7.4, "pdf_standard_filter_count": 12},
        pe_evidence={},
        ml_result=None,
        file_type="pdf",
        score_basis="static analysis indicators only",
    )
    high = snapshot["findings"][finding_id_for("High Entropy")]["evidence"]
    compressed = snapshot["findings"][finding_id_for("Compressed PDF Content")][
        "evidence"
    ]
    by_feature = {
        item["feature"]: item["evidence_id"]
        for item in high
        if item["feature"] == "pdf_standard_filter_count"
    }
    assert by_feature["pdf_standard_filter_count"] in {
        item["evidence_id"] for item in compressed
    }


def test_model_signal_cites_model_output_only() -> None:
    ml = MLResult(
        prediction=1,
        confidence=0.81,
        model_name="universal_rf",
        model_version="1.0",
        enforcement_eligible=True,
    )
    result = RiskEngine().compute({"file_size": 10}, ml, file_type="pdf")
    record = result.finding_evidence["findings"][
        finding_id_for("Model prediction (malicious)")
    ]
    assert [item["kind"] for item in record["evidence"]] == ["model_output"]
    assert record["evidence"][0]["fields"]["confidence"] == 0.81


def test_empty_breakdown_is_recorded_but_empty() -> None:
    snapshot = build_finding_evidence(
        breakdown=[],
        features={"entropy": 1.0},
        pe_evidence={},
        ml_result=None,
        file_type="elf",
        score_basis="static analysis indicators only",
    )
    assert snapshot["findings"] == {}
    assert snapshot["file_type"] == "elf"


def test_executor_records_the_analyzed_file_type() -> None:
    from malguard.execution.executor import AnalysisExecutor

    risk, _ = AnalysisExecutor._score({"entropy": 7.5}, None, None, "pdf")

    assert risk.finding_evidence["file_type"] == "pdf"
    record = risk.finding_evidence["findings"][finding_id_for("High Entropy")]
    assert record["provenance"]["analyzer"] == "malguard.analyzers.pdf"


def test_contribution_is_copied_not_recomputed() -> None:
    snapshot = build_finding_evidence(
        breakdown=[
            RiskFinding(
                factor_name="Encoded Payload",
                contribution=15.0,
                description="encoded",
                severity=Severity.HIGH,
                category="obfuscation",
            )
        ],
        features={"has_encoded_payload": True},
        pe_evidence={},
        ml_result=None,
        file_type="script",
        score_basis="static analysis indicators only",
    )
    record = snapshot["findings"][finding_id_for("Encoded Payload")]
    assert record["contribution"] == 15.0
    assert record["score_after"] == 15.0
