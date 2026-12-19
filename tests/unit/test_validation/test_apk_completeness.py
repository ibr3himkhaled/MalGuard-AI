"""An APK is measured against what an APK can yield.

The universal feature space is PE-derived. Its PE header and section columns
cannot exist in an APK, and the universal extractor zero-fills them. Recording
those zero-fills as policy defaults made every APK read "extraction partial"
with a reason naming pe_magic, num_sections, subsystem and friends -- true of
the contract, false of the file.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from malguard.analyzers.apk import analyzer as apk_analyzer_module
from malguard.analyzers.apk.analyzer import APKAnalyzer
from malguard.execution.worker import _extraction_provenance

PE_ONLY = ("pe_magic", "num_sections", "subsystem", "size_of_image", "size_of_headers")


def _apk(tmp_path: Path) -> Path:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 32)
        archive.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64)
    path = tmp_path / "sample.apk"
    path.write_bytes(buffer.getvalue())
    return path


@pytest.fixture
def universal_fills(monkeypatch) -> set[str]:
    """Make the universal extractor behave as it does where thrember exists.

    It returns a vector carrying the PE-only columns and records them as
    contract zero-fills, which is exactly the state the clean-install run hit.
    """

    def fake_complete(
        file_path: Path,
        *,
        defaults_out: set[str] | None = None,
        contract_defaults_out: set[str] | None = None,
    ) -> dict[str, float]:
        vector = {name: 0.0 for name in PE_ONLY}
        vector.update({"file_size": 1024.0, "entropy": 7.5, "num_strings": 12.0})
        if contract_defaults_out is not None:
            contract_defaults_out.update(PE_ONLY)
        return vector

    monkeypatch.setattr(
        apk_analyzer_module, "extract_universal_features_complete", fake_complete
    )
    return set(PE_ONLY)


def test_the_pe_columns_an_apk_cannot_have_are_not_applicable(
    tmp_path: Path, universal_fills: set[str]
) -> None:
    defaults: set[str] = set()
    contract: set[str] = set()
    not_applicable: set[str] = set()

    APKAnalyzer().extract_features(
        _apk(tmp_path),
        defaults_out=defaults,
        contract_defaults_out=contract,
        not_applicable_out=not_applicable,
    )

    assert universal_fills <= not_applicable


def test_a_fully_measured_apk_reads_a_complete_extraction(
    universal_fills: set[str],
) -> None:
    """The envelope an APK produces when everything it can yield was measured.

    The vector below is the shape the analyzer returns where the universal
    extractor is installed: its own APK features plus the contract columns the
    APK cannot carry, zero-filled and recorded as not applicable.
    """
    features = {
        "num_activities": 3.0,
        "num_services": 1.0,
        "has_dex": 1.0,
        **{name: 0.0 for name in PE_ONLY},
    }

    record = _extraction_provenance(
        "apk",
        "apk",
        features,
        None,
        default_value_names=set(),
        contract_default_value_names=set(PE_ONLY),
        not_applicable_names=set(PE_ONLY),
    )

    assert record["status"] == "complete", (
        record["default_value_names"], record["contract_default_value_names"]
    )
    assert set(PE_ONLY) <= set(record["not_applicable_names"])
    # The reason must not accuse an APK of unmeasured PE columns.
    assert not set(PE_ONLY) & set(record["default_value_names"])


def test_an_apk_with_a_genuine_gap_still_reads_partial(
    tmp_path: Path, universal_fills: set[str]
) -> None:
    """The distinction cuts both ways, or completeness means nothing."""
    features = APKAnalyzer().extract_features(_apk(tmp_path))

    record = _extraction_provenance(
        "apk",
        "apk",
        features,
        None,
        default_value_names={"min_sdk"},
        not_applicable_names=set(PE_ONLY),
    )

    assert record["status"] == "partial"
