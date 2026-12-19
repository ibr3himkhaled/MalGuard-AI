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
        not_applicable_out: set[str] | None = None,
        pe_structure_applicable: bool = True,
    ) -> dict[str, float]:
        vector = {name: 0.0 for name in PE_ONLY}
        vector.update({"file_size": 1024.0, "entropy": 7.5, "num_strings": 12.0})
        # A real extractor routes the PE-only columns to whichever collector the
        # caller said applies to this input.
        target = (
            not_applicable_out
            if (not pe_structure_applicable and not_applicable_out is not None)
            else contract_defaults_out
        )
        if target is not None:
            target.update(PE_ONLY)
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


def _non_pe_raw() -> dict:
    """A raw record of the shape a container format yields: no PE structure."""
    return {
        "general": {"size": 2048, "entropy": 7.1, "is_pe": 0},
        "histogram": [1.0] * 256,
        "byteentropy": [0.5] * 256,
        "strings": {"numstrings": 12, "avlength": 6.0, "printables": 72, "entropy": 4.2},
    }


def test_every_pe_only_column_is_not_applicable_for_a_non_pe_record() -> None:
    """The classes, not the examples.

    The first version of this fix routed the data-directory columns only, and a
    clean install still reported pe_magic, num_sections, subsystem, timestamp,
    checksum, image_base, file_align, section_align, dll_chars, overlay_size,
    size_of_image, size_of_headers and the Authenticode columns as policy
    defaults. Every group that describes a PE image is covered here.
    """
    from malguard.ml.universal_features import flatten_features

    defaults: set[str] = set()
    not_applicable: set[str] = set()

    flat = flatten_features(
        _non_pe_raw(),
        defaults_out=defaults,
        not_applicable_out=not_applicable,
        pe_structure_applicable=False,
    )

    expected = {
        "machine",
        "num_sections",
        "num_sections_real",
        "timestamp",
        "subsystem",
        "size_of_image",
        "size_of_headers",
        "section_align",
        "file_align",
        "image_base",
        "checksum",
        "dll_chars",
        "overlay_size",
        "pe_magic",
        "num_datadirs",
        "num_imports",
        "num_import_functions",
        "num_exports",
        "num_rich_entries",
        "num_pe_warnings",
        "ac_num_certs",
        "ac_self_signed",
        "ac_parse_error",
    }
    assert expected <= not_applicable, sorted(expected - not_applicable)
    assert not (expected & defaults), sorted(expected & defaults)
    # The vector itself is untouched: the same names are present either way.
    assert expected <= set(flat)


def test_a_pe_record_still_reports_its_own_missing_keys_as_defaults() -> None:
    """For a PE, an absent header key is a genuine gap and stays a default."""
    from malguard.ml.universal_features import flatten_features

    raw = _non_pe_raw()
    raw["header"] = {"coff": {"machine": 332}, "optional": {"subsystem": 2}}
    defaults: set[str] = set()
    not_applicable: set[str] = set()

    flatten_features(
        raw,
        defaults_out=defaults,
        not_applicable_out=not_applicable,
        pe_structure_applicable=True,
    )

    assert "checksum" in defaults, "a PE missing a header key is a genuine gap"
    assert "checksum" not in not_applicable


def test_a_counted_keyword_that_never_occurs_is_a_measured_zero() -> None:
    """The string group is not a PE group: it runs for an APK, and its zeros count.

    The strings stage extracts strings and counts a fixed keyword list. A keyword
    the counter does not carry occurred zero times -- a measurement. Recording it
    as a policy fill left an APK reading "extraction partial" for str_download,
    str_encode, str_http://, str_internet, str_password and str_process.
    """
    from malguard.ml.universal_features import flatten_features

    raw = _non_pe_raw()
    raw["strings"]["string_counts"] = {"http://": 3}

    defaults: set[str] = set()
    not_applicable: set[str] = set()
    flat = flatten_features(
        raw,
        defaults_out=defaults,
        not_applicable_out=not_applicable,
        pe_structure_applicable=False,
    )

    for name in (
        "str_download",
        "str_encode",
        "str_internet",
        "str_password",
        "str_process",
    ):
        assert name not in defaults, f"{name} was recorded as a policy fill"
        assert flat[name] == 0.0
    assert flat["str_http://"] == 3.0


def test_a_string_stage_that_did_not_run_still_reports_defaults() -> None:
    """The other direction: no counter at all means nothing was measured."""
    from malguard.ml.universal_features import flatten_features

    raw = _non_pe_raw()
    raw["strings"] = {"numstrings": 12, "avlength": 6.0, "printables": 72, "entropy": 4.2}

    defaults: set[str] = set()
    flatten_features(
        raw,
        defaults_out=defaults,
        not_applicable_out=set(),
        pe_structure_applicable=False,
    )

    assert "str_download" in defaults
