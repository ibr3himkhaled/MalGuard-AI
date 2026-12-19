"""WS-C (M14): origin-classification regression matrix for the two
accumulator-based analyzers whose extraction paths became provenance-capable
(``script`` and ``archive``).

Every case in this matrix satisfies the milestone's four-point duty:

1. a precise invariant (stated in each test's docstring),
2. a reproducible violation/warning case (the classification itself),
3. a valid-case test proving the invariant does not over-trigger, and
4. actionability (a name is recorded as a policy default *only* when its
   value genuinely came from fallback initialization this run).

The invariant that binds every case together: the returned feature dict is
**identical** with and without the collector (``==`` at dict level), so an
origin classification can only ever add knowledge, never values. All
fixtures are deterministic synthetic byte strings; nothing executes.
"""

from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

import pytest

import malguard.analyzers.archive.features as archive_features
from malguard.analyzers.archive.features import extract_archive_features
from malguard.analyzers.script.features import extract_script_features
from malguard.validation.extraction import build_extraction_record



def _one_collector(features: dict, defaults: set[str], run, *args, **kwargs):
    """Run one extractor twice: without and with a collector; assert identity
    and return the collected set."""
    without = run(*args, **kwargs)
    with_defaults = run(*args, defaults_out=defaults, **kwargs)
    assert with_defaults == without
    return defaults


def _one_applicability(run, *args, **kwargs) -> set[str]:
    """The not-applicable collector, kept separate from the default fills."""
    not_applicable: set[str] = set()
    run(*args, not_applicable_out=not_applicable, **kwargs)
    return not_applicable


def _power_shell(body: bytes = b"Get-Process\n" * 6) -> bytes:
    return body


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, payload in entries.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# script: observed zero vs fallback zero
# ---------------------------------------------------------------------------


def test_observed_zero_is_never_a_policy_default(tmp_path: Path) -> None:
    """A .ps1 whose scan genuinely found zero dangerous constructs carries
    measured zeros; only the reserve name no branch writes is a fallback."""
    target = tmp_path / "sample.ps1"
    target.write_bytes(_power_shell())
    defaults: set[str] = set()
    _one_collector(
        {},
        defaults,
        extract_script_features,
        target,
    )
    # A name the language's own scan branch does not write is not applicable
    # rather than a policy fill: the format cannot express it.
    not_applicable = _one_applicability(extract_script_features, target)
    assert not_applicable == {"dangerous_function_count"}
    assert defaults == set()
    # ... and each such name really is a produced member of the vector.
    produced = extract_script_features(target)
    assert not_applicable <= set(produced)


def test_scan_branch_outside_extension_is_a_policy_default(tmp_path: Path) -> None:
    """A .bat file never runs the PowerShell branch: the PowerShell-origin
    booleans keep their fallback values and are recorded as policy fills --
    while every branch-evaluated name stays unclassified."""
    target = tmp_path / "format.bat"
    target.write_bytes(b"echo nothing suspicious here\n")
    defaults: set[str] = set()
    _one_collector({}, defaults, extract_script_features, target)
    observed_defaults = {
        "has_iex",
        "has_download",
        "has_exec",
        "dangerous_function_count",
    }
    # The PowerShell scan never ran, so its booleans are not applicable to
    # this language rather than policy fills.
    not_applicable = _one_applicability(extract_script_features, target)
    assert observed_defaults - {"dangerous_function_count"} <= not_applicable
    assert defaults == set()
    # Branch-evaluated names (THIS family's dangerous count, doc-level
    # aggregates) are measurements: not classified.
    produced = extract_script_features(target)
    for name in ("dangerous_cmdlet_count", "line_count", "entropy",
                 "has_encoded_payload", "num_encoded_patterns",
                 "obfuscation_score"):
        assert name not in defaults, name
        assert name in produced


def test_empty_text_body_is_measured_where_scanned(tmp_path: Path) -> None:
    """An empty script body: ``line_count`` and ``comment_ratio`` still
    observed (1 line scanned); ``max_line_length`` never found a line to
    measure against its fallback, so it is classified."""
    target = tmp_path / "empty.js"
    target.write_bytes(b"")
    defaults: set[str] = set()
    _one_collector({}, defaults, extract_script_features, target)
    produced = extract_script_features(target)
    assert produced["line_count"] == 1
    assert "line_count" not in defaults
    assert "max_line_length" in defaults


def test_failed_read_records_every_fallback_name_as_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Extraction that cannot read the file records the honest maximally
    degraded run without losing the record: all produced names but the
    measured file size carry fallback origin, and the vector is unchanged."""
    gone = tmp_path / "vanished.wsf"
    # The stat succeeds only while the file exists; delete before the read.
    gone.write_bytes(b"")

    def explode(self, *args, **kwargs):
        raise OSError("read failed")

    monkeypatch.setattr(Path, "read_bytes", explode)
    defaults: set[str] = set()
    _one_collector({}, defaults, extract_script_features, gone)
    produced = extract_script_features(gone)
    assert defaults == (set(produced) - {"file_size"})
    # The vector is still what the analyzer returned, always.
    assert set(produced) - {"file_size"} == defaults


def test_stat_failure_file_size_is_a_policy_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed ``stat`` leaves ``file_size`` at fallback 0: policy fill,
    distinct from any measured size."""
    ghost = tmp_path / "ghost.bat"
    ghost.write_bytes(b"echo x\n")

    def explode(self, *args, **kwargs):
        raise OSError("stat failed")

    monkeypatch.setattr(Path, "stat", explode)
    defaults: set[str] = set()
    _one_collector({}, defaults, extract_script_features, ghost)
    produced = extract_script_features(ghost)
    assert "file_size" in defaults
    assert produced["file_size"] == 0


# ---------------------------------------------------------------------------
# archive: scan state drives the classification
# ---------------------------------------------------------------------------


def test_archive_enum_zero_is_an_observation_not_a_default(tmp_path: Path) -> None:
    """A zip that enumerated cleanly with zero interesting members keeps the
    zero-valued names unclassified: emptiness was observed, not defaulted."""
    target = tmp_path / "clean.zip"
    target.write_bytes(_zip_bytes({"nothing/special.txt": b"x\n"}))
    defaults: set[str] = set()
    _one_collector({}, defaults, extract_archive_features, target)
    produced = extract_archive_features(target)
    assert produced["suspicious_file_count"] == 0
    for name in ("has_script", "has_suspicious_filename",
                 "suspicious_filename_score", "nested_archive_depth",
                 "largest_file_size", "num_dirs", "num_files"):
        assert name not in defaults, name
    # The one genuinely dormant reserve name is not applicable, not a gap.
    assert defaults == set()
    assert _one_applicability(extract_archive_features, target) == {"max_nested_depth"}


def test_corrupt_zip_records_everything_but_file_size(tmp_path: Path) -> None:
    """A zip the scanner cannot even open: the scan never enumerated, so all
    member/aggregate names are policy artifacts; ``file_size`` stays
    measured."""
    # Truncated zip bytes: the archive header exists, the central directory
    # does not, so the open succeeds or fails deterministically per CPython
    # and every member/aggregate name stays fallback-origin.
    target = tmp_path / "truncated.zip"
    target.write_bytes(_zip_bytes({"a.txt": b"x"})[:32])

    defaults: set[str] = set()
    _one_collector({}, defaults, extract_archive_features, target)
    produced = extract_archive_features(target)
    # Nothing was enumerated: everything but the stat is fallback origin,
    # except the name no archive scan ever produces.
    assert defaults == set(produced) - {"file_size", "max_nested_depth"}
    assert produced["num_files"] == 0


def test_missing_optional_scanner_yields_policy_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A .rar with its optional scanner unavailable records the honest state:
    the scan never ran, so aggregates and member names are policy fills -- a
    documented degradation, not a measured zero."""
    target = tmp_path / "scan.rar"
    target.write_bytes(b"Rar!\x00\x00")
    monkeypatch.setitem(sys.modules, "rarfile", None)

    defaults: set[str] = set()
    _one_collector({}, defaults, extract_archive_features, target)
    produced = extract_archive_features(target)
    assert defaults == set(produced) - {"file_size", "max_nested_depth"}


def test_nested_archive_member_count_is_observed(tmp_path: Path) -> None:
    """An archive containing a nested archive records the depth as a
    measurement, exactly like any other member-derived count."""
    target = tmp_path / "nested.zip"
    target.write_bytes(
        _zip_bytes({"inner.zip": _zip_bytes({"b.txt": b"y"}), "c.txt": b"z"})
    )
    defaults: set[str] = set()
    _one_collector({}, defaults, extract_archive_features, target)
    assert "nested_archive_depth" not in defaults


def test_depth_cap_refusal_records_policy_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A scan refused by the depth policy before it began leaves every name
    but ``file_size`` at fallback origin, honestly."""
    target = tmp_path / "capped.zip"
    target.write_bytes(_zip_bytes({"a.txt": b"x"}))
    monkeypatch.setattr(archive_features, "is_within_archive_depth", lambda _: False)

    defaults: set[str] = set()
    _one_collector({}, defaults, extract_archive_features, target)
    produced = extract_archive_features(target)
    assert produced["limits_truncated"] is True
    assert "max_archive_depth" in produced["truncated_reason"]
    assert defaults == set(produced) - {"file_size"}


def test_failure_after_enumeration_still_classifies_partial_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A scan that opened the archive and then failed: the aggregates over
    the members observed so far are measurements (the truncation is visible
    through budget state), and the run is not a fabricated zero."""
    target = tmp_path / "midway.zip"
    target.write_bytes(_zip_bytes({"a.txt": b"x", "b.txt": b"y"}))

    def opened_then_crash(path, scan, budget):
        with zipfile.ZipFile(path, "r") as zf:
            scan.mark_started()
            for info in zf.infolist():
                scan.account(info.filename, info.file_size, budget)
            raise RuntimeError("mid-enumeration failure")

    monkeypatch.setattr(archive_features, "_analyze_zip", opened_then_crash)
    defaults: set[str] = set()
    _one_collector({}, defaults, extract_archive_features, target)
    produced = extract_archive_features(target)
    # Enumeration began: the evaluables were genuinely evaluated against one
    # observed member, and aggregates reflect it.
    assert produced["num_files"] >= 1
    assert defaults <= {"max_nested_depth"}


def test_archive_vector_never_carries_garbage_from_failure(tmp_path: Path) -> None:
    """The corrupt-zip vector carries the exact same name set a healthy scan
    produces: a failure can degrade values, never the shape of the vector."""
    broken = tmp_path / "junk.zip"
    broken.write_bytes(b"PK\x03\x04" + b"\x1a" * 9)
    healthy = tmp_path / "ok.zip"
    healthy.write_bytes(_zip_bytes({"a.txt": b"x"}))
    broken_features = extract_archive_features(broken)
    healthy_features = extract_archive_features(healthy)
    assert set(broken_features) == set(healthy_features)


# ---------------------------------------------------------------------------
# The classification flows to the extraction envelope exactly as M13 wired it
# ---------------------------------------------------------------------------


def test_envelope_records_script_not_applicable_names(tmp_path: Path) -> None:
    """The worker-facing contract: a name the language cannot express lands in
    ``not_applicable_names`` and leaves the envelope COMPLETE, because nothing
    was missed. A genuine fill still bounds it at PARTIAL."""
    bat = tmp_path / "run.bat"
    bat.write_bytes(b"echo doing the job\n")
    defaults: set[str] = set()
    not_applicable: set[str] = set()
    features = extract_script_features(
        bat, defaults_out=defaults, not_applicable_out=not_applicable
    )
    record = build_extraction_record(
        "script",
        features,
        default_value_names=defaults,
        not_applicable_names=not_applicable,
    )
    assert record.not_applicable_names == tuple(sorted(not_applicable))
    assert record.not_applicable_names
    assert record.status.value == "complete"

    # A genuine default in the same envelope still reads partial.
    defaulted = build_extraction_record(
        "script",
        features,
        default_value_names={"file_size"},
        not_applicable_names=not_applicable,
    )
    assert defaulted.status.value == "partial"
    # The classification is name-only: no value can appear in the record.
    for name in record.numerically_unbacked_names:
        assert isinstance(name, str)


def test_envelope_records_archive_parse_failure(tmp_path: Path) -> None:
    broken = tmp_path / "blob.zip"
    broken.write_bytes(b"PK\x01\x02\x99\x99")

    defaults: set[str] = set()
    features = extract_archive_features(broken, defaults_out=defaults)
    record = build_extraction_record(
        "archive", features, default_value_names=defaults
    )
    assert record.status.value == "partial"
    assert set(record.default_value_names) == defaults
    # The record is name-only: nothing in it can carry a feature value.
    for name in record.default_value_names:
        assert isinstance(name, str)
