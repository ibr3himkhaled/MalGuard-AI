"""TAR archive integrity, bounds and coverage metadata.

Archives are never extracted or executed. These tests pin the bounded
metadata walk, the dedicated model-input provenance, and honest structural
validation for truncated, malformed, unsafe-link, duplicate and budget-limited
TAR inputs.
"""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

from config.settings import settings
from malguard.analyzers.archive.features import extract_archive_features
from malguard.execution import secondary_features
from malguard.ml.archive_tar_features import extract_tar_features_with_status
from malguard.validation.archive import validate_archive_structure
from malguard.validation.result import StructuralStatus


def _write_tar(path: Path, members: list[dict]) -> Path:
    with tarfile.open(path, "w") as archive:
        for member in members:
            info = tarfile.TarInfo(member["name"])
            kind = member.get("kind", "file")
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif kind == "sym":
                info.type = tarfile.SYMTYPE
                info.linkname = member["target"]
                archive.addfile(info)
            elif kind == "lnk":
                info.type = tarfile.LNKTYPE
                info.linkname = member["target"]
                archive.addfile(info)
            else:
                payload = member.get("data", b"x")
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
    return path


def _sample_tar(tmp_path: Path) -> Path:
    return _write_tar(
        tmp_path / "sample-3.tar",
        [
            {"name": "sample-3", "kind": "dir"},
            {"name": "sample-3/sample-1.tiff", "data": b"II*\x00" + b"A" * 64},
            {"name": "sample-3/sample-4.jpg", "data": b"\xff\xd8\xff" + b"B" * 32},
            {"name": "sample-3/sample-5 (1).gif", "data": b"GIF89a" + b"C" * 16},
            {"name": "sample-3/sample-5.jpg", "data": b"\xff\xd8\xff" + b"D" * 24},
        ],
    )


def test_normal_tar_metadata_and_model_input_coverage(tmp_path: Path) -> None:
    path = _sample_tar(tmp_path)
    defaults: set[str] = set()
    not_applicable: set[str] = set()
    generic = extract_archive_features(
        path, defaults_out=defaults, not_applicable_out=not_applicable
    )
    assert generic["num_files"] == 4
    assert generic["num_dirs"] == 1
    assert generic["unsafe_path_count"] == 0
    assert generic["limits_truncated"] is False
    # A finished walk measures everything an archive can express; the nesting
    # depth is a name no scan produces, so it is not applicable, not a gap.
    assert defaults == set()
    assert not_applicable == {"max_nested_depth"}

    tar_features, status = extract_tar_features_with_status(path)
    assert status.readable is True
    assert status.truncated is False
    assert tar_features["tar_file_count"] == 4.0
    assert tar_features["tar_directory_count"] == 1.0
    assert tar_features["tar_archive_readable"] == 1.0

    validation = validate_archive_structure(path)
    assert validation.status is StructuralStatus.VALIDATED

    section = secondary_features._archive(path)
    provenance = section["extraction_provenance"]
    assert provenance["status"] == "complete"
    assert provenance["observed_count"] == 19
    assert "max_nested_depth" not in provenance["observed_names"]


def test_empty_tar_is_not_called_validated(tmp_path: Path) -> None:
    path = tmp_path / "empty.tar"
    with tarfile.open(path, "w"):
        pass

    validation = validate_archive_structure(path)
    # An empty byte-zero TAR has no ustar header to identify; it must never be
    # treated as a validated container.
    assert validation.status is not StructuralStatus.VALIDATED
    assert validation.status is StructuralStatus.INVALID

    tar_features, status = extract_tar_features_with_status(path)
    assert status.readable is True
    assert tar_features["tar_entry_count"] == 0.0
    # An all-zero TAR has no ustar header for content-first format detection,
    # so no dedicated archive model route is selected and no model-input
    # provenance is fabricated.
    section = secondary_features._archive(path)
    assert section["format"] is None
    assert section["extraction_provenance"] is None


def test_total_uncompressed_budget_truncates_tar_everywhere(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_total_extracted_mb", 0)
    path = _write_tar(
        tmp_path / "big.tar", [{"name": "payload.bin", "data": b"A" * 4096}]
    )

    generic = extract_archive_features(path)
    assert generic["limits_truncated"] is True
    assert generic["truncated_reason"] == "max_total_extracted_mb"
    assert validate_archive_structure(path).status is StructuralStatus.INDETERMINATE

    _, status = extract_tar_features_with_status(path)
    assert status.truncated is True
    assert status.reason == "max_total_extracted_mb"
    provenance = secondary_features._archive(path)["extraction_provenance"]
    assert provenance["status"] == "partial"
    assert "max_total_extracted_mb" in provenance["extraction_error"]


def test_excessive_member_count_truncates_and_never_validates(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 2)
    path = _write_tar(
        tmp_path / "many.tar",
        [{"name": f"file{i}.txt", "data": b"x"} for i in range(5)],
    )

    generic = extract_archive_features(path)
    assert generic["limits_truncated"] is True
    assert generic["truncated_reason"] == "max_archive_entries"
    assert validate_archive_structure(path).status is StructuralStatus.INDETERMINATE

    _, status = extract_tar_features_with_status(path)
    assert status.truncated is True
    assert status.reason == "max_archive_entries"
    assert secondary_features._archive(path)["extraction_provenance"]["status"] == "partial"


def test_nested_tar_member_is_counted_but_never_expanded(tmp_path: Path) -> None:
    inner = _write_tar(tmp_path / "inner.tar", [{"name": "inside.txt", "data": b"secret"}])
    outer = _write_tar(
        tmp_path / "outer.tar",
        [{"name": "inner.tar", "data": inner.read_bytes()}],
    )

    generic = extract_archive_features(outer)
    assert generic["num_files"] == 1
    assert generic["nested_archive_depth"] == 1
    assert not (tmp_path / "inside.txt").exists()


def test_path_traversal_and_absolute_tar_names_are_invalid_and_never_written(
    tmp_path: Path,
) -> None:
    path = _write_tar(
        tmp_path / "unsafe.tar",
        [
            {"name": "../../escape.txt", "data": b"x"},
            {"name": "/absolute.txt", "data": b"y"},
        ],
    )

    generic = extract_archive_features(path)
    assert generic["unsafe_path_count"] == 2
    assert validate_archive_structure(path).status is StructuralStatus.INVALID
    tar_features, _ = extract_tar_features_with_status(path)
    assert tar_features["tar_path_traversal_count"] == 1.0
    assert tar_features["tar_absolute_path_count"] == 1.0
    assert not (tmp_path.parent / "escape.txt").exists()
    assert not Path("/absolute.txt").exists()


def test_symlink_and_hardlink_targets_are_not_followed_and_escaping_links_are_invalid(
    tmp_path: Path,
) -> None:
    path = _write_tar(
        tmp_path / "links.tar",
        [
            {"name": "a.txt", "data": b"safe"},
            {"name": "safe-link", "kind": "sym", "target": "a.txt"},
            {"name": "escape-link", "kind": "sym", "target": "../evil.sh"},
            {"name": "escape-hard", "kind": "lnk", "target": "../../outside.txt"},
        ],
    )

    validation = validate_archive_structure(path)
    assert validation.status is StructuralStatus.INVALID
    generic = extract_archive_features(path)
    assert generic["unsafe_path_count"] >= 2
    tar_features, _ = extract_tar_features_with_status(path)
    assert tar_features["tar_symlink_count"] == 2.0
    assert tar_features["tar_hardlink_count"] == 1.0
    assert tar_features["tar_file_count"] == 1.0
    assert tar_features["tar_path_traversal_count"] >= 2.0
    assert not (tmp_path / "evil.sh").exists()
    assert not (tmp_path.parent / "outside.txt").exists()
    assert not (tmp_path / "links").exists() and not (tmp_path / "escape-link").exists()


def test_duplicate_tar_members_are_counted(tmp_path: Path) -> None:
    path = _write_tar(
        tmp_path / "dupe.tar",
        [{"name": "same.txt", "data": b"1"}, {"name": "same.txt", "data": b"2"}],
    )
    tar_features, status = extract_tar_features_with_status(path)
    assert status.readable is True
    assert tar_features["tar_file_count"] == 2.0
    assert tar_features["tar_duplicate_name_count"] == 1.0
    assert extract_archive_features(path)["num_files"] == 2


def test_truncated_tar_is_indeterminate_and_provenance_is_partial(tmp_path: Path) -> None:
    path = _write_tar(
        tmp_path / "truncated.tar",
        [
            {"name": "a.bin", "data": b"A" * 4096},
            {"name": "b.bin", "data": b"B" * 4096},
        ],
    )
    raw = path.read_bytes()
    path.write_bytes(raw[: len(raw) - 3000])

    generic = extract_archive_features(path)
    assert generic["limits_truncated"] is True
    assert generic["truncated_reason"]
    assert validate_archive_structure(path).status is StructuralStatus.INDETERMINATE

    _, status = extract_tar_features_with_status(path)
    assert status.truncated is True
    assert status.reason == "tar_read_error"
    provenance = secondary_features._archive(path)["extraction_provenance"]
    assert provenance["status"] == "partial"
    assert "tar_read_error" in provenance["extraction_error"]


def test_malformed_tar_header_is_never_complete(tmp_path: Path) -> None:
    header = bytearray(512)
    header[0:8] = b"badfile\x00"
    header[257:262] = b"ustar"
    path = tmp_path / "malformed.tar"
    path.write_bytes(bytes(header))

    generic = extract_archive_features(path)
    assert generic["limits_truncated"] is True
    assert validate_archive_structure(path).status is StructuralStatus.INDETERMINATE
    _, status = extract_tar_features_with_status(path)
    assert status.readable is False
    assert status.truncated is True
    provenance = secondary_features._archive(path)["extraction_provenance"]
    assert provenance["status"] == "partial"
    assert "tar_read_error" in provenance["extraction_error"]


def test_time_budget_exhaustion_stops_tar_walk_safely(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "archive_time_budget_seconds", -1.0)
    path = _sample_tar(tmp_path)

    generic = extract_archive_features(path)
    assert generic["limits_truncated"] is True
    assert generic["truncated_reason"] == "archive_time_budget_seconds"
    assert validate_archive_structure(path).status is StructuralStatus.INDETERMINATE
    _, status = extract_tar_features_with_status(path)
    assert status.truncated is True
    assert status.reason == "archive_time_budget_seconds"
