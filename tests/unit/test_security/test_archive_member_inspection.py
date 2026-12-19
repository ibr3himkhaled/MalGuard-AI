"""Archive member inspection is bounded, recorded, and never overclaims.

The listing walk is unchanged. These tests cover the head reads on top of it:
what gets read, what gets skipped and under which reason, that the budget stops
the work instead of the file, and that "complete" means the walk finished with
nothing skipped for a budget reason.
"""

from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from config.settings import settings
from malguard.analyzers.archive.features import extract_archive_features
from malguard.analyzers.archive.members import (
    SKIP_CANNOT_STREAM,
    SKIP_SIZE,
    SKIP_UNSUPPORTED_TYPE,
    MemberInspection,
)


def _zip(path: Path, members: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as archive:
        for name, body in members.items():
            archive.writestr(name, body)
    return path


def _inspect(path: Path) -> dict:
    record: dict = {}
    extract_archive_features(path, inspection_out=record)
    return record


def test_member_heads_are_read_and_identified(tmp_path: Path) -> None:
    path = _zip(
        tmp_path / "sample.zip",
        {
            "readme.txt": b"hello",
            "payload.exe": b"MZ" + b"\x00" * 200,
            "dropper.ps1": b"Invoke-Expression $x",
        },
    )
    record = _inspect(path)

    assert record["members_listed"] == 3
    assert record["members_inspected"] == 2
    assert record["skipped"] == {SKIP_UNSUPPORTED_TYPE: 1}
    assert record["complete"] is True
    identified = {item["name"]: item["identified_as"] for item in record["findings"]}
    assert identified["payload.exe"] == "pe"
    assert identified["dropper.ps1"] is None
    assert record["bytes_read"] > 0


def test_the_member_budget_stops_the_reads_and_is_not_complete(tmp_path: Path) -> None:
    path = _zip(
        tmp_path / "many.zip",
        {f"m{index}.exe": b"MZ" + b"\x00" * 50 for index in range(60)},
    )
    record = _inspect(path)

    assert record["members_inspected"] == int(settings.max_archive_members_inspected)
    assert record["skipped"] == {"budget_count": 10}
    assert record["complete"] is False
    # Fixed shape: a 60-member archive cannot grow the record past the cap.
    assert len(record["findings"]) == int(settings.max_archive_member_findings)


def test_a_large_member_is_skipped_for_its_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_member_declared_bytes", 1024)
    path = _zip(tmp_path / "big.zip", {"big.exe": b"MZ" + b"\x00" * 4096})
    record = _inspect(path)

    assert record["members_inspected"] == 0
    assert record["skipped"] == {SKIP_SIZE: 1}
    # A declared limit of the build, not a budget that ran out.
    assert record["complete"] is True


def test_a_truncated_listing_is_not_complete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 1)
    path = _zip(tmp_path / "two.zip", {"a.exe": b"MZ" + b"\x00" * 8, "b.exe": b"MZ"})
    record = _inspect(path)

    assert record["listing_truncated"] is True
    assert record["complete"] is False


def test_tar_members_are_inspected_and_links_are_recorded_as_cannot_stream(
    tmp_path: Path,
) -> None:
    path = tmp_path / "sample.tar"
    with tarfile.open(path, "w") as archive:
        body = b"MZ" + b"\x00" * 64
        info = tarfile.TarInfo("payload.exe")
        info.size = len(body)
        archive.addfile(info, io.BytesIO(body))
        link = tarfile.TarInfo("shortcut.exe")
        link.type = tarfile.SYMTYPE
        link.linkname = "payload.exe"
        archive.addfile(link)

    record = _inspect(path)

    assert record["members_inspected"] == 1
    assert record["skipped"] == {SKIP_CANNOT_STREAM: 1}
    assert record["findings"][0]["identified_as"] == "pe"


def test_a_reader_that_fails_is_recorded_as_cannot_stream() -> None:
    """A container reader that cannot hand back bytes is a reader limitation.

    It is recorded under its own reason so it never looks like a budget
    decision or a property of the file.
    """
    from malguard.analyzers.archive.features import _Scan

    budget = type(
        "Budget",
        (),
        {
            "member_inspection_blocked": lambda self: None,
            "charge_member_inspection": lambda self, size: None,
        },
    )()
    scan = _Scan({"num_files": 0})

    def _boom(limit: int) -> bytes:
        raise OSError("reader cannot stream this member")

    scan.inspect_member("x.exe", 10, budget, _boom)

    assert scan.inspection.skipped == {SKIP_CANNOT_STREAM: 1}
    assert scan.inspection.members_inspected == 0
