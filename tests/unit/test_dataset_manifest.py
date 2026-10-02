"""Tests for the dataset manifest generator.

These run against tiny synthetic trees in ``tmp_path``. Nothing here touches
``datasets/``, so the suite stays fast and can never modify real data.

The properties under test are the ones that make the manifest trustworthy:

* a complete manifest covers every file, and ``--check`` notices any change;
* an incomplete manifest says so, and does not let ``--check`` pass as proof;
* duplicate content is detected and measured;
* the per-directory roll-up describes the collection, not just the hashed part.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from scripts.datasets.build_manifest import collect, collect_sources, main
from tests.conftest import requires_dataset_manifest  # noqa: E402

#: This module asserts properties of the shipped deployment, not of the
#: source. The guard skips it where those artefacts are absent -- a clean
#: checkout and every CI runner -- and asserts normally where they exist.
pytestmark = requires_dataset_manifest


@pytest.fixture
def root(tmp_path: Path) -> Path:
    """A dedicated collection root.

    Not ``tmp_path`` itself: the autouse ``per_test_job_isolation`` fixture
    creates ``uploads/`` and ``malguard-test.db`` inside ``tmp_path``, so a
    manifest built over ``tmp_path`` would sweep up three unrelated files.
    """
    d = tmp_path / "collection"
    d.mkdir()
    return d


def _write(root: Path, rel: str, data: bytes) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


def test_complete_manifest_hashes_every_file(root: Path) -> None:
    _write(root, "a.bin", b"aaa")
    _write(root, "sub/b.bin", b"bb")
    _write(root, "sub/deep/c.bin", b"ccc")

    m = collect(root, max_bytes=None)

    assert m["complete"] is True
    assert m["truncated"] is False
    assert m["coverage"] == {
        "hashed": 3,
        "unhashed": 0,
        "skipped_archives": 0,
        "skipped_budget": 0,
        "skipped_unreadable": 0,
        "unhashed_paths": [],
    }
    assert m["totals"]["file_count"] == 3
    assert m["totals"]["hashed_file_count"] == 3
    assert all(f["sha256"] is not None for f in m["files"])


def test_archives_are_hashed_by_default(root: Path) -> None:
    # The archives are the upstream source data. Leaving them out of the digest
    # would let a changed archive pass --check unnoticed.
    _write(root, "data.zip", b"PK\x03\x04payload")

    m = collect(root, max_bytes=None)

    assert m["complete"] is True
    assert m["files"][0]["sha256"] is not None
    assert m["files"][0]["skipped"] is None


def test_skip_archives_forces_incomplete(root: Path) -> None:
    _write(root, "data.zip", b"PK\x03\x04payload")
    _write(root, "plain.bin", b"aaa")

    m = collect(root, max_bytes=None, skip_archives=True)

    assert m["complete"] is False
    assert m["coverage"]["skipped_archives"] == 1
    assert m["coverage"]["unhashed_paths"] == ["data.zip"]
    # The non-archive file is still hashed, so the digest is still meaningful
    # for what it does cover.
    assert m["coverage"]["hashed"] == 1


def test_budget_truncation_is_reported_not_guessed(root: Path) -> None:
    _write(root, "small.bin", b"a" * 10)
    _write(root, "big.bin", b"b" * 5_000)

    m = collect(root, max_bytes=1_000)

    assert m["complete"] is False
    assert m["truncated"] is True
    assert m["coverage"]["skipped_budget"] == 1
    assert "big.bin" in m["coverage"]["unhashed_paths"]


def test_directory_rollup_covers_unhashed_files_too(root: Path) -> None:
    # A roll-up that only counts hashed files understates the directory exactly
    # when coverage is worst.
    _write(root, "data.zip", b"z" * 100)
    _write(root, "data.bin", b"b" * 10)

    m = collect(root, max_bytes=None, skip_archives=True)

    roll = m["directories"]["."]
    assert roll["file_count"] == 2
    assert roll["total_bytes"] == 110


def test_duplicate_content_is_detected_and_measured(root: Path) -> None:
    _write(root, "one.bin", b"identical")
    _write(root, "two.bin", b"identical")
    _write(root, "three.bin", b"different")

    m = collect(root, max_bytes=None)

    d = m["duplicates"]
    assert d["group_count"] == 1
    assert d["file_count"] == 2
    # One redundant copy of a 9-byte file.
    assert d["redundant_bytes"] == 9
    assert sorted(d["largest_groups"][0]["paths"]) == ["one.bin", "two.bin"]


def test_manifest_ignores_itself(root: Path) -> None:
    _write(root, "MANIFEST.json", b'{"generated_utc": "stale"}')
    _write(root, "a.bin", b"aaa")

    m = collect(root, max_bytes=None)

    assert [f["path"] for f in m["files"]] == ["a.bin"]


def test_digest_is_content_sensitive(root: Path) -> None:
    _write(root, "b.bin", b"bb")
    _write(root, "a.bin", b"aa")
    first = collect(root, max_bytes=None)["totals"]["canonical_digest"]

    (root / "a.bin").write_bytes(b"AA")
    changed = collect(root, max_bytes=None)["totals"]["canonical_digest"]

    assert first != changed


def test_digest_is_stable_across_runs(root: Path) -> None:
    _write(root, "b.bin", b"bb")
    _write(root, "a.bin", b"aa")
    first = collect(root, max_bytes=None)["totals"]["canonical_digest"]
    second = collect(root, max_bytes=None)["totals"]["canonical_digest"]
    assert first == second


def _run_main(root: Path, out: Path, *extra: str) -> int:
    old = sys.argv
    sys.argv = ["build_manifest", "--root", str(root), "--out", str(out), *extra]
    try:
        return main()
    finally:
        sys.argv = old


def test_check_passes_on_unchanged_tree(root: Path) -> None:
    _write(root, "a.bin", b"aaa")
    out = root / "MANIFEST.json"
    assert _run_main(root, out) == 0
    assert _run_main(root, out, "--check") == 0


def test_check_detects_content_drift(root: Path) -> None:
    _write(root, "a.bin", b"aaa")
    out = root / "MANIFEST.json"
    _run_main(root, out)

    (root / "a.bin").write_bytes(b"zzz")

    assert _run_main(root, out, "--check") == 1


def test_check_detects_added_file(root: Path) -> None:
    _write(root, "a.bin", b"aaa")
    out = root / "MANIFEST.json"
    _run_main(root, out)

    _write(root, "new.bin", b"new")

    assert _run_main(root, out, "--check") == 1


def test_check_detects_archive_drift(root: Path) -> None:
    # The regression this guards: archives used to be excluded from the digest,
    # so a changed archive reported no drift.
    _write(root, "data.zip", b"PK\x03\x04original")
    _write(root, "a.bin", b"aaa")
    out = root / "MANIFEST.json"
    assert _run_main(root, out) == 0

    (root / "data.zip").write_bytes(b"PK\x03\x04tampered")

    assert _run_main(root, out, "--check") == 1


def test_check_rejects_incomplete_manifest_as_proof(root: Path) -> None:
    # Two incomplete runs can share a digest while covering different files.
    # The digest alone must not be enough to declare the collection unchanged.
    _write(root, "a.bin", b"aaa")
    out = root / "MANIFEST.json"
    _run_main(root, out, "--skip-archives")

    data = json.loads(out.read_text(encoding="utf-8"))
    data["coverage"]["unhashed_paths"] = ["ghost.zip"]
    out.write_text(json.dumps(data), encoding="utf-8")

    assert _run_main(root, out, "--check", "--skip-archives") == 1


def test_check_detects_completeness_change(root: Path) -> None:
    _write(root, "data.zip", b"PK\x03\x04payload")
    out = root / "MANIFEST.json"
    _run_main(root, out, "--skip-archives")
    # Re-run without --skip-archives: the archive gets hashed, so the same tree
    # now yields a complete manifest with a different digest.
    assert _run_main(root, out, "--check") == 1


def test_check_missing_manifest_fails(root: Path) -> None:
    _write(root, "a.bin", b"aaa")
    assert _run_main(root, root / "nope.json", "--check") == 1


def test_written_manifest_has_explicit_completeness_fields(root: Path) -> None:
    _write(root, "a.bin", b"aaa")
    out = root / "MANIFEST.json"
    _run_main(root, out)

    data = json.loads(out.read_text(encoding="utf-8"))

    assert data["complete"] is True
    assert data["totals"]["total_bytes"] == data["totals"]["hashed_bytes"]
    assert set(data["coverage"]) == {
        "hashed",
        "unhashed",
        "skipped_archives",
        "skipped_budget",
        "skipped_unreadable",
        "unhashed_paths",
    }


def test_empty_tree_is_complete(root: Path) -> None:
    m = collect(root, max_bytes=None)
    assert m["totals"]["file_count"] == 0
    assert m["complete"] is True


# --- per-source census -------------------------------------------------


def test_sources_reports_every_registered_adapter(root: Path) -> None:
    # A source that is absent must be reported, not silently dropped, so the
    # block always accounts for the whole registry.
    sources = collect_sources(root, [])

    from malguard.datasets.manager import DatasetManager
    from malguard.datasets.registry import register_default_datasets

    manager = DatasetManager()
    register_default_datasets(manager)

    assert set(sources) == {a.name for a in manager.list_adapters()}
    # The synthetic root is not the real datasets/ tree, so no source resolves.
    assert all(s.get("state") == "out_of_tree" for s in sources.values())


def test_shipped_manifest_has_a_census_for_every_source() -> None:
    # Guards the committed manifest: G8 asks for SHA-256 + row count + label
    # histogram per source, and an absent source must say so explicitly.
    path = Path(__file__).resolve().parents[2] / "datasets" / "MANIFEST.json"
    data = json.loads(path.read_text(encoding="utf-8"))

    assert data["complete"] is True
    assert data["totals"]["hashed_file_count"] == data["totals"]["file_count"]

    sources = data["sources"]
    assert len(sources) == 10

    for name, s in sources.items():
        assert "sha256" in s, name
        if s["state"] == "missing":
            # Unknown counts stay null; they never become 0.
            assert s["row_count"] is None, name
            assert s["positives"] is None, name
            assert s["negatives"] is None, name
        else:
            assert s["row_count"] == s["positives"] + s["negatives"], name
            assert s["truncated"] is False, name
            assert s["label_column"], name

    # The two populated sources, with the counts measured by a full parse.
    #
    # G8 removed the byte-identical flat/ copies, so these figures are the real
    # ones. They used to be 1,024,000 (APK) and 384,000 (PDF): the census walked
    # the whole dataset root and so counted each row twice under apk/ (flat + raw)
    # and three times under pdf/ (flat, flat/train|test, raw). The per-split counts
    # are pinned below as well, because they are what the M3 held-out evidence
    # depends on and they were already correct at 96,000 / 24,000 test rows.
    assert sources["ember2024_apk"]["row_count"] == 512_000
    assert sources["ember2024_apk"]["positives"] == 256_000
    assert sources["ember2024_pdf"]["row_count"] == 128_000
    assert sources["ember2024_pdf"]["negatives"] == 64_000

    # The APK split is 416,000 train + 96,000 held-out test; PDF is 104,000 + 24,000.
    assert sources["ember2024_apk"]["row_count"] == 416_000 + 96_000
    assert sources["ember2024_pdf"]["row_count"] == 104_000 + 24_000
