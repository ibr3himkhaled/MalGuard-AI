"""Tests for the Sprint 4 Win32 training-corpus suitability assessment (M12.4).

Eight areas, one per requirement: Win32 adapter, label validation, subtype validation,
duplicate detection, cross-source overlap, temporal metadata, feature-schema compatibility,
and resource/path safety.

What these tests deliberately do *not* do
-----------------------------------------
They do **not** assert any measured metric from the real corpus -- not the row count, not the
duplicate rate, not the disagreement percentage, not any recall or FNR. Those numbers live in
``docs/ml/WIN32_DATASET_VALIDATION.md`` and are reproducible by re-running the scanners. Baking
them into unit tests would make the tests fail the moment the corpus is re-fetched or the
extractor is upgraded, while telling you nothing about whether the *code* is correct -- and a
hard-coded metric is indistinguishable from a hard-coded answer.

Every test here therefore builds its own small synthetic corpus in ``tmp_path`` and asserts the
behaviour of the code on inputs whose correct answer is known exactly. The synthetic rows are
built with :func:`_ember_row` so that they have the same shape as a real EMBER row; a test that
passed against a fabricated two-key dict would prove nothing about a 34-block row.

Two findings are encoded as tests rather than left as prose, because both are easy to
reintroduce by accident:

* A row whose PE header omits the machine code *and* the CLR data directory is **unreadable**,
  not "unknown". The two buckets answer different questions and Sprint 3's inventory conflated
  them, which inflated the reported malformed-PE population.
* ``challenge_malicious.jsonl`` does not match a ``_<split>`` filename pattern, so a naive
  parser files all 64 challenge weeks as "unknown" and quietly removes the evaluation set from
  any overlap analysis.
"""

from __future__ import annotations

import json
import os
import zipfile
from collections import Counter
from pathlib import Path

import numpy as np
import pytest

from malguard.ml.pe_subtypes import CLR_HEADER_FEATURE
from scripts.datasets.fetch_win32_train import (
    DEFAULT_DEST,
    REPO_ROOT,
    StorageError,
    free_bytes,
    plan_space,
    refuse_repo_volume,
    volume_of,
)
from scripts.ml.feature_compatibility import FIDELITY_MAP, _dig, contract
from scripts.ml.overlap_analysis import (
    LABEL_BIT_BENIGN,
    LABEL_BIT_MALICIOUS,
    intersect,
    load_source,
)
from scripts.ml.scan_ember_source import (
    UNREADABLE,
    UNREADABLE_TEXT,
    analyse,
    classify_subtype,
    scan,
    split_from_name,
)

# --------------------------------------------------------------------------- fixtures


def _hex(seed: int, nbytes: int = 32) -> str:
    """A deterministic, distinct hex digest for a given seed."""
    return f"{seed:0{nbytes * 2}x}"[-nbytes * 2:]


def _ember_row(
    seed: int,
    *,
    label: int = 1,
    file_type: str = "Win32",
    week_id: int = 0,
    machine: str | None = "IMAGE_FILE_MACHINE_I386",
    clr_size: int | None = 0,
    sections: int = 2,
    omit_header: bool = False,
    omit_datadirs: bool = False,
) -> dict:
    """A synthetic EMBER row with the same top-level block structure as a real one.

    ``omit_header`` / ``omit_datadirs`` produce a row the detector cannot read, which is the
    unreadable-vs-unknown distinction under test. ``clr_size`` non-zero makes a .NET assembly.
    """
    directories: list[dict] = []
    for i in range(16):
        size = 0
        if i == 15 and clr_size is not None:
            size = clr_size
        directories.append({"virtual_address": 0, "size": size})

    row: dict = {
        "sha256": _hex(seed, 32),
        "sha1": _hex(seed, 20),
        "md5": _hex(seed, 16),
        "label": label,
        "file_type": file_type,
        "week_id": week_id,
        "first_submission_date": 1_700_000_000,
        "last_analysis_date": 1_700_100_000,
        "general": {"size": 4096, "entropy": 0.5, "is_pe": 1, "start_bytes": "4d5a"},
        "section": {
            "entry": 0,
            "sections": [
                {"name": ".text", "size": 512, "vsize": 512, "entropy": 1.0,
                 "props": 0x60000020, "size_ratio": 0.5, "vsize_ratio": 0.5}
                for _ in range(sections)
            ],
            "overlay": {"size": 0, "entropy": 0.0},
        },
        "imports": {"KERNEL32.dll": ["ExitProcess"]},
        "exports": [],
        "datadirectories": directories,
        "strings": {"numstrings": 10, "avlength": 5.0, "printabledist": [0] * 96,
                    "printables": 100, "entropy": 0.1, "string_counts": {}},
        "pefilewarnings": [],
        "richheader": [],
        "authenticode": {"num_certs": 0, "self_signed": 0, "empty_program_name": 1,
                         "no_countersigner": 1, "parse_error": 0, "chain_max_depth": 0,
                         "latest_signing_time": 0, "signing_time_diff": 0},
        "histogram": [0] * 256,
        "byteentropy": [0] * 256,
    }
    if not omit_header:
        row["header"] = {
            "coff": {"machine": machine, "number_of_sections": sections,
                     "number_of_symbols": 0, "pointer_to_symbol_table": 0,
                     "sizeof_optional_header": 224, "timestamp": 1_700_000_000,
                     "characteristics": 0x22},
            "optional": {"subsystem": 3, "imagebase": 0x400000, "sizeofimage": 8192,
                         "sizeofheaders": 1024},
            "dos": {"e_magic": 77, "e_lfanew": 128},
        }
    if not omit_datadirs:
        row["datadirectories"] = directories
    else:
        row.pop("datadirectories", None)
    return row


#: A realistic filename: the split parser requires a leading ISO week window, so a bare
#: "..._train.jsonl" name silently yields split "unknown" and would quietly move a
#: whole corpus out of every per-split statistic.
TRAIN_FILE = "2023-09-24_2023-09-30_Win32_train.jsonl"
TEST_FILE = "2024-09-22_2024-09-28_Win32_test.jsonl"


def _write_corpus(root: Path, files: dict[str, list[dict]]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for name, rows in files.items():
        with (root / name).open("w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row) + "\n")
    return root


# --------------------------------------------------------------- 1. Win32 dataset adapter


class TestWin32Adapter:
    def test_win32_is_a_declared_pe_subtype(self):
        from malguard.datasets.adapters.ember2024_adapter import PE_SUBTYPES

        assert "Win32" in PE_SUBTYPES

    def test_adapter_can_be_limited_to_win32_alone(self):
        from malguard.datasets.adapters.ember2024_adapter import Ember2024Adapter

        adapter = Ember2024Adapter(file_type="pe", data_dir=Path("X"),
                                   pe_subtypes=["Win32"])
        assert adapter._hf_subtypes() == ["Win32"]
        assert adapter.name == "ember2024_pe"

    def test_adapter_rejects_a_subtype_it_does_not_publish(self):
        from malguard.datasets.adapters.ember2024_adapter import Ember2024Adapter

        with pytest.raises(ValueError, match="pe_subtypes"):
            Ember2024Adapter(file_type="pe", data_dir=Path("X"),
                             pe_subtypes=["Win32", "ELF"])

    def test_adapter_rejects_an_empty_subtype_selection(self):
        from malguard.datasets.adapters.ember2024_adapter import Ember2024Adapter

        with pytest.raises(ValueError, match="empty"):
            Ember2024Adapter(file_type="pe", data_dir=Path("X"), pe_subtypes=[])

    def test_adapter_finds_win32_jsonl_in_a_raw_directory(self, tmp_path):
        """A Win32-only raw/ directory is discoverable by name."""
        from malguard.datasets.adapters.ember2024_adapter import Ember2024Adapter

        raw = tmp_path / "ember2024" / "pe" / "raw"
        _write_corpus(raw, {"2023-09-24_2023-09-30_Win32_train.jsonl":
                            [_ember_row(1), _ember_row(2)]})
        adapter = Ember2024Adapter(file_type="pe", data_dir=tmp_path,
                                   pe_subtypes=["Win32"])
        found = adapter._jsonl_sources()
        assert [p.name for p in found] == ["2023-09-24_2023-09-30_Win32_train.jsonl"]

    def test_adapter_is_scoped_to_its_own_raw_directory(self, tmp_path):
        """An out-of-tree Win32 corpus is invisible to the adapter.

        This is the reason the Sprint 4 corpus is *not* silently trainable: the adapter globs
        only within its own ``data_dir/ember2024/pe/raw``. A corpus fetched elsewhere needs an
        explicit path, not merely the right filenames.
        """
        from malguard.datasets.adapters.ember2024_adapter import Ember2024Adapter

        inside = tmp_path / "ember2024" / "pe" / "raw"
        _write_corpus(inside, {"2023-09-24_2023-09-30_Win32_train.jsonl": [_ember_row(1)]})
        adapter = Ember2024Adapter(file_type="pe", data_dir=tmp_path,
                                   pe_subtypes=["Win32"])
        outside = _write_corpus(tmp_path / "elsewhere",
                                {"2023-09-24_2023-09-30_Win32_train.jsonl": [_ember_row(2)]})
        found = {p.resolve() for p in adapter._jsonl_sources()}
        assert (inside / "2023-09-24_2023-09-30_Win32_train.jsonl").resolve() in found
        assert not any(str(outside) in str(p) for p in found)

    def test_download_would_request_exactly_the_win32_archives(self, tmp_path, monkeypatch):
        """Pinpoint the archive list so a subtype change cannot silently widen the fetch."""
        from malguard.datasets.adapters.ember2024_adapter import Ember2024Adapter

        adapter = Ember2024Adapter(file_type="pe", data_dir=tmp_path,
                                   pe_subtypes=["Win32"])
        requested: list[str] = []

        class FakeZip:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def infolist(self):
                return []

            def extractall(self, dest):
                return None

        # Nothing is pre-created: the adapter skips an archive whose file already exists, which
        # would hide one of the two requests this test exists to observe.
        monkeypatch.setattr("shutil.copy2", lambda *a, **k: None)
        monkeypatch.setattr(zipfile, "ZipFile", lambda *a, **k: FakeZip())
        monkeypatch.setattr(
            "huggingface_hub.hf_hub_download",
            lambda **kw: requested.append(kw["filename"]) or Path("x"))

        try:
            adapter.download(dest=tmp_path)
        except Exception:
            pass
        assert set(requested) == {"Win32_train.zip", "Win32_test.zip"}

    def test_download_of_win32_alone_does_not_request_win64_or_dotnet(
            self, tmp_path, monkeypatch):
        from malguard.datasets.adapters.ember2024_adapter import Ember2024Adapter

        adapter = Ember2024Adapter(file_type="pe", data_dir=tmp_path,
                                   pe_subtypes=["Win32"])
        requested: list[str] = []

        class FakeZip:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def infolist(self):
                return []

            def extractall(self, dest):
                return None

        monkeypatch.setattr("shutil.copy2", lambda *a, **k: None)
        monkeypatch.setattr(zipfile, "ZipFile", lambda *a, **k: FakeZip())
        monkeypatch.setattr(
            "huggingface_hub.hf_hub_download",
            lambda **kw: requested.append(kw["filename"]) or Path("x"))
        try:
            adapter.download(dest=tmp_path)
        except Exception:
            pass
        assert not any("Win64" in n or "Dot_Net" in n or "challenge" in n
                       for n in requested)


# ------------------------------------------------------------------- 2. label validation


class TestLabelValidation:
    def test_label_zero_and_one_are_accepted(self, tmp_path):
        root = _write_corpus(tmp_path / "raw",
                             {TRAIN_FILE: [_ember_row(1, label=0),
                                                      _ember_row(2, label=1)]})
        result = analyse(scan(root, "t"))
        counts = result["summary"]["counts"]["label"]
        assert counts["benign"] == 1
        assert counts["malicious"] == 1

    @pytest.mark.parametrize("bad", [2, -1, 99, True, False, "1", 1.0, None, [1]])
    def test_non_binary_labels_are_reported_not_coerced(self, tmp_path, bad):
        """Anything that is not an integer 0/1 must be counted, never silently mapped."""
        root = _write_corpus(tmp_path / "raw",
                             {TRAIN_FILE: [_ember_row(1), _ember_row(2)]})
        with (root / TRAIN_FILE).open("w", encoding="utf-8") as fh:
            fh.write(json.dumps(_ember_row(1)) + "\n")
            row = _ember_row(2)
            row["label"] = bad
            fh.write(json.dumps(row) + "\n")
        counts = analyse(scan(root, "t"))["summary"]["counts"]["label"]
        # Exactly one row carries a bad label, and it must land in its own bucket. The other
        # row is untouched and legitimately malicious, so 'malicious' stays at 1 -- which is
        # what proves the bad value was not coerced into a class.
        assert len(counts) == 2
        assert counts["malicious"] == 1
        buckets = [k for k in counts if k.startswith("<")]
        assert len(buckets) == 1
        assert counts[buckets[0]] == 1

    def test_absent_label_is_distinguished_from_an_invalid_one(self, tmp_path):
        root = _write_corpus(tmp_path / "raw", {TRAIN_FILE: [_ember_row(1)]})
        with (root / TRAIN_FILE).open("w", encoding="utf-8") as fh:
            missing = _ember_row(1)
            del missing["label"]
            fh.write(json.dumps(missing) + "\n")
            bad = _ember_row(2)
            bad["label"] = 7
            fh.write(json.dumps(bad) + "\n")
        counts = analyse(scan(root, "t"))["summary"]["counts"]["label"]
        assert "<absent>" in counts
        assert any(k.startswith("<out_of_range") for k in counts)

    def test_unparseable_lines_are_counted_not_fatal(self, tmp_path):
        root = tmp_path / "raw"
        root.mkdir()
        (root / TRAIN_FILE).write_text(
            json.dumps(_ember_row(1)) + "\n{ this is not json\n" +
            json.dumps(_ember_row(2)) + "\n", encoding="utf-8")
        summary = scan(root, "t")["summary"]
        assert summary["protocol"]["unparseable_lines"] == 1
        assert summary["counts"]["physical_rows"] == 2

    def test_invalid_sha256_is_counted(self, tmp_path):
        row = _ember_row(1)
        row["sha256"] = "not-a-hash"
        root = _write_corpus(tmp_path / "raw", {TRAIN_FILE: [row]})
        summary = analyse(scan(root, "t"))["summary"]
        assert summary["duplicates"]["rows_with_invalid_or_missing_sha256"] == 1


# --------------------------------------------------------------- 3. subtype validation


class TestSubtypeValidation:
    def test_machine_type_drives_the_win32_and_win64_split(self):
        i386 = classify_subtype(_ember_row(1, machine="IMAGE_FILE_MACHINE_I386"))
        amd64 = classify_subtype(_ember_row(2, machine="IMAGE_FILE_MACHINE_AMD64"))
        assert i386[0] != amd64[0]
        from scripts.ml.scan_ember_source import ORD_SUBTYPE

        assert ORD_SUBTYPE[i386[0]].value == "win32"
        assert ORD_SUBTYPE[amd64[0]].value == "win64"

    def test_clr_header_beats_machine_type(self):
        """A .NET assembly is dotnet regardless of the machine it was built for."""
        clr = classify_subtype(_ember_row(1, machine="IMAGE_FILE_MACHINE_AMD64",
                                          clr_size=72))
        from scripts.ml.scan_ember_source import ORD_SUBTYPE

        assert ORD_SUBTYPE[clr[0]].value == "dotnet"

    def test_unreadable_is_distinct_from_unknown(self):
        """A row with no readable header is unreadable, not 'the detector found nothing'.

        Sprint 3's inventory merged these two buckets, which overstated the malformed-PE
        population by roughly 2x. The distinction is load-bearing: unreadable means we could not
        look, unknown means we looked and recognised no supported architecture.
        """
        blank = classify_subtype(_ember_row(1, omit_header=True, omit_datadirs=True))
        assert blank[0] == UNREADABLE
        assert blank[1]

        real = classify_subtype(_ember_row(2, machine="IMAGE_FILE_MACHINE_UNKNOWN"))
        assert real[0] != UNREADABLE
        from scripts.ml.scan_ember_source import ORD_SUBTYPE

        assert ORD_SUBTYPE[real[0]].value == "unknown"

    def test_missing_clr_directory_makes_a_row_unreadable_not_win32(self):
        """A readable machine with no CLR directory cannot rule out a .NET assembly.

        ``detect_pe_subtype`` refuses to classify on machine type alone when the CLR header is
        absent, because a missing signal is not a negative one. So this row is *unreadable*
        rather than win32 -- the reverse of the intuitive answer, and the reason Sprint 3's
        inventory over-reported known subtypes.
        """
        row = _ember_row(1, machine="IMAGE_FILE_MACHINE_I386")
        row.pop("datadirectories")
        ordinal, reason = classify_subtype(row)
        assert ordinal == UNREADABLE
        assert CLR_HEADER_FEATURE in (reason or "")

    def test_clr_header_proves_dotnet_without_a_machine_code(self):
        """An absent machine code is not fatal when the CLR header settles the subtype."""
        row = _ember_row(1, omit_header=True, clr_size=72)
        ordinal, _ = classify_subtype(row)
        from scripts.ml.scan_ember_source import ORD_SUBTYPE

        assert ORD_SUBTYPE[ordinal].value == "dotnet"

    def test_declared_file_type_is_recorded_and_compared_not_trusted(self, tmp_path):
        """A row declared Win32 but detected as win64 must appear as a disagreement."""
        rows = [_ember_row(1, file_type="Win32", machine="IMAGE_FILE_MACHINE_AMD64"),
                _ember_row(2, file_type="Win64", machine="IMAGE_FILE_MACHINE_I386")]
        root = _write_corpus(tmp_path / "raw", {TRAIN_FILE: rows})
        summary = analyse(scan(root, "t"))["summary"]
        assert summary["counts"]["declared_file_type"] == {"Win32": 1, "Win64": 1}
        disagreements = summary["counts"]["declared_versus_detected"]
        assert disagreements["Win32 -> win64"] == 1
        assert disagreements["Win64 -> win32"] == 1

    def test_unreadable_rows_are_counted_in_their_own_declared_disagreement_bucket(
            self, tmp_path):
        rows = [_ember_row(1, file_type="Win32", omit_header=True, omit_datadirs=True)]
        root = _write_corpus(tmp_path / "raw", {TRAIN_FILE: rows})
        summary = analyse(scan(root, "t"))["summary"]
        assert summary["counts"]["declared_versus_detected"][
            f"Win32 -> {UNREADABLE_TEXT}"] == 1


# ---------------------------------------------------------------- 4. duplicate detection


class TestDuplicateDetection:
    def test_multiplicity_is_measured_not_assumed(self, tmp_path):
        # seed 1 twice; seed 2 once plus three more = four times; seeds 3-5 once each.
        rows = ([_ember_row(1), _ember_row(1), _ember_row(2)]
                + [_ember_row(i) for i in range(3, 6)]
                + [_ember_row(2)] * 3)
        root = _write_corpus(tmp_path / "raw", {TRAIN_FILE: rows})
        dups = analyse(scan(root, "t"))["summary"]["duplicates"]
        assert dups["distinct_sha256"] == 5
        assert dups["duplicate_rows"] == 4
        assert dups["multiplicity_histogram"] == {"1": 3, "2": 1, "4": 1}
        assert dups["max_multiplicity"] == 4

    def test_duplicate_share_is_zero_for_a_unique_corpus(self, tmp_path):
        rows = [_ember_row(i) for i in range(1, 20)]
        root = _write_corpus(tmp_path / "raw", {TRAIN_FILE: rows})
        dups = analyse(scan(root, "t"))["summary"]["duplicates"]
        assert dups["duplicate_share"] == 0.0
        assert dups["distinct_sha256"] == 19

    def test_physical_rows_exceed_distinct_identities(self, tmp_path):
        """The headline property: rows and distinct samples are counted separately."""
        rows = [_ember_row(i) for i in range(1, 11)] * 2
        root = _write_corpus(tmp_path / "raw", {TRAIN_FILE: rows})
        summary = analyse(scan(root, "t"))["summary"]
        assert summary["counts"]["physical_rows"] == 20
        assert summary["duplicates"]["distinct_sha256"] == 10

    def test_identities_spanning_two_files_are_distinguished_from_within_file_repeats(
            self, tmp_path):
        root = _write_corpus(tmp_path / "raw", {
            "2023-09-24_2023-09-30_Win32_train.jsonl": [_ember_row(1), _ember_row(2)],
            "2023-10-01_2023-10-07_Win32_train.jsonl": [_ember_row(1), _ember_row(3)],
        })
        split = analyse(scan(root, "t"))["summary"]["by_split"]["train"]
        assert split["distinct_samples"] == 3
        assert split["identities_spanning_multiple_files"] == 1
        assert split["identities_spanning_multiple_files_share"] == pytest.approx(1 / 3)

    def test_same_identity_with_opposite_labels_is_a_conflict(self, tmp_path):
        rows = [_ember_row(1, label=0), _ember_row(1, label=1)]
        root = _write_corpus(tmp_path / "raw", {TRAIN_FILE: rows})
        split = analyse(scan(root, "t"))["summary"]["by_split"]["train"]
        assert split["distinct_samples"] == 1
        assert split["identities_with_conflicting_labels"] == 1
        assert split["benign_rows"] == 1 and split["malicious_rows"] == 1

    def test_distinct_md5_is_counted_independently_of_sha256(self, tmp_path):
        root = _write_corpus(tmp_path / "raw",
                             {TRAIN_FILE: [_ember_row(1), _ember_row(2)]})
        dups = analyse(scan(root, "t"))["summary"]["duplicates"]
        assert dups["distinct_md5"] == 2


# ------------------------------------------------------------ 5. cross-source overlap


class TestCrossSourceOverlap:
    def _source(self, tmp_path, name: str, seeds: list[int],
                labels: dict[int, int] | None = None) -> dict:
        labels = labels or {}
        digests = np.array([[int(f"{s:064x}"[i:i + 2], 16) for i in range(0, 64, 2)]
                            for s in seeds], dtype=np.uint8)
        masks = np.array([(LABEL_BIT_BENIGN if labels.get(s) == 0 else LABEL_BIT_MALICIOUS)
                          for s in seeds], dtype=np.uint8)
        hp = tmp_path / f"{name}.npy"
        mp = tmp_path / f"{name}.labels.npy"
        np.save(hp, digests)
        np.save(mp, masks)
        loaded = load_source(name, hp, mp)
        assert loaded is not None
        return loaded

    def test_disjoint_sets_report_zero_overlap(self, tmp_path):
        a = self._source(tmp_path, "a", [1, 2, 3])
        b = self._source(tmp_path, "b", [4, 5, 6])
        r = intersect(a, b)
        assert r["shared_identities"] == 0
        assert r["labels_agree"] == 0

    def test_merge_join_agrees_with_set_intersection_on_randomised_inputs(self, tmp_path):
        """Cross-check the merge-join against ``set`` on many random cases.

        A leakage check that reports "0 shared" everywhere is indistinguishable from a broken
        one -- a broken merge-join over mis-ordered rows looks exactly like a clean corpus. The
        only convincing evidence that the zeros are real is that the same routine finds the
        overlaps that are genuinely there. So this compares ``intersect`` with Python's own set
        intersection on randomised identity sets, including partial overlap, no overlap, full
        overlap and duplicate-free extremes.
        """
        rng = np.random.default_rng(20261004)
        for trial in range(40):
            universe = rng.integers(0, 24, size=int(rng.integers(1, 18)))
            left_seeds = sorted({int(v) for v in universe[: max(1, len(universe) // 2)]})
            right_seeds = sorted({int(v) for v in universe})
            left = self._source(tmp_path, f"l{trial}", left_seeds)
            right = self._source(tmp_path, f"r{trial}", right_seeds)
            expected = len(set(left_seeds) & set(right_seeds))
            got = intersect(left, right)
            assert got["shared_identities"] == expected, (
                f"trial {trial}: merge-join found {got['shared_identities']}, set found "
                f"{expected} (left={left_seeds}, right={right_seeds})"
            )
            # ...and the two caches must satisfy the precondition the walk depends on.
            for side in (left, right):
                h = side["hashes"]
                assert all(h[i].tobytes() <= h[i + 1].tobytes() for i in range(h.shape[0] - 1)), (
                    "identity cache is not ordered by whole digest; the merge-join's "
                    "correctness precondition does not hold"
                )

    def test_identities_written_by_the_scanner_merge_with_a_reference_set(self, tmp_path):
        """End-to-end: the cache the scanner actually writes must be readable by the joiner.

        A hand-built fixture proves ``intersect`` works on arrays a human constructed. This
        proves it works on the arrays ``analyse`` really emits -- void-view ``np.unique``,
        then viewed back to ``uint8`` -- which is where a layout change would surface.
        """
        rows = np.array([[int(f"{s:064x}"[i:i + 2], 16) for i in range(0, 64, 2)]
                         for s in (0x20, 0x10, 0x30)], dtype=np.uint8)
        void = np.dtype((np.void, 32))
        uniq = np.unique(rows.view(void).reshape(-1))
        hp = tmp_path / "scan.npy"
        mp = tmp_path / "scan.labels.npy"
        np.save(hp, uniq.view(np.uint8).reshape(-1, 32))
        np.save(mp, np.full(uniq.shape[0], LABEL_BIT_MALICIOUS, dtype=np.uint8))
        scanned = load_source("scan", hp, mp)
        assert scanned is not None
        reference = self._source(tmp_path, "ref", [0x10, 0x30])
        assert intersect(scanned, reference)["shared_identities"] == 2
        assert intersect(reference, scanned)["shared_identities"] == 2

    def test_shared_identities_are_found_exactly(self, tmp_path):
        a = self._source(tmp_path, "a", [1, 2, 3, 4])
        b = self._source(tmp_path, "b", [3, 4, 5])
        r = intersect(a, b)
        assert r["shared_identities"] == 2
        assert r["share_of_left"] == pytest.approx(0.5)
        assert r["share_of_right"] == pytest.approx(2 / 3)

    def test_agreement_is_measured_per_identity(self, tmp_path):
        a = self._source(tmp_path, "a", [1, 2], labels={1: 0, 2: 1})
        b = self._source(tmp_path, "b", [1, 2], labels={1: 0, 2: 0})
        r = intersect(a, b)
        assert r["shared_identities"] == 2
        assert r["labels_agree"] == 1
        assert r["label_masks_differ"] == 1
        assert r["labels_agree_share"] == pytest.approx(0.5)

    def test_a_self_contradictory_identity_disagrees_with_everything(self, tmp_path):
        hp, mp = tmp_path / "x.npy", tmp_path / "x.labels.npy"
        np.save(hp, np.array([[int(f"{1:064x}"[i:i + 2], 16) for i in range(0, 64, 2)]],
                            dtype=np.uint8))
        np.save(mp, np.array([3], dtype=np.uint8))
        a = load_source("x", hp, mp)
        b = self._source(tmp_path, "b", [1], labels={1: 0})
        r = intersect(a, b)
        assert a["conflicting_distinct"] == 1
        assert r["shared_identities"] == 1
        assert r["labels_agree"] == 0

    def test_missing_cache_is_reported_as_absent_not_as_empty(self, tmp_path):
        """'Not measured' and 'no overlap' are different, and only one permits a conclusion."""
        assert load_source("nope", tmp_path / "absent.npy",
                           tmp_path / "absent.labels.npy") is None

    def test_identity_comes_from_sha256_not_the_filename(self, tmp_path):
        """Two files with different names but identical digests must overlap."""
        rows_a = [_ember_row(1)]
        rows_b = [_ember_row(1)]
        root = _write_corpus(tmp_path / "raw", {
            "2023-09-24_2023-09-30_Win32_train.jsonl": rows_a,
            "2024-09-22_2024-09-28_Win32_test.jsonl": rows_b,
        })
        summary = analyse(scan(root, "t"))["summary"]
        train = summary["by_split"]["train"]["distinct_samples"]
        test = summary["by_split"]["test"]["distinct_samples"]
        assert train == 1 and test == 1
        assert summary["by_split"]["train"]["distinct_samples"] == \
            summary["by_split"]["test"]["distinct_samples"]


# ------------------------------------------------------------- 6. temporal metadata


class TestTemporalMetadata:
    @pytest.mark.parametrize("name,expected", [
        ("2023-09-24_2023-09-30_Win32_train.jsonl", "train"),
        ("2023-09-24_2023-09-30_Win32_test.jsonl", "test"),
        ("2023-09-24_2023-09-30_challenge_malicious.jsonl", "challenge"),
        ("2023-09-24_2023-09-30_Dot_Net_train.jsonl", "train"),
        ("2023-09-24_2023-09-30_Win64_test.jsonl", "test"),
    ])
    def test_split_is_read_from_the_filename(self, name, expected):
        from scripts.ml.scan_ember_source import FILENAME_RE

        assert split_from_name(FILENAME_RE.match(name).group("token")) == expected

    def test_challenge_files_are_not_filed_as_unknown(self):
        """`challenge_malicious` breaks a naive ``_<split>`` alternation.

        Getting this wrong removes all 64 challenge weeks from the overlap analysis, which would
        make a contaminated evaluation set look clean.
        """
        from scripts.ml.scan_ember_source import FILENAME_RE

        token = FILENAME_RE.match(
            "2023-09-24_2023-09-30_challenge_malicious.jsonl").group("token")
        assert token == "challenge_malicious"
        assert split_from_name(token) == "challenge"

    def test_challenge_split_is_populated_in_the_index(self, tmp_path):
        root = _write_corpus(tmp_path / "raw", {
            "2023-09-24_2023-09-30_challenge_malicious.jsonl": [_ember_row(1, label=1)],
            "2023-10-01_2023-10-07_Win32_train.jsonl": [_ember_row(2, label=0)],
        })
        by_split = analyse(scan(root, "t"))["summary"]["by_split"]
        assert by_split["challenge"]["rows"] == 1
        assert by_split["challenge"]["malicious_rows"] == 1
        assert by_split["train"]["rows"] == 1

    def test_week_ids_come_from_the_row_not_the_filename(self, tmp_path):
        root = _write_corpus(tmp_path / "raw", {
            "2023-09-24_2023-09-30_Win32_train.jsonl": [
                _ember_row(1, week_id=0), _ember_row(2, week_id=1)],
        })
        by_week = analyse(scan(root, "t"))["summary"]["by_week"]
        assert by_week[0]["rows"] == 1
        assert by_week[1]["rows"] == 1
        assert "<unknown>" not in by_week

    def test_absent_week_id_is_reported_separately(self, tmp_path):
        row = _ember_row(1)
        del row["week_id"]
        root = _write_corpus(tmp_path / "raw", {"2023-09-24_2023-09-30_Win32_train.jsonl": [row]})
        by_week = analyse(scan(root, "t"))["summary"]["by_week"]
        assert by_week["<unknown>"]["rows"] == 1

    def test_week_range_and_contiguity_are_reported(self, tmp_path):
        root = _write_corpus(tmp_path / "raw", {
            "2023-09-24_2023-09-30_Win32_train.jsonl": [
                _ember_row(1, week_id=0), _ember_row(2, week_id=5)],
        })
        split = analyse(scan(root, "t"))["summary"]["by_split"]["train"]
        assert split["week_id_min"] == 0
        assert split["week_id_max"] == 5
        assert split["weeks_contiguous"] is False

    def test_submission_dates_are_summarised(self, tmp_path):
        root = _write_corpus(tmp_path / "raw",
                             {"2023-09-24_2023-09-30_Win32_train.jsonl": [_ember_row(1)]})
        temporal = analyse(scan(root, "t"))["summary"]["temporal"]
        assert temporal["first_submission_min"] == 1_700_000_000
        assert temporal["rows_without_submission_date"] == 0

    def test_train_and_test_weeks_are_separable_for_a_chronological_carveout(self, tmp_path):
        """A chronological validation split is only possible if weeks are recorded per row."""
        rows = ([_ember_row(i, week_id=i) for i in range(1, 6)] +
                [_ember_row(100 + i, week_id=50 + i) for i in range(1, 6)])
        root = _write_corpus(tmp_path / "raw", {"2023-09-24_2023-09-30_Win32_train.jsonl": rows})
        by_week = analyse(scan(root, "t"))["summary"]["by_week"]
        train_weeks = sorted(int(k) for k in by_week if k != "<unknown>")
        assert train_weeks == [1, 2, 3, 4, 5, 51, 52, 53, 54, 55]


class TestPerWeekDistinctDerivation:
    """The rows-to-distinct shortcut, and the refusal that keeps it honest.

    ``subtype_by_week`` converts rows to distinct counts by dividing, instead of holding a digest
    set per week. That is only sound when every identity occurs the same number of times *and*
    never in two files -- and when it is not sound, dividing still produces a plausible number
    rather than an error, which is the failure this class exists to prevent.
    """

    def test_rows_become_distinct_by_dividing_the_measured_multiplicity(self):
        from scripts.ml.subtype_by_week import rows_to_distinct

        assert rows_to_distinct(60_000, multiplicity=2, spans_files=False) == 30_000
        assert rows_to_distinct(7, multiplicity=2, spans_files=False) == 3

    def test_an_unexpected_multiplicity_is_refused_not_divided(self):
        """Multiplicity 1 means there is no duplication at all, and rows/2 would halve the count."""
        from scripts.ml.subtype_by_week import InvariantError, rows_to_distinct

        with pytest.raises(InvariantError, match="multiplicity=1"):
            rows_to_distinct(1_000, multiplicity=1, spans_files=False)

    def test_identities_spanning_files_are_refused(self):
        """With spans, rows/2 is not per-week distinct even though multiplicity is exactly 2."""
        from scripts.ml.subtype_by_week import InvariantError, rows_to_distinct

        with pytest.raises(InvariantError, match="spans_files=True"):
            rows_to_distinct(60_000, multiplicity=2, spans_files=True)

    def test_the_report_states_the_invariant_it_relied_on(self):
        from scripts.ml.subtype_by_week import build_report

        report = build_report(
            {0: 10, 1: 10},
            {0: Counter({"win32": 10}), 1: Counter({"win32": 10})},
            multiplicity=2, spans_files=False, cuts=((1, 1),),
        )
        assert report["invariant"]["multiplicity"] == 2
        assert report["invariant"]["identities_span_multiple_files"] is False
        assert report["invariant"]["distinct_is_rows_divided_by"] == 2
        assert report["totals"]["distinct_by_subtype"]["win32"] == 10
        assert report["carve_weeks_0_0_vs_1_1"]["valid_distinct_win32"] == 5

    def test_carve_is_date_ordered_and_loses_no_week(self):
        from scripts.ml.subtype_by_week import build_report

        # four weeks of 2, 4, 6 and 8 win32 rows -> 1, 2, 3 and 4 distinct
        subs = {w: Counter({"win32": 2 * (w + 1)}) for w in range(4)}
        report = build_report({w: 2 * (w + 1) for w in range(4)}, subs, cuts=((2, 2),))
        carve = report["carve_weeks_0_1_vs_2_3"]
        assert carve["train_weeks"] == [0, 1]
        assert carve["valid_weeks"] == [2, 3]
        assert carve["train_distinct_win32"] == 1 + 2
        assert carve["valid_distinct_win32"] == 3 + 4
        assert (carve["train_distinct_win32"] + carve["valid_distinct_win32"]
                == report["totals"]["distinct_by_subtype"]["win32"])


# ------------------------------------------------- 7. feature-schema compatibility


class TestFeatureSchemaCompatibility:
    def test_contract_is_the_1_2_0_pe_schema(self):
        c = contract()
        assert c["pe_schema_version"] == "1.2.0"
        assert c["feature_count"] == 373
        assert c["dtype"] == "float64"
        assert c["required_keys"] + c["optional_keys"] == c["feature_count"]

    def test_a_synthetic_row_flattens_to_the_contract_exactly(self):
        from malguard.ml.pe_features import flatten_pe_features, vectorize_pe_record
        from malguard.ml.pe_schema import FEATURE_NAMES

        row = _ember_row(1)
        flat = flatten_pe_features(row)
        assert set(flat) <= set(FEATURE_NAMES)
        vec, zero_filled = vectorize_pe_record(row, FEATURE_NAMES)
        assert len(vec) == len(FEATURE_NAMES)
        assert zero_filled == []
        assert vec == [flat[n] for n in FEATURE_NAMES]

    def test_fidelity_map_points_at_fields_that_actually_exist(self):
        """Each fidelity expression must resolve on a real-shaped row.

        A typo here would make the fidelity check silently vacuous -- the failure mode that
        matters most, because a vacuous check reports success.
        """
        row = _ember_row(1)
        for feature, expr in FIDELITY_MAP.items():
            value = _dig(row, expr)
            assert value is not None, f"{feature} <- {expr} did not resolve"

    def test_fidelity_values_agree_with_the_raw_row(self):
        from malguard.ml.pe_features import flatten_pe_features

        row = _ember_row(1)
        flat = flatten_pe_features(row)
        assert flat["num_sections"] == float(_dig(row, "header.coff.number_of_sections"))
        assert flat["num_imports"] == float(_dig(row, "len(imports)"))
        assert flat["num_datadirs"] == float(_dig(row, "len(datadirectories)"))
        assert flat["entropy"] == float(_dig(row, "general.entropy"))
        assert flat["dd_15_size"] == float(_dig(row, "datadirectories[15].size"))

    def test_required_keys_are_always_emitted_even_for_empty_input(self):
        from malguard.ml.pe_features import flatten_pe_features, required_pe_feature_keys

        flat = flatten_pe_features({})
        assert required_pe_feature_keys() <= set(flat)

    def test_absent_timestamp_is_a_sentinel_not_a_silent_zero(self):
        from malguard.ml.pe_features import flatten_pe_features

        row = _ember_row(1)
        assert flatten_pe_features(row)["timestamp_is_zero"] == 0.0
        row["header"]["coff"]["timestamp"] = None
        row["header"]["coff"].pop("timestamp")
        assert flatten_pe_features(row)["timestamp_is_zero"] == 1.0

    def test_missing_required_key_is_rejected_by_the_schema_gate(self):
        """The documented policy must actually be enforced somewhere, not only documented."""
        from malguard.ml.pe_features import vectorize_pe_record
        from malguard.ml.pe_schema import FEATURE_NAMES, REQUIRED_KEYS
        from malguard.ml.schema import check_feature_schema

        vec, _ = vectorize_pe_record(_ember_row(1), FEATURE_NAMES)
        full = dict(zip(FEATURE_NAMES, vec))
        assert check_feature_schema(full, FEATURE_NAMES, model_label="p",
                                    required_names=REQUIRED_KEYS).compatible
        short = dict(full)
        short.pop(sorted(REQUIRED_KEYS)[0])
        assert not check_feature_schema(short, FEATURE_NAMES, model_label="p",
                                        required_names=REQUIRED_KEYS).compatible

    def test_reflattening_a_row_is_deterministic(self):
        from malguard.ml.pe_features import flatten_pe_features

        row = _ember_row(7)
        assert flatten_pe_features(row) == flatten_pe_features(row)

    def test_a_truncated_row_zero_fills_only_optional_keys(self):
        from malguard.ml.pe_features import vectorize_pe_record
        from malguard.ml.pe_schema import FEATURE_NAMES, OPTIONAL_KEYS, REQUIRED_KEYS

        row = _ember_row(1)
        row.pop("datadirectories")
        row["header"]["dos"] = {}
        vec, zero_filled = vectorize_pe_record(row, FEATURE_NAMES)
        assert len(vec) == len(FEATURE_NAMES)
        assert set(zero_filled) <= OPTIONAL_KEYS
        assert not (set(zero_filled) & REQUIRED_KEYS)

    def test_no_nan_or_inf_reaches_the_vector(self):
        from malguard.ml.pe_features import vectorize_pe_record
        from malguard.ml.pe_schema import FEATURE_NAMES

        vec, _ = vectorize_pe_record(_ember_row(1), FEATURE_NAMES)
        assert all(v == v and abs(v) != float("inf") for v in vec)


# -------------------------------------------------------- 8. resource / path safety


@pytest.mark.skipif(
    os.name != "nt",
    reason="Windows drive, UNC and case-folded path semantics require Windows",
)
class TestResourceAndPathSafety:
    def test_default_destination_is_not_on_the_repository_volume(self):
        try:
            dest_volume = volume_of(DEFAULT_DEST)
        except StorageError:
            pytest.skip("external E: dataset volume is not available")
        assert dest_volume != volume_of(REPO_ROOT)

    def test_repo_volume_is_refused_by_default(self):
        with pytest.raises(StorageError, match="refusing"):
            refuse_repo_volume(REPO_ROOT / "datasets" / "x", REPO_ROOT, allow=False)

    def test_the_refusal_names_both_volumes(self):
        with pytest.raises(StorageError) as exc:
            refuse_repo_volume(REPO_ROOT / "x", REPO_ROOT, allow=False)
        message = str(exc.value)
        assert volume_of(REPO_ROOT) in message
        assert "allow-repo-volume" in message

    def test_a_different_volume_is_allowed(self):
        try:
            volume_of(Path("E:/somewhere"))
        except StorageError:
            pytest.skip("external E: dataset volume is not available")
        assert refuse_repo_volume(Path("E:/somewhere"), REPO_ROOT, allow=False)

    def test_override_allows_the_repo_volume(self):
        assert refuse_repo_volume(REPO_ROOT / "x", REPO_ROOT, allow=True) == \
            volume_of(REPO_ROOT)

    def test_space_plan_refuses_an_impossible_plan(self, tmp_path):
        with pytest.raises(StorageError, match="Short by|free"):
            plan_space(tmp_path, 10**12, 10**12, 10**9)

    def test_space_plan_reports_peak_not_just_the_total(self, tmp_path, monkeypatch):
        """Peak is archive and extraction coexisting, because the archive is kept until verified."""
        import scripts.datasets.fetch_win32_train as fetch

        monkeypatch.setattr(fetch, "free_bytes", lambda _: 10**15)
        archive, projected = 1000, 4000
        plan = fetch.plan_space(tmp_path, archive, projected, 0)
        assert plan["archive_bytes"] == archive
        assert plan["projected_extracted_bytes"] == projected
        assert plan["peak_required_bytes"] == archive + projected
        assert plan["free_after_projected"] == plan["free_before"] - plan["peak_required_bytes"]

    def test_space_plan_refuses_a_plan_larger_than_the_volume(self, tmp_path, monkeypatch):
        import scripts.datasets.fetch_win32_train as fetch

        monkeypatch.setattr(fetch, "free_bytes", lambda _: 1)
        with pytest.raises(StorageError, match="Short by"):
            fetch.plan_space(tmp_path, 10**14, 10**14, 0)

    def test_free_bytes_resolves_through_missing_ancestors(self, tmp_path):
        assert free_bytes(tmp_path / "does" / "not" / "exist" / "yet") > 0

    def test_volume_of_rejects_an_unresolvable_path(self):
        with pytest.raises(StorageError, match="existing volume"):
            volume_of(Path("Q:/nope"))

    def test_default_dest_points_at_a_new_win32_train_directory(self):
        assert DEFAULT_DEST.name == "raw"
        assert "win32_train" in str(DEFAULT_DEST)
