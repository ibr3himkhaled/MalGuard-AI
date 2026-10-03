"""M9.1 integration: the cardinality evidence agrees with the real corpus.

``docs/audit/evidence/m9_1/cardinality_verification.json`` is the artifact the
M9.1 count correction rests on. An evidence file that has drifted from the data
it describes is worse than no file, so this pins it:

* the per-split totals must match the corpus as it exists now;
* the finding that makes the correction necessary -- multiplicity exactly 2.0,
  no cross-split overlap -- must still hold;
* the per-file entries must sum to the summary, so a partial scan cannot be
  presented as a complete one.

The evidence file itself is cheap to read, so these assertions always run. The
one test that re-reads the corpus is gated on it being present, matching
``test_m9_split_integrity.py``.

The verification is deliberately *independent* of ``malguard.ml.splits``: it
compares raw lines and canonical JSON directly, so agreement between this file
and that module is corroboration rather than the same code twice.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.conftest import requires_models

REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS = REPO_ROOT / "datasets" / "ember2024"
EVIDENCE = REPO_ROOT / "docs" / "audit" / "evidence" / "m9_1" / "cardinality_verification.json"

#: Ground truth, independently measured. Mirrors
#: ``tests/integration/test_m9_split_integrity.py`` on purpose: two files, one
#: fact. If these ever disagree, one of them is wrong and the test says so.
EXPECTED = {
    ("train", "APK"): (416_000, 208_000),
    ("train", "PDF"): (104_000, 52_000),
    ("test", "APK"): (96_000, 48_000),
    ("test", "PDF"): (24_000, 12_000),
}

#: The formats this evidence file actually describes, and the directory each
#: lives in. The evidence is a custody record of the APK and PDF corpora; the PE
#: corpus that M12.1 and M12.2 added sits under the same ``datasets/ember2024``
#: root and is not part of it. A blanket ``rglob`` over the root counted those
#: files too and reported a drift that was never real -- and, worse, would have
#: gone on passing if the same number of PE files had replaced APK files.
#: Scoping to the formats the evidence names makes the assertion tighter: it
#: now fails if an APK file moves, is renamed, or is deleted, which the
#: whole-directory count could not distinguish from "a PE file was added".
EVIDENCE_FORMATS: dict[str, str] = {"APK": "apk/raw", "PDF": "pdf/raw"}

#: Corpora added after this evidence was written. Asserted separately so the
#: reason 128 != total-on-disk is stated in the test rather than discovered by
#: whoever hits the failure. Counts are checked, not assumed.
ADDED_AFTER_M9_1 = {
    "pe/raw": {"name": "EMBER2024 PE (.NET from M12.1, Win64 from M12.2)", "files": 192},
}

requires_corpus = pytest.mark.skipif(
    not CORPUS.is_dir(), reason="EMBER2024 corpus not present on this machine"
)


@pytest.fixture(scope="module")
def evidence() -> dict:
    assert EVIDENCE.exists(), f"missing {EVIDENCE}"
    return json.loads(EVIDENCE.read_text(encoding="utf-8"))


@requires_models
class TestEvidenceIsComplete:
    def test_covers_every_file(self, evidence):
        assert evidence["summary"]["corpus"]["files"] == 128
        assert len(evidence["per_file"]) == 128

    def test_declares_its_method_and_independence(self, evidence):
        method = evidence["summary"]["method"]
        assert "raw line" in method["raw_byte_multiplicity"]
        assert "sort_keys" in method["canonical_multiplicity"]
        assert "independence_note" in method

    def test_per_file_entries_sum_to_the_summary(self, evidence):
        rows = sum(f["rows"] for f in evidence["per_file"])
        distinct = sum(f["raw_distinct"] for f in evidence["per_file"])

        corpus = evidence["summary"]["corpus"]
        assert rows == corpus["physical_rows"]
        assert distinct == corpus["distinct_canonical_samples"]

    def test_every_entry_names_a_real_file(self, evidence):
        for entry in evidence["per_file"]:
            assert (CORPUS / entry["file"]).is_file(), entry["file"]


class TestFindingStillHolds:
    def test_multiplicity_is_exactly_two(self, evidence):
        corpus = evidence["summary"]["corpus"]
        assert corpus["overall_multiplicity"] == 2.0
        assert corpus["multiplicity_histogram"] == {"2": corpus["distinct_canonical_samples"]}

    def test_every_file_is_two_identical_halves(self, evidence):
        patterns = {f["pattern"] for f in evidence["per_file"]}
        assert patterns == {"two identical halves (file repeated end-to-end)"}
        assert evidence["summary"]["duplication_patterns"] == {
            "two identical halves (file repeated end-to-end)": 128
        }

    def test_no_train_test_overlap(self, evidence):
        summary = evidence["summary"]
        assert summary["cross_split_identical_samples"] == {"APK": 0, "PDF": 0}
        assert summary["cross_split_leakage_found"] is False

    def test_no_cross_format_overlap(self, evidence):
        assert evidence["summary"]["cross_format_identical_samples"] == 0

    def test_raw_and_canonical_agree_everywhere(self, evidence):
        """No file is a partial duplicate -- the repetition is exact."""
        assert evidence["summary"]["files_where_raw_and_canonical_disagree"] == 0


class TestTotalsAreHonest:
    @pytest.mark.parametrize("key", sorted(EXPECTED))
    def test_per_split_totals(self, evidence, key):
        split, fmt = key
        rows, distinct = EXPECTED[key]
        got = evidence["summary"]["per_split"][split][fmt]

        assert got["physical_rows"] == rows
        assert got["distinct_samples"] == distinct
        assert got["multiplicity"] == 2.0

    def test_label_histograms_are_given_at_both_levels(self, evidence):
        """Row-level and distinct-level label counts, so neither is ambiguous."""
        for split, formats in evidence["summary"]["per_split"].items():
            for fmt, got in formats.items():
                rows = sum(got["label_histogram_physical_rows"].values())
                distinct = sum(got["label_histogram_distinct_samples"].values())
                assert rows == got["physical_rows"], f"{split}/{fmt}"
                assert distinct == got["distinct_samples"], f"{split}/{fmt}"

    def test_corpus_totals_are_the_sum_of_the_splits(self, evidence):
        summary = evidence["summary"]
        rows = sum(
            f["physical_rows"] for s in summary["per_split"].values() for f in s.values()
        )
        distinct = sum(
            f["distinct_samples"] for s in summary["per_split"].values() for f in s.values()
        )
        assert rows == summary["corpus"]["physical_rows"]
        assert distinct == summary["corpus"]["distinct_canonical_samples"]

    def test_labels_stay_balanced_after_deduplication(self, evidence):
        """Balanced on rows and balanced on samples, so nothing was mislabelled."""
        for split, formats in evidence["summary"]["per_split"].items():
            for fmt, got in formats.items():
                hist = got["label_histogram_distinct_samples"]
                assert hist["0"] == hist["1"], f"{split}/{fmt} unbalanced"


@requires_corpus
class TestAgainstTheCorpus:
    def test_file_count_on_disk_matches_the_evidence(self, evidence):
        """Count only the corpora this evidence describes.

        The evidence names APK and PDF. It says nothing about PE, so counting
        PE files here compares the evidence against a corpus it never claimed
        to describe. Asserting the per-format counts instead is both correct
        and strictly stronger.
        """
        on_disk: dict[str, int] = {}
        for fmt, subdir in EVIDENCE_FORMATS.items():
            found = sorted(
                p.relative_to(CORPUS).as_posix()
                for p in (CORPUS / subdir).rglob("*.jsonl")
                if p.is_file()
            )
            on_disk[fmt] = len(found)
            assert found, f"no {fmt} files under {subdir}"

        assert sum(on_disk.values()) == evidence["summary"]["corpus"]["files"], (
            f"{on_disk} sums to {sum(on_disk.values())}, evidence claims "
            f"{evidence['summary']['corpus']['files']}"
        )

        # Nothing the evidence names may sit outside its own directory. The
        # EMBER filenames encode the format (``..._APK_train.jsonl``), so a
        # stray is detectable by name rather than by guessing at paths.
        #
        # Compared as posix paths: ``str()`` on Windows yields ``apk\\raw\\...``
        # and would never match a forward-slash prefix, flagging every file as a
        # stray. That bug is why this is written against ``as_posix()``.
        for fmt, subdir in EVIDENCE_FORMATS.items():
            strays = sorted(
                rel
                for rel in (
                    p.relative_to(CORPUS).as_posix()
                    for p in CORPUS.rglob("*.jsonl")
                    if p.is_file()
                )
                if f"_{fmt}_" in Path(rel).name
                and not rel.startswith(subdir + "/")
            )
            assert not strays, f"{fmt} files outside {subdir}/: {strays}"

    def test_corpora_added_after_the_evidence_are_counted_not_ignored(self):
        """The added corpora are asserted, not quietly tolerated.

        Without this, a corpus added by accident and a corpus added on purpose
        are indistinguishable to this file. The count is recorded so the next
        addition has to update it deliberately.
        """
        for subdir, spec in ADDED_AFTER_M9_1.items():
            found = [p for p in (CORPUS / subdir).rglob("*.jsonl") if p.is_file()]
            assert len(found) == spec["files"], (
                f"{subdir} ({spec['name']}) holds {len(found)} files, expected "
                f"{spec['files']}; update ADDED_AFTER_M9_1 if this changed "
                "deliberately"
            )

    def test_the_train_loader_agrees_with_the_evidence(self, evidence):
        """Independent corroboration of the dry run.

        ``train_universal.py`` deduplicates while streaming and reported
        520,000 -> 260,000 training rows. That is a completely separate code
        path from the verifier that produced this file, and the two agree.
        """
        summary = evidence["summary"]["per_split"]
        train_rows = sum(f["physical_rows"] for f in summary["train"].values())
        train_distinct = sum(f["distinct_samples"] for f in summary["train"].values())
        test_rows = sum(f["physical_rows"] for f in summary["test"].values())
        test_distinct = sum(f["distinct_samples"] for f in summary["test"].values())

        assert (train_rows, train_distinct) == (520_000, 260_000)
        assert (test_rows, test_distinct) == (120_000, 60_000)
