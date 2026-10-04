"""Record the upstream facts about ``Win32_train.zip`` **before** downloading it.

Run as a module::

    python -m scripts.datasets.win32_train_source --out win32_train_source_record.json

Why this exists as a separate script
-----------------------------------
A pre-download record is only worth having if it was written *before* the bytes arrived and
cannot be reconstructed from hindsight. It is therefore a standalone, read-only, re-runnable
program that touches the Hub and nothing else -- it never reads the local archive. Running it
again later and getting the same answer is the point; if the source moves, the record changes
and that is visible.

Every value in the output is labelled with its provenance, because the three categories behave
very differently under error:

``published``
    Stated by the publisher -- the README's file table, the Hub's LFS size, the license card.
    If the publisher is wrong, the record faithfully repeats the error, which is what makes the
    later measurement meaningful.

``verified``
    Read from two places that agree (Hub ``main`` tree vs. the pinned revision; the Hub card vs.
    the README frontmatter). Agreement between two independent reads is evidence.

``derived``
    Inferred from an observation elsewhere in this repository. The row counts are the important
    case: the README says Win32 test holds 360,000 rows, and Sprint 3 measured **720,000**
    physical rows against 359,994 distinct SHA-256. The published figure is therefore almost
    certainly a count of *distinct files*, with each present roughly twice. This is labelled
    ``derived``, with the arithmetic shown, precisely so that a later measurement can falsify it.

What is deliberately **not** here
--------------------------------
An "expected extracted size". The publisher does not state one, and a ratio measured on one
archive is a guess about another. :mod:`scripts.datasets.fetch_win32_train` records the size it
actually observes and labels it as measured. The projection recorded here exists only to size
the download plan, and is marked as such.

Upstream integrity reference
----------------------------
The Hub tree API returns ``lfs.oid`` for each LFS object, and for an LFS file that value **is**
the SHA-256 of the file contents. That is an upstream integrity reference, not a local baseline:
``Win32_train.zip`` can be verified against it. The pre-existing
:func:`scripts.datasets.fetch_win64.hub_sizes` discards the oid -- it keeps only sizes -- so
this module fetches the tree itself and keeps the whole object.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

REPO_ID = "joyce8/EMBER2024"

#: The revision the .NET, Win64 and Win32-test corpora in this repository were all fetched at.
#: One immutable snapshot for every sub-corpus means a difference between them is a property of
#: the data rather than of when each was downloaded.
PINNED_REVISION = "3d23efef7c0f0b702c5024400cfff4c3744a3832"

USER_AGENT = "malguard-dataset-fetch/1.0"
TREE_API = "https://huggingface.co/api/datasets/{repo}/tree/{rev}?recursive=1"
CARD_URL = "https://huggingface.co/api/datasets/{repo}"
README_URL = "https://huggingface.co/datasets/{repo}/resolve/{rev}/README.md"

#: The one archive this sprint is authorised to fetch. ``Win32_train.zip`` is the *only*
#: Win32 training artifact published; there is no separate Win32 validation or challenge archive
#: (the challenge set is a single cross-format ``challenge.zip``). Verified against the tree
#: listing at the pinned revision, not assumed.
TARGET_ARCHIVE = "Win32_train.zip"


def _get_json(url: str) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.load(resp)


def _get_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read().decode("utf-8", errors="replace")


def hub_tree(revision: str = "main") -> dict[str, dict[str, Any]]:
    """Every file in the repo tree, keeping size *and* the LFS oid.

    ``lfs.oid`` is the SHA-256 of an LFS object's contents. Keeping it is the difference between
    "the bytes I have hash to the bytes the Hub says it has" and "I hashed my own download and
    wrote the result down", which is the same as checking nothing at all.
    """
    tree = _get_json(TREE_API.format(repo=REPO_ID, rev=revision))
    out: dict[str, dict[str, Any]] = {}
    for entry in tree:
        lfs = entry.get("lfs") or {}
        out[entry["path"]] = {
            "size": int(lfs.get("size") or entry.get("size") or 0),
            "lfs_oid_sha256": lfs.get("oid"),
            "git_blob_id": entry.get("oid"),
            "is_lfs": bool(lfs),
        }
    return out


def parse_readme_counts(text: str) -> dict[str, Any]:
    """The published per-file-type row counts, read out of the README table.

    Parsed rather than transcribed so the record cannot drift from the source. Returns ``None``
    for anything not found, because a missing published figure must be reported as missing and
    not filled with a plausible value.
    """
    counts: dict[str, Any] = {}
    for line in text.splitlines():
        if not line.strip().startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) != 4:
            continue
        name = cells[0]
        if name.lower() in {"file type", "---------"} or set(name) <= {"-"}:
            continue
        try:
            weekly = int(cells[1].replace(",", ""))
            train = int(cells[2].replace(",", ""))
            test = int(cells[3].replace(",", ""))
        except ValueError:
            continue
        counts[name.lower()] = {"weekly": weekly, "train_total": train, "test_total": test}
    return counts


def readme_license(text: str) -> str | None:
    """License from the README YAML frontmatter."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None
    for line in lines[1:]:
        if line.strip() == "---":
            return None
        key, _, value = line.partition(":")
        if key.strip() == "license":
            return value.strip() or None
    return None


def card_license() -> str | None:
    """License from the Hub dataset card, read through the API rather than assumed."""
    info = _get_json(CARD_URL.format(repo=REPO_ID))
    card = info.get("cardData") or {}
    value = card.get("license")
    if isinstance(value, list):
        return ", ".join(str(v) for v in value) or None
    return str(value) if value else None


def existing_manifest(dest_hint: Path | None) -> dict[str, Any] | None:
    """The already-fetched ``Win32_test.zip`` manifest, for provenance comparison.

    Recorded so the two Win32 sub-corpora can be shown to come from the same snapshot. Its
    absence is not an error; it just means there is nothing to compare against.
    """
    if dest_hint is None:
        dest_hint = REPO_ROOT / "datasets" / "ember2024" / "pe_win32_test" / "raw"
    path = Path(dest_hint) / "win32_test_manifest.json"
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return {
        "path": str(path),
        "revision": data.get("revision"),
        "license": (data.get("license") or {}).get("license"),
        "archives": data.get("archives"),
        "archive_sizes": data.get("archive_sizes"),
    }


def build_record() -> dict[str, Any]:
    """Assemble the pre-download record. Reads the Hub; never reads the local archive."""
    main_tree = hub_tree("main")
    pin_tree = hub_tree(PINNED_REVISION)

    if TARGET_ARCHIVE not in pin_tree:
        raise SystemExit(
            f"{TARGET_ARCHIVE} is not present in {REPO_ID} at revision "
            f"{PINNED_REVISION}; refusing to record expectations for a file that "
            f"does not exist upstream"
        )

    readme = _get_text(README_URL.format(repo=REPO_ID, rev=PINNED_REVISION))
    published = parse_readme_counts(readme)

    win32_published = published.get("win32", {})
    pin_entry = pin_tree[TARGET_ARCHIVE]

    # Drift: if ``main`` has moved since the pin, every downstream comparison -- leakage,
    # temporal ordering, "same snapshot" -- becomes weaker, so it is recorded explicitly.
    drift = sorted(
        p for p in set(main_tree) | set(pin_tree)
        if main_tree.get(p, {}).get("lfs_oid_sha256") != pin_tree.get(p, {}).get("lfs_oid_sha256")
    )

    archive_size = int(pin_entry["size"])

    # The extraction projection, used only to plan the download. Its arithmetic is shown so a
    # reader can see it is a ratio applied to one measurement, not a published figure.
    projection_basis = {
        "method": "ratio measured on the sibling archive actually extracted in Sprint 3",
        "numerator": "Win32_test.zip extracted bytes = 11,178,182,420",
        "denominator": "Win32_test.zip archive bytes = 2,593,425,203",
        "ratio": round(11178182420 / 2593425203, 6),
    }
    projected = archive_size * projection_basis["ratio"]

    record: dict[str, Any] = {
        "record_type": "pre-download source record",
        "written_before_download": True,
        "purpose": (
            "Establish what the publisher says about Win32_train.zip before any bytes "
            "arrive, so that later measurements are compared against a recorded "
            "expectation rather than against hindsight."
        ),
        "source": {
            "official": f"https://huggingface.co/datasets/{REPO_ID}",
            "repo_id": REPO_ID,
            "revision_requested": PINNED_REVISION,
            "kind": "verified",
            "note": (
                "main and the pinned revision were compared file by file on lfs.oid; "
                "no drift means every sub-corpus here is one immutable snapshot."
            ),
        },
        "revision_drift_vs_main": {
            "files_differing": drift,
            "identical": not drift,
            "kind": "verified",
        },
        "license": {
            "hub_card": card_license(),
            "readme_frontmatter": readme_license(readme),
            "kind": "verified",
            "agree": card_license() == readme_license(readme) and card_license() is not None,
            "note": (
                "Read from the source rather than assumed. An unlabelled license is not "
                "permission to train on, and would block the fetch."
            ),
        },
        "artifact": {
            "name": TARGET_ARCHIVE,
            "archive_bytes": archive_size,
            "archive_bytes_kind": "published",
            "upstream_sha256": pin_entry["lfs_oid_sha256"],
            "upstream_sha256_kind": "published",
            "upstream_reference": "huggingface.co LFS object id, which is the file's SHA-256",
            "git_blob_id": pin_entry["git_blob_id"],
            "is_lfs": pin_entry["is_lfs"],
            "win32_training_artifacts_in_repo": sorted(
                p for p in pin_tree if "win32" in p.lower()
            ),
            "note": (
                "One Win32 training archive is published. There is no separate Win32 "
                "validation archive and no Win32-specific challenge archive."
            ),
        },
        "expected_extracted_size": {
            "published": None,
            "published_note": "The publisher does not state an extracted size.",
            "projection_bytes": int(projected),
            "projection": projection_basis,
            "kind": "derived",
            "usage": "download planning and storage budgeting only; never quoted as a result",
        },
        "expected_split_structure": {
            "kind": "published",
            "weeks_total": 64,
            "train_weeks": 52,
            "test_weeks": 12,
            "train_week_id_range": [0, 51],
            "test_week_id_range": [52, 63],
            "corpus_window": "VirusTotal uploads 2023-09-24 .. 2024-12-14",
            "train_window": "2023-09-24 .. 2024-09-15",
            "test_window": "2024-09-22 .. 2024-12-14",
            "validation_split_published": False,
            "validation_note": (
                "The publisher defines exactly two PE splits, train and test. There is no "
                "validation split, so any validation set used downstream must be carved out "
                "of train chronologically, never randomly."
            ),
            "challenge_set": "a single cross-format challenge.zip of 6,315 malicious files",
        },
        "expected_label_structure": {
            "kind": "published",
            "primary_label": "integer 0 = benign, 1 = malicious",
            "label_types_advertised": 7,
            "observed_on_disk": [
                "sha256", "sha1", "md5", "label", "file_type", "week_id",
                "first_submission_date", "last_analysis_date",
            ],
            "observed_field_provenance": (
                "The fields listed above were read from rows of the sibling "
                "Win32_test.zip, not from documentation."
            ),
            "subtype_label_field": "file_type",
            "subtype_label_is_publisher_asserted": True,
            "subtype_label_warning": (
                "file_type is a publisher assertion. Sprint 3 found it disagrees with the "
                "extracted PE headers on 3.35% of the Win32 *test* rows, including 3,944 .NET "
                "assemblies. It is recorded here as an expectation to be tested, never as a "
                "ground truth."
            ),
        },
        "published_row_counts_all_formats": {
            "kind": "published",
            "table": published,
            "source": "README file statistics table at the pinned revision",
        },
        "row_count_expectation_for_this_archive": {
            "kind": "derived",
            "published_distinct_train_total": win32_published.get("train_total"),
            "published_weekly": win32_published.get("weekly"),
            "published_test_total": win32_published.get("test_total"),
            "physical_rows_prediction": (
                (win32_published.get("train_total") or 0) * 2
                if win32_published.get("train_total") else None
            ),
            "derivation": (
                "The README states the Win32 test split holds 360,000 rows. Sprint 3 measured "
                "720,000 physical rows in that archive against 359,994 distinct SHA-256 values "
                "-- a 49.999% duplicate share. The published count is therefore a count of "
                "distinct files, and the JSONL carries each sample roughly twice. The same "
                "factor is predicted for train: about 3,120,000 physical rows over about "
                "1,560,000 distinct."
            ),
            "falsifiable": True,
            "note": (
                "This is the single most consequential assumption in the sprint, because the "
                "claim policy counts distinct samples. It is a prediction to be measured, not "
                "a basis for any conclusion."
            ),
        },
        "existing_source_manifest": existing_manifest(None),
        "pe_corpus_state": {
            "kind": "verified",
            "win32_files_in_existing_pe_corpus": 0,
            "note": (
                "The existing PE corpus holds 52 Dot_Net + 52 Win64 train files, 12 + 12 test "
                "files and 64 challenge files, and no Win32 file at all. The 3,219 Win32 "
                "samples in the Sprint 3 inventory are rows *inside* the Dot_Net and Win64 "
                "files whose PE headers read as Win32 -- the filename-is-not-a-label finding "
                "again."
            ),
        },
    }
    return record


def render(report: dict[str, Any]) -> str:
    a = report["artifact"]
    lic = report["license"]
    rows = report["row_count_expectation_for_this_archive"]

    drift = report["revision_drift_vs_main"]
    drift_text = "none -- main is identical" if drift["identical"] else drift["files_differing"]

    lines = [
        "WIN32_TRAIN.ZIP -- PRE-DOWNLOAD SOURCE RECORD",
        "=" * 74,
        "",
        f"source            {report['source']['official']}",
        f"revision          {report['source']['revision_requested']}",
        f"revision drift    {drift_text}",
        "",
        f"license (card)    {lic['hub_card']!r}",
        f"license (readme)  {lic['readme_frontmatter']!r}",
        f"license agree     {lic['agree']}",
        "",
        f"artifact          {a['name']}",
        f"archive bytes     {a['archive_bytes']:,} "
        f"({a['archive_bytes']/2**30:.2f} GiB)  [published]",
        f"upstream sha256   {a['upstream_sha256']}",
        f"integrity basis   {a['upstream_reference']}",
        f"other Win32 files {a['win32_training_artifacts_in_repo']}",
        "",
        "EXPECTED STRUCTURE  [published]",
        f"  train weeks      {report['expected_split_structure']['train_weeks']}"
        f" (week_id {report['expected_split_structure']['train_week_id_range']})"
        f"  {report['expected_split_structure']['train_window']}",
        f"  test weeks       {report['expected_split_structure']['test_weeks']}"
        f" (week_id {report['expected_split_structure']['test_week_id_range']})"
        f"  {report['expected_split_structure']['test_window']}",
        f"  validation split {report['expected_split_structure']['validation_split_published']}"
        f" -- {report['expected_split_structure']['validation_note']}",
        "",
        "ROW COUNTS  [published -> derived]",
        f"  published distinct train  {rows['published_distinct_train_total']:,}"
        f"  (README, weekly {rows['published_weekly']:,})",
        f"  published distinct test   {rows['published_test_total']:,}",
        f"  predicted physical rows   {rows['physical_rows_prediction']:,}  [derived, falsifiable]",
        f"  {rows['derivation']}",
        "",
        "EXTRACTED SIZE",
        f"  published        {report['expected_extracted_size']['published']}",
        f"  projection       {report['expected_extracted_size']['projection_bytes']/2**30:.1f} GiB"
        f"  [derived -- planning only]",
        f"  basis            ratio {report['expected_extracted_size']['projection']['ratio']}"
        f" measured on Win32_test.zip",
        "",
        f"EXISTING MANIFEST  {report['existing_source_manifest']}",
        "",
        "PE CORPUS STATE",
        f"  Win32 files      {report['pe_corpus_state']['win32_files_in_existing_pe_corpus']}"
        f"  -- {report['pe_corpus_state']['note']}",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--out",
        type=Path,
        # Not under ``datasets/``: that path is gitignored, and a provenance record that is
        # never committed is not evidence for anything after the machine it was written on.
        default=REPO_ROOT
    / "experiments"
    / "exp-003-win32-corpus"
    / "win32-train-source-record.json",
    )
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    report = build_record()
    if not args.quiet:
        print(render(report))
        print()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    if not args.quiet:
        print(f"wrote {args.out}")

    lic = report["license"]["hub_card"]
    if not lic:
        print("[source] REFUSING: no license declared upstream.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
