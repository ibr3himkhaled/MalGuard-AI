"""Fetch EMBER2024 Win32 **test** split only, for capability measurement.

Run as a module::

    python -m scripts.datasets.fetch_win32_test \\
        --dest datasets/ember2024/pe_win32_test/raw

Scope, and why it is this narrow
--------------------------------
Win32 is the subtype with the least training coverage in the PE corpus -- 4
distinct training samples and **zero benign Win32 examples** -- and it owns 43% of
the Sprint 2 candidate's challenge false negatives. The obvious response is to
fetch ``Win32_train.zip`` (12.3 GB) and train on it. This script does not, for
three reasons that are worth stating rather than assuming:

1. **Size.** ``Win32_train.zip`` extracts to roughly 66 GB at the 4.48x ratio
   measured on Win64. That does not fit alongside the .NET and Win64 corpora, and
   the alternatives -- another volume, or deleting corpora that existing
   experiments depend on -- are decisions for the repository owner, not for a
   fetch script.
2. **The test split alone answers the question that is actually open.** Whether
   the current models work on Win32 *at all* is unmeasured: the only Win32 rows in
   the PE corpus are 4 training samples, 3 test rows and 3,212 challenge rows, and
   none of the test rows are benign. A labelled Win32 test split gives the first
   real measurement -- per-subtype AUC, FPR, FNR, confusion matrix -- which is
   what decides whether a training run is worth its cost.
3. **A test split cannot contaminate training.** Fetching only ``_test`` keeps the
   evaluation corpus structurally separate from anything the training pipeline
   reads. The destination defaults outside ``datasets/ember2024/pe/`` precisely so
   that a glob over the training corpus cannot pick these weeks up.

Provenance
----------
Pinned to a specific Hub revision and records the license as *read from the Hub*,
not as assumed. The revision matters: ``main`` is mutable, so an unpinned fetch is
not reproducible even when its bytes hash correctly against a manifest written
later.

Reuses :mod:`scripts.datasets.fetch_win64`'s streaming download rather than
reimplementing it. That module's ``resume_download`` exists because a 5.85 GB
fetch stalled for 18 minutes with a live process, no bytes and no exception; that
bug does not get to happen twice.
"""

from __future__ import annotations

import argparse
import json
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.datasets.fetch_win64 import (  # noqa: E402
    REPO_ID,
    hub_sizes,
    plan_extraction,
    resume_download,
    sha256_file,
)

#: The revision the .NET and Win64 corpora in this repository were fetched at.
#: Reusing it means all three sub-corpora come from one immutable snapshot, so a
#: difference between them is a property of the data rather than of when it was
#: downloaded.
PINNED_REVISION = "3d23efef7c0f0b702c5024400cfff4c3744a3832"

#: Evaluation only. ``Win32_train.zip`` is deliberately absent: see the module
#: docstring.
ARCHIVES = ("Win32_test.zip",)


def resolve_url(name: str, revision: str) -> str:
    return (
        f"https://huggingface.co/datasets/{REPO_ID}/resolve/{revision}/{name}"
    )


def hub_license() -> dict[str, object]:
    """License and revision as the Hub reports them.

    Read through ``HfApi`` so the manifest states what the source says rather than
    what this script believes. A missing license card is reported as ``None``,
    which is a finding: an unlabelled license is not permission to train on.
    """
    from huggingface_hub import HfApi

    info = HfApi().dataset_info(REPO_ID, revision=PINNED_REVISION)
    card = getattr(info, "card_data", None)
    return {
        "license": getattr(card, "license", None) if card else None,
        "license_note": getattr(card, "license_name", None) if card else None,
        "revision_requested": PINNED_REVISION,
        "revision_resolved": getattr(info, "sha", None),
        "verified_against_hub": True,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--dest",
        type=Path,
        default=REPO_ROOT / "datasets" / "ember2024" / "pe_win32_test" / "raw",
        help="Deliberately NOT under datasets/ember2024/pe/, so the training "
             "corpus glob cannot reach these files.",
    )
    ap.add_argument("--keep-zips", action="store_true")
    ap.add_argument("--revision", default=PINNED_REVISION)
    ap.add_argument("--manifest", type=Path, default=None)
    args = ap.parse_args()

    dest = args.dest.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    manifest_path = args.manifest or (dest / "win32_test_manifest.json")

    published = hub_sizes()
    print(f"[fetch] Hub reports {len(published)} files in {REPO_ID}", flush=True)

    licence = hub_license()
    print(f"[fetch] license reported by the Hub: {licence['license']!r} "
          f"at revision {licence['revision_resolved']}", flush=True)
    if not licence["license"]:
        print("[fetch] REFUSING: the source declares no license. Training or "
              "redistribution on an unlicensed dataset is not something a fetch "
              "script can authorise.", file=sys.stderr)
        return 2

    digests: dict[str, str] = {}
    for name in ARCHIVES:
        target = dest / name
        expected = published.get(name, 0)
        if not expected:
            raise SystemExit(f"[fetch] {name} is not in the Hub tree listing; aborting")
        print(f"[fetch] {name}: expected {expected/1e9:.2f} GB", flush=True)
        resume_download(resolve_url(name, args.revision), target, expected)

        members = plan_extraction(target)
        collisions = [t for _, t in members if t.exists()]
        if collisions:
            print(f"[fetch] REFUSING: {name} would overwrite "
                  f"{len(collisions)} existing file(s), first={collisions[0].name}",
                  file=sys.stderr)
            return 2

        print(f"[fetch] {name}: extracting {len(members)} member(s)...", flush=True)
        with zipfile.ZipFile(target) as zf:
            zf.extractall(dest)

        for member, extracted in members:
            digests[extracted.name] = sha256_file(extracted)

        if not args.keep_zips:
            size = target.stat().st_size
            target.unlink()
            print(f"[fetch] {name}: removed archive, reclaimed {size/1e9:.2f} GB",
                  flush=True)

    manifest = {
        "source": f"https://huggingface.co/datasets/{REPO_ID}",
        "repo_id": REPO_ID,
        "revision": args.revision,
        "subtype": "Win32",
        "split": "test",
        "purpose": (
            "evaluation and capability measurement only. This corpus contains no "
            "training data and must not be prepared into a training bundle."
        ),
        "license": licence,
        "archives": list(ARCHIVES),
        "archive_sizes": {n: published.get(n, 0) for n in ARCHIVES},
        "file_count": len(digests),
        "total_bytes": sum(p.stat().st_size for p in dest.glob("*.jsonl")),
        "files": dict(sorted(digests.items())),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[fetch] manifest -> {manifest_path} ({len(digests)} files)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
