"""Fetch ``Win32_train.zip`` to ``E:``, verify it against the upstream hash, extract it
streaming, and measure what actually happened.

Run as a module::

    python -m scripts.datasets.fetch_win32_train \
        --dest E:\\MalGuard\\datasets\\ember2024\\pe_win32_train\\raw

Why ``E:`` and not the repository volume
---------------------------------------
The sprint brief puts this operation on ``E:`` and forbids large intermediates on ``D:``. That is
not only a capacity decision. ``D:`` holds the ``.NET`` and Win64 corpora, the feature caches and
``experiments/`` -- everything Sprint 1-3's live results depend on -- and it had 24.2 GiB free.
An extraction that needs ~61 GiB peak would force deleting corpora that existing experiments
read. :func:`refuse_repo_volume` turns that from a judgement call into a hard error, so the
refusal is recorded rather than remembered.

Integrity: verified, not baselined
----------------------------------
The Hub tree API returns ``lfs.oid`` for each LFS object, and for an LFS file that value *is* the
SHA-256 of its contents. So this archive has a genuine upstream reference and is checked against
it (:func:`verify_against_upstream`) **before** a single member is extracted. A local hash written
down next to the file it describes would prove only that the read was stable.

Extraction is streaming, member by member
-----------------------------------------
:func:`stream_extract` never calls ``extractall``. Each member is decompressed through
``ZipFile.open`` into a chunked copy, so there is no moment where a second full copy of the
archive's contents exists anywhere, and every member's CRC is checked as it goes. A member that
fails mid-stream leaves the previously extracted members in place and the archive on disk, so the
run can be resumed -- it never deletes an archive whose extraction did not finish.

Measurement, not estimation
---------------------------
Sizes, timings, throughput and peak temporary storage are all observed. The projected extracted
size in the source record exists only to decide whether to start; it is never reported as a
result.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
import zipfile
from pathlib import Path
from typing import Any, Iterator

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.datasets.fetch_win64 import (  # noqa: E402
    REPO_ID,
    resume_download,
    sha256_file,
)
from scripts.datasets.win32_train_source import (  # noqa: E402
    PINNED_REVISION,
    TARGET_ARCHIVE,
    hub_tree,
)

#: Stream buffer. 8 MiB keeps syscall overhead negligible without holding anything meaningful.
CHUNK = 8 * 1024 * 1024

#: Bytes of free space kept in reserve on the destination volume while the archive and its
#: extraction both exist. 20 GiB is roughly one third of the space this operation needs, which
#: is enough to absorb a second archive, a re-extraction, or the Windows volume's own churn
#: without leaving a filesystem that is effectively full.
SAFETY_MARGIN_BYTES = 20 * 1024**3

DEFAULT_DEST = Path(r"E:\MalGuard\datasets\ember2024\pe_win32_train\raw")


class StorageError(RuntimeError):
    """Raised when the destination cannot safely hold the operation."""


def volume_of(path: Path) -> str:
    """Uppercase drive letter of ``path``'s volume, resolved through existing ancestors."""
    probe = Path(path).resolve()
    while not probe.exists():
        if probe.parent == probe:
            raise StorageError(f"cannot resolve an existing volume for {path}")
        probe = probe.parent
    return os.path.splitdrive(str(probe))[0].upper()


def free_bytes(path: Path) -> int:
    probe = Path(path)
    while not probe.exists():
        if probe.parent == probe:
            raise StorageError(f"cannot resolve free space for {path}")
        probe = probe.parent
    return shutil.disk_usage(str(probe)).free


def refuse_repo_volume(dest: Path, repo_root: Path, allow: bool) -> str:
    """Refuse a destination on the repository's own volume.

    Returns the destination volume. Raises :class:`StorageError` when the destination shares a
    volume with the repository and ``allow`` is not set.

    The refusal names both volumes and the actual shortfall rather than just "not enough space",
    because the interesting case is the one where there *is* space on ``C:`` or ``E:`` and the
    question is whether the repository owner has authorised using it.
    """
    dest_vol = volume_of(dest)
    repo_vol = volume_of(repo_root)
    if dest_vol == repo_vol and not allow:
        raise StorageError(
            f"refusing to place the Win32 training corpus on {dest_vol}, the same volume as "
            f"the repository ({repo_root}). That volume holds the .NET and Win64 corpora, the "
            f"feature caches and experiments/, all of which live results depend on, and it has "
            f"less room than this operation needs. Pass --allow-repo-volume to override if you "
            f"have decided that is acceptable."
        )
    return dest_vol


def plan_space(
    dest: Path,
    archive_bytes: int,
    projection_bytes: int,
    margin: int,
) -> dict[str, Any]:
    """Check the destination has room for archive + extraction + margin.

    Peak is archive and extraction coexisting, because the archive cannot be deleted until its
    contents are verified -- deleting first would mean trusting the download before checking it.
    """
    free = free_bytes(dest)
    peak = archive_bytes + projection_bytes
    if free < peak + margin:
        raise StorageError(
            f"{volume_of(dest)} has {free/2**30:.1f} GiB free. Peak need is {peak/2**30:.1f} GiB "
            f"(archive {archive_bytes/2**30:.1f} + extraction "
            f"{projection_bytes/2**30:.1f}) plus a {margin/2**30:.1f} GiB margin = "
            f"{(peak+margin)/2**30:.1f} GiB. Short by "
            f"{(peak + margin - free)/2**30:.1f} GiB."
        )
    return {
        "destination_volume": volume_of(dest),
        "free_before": free,
        "archive_bytes": archive_bytes,
        "projected_extracted_bytes": projection_bytes,
        "peak_required_bytes": peak,
        "safety_margin_bytes": margin,
        "free_after_projected": free - peak,
        "margin_after_peak_fraction": round((free - peak) / free, 4),
    }


def verify_against_upstream(archive: Path, upstream_sha256: str | None) -> dict[str, Any]:
    """Hash the local archive and compare it to the Hub's LFS object id.

    An absent upstream reference is reported as ``unverified`` and never as success. The local
    digest is still recorded, but labelled a local baseline: it detects later corruption and
    nothing else, because a file cannot corroborate its own origin.
    """
    print(f"[fetch] hashing {archive.name} "
          f"({archive.stat().st_size/2**30:.2f} GiB)...", flush=True)
    started = time.monotonic()
    local = sha256_file(archive)
    elapsed = time.monotonic() - started
    print(f"[fetch] local sha256 {local} ({elapsed:.1f}s)", flush=True)

    if not upstream_sha256:
        return {
            "status": "unverified",
            "local_sha256": local,
            "upstream_sha256": None,
            "basis": "no upstream integrity reference published; this is a local baseline only",
            "hash_seconds": round(elapsed, 2),
        }
    if local != upstream_sha256:
        raise SystemExit(
            f"[fetch] INTEGRITY FAILURE for {archive.name}.\n"
            f"  local   {local}\n"
            f"  upstream {upstream_sha256}\n"
            f"The archive is left on disk untouched. It will not be extracted, and it will not "
            f"be deleted. Re-run to retry the download; if the hash matches afterwards the "
            f"transfer was at fault, and if it does not, the source changed."
        )
    return {
        "status": "verified_against_upstream",
        "local_sha256": local,
        "upstream_sha256": upstream_sha256,
        "basis": "huggingface.co LFS object id at the pinned revision",
        "hash_seconds": round(elapsed, 2),
    }


def stream_extract(
    archive: Path, dest: Path, progress: bool = True
) -> Iterator[tuple[str, int, float]]:
    """Extract member by member, streaming, yielding ``(name, bytes, seconds)``.

    ``ZipFile.open`` verifies a member's CRC as it reaches EOF and raises ``BadZipFile`` on a
    mismatch, so a corrupt member is caught here rather than being discovered weeks later. Each
    member goes to a ``.partial`` name and is renamed on success, so an interrupted run cannot
    leave a half-written file that a later step mistakes for a complete one.
    """
    with zipfile.ZipFile(archive) as zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        print(f"[fetch] {archive.name}: {len(infos)} member(s), "
              f"{sum(i.file_size for i in infos)/2**30:.2f} GiB uncompressed", flush=True)
        for info in infos:
            target = dest / info.filename
            if target.exists():
                raise SystemExit(
                    f"[fetch] REFUSING: {target.name} already exists. Extraction never "
                    f"overwrites; move or remove the existing file deliberately."
                )
            target.parent.mkdir(parents=True, exist_ok=True)
            partial = target.with_suffix(target.suffix + ".partial")
            started = time.monotonic()
            written = 0
            try:
                with zf.open(info) as src, partial.open("wb") as out:
                    while chunk := src.read(CHUNK):
                        out.write(chunk)
                        written += len(chunk)
                    out.flush()
                    os.fsync(out.fileno())
            except Exception:
                # Leave everything already extracted: a partial member is discarded, but a
                # resumable run needs the completed members and the archive.
                partial.unlink(missing_ok=True)
                raise
            if written != info.file_size:
                partial.unlink(missing_ok=True)
                raise SystemExit(
                    f"[fetch] {info.filename}: wrote {written} bytes but the archive declares "
                    f"{info.file_size}. Refusing to keep it."
                )
            partial.replace(target)
            elapsed = time.monotonic() - started
            if progress:
                rate = written / 2**20 / max(elapsed, 1e-9)
                print(f"[fetch]   {info.filename}  {written/2**20:8.1f} MiB  "
                      f"{elapsed:6.1f}s  {rate:6.1f} MiB/s", flush=True)
            yield info.filename, written, elapsed


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dest", type=Path, default=DEFAULT_DEST)
    ap.add_argument("--revision", default=PINNED_REVISION)
    ap.add_argument("--keep-zip", action="store_true",
                    help="retain the archive after extraction (default: delete)")
    ap.add_argument("--allow-repo-volume", action="store_true",
                    help="permit a destination on the repository's own volume")
    ap.add_argument("--margin-gib", type=float, default=SAFETY_MARGIN_BYTES / 2**30)
    ap.add_argument("--manifest", type=Path, default=None)
    ap.add_argument("--skip-extract", action="store_true",
                    help="download and verify only; measure the archive without extracting")
    args = ap.parse_args()

    dest = args.dest.resolve()
    tree = hub_tree(args.revision)
    if TARGET_ARCHIVE not in tree:
        raise SystemExit(f"[fetch] {TARGET_ARCHIVE} absent from {REPO_ID} at {args.revision}")
    entry = tree[TARGET_ARCHIVE]
    archive_bytes = int(entry["size"])
    upstream_sha256 = entry["lfs_oid_sha256"]

    # Projection only: decides whether to start. Never reported as a result.
    projection = int(archive_bytes * (11178182420 / 2593425203))

    refuse_repo_volume(dest, REPO_ROOT, args.allow_repo_volume)
    dest.mkdir(parents=True, exist_ok=True)
    plan = plan_space(dest, archive_bytes, projection, int(args.margin_gib * 2**30))
    print(f"[fetch] destination {dest} on {plan['destination_volume']}")
    print(f"[fetch] free {plan['free_before']/2**30:.1f} GiB; peak need "
          f"{plan['peak_required_bytes']/2**30:.1f} GiB "
          f"(archive {archive_bytes/2**30:.1f} + projected extraction "
          f"{projection/2**30:.1f}); margin after peak "
          f"{plan['free_after_projected']/2**30:.1f} GiB "
          f"({plan['margin_after_peak_fraction']*100:.0f}% of the volume)", flush=True)

    manifest_path = args.manifest or (dest / "win32_train_manifest.json")
    archive = dest / TARGET_ARCHIVE

    dl_started = time.monotonic()
    if archive.exists() and archive.stat().st_size == archive_bytes:
        print(f"[fetch] {TARGET_ARCHIVE} already present at the published size", flush=True)
    else:
        if archive.exists():
            print(f"[fetch] resuming a partial {archive.stat().st_size/2**30:.2f} GiB archive",
                  flush=True)
        url = (f"https://huggingface.co/datasets/{REPO_ID}/resolve/"
               f"{args.revision}/{TARGET_ARCHIVE}")
        resume_download(url, archive, archive_bytes)
    download_seconds = time.monotonic() - dl_started

    integrity = verify_against_upstream(archive, upstream_sha256)

    members: list[dict[str, Any]] = []
    extraction_seconds = 0.0
    if not args.skip_extract:
        ex_started = time.monotonic()
        try:
            for name, written, secs in stream_extract(archive, dest):
                members.append({"name": name, "bytes": written, "seconds": round(secs, 2)})
        except Exception as exc:
            print(f"[fetch] EXTRACTION FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
            print(f"[fetch] {len(members)} member(s) extracted and kept; "
                  f"{archive.name} retained for a resumed run.", file=sys.stderr)
            return 3
        extraction_seconds = time.monotonic() - ex_started

    extracted_bytes = sum(p.stat().st_size for p in dest.glob("*.jsonl"))
    peak_free_observed = free_bytes(dest)

    removed_bytes = 0
    if not args.keep_zip and archive.exists() and not args.skip_extract:
        removed_bytes = archive.stat().st_size
        archive.unlink()
        print(f"[fetch] removed archive, reclaimed {removed_bytes/2**30:.2f} GiB", flush=True)

    manifest = {
        "source": f"https://huggingface.co/datasets/{REPO_ID}",
        "repo_id": REPO_ID,
        "revision": args.revision,
        "subtype": "Win32",
        "split": "train",
        "purpose": (
            "Training-corpus suitability assessment only. No model is trained in this "
            "sprint; see docs/ml/WIN32_TRAINING_READINESS.md."
        ),
        "archive": TARGET_ARCHIVE,
        "archive_bytes": archive_bytes,
        "integrity": integrity,
        "storage_plan": plan,
        "measured": {
            "download_seconds": round(download_seconds, 2),
            "extraction_seconds": round(extraction_seconds, 2),
            "extracted_bytes": extracted_bytes,
            "extracted_gib": round(extracted_bytes / 2**30, 3),
            "extraction_ratio_measured": round(extracted_bytes / archive_bytes, 4),
            "projected_ratio_used_for_planning": round(projection / archive_bytes, 4),
            "members": len(members),
            "free_after_extraction": peak_free_observed,
            "archive_removed": removed_bytes,
        },
        "members": members,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[fetch] manifest -> {manifest_path}")
    print(f"[fetch] extracted {extracted_bytes:,} B "
          f"({manifest['measured']['extraction_ratio_measured']:.3f}x archive) in "
          f"{extraction_seconds/60:.1f} min")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
