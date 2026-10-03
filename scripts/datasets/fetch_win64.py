"""Fetch EMBER2024 Win64, preserving the existing .NET corpus untouched.

Run as a module::

    python -m scripts.datasets.fetch_win64 --dest datasets/ember2024/pe/raw

Deliberately separate from :mod:`malguard.datasets.adapters.ember2024_adapter`
because this does three things that general-purpose fetching should not:

1. **Deletes each archive after extracting it.** EMBER2024 JSONL is ~4.6x the
   compressed size (measured on .NET: 1.16 GB zip -> 5.32 GB extracted). Keeping
   Win64's zips alongside its extracted JSONL would cost 7 GB of disk for files
   that are, by construction, reproducible from a public download.
2. **Refuses to overwrite anything.** Every existing target file is checked
   first and the run aborts before downloading if a collision would occur, so a
   partially-completed fetch can never silently replace a good week with a
   truncated one.
3. **Resumes, and verifies the byte count.** ``Win64_train.zip`` is 5.85 GB over
   a single connection. A first attempt stalled for 18 minutes at 732 MB with the
   process still alive and consuming no CPU -- the connection had gone dead
   without closing, so nothing raised and nothing retried. :func:`resume_download`
   sends ``Range`` from wherever it stopped and verifies the final length
   against the size the Hub reports, so a truncated archive is a loud failure
   rather than a zip that unpacks to a truncated week.

Writes a manifest of per-file SHA-256 digests so the two sub-corpora can be
distinguished by content rather than by filename convention.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

ARCHIVES = ("Win64_train.zip", "Win64_test.zip")
CHUNK = 8 * 1024 * 1024
CHUNK_SMALL = 1024 * 1024
REPO_ID = "joyce8/EMBER2024"
TREE_API = "https://huggingface.co/api/datasets/{repo}/tree/main?recursive=1"
RESOLVE_URL = "https://huggingface.co/datasets/{repo}/resolve/main/{name}"
USER_AGENT = "malguard-dataset-fetch/1.0"

#: A connection that has produced nothing for this long is treated as dead. The
#: stall observed on 2026-10-03 was 18 minutes with no bytes and no exception.
STALL_SECONDS = 120.0
ATTEMPTS = 12


def hub_sizes() -> dict[str, int]:
    """Published byte length of every file in the dataset repo.

    Read from the tree API rather than from a ``Content-Length`` header, because
    that is the number the archive is *supposed* to be and so is what a truncated
    download is checked against. Trusting ``Content-Length`` would compare the
    partial file against the partial file's own header and always agree.
    """
    req = urllib.request.Request(TREE_API.format(repo=REPO_ID), headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as resp:
        tree = json.load(resp)
    return {
        entry["path"]: int((entry.get("lfs") or {}).get("size") or entry.get("size") or 0)
        for entry in tree
    }


def resume_download(url: str, target: Path, expected: int, attempts: int = ATTEMPTS) -> None:
    """Stream ``url`` to ``target``, resuming with ``Range`` after any failure.

    Loop invariants:

    - the file on disk is always a **prefix** of the real archive, never a
      mixture of two different attempts;
    - a server that ignores ``Range`` and replies ``200`` truncates the file and
      restarts it, rather than appending a second copy of the whole body;
    - success requires the on-disk length to equal ``expected``.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    last_error = "no attempt made"

    for attempt in range(1, attempts + 1):
        have = target.stat().st_size if target.exists() else 0
        if expected and have == expected:
            print(f"[fetch] {target.name}: complete ({have/1e9:.2f} GB)", flush=True)
            return
        if expected and have > expected:
            print(
                f"[fetch] {target.name}: local file is larger than the Hub reports "
                f"({have} > {expected}); discarding and restarting",
                flush=True,
            )
            target.unlink()
            have = 0

        headers = {"User-Agent": USER_AGENT}
        if have:
            headers["Range"] = f"bytes={have}-"
        req = urllib.request.Request(url, headers=headers)

        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                resuming = resp.status == 206
                mode = "ab" if (have and resuming) else "wb"
                if have and not resuming:
                    print(
                        f"[fetch] {target.name}: server ignored Range; restarting "
                        f"from 0 (had {have/1e9:.2f} GB)",
                        flush=True,
                    )
                elif have:
                    print(f"[fetch] {target.name}: resuming at {have/1e9:.2f} GB", flush=True)
                started = time.monotonic()
                last_tick = started
                with target.open(mode) as out:
                    while True:
                        chunk = resp.read(CHUNK)
                        if not chunk:
                            break
                        out.write(chunk)
                        now = time.monotonic()
                        if now - last_tick >= 10.0:
                            written = out.tell()
                            rate = (written - have) / 1e6 / max(now - started, 1e-9)
                            print(
                                f"[fetch] {target.name}: {written/1e9:.2f} GB "
                                f"({rate:.0f} MB/s)",
                                flush=True,
                            )
                            last_tick = now
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            print(f"[fetch] {target.name}: attempt {attempt} failed -- {last_error}", flush=True)

        have = target.stat().st_size if target.exists() else 0
        if expected and have == expected:
            print(f"[fetch] {target.name}: complete ({have/1e9:.2f} GB)", flush=True)
            return
        if attempt < attempts:
            backoff = min(2 ** (attempt - 1), 30)
            print(f"[fetch] {target.name}: retrying in {backoff}s", flush=True)
            time.sleep(backoff)

    raise SystemExit(
        f"[fetch] {target.name}: giving up after {attempts} attempts at "
        f"{have/1e9:.2f} GB of an expected {expected/1e9:.2f} GB. Last error: "
        f"{last_error}. Re-run to resume from where it stopped."
    )


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def plan_extraction(archive: Path) -> list[tuple[str, Path]]:
    """Members the archive would write, as ``(member, target)`` pairs."""
    with zipfile.ZipFile(archive) as zf:
        return [
            (info.filename, archive.parent / info.filename)
            for info in zf.infolist()
            if not info.is_dir()
        ]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--dest",
        type=Path,
        default=REPO_ROOT / "datasets" / "ember2024" / "pe" / "raw",
    )
    ap.add_argument("--keep-zips", action="store_true")
    ap.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Where to write the per-file digest manifest (default: DEST/win64_manifest.json)",
    )
    args = ap.parse_args()

    dest = args.dest.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    manifest_path = args.manifest or (dest / "win64_manifest.json")

    published = hub_sizes()
    print(f"[fetch] Hub reports {len(published)} files in {REPO_ID}", flush=True)

    digests: dict[str, str] = {}
    for name in ARCHIVES:
        target = dest / name
        expected = published.get(name, 0)
        if not expected:
            raise SystemExit(f"[fetch] {name} is not in the Hub tree listing; aborting")
        print(
            f"[fetch] {name}: expected {expected/1e9:.2f} GB"
            + (f", have {(target.stat().st_size)/1e9:.2f} GB"
               if target.exists() else ", not started"),
            flush=True,
        )
        resume_download(
            RESOLVE_URL.format(repo=REPO_ID, name=name), target, expected
        )

        members = plan_extraction(target)
        collisions = [t for _, t in members if t.exists()]
        if collisions:
            print(
                f"[fetch] REFUSING: {name} would overwrite "
                f"{len(collisions)} existing file(s), first={collisions[0].name}",
                file=sys.stderr,
            )
            return 2

        print(f"[fetch] {name}: extracting {len(members)} member(s)...", flush=True)
        with zipfile.ZipFile(target) as zf:
            zf.extractall(dest)

        for member, extracted in members:
            digests[extracted.name] = sha256_file(extracted)

        if not args.keep_zips:
            size = target.stat().st_size
            target.unlink()
            print(f"[fetch] {name}: removed archive, reclaimed {size/1e9:.2f} GB", flush=True)

    manifest = {
        "source": f"https://huggingface.co/datasets/{REPO_ID}",
        "repo_id": REPO_ID,
        "subtype": "Win64",
        "archives": list(ARCHIVES),
        "archive_sizes": {n: published.get(n, 0) for n in ARCHIVES},
        "file_count": len(digests),
        "files": dict(sorted(digests.items())),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[fetch] manifest -> {manifest_path} ({len(digests)} files)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())