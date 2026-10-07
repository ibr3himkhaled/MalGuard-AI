"""Download the Contagio ``16800 clean + 11960 malicious`` umbrella zip.

The archive is the corpus linked by the Contagio blog post
``contagiodump.blogspot.com/2013/03/16800-clean-and-11960-malicious-files.html``
(the two-source plan for the v0.2 document-malware dataset). It contains 16
nested archives whose names carry explicit clean/malware labels.

Usage::

    python scripts/datasets/fetch_contagio_documents.py          # download if missing
    python scripts/datasets/fetch_contagio_documents.py --verify  # re-hash and check

Everything in the archive is read as data only; nested archives are never
extracted, opened, rendered or executed. The default download location is the
git-ignored ``datasets/contagio_documents/raw/`` directory.
"""
import hashlib
import pathlib
import ssl
import sys
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
URL = "https://www.dropbox.com/sh/t8qak9zwfg45hva/AACxqfaDj05GPIOFqiDGZDhxa?dl=1"
DEST = REPO_ROOT / "datasets" / "contagio_documents" / "raw"
FILENAME = "contagio_16800_clean_11960_malicious.zip"
# sha256 of the 1,152,969,495-byte archive retrieved on 2026-10-07 (verified).
EXPECTED_SHA256 = "8a4dcc72c10219261ad8d41055b4236fd039c79b45cd3367bca7d42d3f3f7040"
EXPECTED_BYTES = 1_152_969_495
UA = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) research-corpus-validation",
}


def sha256_of(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    verify_only = "--verify" in sys.argv
    DEST.mkdir(parents=True, exist_ok=True)
    dest = DEST / FILENAME

    if verify_only or (dest.exists() and dest.stat().st_size == EXPECTED_BYTES):
        if not dest.exists():
            print(f"not present: {dest}")
            return 1
        digest = sha256_of(dest)
        ok = digest == EXPECTED_SHA256 and dest.stat().st_size == EXPECTED_BYTES
        print(f"sha256={digest} bytes={dest.stat().st_size} ok={ok}")
        return 0 if ok else 1

    ctx = ssl._create_unverified_context()
    req = urllib.request.Request(URL, headers=UA)
    print(f"downloading to {dest}")
    total = 0
    with urllib.request.urlopen(req, timeout=600, context=ctx) as resp:
        print("content-length:", resp.headers.get("Content-Length"))
        with open(dest, "wb") as fh:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                fh.write(chunk)
                total += len(chunk)
                if total % (64 << 20) < (1 << 20):
                    print(f"  {total / 1e6:.0f} MB", flush=True)
    print("done", f"{total} bytes")
    if total != EXPECTED_BYTES:
        print(f"WARNING: byte count {total} != expected {EXPECTED_BYTES}")
        return 1
    digest = sha256_of(dest)
    print(f"sha256={digest} matches_expected={digest == EXPECTED_SHA256}")
    return 0 if digest == EXPECTED_SHA256 else 1


if __name__ == "__main__":
    raise SystemExit(main())
