"""Try to get more benign GZIP/TAR samples and find benign RAR samples."""

from __future__ import annotations

import gzip
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

REPO = Path("D:/MalGuard").resolve()
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

ROOT = Path("E:/MalGuard_Datasets/Archive_Research").resolve()


def download(url: str, dest: Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "MalGuard-Research/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as out:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)


def extract_tar_from_targz(targz_path: Path, dest_tar: Path) -> bool:
    try:
        with gzip.open(targz_path, "rb") as gz:
            data = gz.read()
        dest_tar.write_bytes(data)
        return True
    except Exception as e:
        print(f"  TAR extraction failed: {e}")
        return False


def main() -> int:
    # ---- More GitHub source archives as GZIP samples ----
    gzip_dest = ROOT / "gzip" / "benign"
    gzip_dest.mkdir(parents=True, exist_ok=True)
    tar_dest = ROOT / "tar" / "benign"
    tar_dest.mkdir(parents=True, exist_ok=True)

    sources = [
        {"name": "apache-httpd", "url": "https://github.com/apache/httpd/archive/refs/tags/2.4.62.tar.gz"},
        {"name": "apache-apr", "url": "https://github.com/apache/apr/archive/refs/tags/1.7.4.tar.gz"},
        {"name": "apache-apr-util", "url": "https://github.com/apache/apr-util/archive/refs/tags/1.6.1.tar.gz"},
    ]

    for src in sources:
        dest = gzip_dest / Path(src["url"]).name
        if not dest.exists():
            try:
                download(src["url"], dest)
                print(f"Downloaded GZIP: {dest.name} ({dest.stat().st_size} bytes)")
                # Extract inner TAR
                tar_name = Path(src["url"]).name.replace(".tar.gz", ".tar")
                tar_path = tar_dest / tar_name
                if not tar_path.exists():
                    if extract_tar_from_targz(dest, tar_path):
                        print(f"  Extracted TAR: {tar_path.name} ({tar_path.stat().st_size} bytes)")
            except Exception as e:
                print(f"  {src['name']}: DOWNLOAD FAILED: {e}")
        else:
            print(f"  {src['name']}: already on disk")

    # ---- Try to find benign RAR samples ----
    print("\n--- Searching for benign RAR samples ---")
    # Try some known sources
    rar_candidates = [
        # Try WinRAR itself (old versions sometimes available as .rar)
        # Try some GitHub repos
    ]

    # Try GitHub API search for .rar files
    try:
        req = urllib.request.Request(
            "https://api.github.com/search/code?q=extension:rar+filename:.rar",
            headers={"User-Agent": "MalGuard-Research/1.0", "Accept": "application/vnd.github.v3+json"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            print(f"GitHub code search status: {resp.status}")
    except Exception as e:
        print(f"GitHub code search failed: {e}")

    # ---- Summary ----
    print("\n=== Benign sample counts ===")
    for fmt in ["zip", "rar", "7z", "tar", "gzip"]:
        benign_dir = ROOT / fmt / "benign"
        if benign_dir.exists():
            count = len(list(benign_dir.glob("*.*")))
            print(f"  {fmt}: {count} benign samples")
        else:
            print(f"  {fmt}: 0 benign samples")

    print("\n=== Malicious sample counts ===")
    import json
    for fmt in ["zip", "rar", "7z", "tar", "gzip"]:
        manifest = ROOT / fmt / f"{fmt}_manifest.jsonl"
        if manifest.exists():
            rows = [json.loads(l) for l in manifest.read_text().splitlines() if l.strip()]
            mal = sum(1 for r in rows if r.get("label") != "benign")
            print(f"  {fmt}: {mal} malicious samples")
        else:
            print(f"  {fmt}: 0 malicious samples")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
