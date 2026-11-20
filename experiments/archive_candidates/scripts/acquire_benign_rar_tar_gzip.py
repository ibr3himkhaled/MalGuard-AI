"""Acquire benign RAR, TAR, and GZIP samples for training remaining formats."""

from __future__ import annotations

import gzip
import json
import shutil
import sys
import tarfile
import time
import urllib.request
from pathlib import Path
from typing import Any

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
    """Extract the inner TAR stream from a .tar.gz file as a standalone .tar."""
    try:
        with gzip.open(targz_path, "rb") as gz:
            data = gz.read()
        dest_tar.write_bytes(data)
        return True
    except Exception as e:
        print(f"  TAR extraction failed: {e}")
        return False


def main() -> int:
    # ---- Get benign TAR from existing .tar.gz ----
    targz = ROOT / "gzip" / "benign" / "1.14.4.tar.gz"
    if targz.exists():
        tar_dest = ROOT / "tar" / "benign" / "apache-subversion-1.14.4.tar"
        tar_dest.parent.mkdir(parents=True, exist_ok=True)
        if extract_tar_from_targz(targz, tar_dest):
            print(f"Extracted TAR: {tar_dest.name} ({tar_dest.stat().st_size} bytes)")
        else:
            print("TAR extraction failed")

    # ---- Download more GitHub source archives as GZIP samples ----
    gzip_dest = ROOT / "gzip" / "benign"
    gzip_dest.mkdir(parents=True, exist_ok=True)

    github_sources = [
        {"name": "apache-maven-targz", "url": "https://github.com/apache/maven/archive/refs/tags/maven-3.9.9.tar.gz"},
        {"name": "apache-ant-targz", "url": "https://github.com/apache/ant/archive/refs/tags/rel1_10_15.tar.gz"},
        {"name": "apache-tomcat-targz", "url": "https://github.com/apache/tomcat/archive/refs/tags/tomcat-10.1.20.tar.gz"},
    ]

    for src in github_sources:
        dest = gzip_dest / Path(src["url"]).name
        if not dest.exists():
            try:
                download(src["url"], dest)
                print(f"Downloaded GZIP: {dest.name} ({dest.stat().st_size} bytes)")
            except Exception as e:
                print(f"  {src['name']}: DOWNLOAD FAILED: {e}")
        else:
            print(f"  {src['name']}: already on disk")

    # ---- Try to find RAR samples on GitHub ----
    rar_dest = ROOT / "rar" / "benign"
    rar_dest.mkdir(parents=True, exist_ok=True)

    # Try some known GitHub repos with .rar releases
    rar_sources = [
        # Try Apache projects that might have .rar archives
        {"name": "apache-lucene-rar", "url": "https://github.com/apache/lucene/archive/refs/tags/lucene-9.10.0.tar.gz"},  # not RAR, skip
    ]

    print("\nRAR benign samples: No public GitHub source found with .rar releases.")
    print("RAR is proprietary; few open-source projects distribute .rar files.")
    print("Will need to find alternative benign RAR source or report RAR as static-only.")

    # ---- Summary ----
    print("\n=== Benign sample counts ===")
    for fmt in ["zip", "rar", "7z", "tar", "gzip"]:
        benign_dir = ROOT / fmt / "benign"
        if benign_dir.exists():
            count = len(list(benign_dir.glob("*.*")))
            print(f"  {fmt}: {count} benign samples")
        else:
            print(f"  {fmt}: 0 benign samples")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
