"""Download more benign GZIP and TAR samples from GitHub source archives."""

from __future__ import annotations

import gzip
import sys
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
    gzip_dest = ROOT / "gzip" / "benign"
    gzip_dest.mkdir(parents=True, exist_ok=True)
    tar_dest = ROOT / "tar" / "benign"
    tar_dest.mkdir(parents=True, exist_ok=True)

    sources = [
        {"name": "apache-commons-lang", "url": "https://github.com/apache/commons-lang/archive/refs/tags/lang-3.14.0.tar.gz", "fmt": "gzip"},
        {"name": "apache-commons-io", "url": "https://github.com/apache/commons-io/archive/refs/tags/commons-io-2.15.1.tar.gz", "fmt": "gzip"},
        {"name": "apache-mina", "url": "https://github.com/apache/mina/archive/refs/tags/2.1.6.tar.gz", "fmt": "gzip"},
        {"name": "apache-httpclient", "url": "https://github.com/apache/httpclient/archive/refs/tags/5.3.1.tar.gz", "fmt": "gzip"},
        {"name": "apache-logging", "url": "https://github.com/apache/logging-log4j2/archive/refs/tags/log4j-2.23.1.tar.gz", "fmt": "gzip"},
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

    # ---- Summary ----
    print("\n=== Updated benign sample counts ===")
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
