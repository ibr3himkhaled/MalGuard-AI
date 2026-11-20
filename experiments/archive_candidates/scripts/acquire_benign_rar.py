"""Try to find benign RAR samples from various sources."""

from __future__ import annotations

import sys
import time
import urllib.request
from pathlib import Path

REPO = Path("D:/MalGuard").resolve()
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

ROOT = Path("E:/MalGuard_Documents/Archive_Research/rar/benign") if False else Path("E:/MalGuard_Datasets/Archive_Research/rar/benign")
ROOT.mkdir(parents=True, exist_ok=True)


def download(url: str, dest: Path) -> bool:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "MalGuard-Research/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp, open(dest, "wb") as out:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                out.write(chunk)
        return True
    except Exception as e:
        print(f"  FAILED {url}: {e}")
        return False


def main() -> int:
    # Try some potential benign RAR sources
    candidates = [
        # WinRAR self-extracting archive (contains .rar internally)
        # Try some old software distributions
        {"name": "7-Zip old rar", "url": "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-extra.rar"},
        {"name": "Some test rar", "url": "https://github.com/madler/zlib/archive/refs/tags/v1.3.1.tar.gz"},  # not rar, skip
    ]

    found = 0
    for src in candidates:
        dest = ROOT / Path(src["url"]).name
        if not dest.exists():
            if download(src["url"], dest):
                print(f"Downloaded: {dest.name} ({dest.stat().st_size} bytes)")
                found += 1
            else:
                print(f"  {src['name']}: failed")
        else:
            print(f"  {src['name']}: already on disk")
            found += 1

    print(f"\nTotal benign RAR samples: {len(list(ROOT.glob('*.rar')))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
