"""Download the DikeDataset office (.ole) subset with static-only validation.

Files are stored in files/benign/ and files/malware/ with .ole extension
(original extensions lost). We recover the actual format later from OLE
directory stream names. Label evidence: directory label + labels/*.csv
malice confidence, joined by file hash stem.
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DATA = Path(r"E:\MalGuard-Data\powerpoint")
DIKE = DATA / "dike"
MANIFEST = DATA / "manifests" / "dike_manifest.jsonl"
RAW = "https://raw.githubusercontent.com/iosifache/DikeDataset/main/"
TREE_API = ("https://api.github.com/repos/iosifache/DikeDataset/"
            "git/trees/main?recursive=1")

CSV_URLS = {
    "benign": "https://raw.githubusercontent.com/iosifache/DikeDataset/main/labels/benign.csv",
    "malware": "https://raw.githubusercontent.com/iosifache/DikeDataset/main/labels/malware.csv",
}


def fetch(url: str, timeout: int = 120) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "MalGuard-research"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def labels() -> dict[str, dict]:
    out: dict[str, dict] = {}
    for cls, url in CSV_URLS.items():
        text = fetch(url).decode("utf-8", errors="replace")
        header = text.splitlines()[0]
        for line in text.splitlines()[1:]:
            parts = line.split(",")
            if not parts or not parts[0]:
                continue
            stem = parts[0].removesuffix(".ole")
            rec = {"class": cls, "csv_header": header}
            if len(parts) > 1:
                try:
                    rec["malice_confidence"] = float(parts[1])
                except ValueError:
                    rec["malice_raw"] = ",".join(parts[1:])
            if len(parts) > 2:
                rec["family"] = parts[2] if cls == "malware" else None
            out[stem] = rec
    return out


def main() -> None:
    DIKE.mkdir(parents=True, exist_ok=True)
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(TREE_API, headers={"User-Agent": "MalGuard-research"})
    tree = json.load(urllib.request.urlopen(req, timeout=60))
    paths = [e["path"] for e in tree["tree"] if e["path"].endswith(".ole")]
    lab = labels()
    print(f"{len(paths)} .ole files; labels for {len(lab)} stems")
    done: set[str] = set()
    if MANIFEST.exists():
        for line in MANIFEST.read_text(encoding="utf-8").splitlines():
            try:
                done.add(json.loads(line)["path"])
            except Exception:
                pass
    fails = 0
    for i, p in enumerate(paths, 1):
        if p in done:
            continue
        url = RAW + p
        for attempt in range(4):
            try:
                b = fetch(url)
                break
            except Exception as e:  # noqa: BLE001
                if attempt == 3:
                    with open(DATA / "manifests" / "dike_failures.log", "ab") as fh:
                        fh.write(f"{p}\t{type(e).__name__}: {e}\n".encode())
                    fails += 1
                    b = None
                    break
                time.sleep(2 + attempt * 3)
        if b is None:
            continue
        ok = b.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
        is_zip = b.startswith(b"PK\x03\x04")
        h = hashlib.sha256(b).hexdigest()
        stem = Path(p).stem
        labinfo = lab.get(stem, {})
        cls = p.split("/")[1]  # benign | malware
        rec = {
            "sha256": h,
            "path": p,
            "source": "DikeDataset (github.com/iosifache/DikeDataset)",
            "source_url": url,
            "downloaded_utc": datetime.now(timezone.utc).isoformat(),
            "bytes": len(b),
            "is_cfb": ok,
            "actual_format": "ole" if ok else ("zip" if is_zip else "other"),
            "label": "benign" if cls == "benign" else "malicious",
            "label_source": f"DikeDataset files/{cls}/ directory + labels CSV",
            "label_confidence": labinfo.get("malice_confidence"),
            "family": labinfo.get("family"),
            "license": "MIT (dataset repository)",
            "duplicate": False,
            "processing_status": "stored" if (ok or is_zip) else "bad_magic",
        }
        if ok:
            (DIKE / f"{h}.ole").write_bytes(b)
        elif is_zip:
            (DIKE / f"{h}.olezip").write_bytes(b)
        with open(MANIFEST, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
        if i % 50 == 0:
            print(f"{i}/{len(paths)} (fails={fails})")
        time.sleep(0.15)
    print("done. fails:", fails)


if __name__ == "__main__":
    main()
