"""Selective benign PPTX collection from HF Forceless/Zenodo10K.

Picks the cc-by-4.0 subtree (825 files, clearly licensed), prioritizes smaller
presentations to fit the corpus, validates each download is really a
presentationml OOXML package, dedupes by sha256, appends a manifest row with
license metadata. Files land outside the repo on E:.
"""
from __future__ import annotations

import hashlib
import io
import json
import time
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

DATA = Path(r"E:\MalGuard-Data\powerpoint")
BENIGN = DATA / "benign"
MAN = DATA / "manifests" / "zenodo_manifest.jsonl"
TREE = ("https://huggingface.co/api/datasets/Forceless/Zenodo10K/"
        "tree/main/pptx?recursive=true")
LICENSE = "cc-by-4.0"
TARGET = 1500          # attempt up to this many downloads
MAX_BYTES = 8 * 1024 * 1024   # skip monster decks early


def fetch(url: str, timeout: int = 180) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "MalGuard-research"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def is_presentationml(b: bytes) -> bool:
    if not b.startswith(b"PK\x03\x04"):
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(b)) as zf:
            names = zf.namelist()
            if "[Content_Types].xml" not in names:
                return False
            ct = zf.read("[Content_Types].xml")
            return (b"presentationml" in ct
                    or any(n.startswith("ppt/") for n in names))
    except Exception:
        return False


def main() -> None:
    BENIGN.mkdir(parents=True, exist_ok=True)
    tree = json.load(urllib.request.urlopen(
        urllib.request.Request(TREE, headers={"User-Agent": "x"}), timeout=120))
    files = [e for e in tree if e["type"] == "file"
             and e["path"].split("/")[1] == LICENSE]
    files.sort(key=lambda e: e.get("lfs", {}).get("size") or e["size"])
    print(f"{LICENSE} files: {len(files)}")

    done: set[str] = set()
    if MAN.exists():
        for line in MAN.read_text(encoding="utf-8").splitlines():
            try:
                done.add(json.loads(line)["sha256"])
            except Exception:
                pass
    print("already done:", len(done))

    stored = 0
    for e in files:
        if stored >= TARGET or len(done) >= TARGET:
            break
        size = e.get("lfs", {}).get("size") or e["size"]
        if size > MAX_BYTES:
            continue
        url = ("https://huggingface.co/datasets/Forceless/Zenodo10K/resolve/main/"
               + urllib.request.quote(e["path"]))
        try:
            b = fetch(url)
        except Exception as exc:  # noqa: BLE001
            with open(DATA / "manifests" / "zenodo_failures.log", "ab") as fh:
                fh.write(f"{e['path']}\t{type(exc).__name__}: {exc}\n".encode())
            time.sleep(1)
            continue
        time.sleep(0.1)
        if not is_presentationml(b):
            continue
        h = hashlib.sha256(b).hexdigest()
        if h in done:
            continue
        rec = {
            "sha256": h,
            "hf_path": e["path"],
            "original_name": Path(e["path"]).name,
            "source": "HF Forceless/Zenodo10K",
            "source_url": url,
            "downloaded_utc": datetime.now(timezone.utc).isoformat(),
            "bytes": len(b),
            "label": "benign",
            "label_source": "Zenodo open-access research repository corpus "
                            "(public scholarly presentations)",
            "label_confidence": "high (public archive presentations, "
                                "not adversarial)",
            "license": "CC BY 4.0",
            "duplicate": False,
            "processing_status": "stored",
        }
        (BENIGN / f"zenodo_{h[:32]}.pptx").write_bytes(b)
        with open(MAN, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
        done.add(h)
        stored += 1
        if stored % 50 == 0:
            print(f"stored {stored}", flush=True)
    print("session stored:", stored)


if __name__ == "__main__":
    main()
