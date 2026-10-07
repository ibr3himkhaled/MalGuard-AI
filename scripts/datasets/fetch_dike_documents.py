"""Fetch and verify the DikeDataset document (OLE) subset for the malware sprint.

    python -m scripts.datasets.fetch_dike_documents

What this sprint uses from DikeDataset
--------------------------------------
DikeDataset (https://github.com/iosifache/DikeDataset, MIT license, commit
``5200762e5db1d33b77a125a6964fed49b3c2dd2d``) is a labeled benign/malicious
corpus of PE and OLE files. This sprint uses **only the OLE document subset**
(``files/benign/*.ole`` and ``files/malware/*.ole``); the PE half is never
downloaded.

The checkout is a *partial, blob-less* git clone that fetches only the
``*.ole`` blobs under ``files/benign`` and ``files/malware`` plus the label
CSVs, LICENSE and README (sparse-checkout with ``--filter=blob:none``), so the
~500 MB of document samples are pulled without the ~thousands of PE files.

Provenance (from the dataset README, quoted in PROVENANCE.json):
- **malicious**: 12 monthly MalwareBazaar archives (CC0), filtered to the
  Office extensions ``.doc .docx .docm .xls .xlsx .xlsm .ppt .pptx .pptm``;
  ``malice`` is a weighted VirusTotal-vote score (Dike's formula, ratio 2).
- **benign**: 100 files manually downloaded from random DuckDuckGo searches
  (``filetype:doc`` etc.); malice and family memberships explicitly set to 0 by
  the dataset author.
- every file is renamed to its content SHA-256, and OLE files were re-extended
  ``.ole`` -- so **the filename is a self-verifying content hash**, which this
  script asserts for every sample.

The script (re)verifies and writes ``datasets/dike_ole/PROVENANCE.json``. It
never writes, opens, renders or executes any document content.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CLONE = REPO_ROOT / "datasets" / "dike_ole"
REMOTE = "https://github.com/iosifache/DikeDataset.git"
PINNED_REF = "5200762e5db1d33b77a125a6964fed49b3c2dd2d"

DATASET_NAME = "DikeDataset (document/OLE subset)"
DATASET_URL = "https://github.com/iosifache/DikeDataset"
DATASET_LICENSE = (
    "MIT (repository LICENSE, (c) 2021 Iosif George-Andrei); the malicious "
    "samples originate from MalwareBazaar (CC0) and the benign samples from "
    "public DuckDuckGo search results (individual provenance of those 100 "
    "files is not published by the dataset; per-sample malice is author-set 0). "
    "Samples are malware corpora; handle under malware-handling policy."
)

LABEL_DEFINITION = {
    "malicious": (
        "file present in the dataset's files/malware/ folder. The dataset built this set "
        "from 12 monthly MalwareBazaar archives filtered to Office extensions "
        "(.doc/.docx/.docm/.xls/.xlsx/.xlsm/.ppt/.pptx/.pptm); malice is a "
        "weighted VirusTotal-vote score (formula ratio 2, see README). The "
        "folder membership is the explicit binary class used here; the malice "
        "score is recorded per sample as provenance and is not relabeled."
    ),
    "benign": (
        "file present in the dataset's files/benign/ folder. The dataset built "
        "this set from 100 files manually downloaded from random DuckDuckGo "
        "searches (e.g. filetype:doc); malice and family memberships were "
        "explicitly set to 0 by the dataset author. This sprint records that "
        "provenance and its limits on the record rather than inferring benign "
        "status on its own."
    ),
}

FETCH_STEPS = {
    "step1": f"git init && git remote add origin {REMOTE}",
    "step2": "git fetch --depth 1 --filter=blob:none origin main",
    "step3": (
        'git sparse-checkout set --no-cone "files/benign/*.ole" '
        '"files/malware/*.ole" "labels/*.csv" "others/vt_data.csv" '
        '"LICENSE" "README.md"'
    ),
    "step4": "git checkout main",
}


def log(message: str) -> None:
    print(message, flush=True)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _label_rows(csv_path: Path) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    lines = csv_path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not lines:
        return rows
    header = [h.strip() for h in lines[0].split(",")]
    for line in lines[1:]:
        if not line.strip():
            continue
        values = [v.strip() for v in line.split(",")]
        rows.append(dict(zip(header, values)))
    return rows


def verify_clone(clone: Path, *, full_digest: bool) -> dict[str, object]:
    if not (clone / "files" / "benign").is_dir() or not (
        clone / "files" / "malware"
    ).is_dir():
        raise SystemExit(
            f"DikeDataset document checkout not found under {clone}.\n"
            "Fetch it with:\n    python -m scripts.datasets.fetch_dike_documents"
        )

    ref = subprocess.run(
        ["git", "-C", str(clone), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    if ref != PINNED_REF:
        raise SystemExit(
            f"DikeDataset HEAD is {ref} but the sprint is pinned to {PINNED_REF}. "
            "A different commit changes the corpus; refuse to record provenance "
            "for a different dataset state."
        )

    identities: list[str] = []
    folders: dict[str, dict[str, object]] = {}
    labels_by_type: dict[str, list[dict[str, object]]] = {}
    for folder in ("benign", "malware"):
        label_digests: set[str] = set()
        files = sorted((clone / "files" / folder).glob("*.ole"))
        for f in files:
            data = f.read_bytes()
            digest = sha256_bytes(data)
            if f.stem != digest:
                raise SystemExit(
                    f"integrity failure: {f} is not named after its content "
                    f"sha256 ({digest}); the dataset's renaming contract is "
                    "violated and the sample must not be used"
                )
            code = 0 if folder == "benign" else 1
            identities.append(f"{code}:{digest}")
            label_digests.add(digest)
        labels = _label_rows(clone / "labels" / f"{folder}.csv")
        label_hashes = {str(r.get("hash", "")) for r in labels if r.get("hash")}
        on_disk = {f.stem for f in files}
        if not on_disk <= label_hashes:
            raise SystemExit(
                f"{folder}: {len(on_disk - label_hashes)} on-disk files are "
                "not in the label CSV; every sample must have an explicit label"
            )
        labels_by_type[folder] = labels
        folders[folder] = {
            "n_files": len(files),
            "bytes": sum(f.stat().st_size for f in files),
            "n_label_rows": len(labels),
            "labels_cover_all_files": True,
        }
        log(
            f"   {folder}: {len(files)} files, "
            f"{folders[folder]['bytes']:,} bytes, labels match"
        )

    report: dict[str, object] = {
        "dataset": DATASET_NAME,
        "source": DATASET_URL,
        "remote": REMOTE,
        "pinned_ref": PINNED_REF,
        "checked_out_ref": ref,
        "license": DATASET_LICENSE,
        "fetched_utc": datetime.now(timezone.utc).isoformat(),
        "subsets": folders,
        "label_definition": LABEL_DEFINITION,
        "label_rows": {
            k: {
                "rows": len(v),
                "malice_mean": (
                    sum(float(r.get("malice", 0) or 0) for r in v) / len(v)
                    if v
                    else 0.0
                ),
                "malice_min": min((float(r.get("malice", 0) or 0) for r in v), default=0.0),
                "malice_max": max((float(r.get("malice", 0) or 0) for r in v), default=0.0),
            }
            for k, v in labels_by_type.items()
        },
        "identity": (
            "raw-byte SHA-256; every file is named by its content hash by the "
            "dataset and this is asserted per file"
        ),
        "identity_digest": (
            hashlib.sha256(
                "\n".join(sorted(identities)).encode("utf-8")
            ).hexdigest()
            if full_digest
            else None
        ),
        "fetch_steps": FETCH_STEPS,
        "analysis_note": (
            "samples are downloaded as data and never executed, opened, "
            "rendered or evaluated; static byte inspection only"
        ),
    }
    return report


def main(argv: list[str] | None = None) -> int:
    clone = DEFAULT_CLONE
    full = "--full-digest" in (argv or sys.argv[1:])
    log(f"== verifying DikeDataset document checkout at {clone}")
    report = verify_clone(clone, full_digest=full)
    path = clone / "PROVENANCE.json"
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    log(f"   provenance: {path}")
    log("   total files: "
        f"{report['subsets']['benign']['n_files'] + report['subsets']['malware']['n_files']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
