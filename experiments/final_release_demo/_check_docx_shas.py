"""Spot-check DOCX Table 17 model SHA-256 claims against the production sidecars."""
import json
from pathlib import Path

REPO = Path(r"D:\MalGuard")
CLAIMS = {
    "win32": ("models/win32_candidate_v0.3.0.json", "2b7faaf7e906d0d998230bfe006fd1d17f9edafb549499e87862502aa6f82292"),
    "win64": ("models/win64_candidate_v0.3.0.json", "8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa"),
    "elf": ("models/elf_candidate_v0.2.0.json", "a6005b2f5d9ea0b70271d96bbe5c46e933ce931e73eb7b308aa1c9ebf4ebe546"),
    "universal_xgboost": ("models/xgboost_v1.0.json", "a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8"),
    "apk_preserved": (
        "experiments/apk_candidate/v030/apk_candidate_v0.3.0.json",
        "ee9cd1f4250acced49ca314c2f755468fe95659e1b353d9ef99964b414c16a26",
    ),
    "apk_active": (
        "experiments/apk_candidate_v0.3.0.json",
        "ee9cd1f4250acced49ca314c2f755468fe95659e1b353d9ef99964b414c16a26",
    ),
    "powershell": (
        "experiments/exp-009-script-model/powershell_candidate_v0.1.0.json",
        "c362608873cf754dbbf2d73ec41167eabb6085df9b68ff8e08810bf55d6e7fc2",
    ),
}

import hashlib


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def artifact_sha(meta_path: Path) -> str | None:
    meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
    art = meta_path.with_suffix(".joblib")
    if art.exists():
        return sha256_file(art)
    return None


for label, (rel, claimed) in CLAIMS.items():
    p = REPO / rel
    if not p.exists():
        print(f"{label:18s} sidecar absent: {rel}")
        continue
    actual = artifact_sha(p)
    if actual is None:
        print(f"{label:18s} sidecar present, artifact file absent (service may store elsewhere): {rel}")
        continue
    state = "MATCH" if actual == claimed else "MISMATCH"
    print(f"{label:18s} {state}  claimed={claimed[:16]}…  actual={actual[:16]}…")
