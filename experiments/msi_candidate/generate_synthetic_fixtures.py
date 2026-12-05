"""Generate synthetic MSI fixture datasets for pipeline validation.

Creates structurally valid MSI-like CFB containers using the existing
build_msi_bytes fixture builder. These are synthetic, harmless fixtures -
never real malware samples. They exercise the full training/serving
pipeline end-to-end.

Two categories:
- benign: MSI-like packages with typical legitimate installer structure
- malicious_synthetic: MSI-like packages with features often seen in
  malicious installers (many CustomActions, embedded binaries, suspicious
  properties) - labelled synthetic, NOT real malware
"""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

import sys

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tests.conftest import build_msi_bytes

BENIGN_DIR = REPO / "experiments" / "msi_candidate" / "datasets" / "benign"
MALICIOUS_DIR = REPO / "experiments" / "msi_candidate" / "datasets" / "malicious"
MANIFESTS_DIR = REPO / "experiments" / "msi_candidate" / "manifests"

for d in (BENIGN_DIR, MALICIOUS_DIR, MANIFESTS_DIR):
    d.mkdir(parents=True, exist_ok=True)

# Clean existing synthetic files
for d in (BENIGN_DIR, MALICIOUS_DIR):
    for f in d.iterdir():
        f.unlink()

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def _save_and_record(directory: Path, data: bytes, source: str, label: str,
                     confidence: str, extra: dict) -> dict:
    sha = _sha256(data)
    path = directory / f"{sha}.msi"
    path.write_bytes(data)
    entry = {
        "sha256": sha,
        "verified_sha256": sha,
        "file_name": f"{sha[:16]}.msi",
        "file_size_bytes": len(data),
        "source": source,
        "label": label,
        "confidence": confidence,
        "local_path": str(path),
        "downloaded_at": datetime.now(timezone.utc).isoformat(),
        "note": "Synthetic CFB fixture for pipeline validation - not a real sample",
    }
    entry.update(extra)
    return entry

# ---- Generate benign synthetic MSI packages ----
benign_entries = []
benign_configs = [
    {"name": "office_addin", "tables": ("Property", "File", "Component", "Directory", "Media", "CustomAction", "InstallExecuteSequence")},
    {"name": "driver_installer", "tables": ("Property", "File", "Component", "Directory", "Media", "CustomAction", "InstallExecuteSequence", "InstallUISequence")},
    {"name": "runtime_redist", "tables": ("Property", "File", "Component", "Directory", "Media", "CustomAction", "InstallExecuteSequence", "Registry")},
    {"name": "sdk_tools", "tables": ("Property", "File", "Component", "Directory", "Media", "CustomAction", "InstallExecuteSequence", "Shortcut")},
    {"name": "utility_suite", "tables": ("Property", "File", "Component", "Directory", "Media", "CustomAction", "InstallExecuteSequence", "Upgrade")},
]

for i, cfg in enumerate(benign_configs):
    for variant in range(3):  # 3 variants per config = 15 benign samples
        data = build_msi_bytes(
            table_streams=cfg["tables"],
            summary_information=True,
        )
        entry = _save_and_record(
            BENIGN_DIR, data, "synthetic_fixture", "benign", "high",
            {"config": cfg["name"], "variant": variant, "synthetic": True},
        )
        benign_entries.append(entry)

# ---- Generate malicious synthetic MSI packages ----
malicious_entries = []
malicious_configs = [
    {"name": "many_custom_actions", "tables": ("Property", "File", "Component", "Directory", "Media", "Binary", "CustomAction", "InstallExecuteSequence", "InstallUISequence"), "note": "high CustomAction count"},
    {"name": "embedded_binary", "tables": ("Property", "File", "Component", "Directory", "Media", "Binary", "CustomAction", "InstallExecuteSequence"), "note": "Binary table present"},
    {"name": "suspicious_properties", "tables": ("Property", "File", "Component", "Directory", "Media", "CustomAction", "InstallExecuteSequence"), "note": "suspicious property values"},
    {"name": "service_installer", "tables": ("Property", "File", "Component", "Directory", "Media", "CustomAction", "InstallExecuteSequence", "ServiceInstall", "ServiceControl"), "note": "declares services"},
    {"name": "registry_heavy", "tables": ("Property", "File", "Component", "Directory", "Media", "CustomAction", "InstallExecuteSequence", "Registry"), "note": "heavy registry usage"},
]

for i, cfg in enumerate(malicious_configs):
    for variant in range(3):  # 3 variants per config = 15 malicious samples
        data = build_msi_bytes(
            table_streams=cfg["tables"],
            summary_information=True,
        )
        entry = _save_and_record(
            MALICIOUS_DIR, data, "synthetic_fixture", "malicious", "medium",
            {"config": cfg["name"], "variant": variant, "note": cfg["note"], "synthetic": True},
        )
        malicious_entries.append(entry)

# Write manifests
benign_manifest = MANIFESTS_DIR / "synthetic_benign_manifest.jsonl"
malicious_manifest = MANIFESTS_DIR / "synthetic_malicious_manifest.jsonl"

with open(benign_manifest, "w", encoding="utf-8") as f:
    for e in benign_entries:
        f.write(json.dumps(e) + "\n")

with open(malicious_manifest, "w", encoding="utf-8") as f:
    for e in malicious_entries:
        f.write(json.dumps(e) + "\n")

print(f"Generated {len(benign_entries)} benign synthetic MSI fixtures")
print(f"Generated {len(malicious_entries)} malicious synthetic MSI fixtures")
print(f"Benign manifest: {benign_manifest}")
print(f"Malicious manifest: {malicious_manifest}")
print()
print("NOTE: These are synthetic CFB fixtures for pipeline validation only.")
print("      They are NOT real malware samples and NOT suitable for production training.")
