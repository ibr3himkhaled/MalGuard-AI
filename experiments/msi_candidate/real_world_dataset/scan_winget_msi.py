"""Scan WinGet manifests for MSI installer types."""
import os
import sys
import json
import hashlib
import yaml
from pathlib import Path

def safe_print(s):
    sys.stdout.buffer.write(str(s).encode('utf-8', errors='replace') + b'\n')
    sys.stdout.buffer.flush()

WINGET_MANIFESTS_DIR = Path("D:/MalGuard_Datasets/winget-pkgs/manifests")

if not WINGET_MANIFESTS_DIR.exists():
    safe_print(f"ERROR: WinGet manifests dir not found: {WINGET_MANIFESTS_DIR}")
    sys.exit(1)

msi_installers = []
total_manifests = 0
total_packages = 0

for manifest_file in sorted(WINGET_MANIFESTS_DIR.rglob("*.installer.yaml")):
    total_manifests += 1
    try:
        with open(manifest_file, 'r', encoding='utf-8') as f:
            manifest = yaml.safe_load(f)
    except Exception:
        continue
    
    if not isinstance(manifest, dict):
        continue
    
    package_id = manifest.get("PackageIdentifier", "")
    package_version = manifest.get("PackageVersion", "")
    publisher = manifest.get("Publisher", "")
    
    installers = manifest.get("Installers", [])
    if not isinstance(installers, list):
        continue
    
    total_packages += 1
    
    for installer in installers:
        if not isinstance(installer, dict):
            continue
        if installer.get("InstallerType") == "msi":
            installer_url = installer.get("InstallerUrl", "")
            installer_sha256 = installer.get("InstallerSha256", "")
            
            msi_installers.append({
                "package_id": package_id,
                "package_version": package_version,
                "publisher": publisher,
                "installer_url": installer_url,
                "installer_sha256": installer_sha256,
                "manifest_path": str(manifest_file.relative_to(WINGET_MANIFESTS_DIR)),
                "installer_type": installer.get("InstallerType"),
                "architecture": installer.get("Architecture"),
                "scope": installer.get("Scope"),
            })
            safe_print(f"  MSI: {package_id} v{package_version} | {installer_url[:80]}...")

safe_print(f"\nTotal manifests scanned: {total_manifests}")
safe_print(f"Total packages with installers: {total_packages}")
safe_print(f"MSI installers found: {len(msi_installers)}")

# Write results
output = Path("D:/MalGuard/experiments/msi_candidate/real_world_dataset/winget_msi_manifests.json")
output.parent.mkdir(parents=True, exist_ok=True)
with open(output, 'w', encoding='utf-8') as f:
    json.dump(msi_installers, f, indent=2, ensure_ascii=False)
safe_print(f"Results written to {output}")
