"""Download benign MSI samples from Microsoft WinGet.

Uses the WinGet REST API to discover manifests whose installer type is MSI,
then downloads and verifies them. All downloads are static only - no
execution, no installation.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

# --- Configuration ---
WINGET_API_BASE = "https://api.github.com/repos/microsoft/winget-pkgs/contents"
REQUEST_TIMEOUT = 60
RATE_LIMIT_DELAY = 1.0
MAX_BENIGN_SAMPLES = 500

# --- Paths ---
BENIGN_DIR = REPO / "experiments" / "msi_candidate" / "datasets" / "benign"
MANIFESTS_DIR = REPO / "experiments" / "msi_candidate" / "manifests"

for d in (BENIGN_DIR, MANIFESTS_DIR):
    d.mkdir(parents=True, exist_ok=True)


def _winget_api_get(path: str) -> list[dict] | dict | None:
    """GET from the WinGet GitHub API. Returns parsed JSON or None."""
    url = f"{WINGET_API_BASE}/{path}"
    req = urllib.request.Request(
        url, headers={
            "User-Agent": "MalGuard-MSI-Candidate/1.0",
            "Accept": "application/vnd.github.v3+json",
        }
    )
    try:
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as r:
            return json.loads(r.read().decode("utf-8", errors="replace"))
    except Exception as exc:
        print(f"  WinGet API error for {path}: {exc}")
        return None


def _download_file(url: str, dest: Path, expected_sha256: str | None = None) -> bool:
    """Download a file and optionally verify SHA-256."""
    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": "MalGuard-MSI-Candidate/1.0"}
        )
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as r:
            content = r.read()
    except Exception as exc:
        print(f"    Download failed: {exc}")
        return False

    if expected_sha256:
        actual_sha = hashlib.sha256(content).hexdigest()
        if actual_sha != expected_sha256.lower():
            print(f"    SHA-256 MISMATCH: expected {expected_sha256[:16]}..., got {actual_sha[:16]}...")
            return False

    dest.write_bytes(content)
    return True


def _is_msi_mime(mime: str | None) -> bool:
    if not mime:
        return False
    return mime.lower() in ("application/x-msi",)


def discover_and_download_benign_msi(limit: int = MAX_BENIGN_SAMPLES) -> list[dict]:
    """Discover MSI installers in WinGet and download verified benign samples."""
    print(f"Discovering WinGet MSI manifests (limit: {limit})...")

    # WinGet manifests are organized by publisher letter. We need to enumerate
    # the directory structure. This is potentially very large, so we limit
    # the number of samples downloaded.
    downloaded: list[dict] = []
    seen_hashes: set[str] = set()

    manifest_path = MANIFESTS_DIR / "winget_benign_manifest.jsonl"

    # Start from the root manifests directory
    root = _winget_api_get("manifests")
    if not root:
        print("  Could not enumerate WinGet manifests root")
        return []

    # The manifests directory contains publisher folders (m, n, o, ...)
    # We need to drill down to find installer manifests with InstallerType: msi
    # This is a broad search; we'll sample a few publisher directories.
    publisher_dirs = [item for item in root if item.get("type") == "dir"]
    print(f"  Found {len(publisher_dirs)} publisher directories")

    for pub_dir in publisher_dirs[:20]:  # Limit publisher directories explored
        if len(downloaded) >= limit:
            break

        pub_name = pub_dir["name"]
        pub_path = f"manifests/{pub_name}"
        pub_contents = _winget_api_get(pub_path)
        if not pub_contents:
            continue

        # Each publisher dir contains package subdirectories
        package_dirs = [item for item in pub_contents if item.get("type") == "dir"]
        for pkg_dir in package_dirs[:10]:  # Limit packages per publisher
            if len(downloaded) >= limit:
                break

            pkg_name = pkg_dir["name"]
            pkg_path = f"{pub_path}/{pkg_name}"
            pkg_contents = _winget_api_get(pkg_path)
            if not pkg_contents:
                continue

            # Each package dir contains version subdirectories
            version_dirs = [item for item in pkg_contents if item.get("type") == "dir"]
            for ver_dir in version_dirs[:5]:  # Limit versions per package
                if len(downloaded) >= limit:
                    break

                ver_name = ver_dir["name"]
                ver_path = f"{pkg_path}/{ver_name}"
                ver_contents = _winget_api_get(ver_path)
                if not ver_contents:
                    continue

                # Look for .yaml manifest files
                yaml_files = [item for item in ver_contents if item.get("name", "").endswith(".yaml")]
                for yaml_file in yaml_files:
                    if len(downloaded) >= limit:
                        break

                    yaml_url = yaml_file["download_url"]
                    yaml_content = _winget_api_get(yaml_file["path"])
                    if not yaml_content:
                        continue

                    # Parse the manifest to find MSI installers
                    try:
                        import yaml
                    except ImportError:
                        print("  PyYAML not installed, skipping WinGet parsing")
                        return downloaded

                    try:
                        manifest = yaml.safe_load(yaml_content)
                    except Exception:
                        continue

                    # Check PackageIdentifier and PackageVersion
                    package_id = manifest.get("PackageIdentifier", "")
                    package_version = manifest.get("PackageVersion", "")

                    # Check InstallerType for each installer entry
                    installers = manifest.get("Installers", [])
                    if not isinstance(installers, list):
                        continue

                    for installer in installers:
                        if len(downloaded) >= limit:
                            break
                        if not isinstance(installer, dict):
                            continue
                        if installer.get("InstallerType") != "msi":
                            continue

                        installer_url = installer.get("InstallerUrl", "")
                        installer_sha256 = installer.get("InstallerSha256", "")
                        publisher = manifest.get("Publisher", "")

                        if not installer_url or not installer_sha256:
                            continue

                        if installer_sha256.lower() in seen_hashes:
                            continue

                        # Determine filename from URL
                        fname = installer_url.rsplit("/", 1)[-1] if "/" in installer_url else installer_sha256[:16]
                        if not fname.lower().endswith(".msi"):
                            fname = fname + ".msi"

                        dest = BENIGN_DIR / f"{installer_sha256.lower()}.msi"
                        if dest.exists():
                            print(f"  EXISTS {installer_sha256[:12]}: {fname}")
                            seen_hashes.add(installer_sha256.lower())
                            downloaded.append({
                                "sha256": installer_sha256.lower(),
                                "file_name": fname,
                                "source": "winget",
                                "package_id": package_id,
                                "package_version": package_version,
                                "publisher": publisher,
                                "installer_url": installer_url,
                                "local_path": str(dest),
                                "downloaded_at": datetime.now(timezone.utc).isoformat(),
                                "label": "benign",
                                "confidence": "high",
                            })
                            continue

                        print(f"  DOWNLOAD {installer_sha256[:12]}: {fname} ({package_id})")
                        if _download_file(installer_url, dest, installer_sha256):
                            seen_hashes.add(installer_sha256.lower())
                            downloaded.append({
                                "sha256": installer_sha256.lower(),
                                "file_name": fname,
                                "source": "winget",
                                "package_id": package_id,
                                "package_version": package_version,
                                "publisher": publisher,
                                "installer_url": installer_url,
                                "local_path": str(dest),
                                "downloaded_at": datetime.now(timezone.utc).isoformat(),
                                "label": "benign",
                                "confidence": "high",
                            })
                        time.sleep(RATE_LIMIT_DELAY)

    # Write manifest
    with open(manifest_path, "w", encoding="utf-8") as f:
        for entry in downloaded:
            f.write(json.dumps(entry) + "\n")

    print(f"\nDownloaded {len(downloaded)} benign MSI samples to {BENIGN_DIR}")
    print(f"Manifest written to {manifest_path}")
    return downloaded


if __name__ == "__main__":
    discover_and_download_benign_msi(limit=MAX_BENIGN_SAMPLES)
