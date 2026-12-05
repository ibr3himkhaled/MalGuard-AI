"""Download and verify MSI samples from WinGet manifests."""
import os
import sys
import json
import hashlib
import socket
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

socket.setdefaulttimeout(30)

# Hosts observed to stall or ignore ranged/short reads; skip rather than
# burning the batch budget on a single slow endpoint.
SKIP_HOSTS = {"app.actifile.com"}

def safe_print(s):
    sys.stdout.buffer.write(str(s).encode('utf-8', errors='replace') + b'\n')
    sys.stdout.buffer.flush()

def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()

def download_and_verify(url, expected_sha256, dest_dir):
    """Download a file and verify its SHA-256."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    
    # Determine filename from URL
    fname = url.rsplit("/", 1)[-1] if "/" in url else expected_sha256[:16]
    if not fname.lower().endswith(".msi"):
        fname = fname + ".msi"

    # Prefix new files with the hash prefix so two packages that both ship
    # "download.msi" or "setup.msi" cannot overwrite each other.
    dest = dest_dir / f"{expected_sha256[:16]}_{fname}"
    legacy_dest = dest_dir / fname
    if not dest.exists() and legacy_dest.exists():
        try:
            if sha256_file(legacy_dest) == expected_sha256.lower():
                return legacy_dest, True
        except OSError:
            pass
    
    if dest.exists():
        try:
            actual = sha256_file(dest)
            if actual == expected_sha256.lower():
                safe_print(f"  EXISTS (verified): {fname}")
                return dest, True
            else:
                safe_print(f"  EXISTS but SHA mismatch, re-downloading: {fname}")
                dest.unlink()
        except (PermissionError, OSError):
            safe_print(f"  EXISTS but unreadable, re-downloading: {fname}")
            try:
                dest.unlink()
            except (PermissionError, OSError):
                safe_print(f"  Cannot delete unreadable file: {fname}")
                return None, False
    
    try:
        from urllib.parse import urlparse
        host = urlparse(url).hostname or ""
    except Exception:
        host = ""
    if host.lower() in SKIP_HOSTS:
        safe_print(f"  SKIPPED host (known stall): {host}")
        return None, False

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "MalGuard-MSI-Research/1.0"})
        with urllib.request.urlopen(req, timeout=45) as r:
            content = r.read()
    except Exception as e:
        safe_print(f"  DOWNLOAD FAILED: {url} -> {e}")
        return None, False
    
    actual_sha = sha256_bytes(content)
    if actual_sha != expected_sha256.lower():
        safe_print(f"  SHA-256 MISMATCH: expected {expected_sha256[:16]}..., got {actual_sha[:16]}...")
        return None, False
    
    # Verify CFB/MSI signature
    if not content.startswith(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"):
        safe_print(f"  NOT CFB/MSI: first bytes {content[:8]!r}")
        return None, False
    
    dest.write_bytes(content)
    safe_print(f"  OK: {fname} ({len(content)} bytes)")
    return dest, True

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 16), b''):
            h.update(chunk)
    return h.hexdigest()

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Download WinGet MSI samples")
    parser.add_argument("manifest", help="Path to winget_msi_manifests.json")
    parser.add_argument("--limit", type=int, default=50, help="Max samples to download")
    parser.add_argument("--offset", type=int, default=0, help="Skip this many manifest entries")
    args = parser.parse_args()

    with open(args.manifest, 'r') as f:
        installers = json.load(f)

    benign_dir = Path("D:/MalGuard_Datasets/MSI_Research/benign")
    manifest_dir = Path("D:/MalGuard/experiments/msi_candidate/real_world_dataset")
    benign_dir.mkdir(parents=True, exist_ok=True)
    manifest_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = manifest_dir / "winget_benign_msi.jsonl"

    # Merge with existing manifest, keyed by sha256
    entries = {}
    if manifest_path.exists():
        for line in manifest_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            entries[e.get("sha256", "")] = e

    downloaded = 0
    attempted = 0
    results = []
    seen_this_run = set()

    for installer in installers[args.offset:args.offset + args.limit]:
        attempted += 1
        expected = installer["installer_sha256"].lower()
        if expected in seen_this_run:
            continue
        seen_this_run.add(expected)
        safe_print(f"\n{installer['package_id']} v{installer['package_version']}")
        safe_print(f"  URL: {installer['installer_url']}")

        dest, ok = download_and_verify(
            installer["installer_url"],
            expected,
            benign_dir,
        )

        if ok:
            actual = sha256_file(dest)
            entry = {
                "sha256": expected,
                "verified_sha256": actual,
                "file_name": dest.name,
                "file_size_bytes": dest.stat().st_size,
                "source": "winget",
                "package_id": installer["package_id"],
                "package_version": installer["package_version"],
                "publisher": installer["publisher"],
                "installer_url": installer["installer_url"],
                "architecture": installer.get("architecture"),
                "scope": installer.get("scope"),
                "manifest_path": installer["manifest_path"],
                "label": "benign",
                "confidence": "high",
                "local_path": str(dest),
                "collected_at": datetime.now(timezone.utc).isoformat(),
                "note": "Downloaded from WinGet upstream publisher URL, SHA-256 verified, CFB/MSI structure confirmed",
            }
            if expected not in entries:
                entries[expected] = entry
                results.append(entry)
                # Append incrementally so a crash/restart never loses work
                with open(manifest_path, 'a', encoding='utf-8') as f:
                    f.write(json.dumps(entry, ensure_ascii=False) + "\n")
                downloaded += 1

        time.sleep(0.5)  # Rate limiting

    safe_print(f"\nAttempted {attempted} manifest entries; newly recorded {downloaded}")
    safe_print(f"Manifest total entries: {len(entries)}")
    safe_print(f"Manifest: {manifest_path}")
