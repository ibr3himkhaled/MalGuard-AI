"""Download reference APKs from GitHub releases of open-source Android apps.

All apps are open-source and legally redistributable from their official
GitHub releases. No APKs are executed or installed.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.request
from pathlib import Path

_DEFAULT_REF_DIR = "D:/MalGuard/experiments/apk_lamda_parity/reference_apks"
OUTPUT = Path(os.environ.get("REF_APK_DIR", _DEFAULT_REF_DIR))

# (repo, asset_name_pattern, label) for open-source Android apps on GitHub
# These are well-known FLOSS projects that publish APKs on GitHub releases.
GITHUB_RELEASES = [
    # (repo_owner/repo, asset_substring_match, label)
    ("TeamNewPipe/NewPipe", ".apk", "NewPipe"),
    ("videolan/vlc", ".apk", "VLC"),
    ("mozilla-mobile/firefox-android", ".apk", "Firefox"),
    ("k9mail/k-9", ".apk", "K-9 Mail"),
    ("SimpleMobileTools/Simple-Calendar", ".apk", "Simple Calendar"),
    ("SimpleMobileTools/Simple-Gallery", ".apk", "Simple Gallery"),
    ("FossifyOrg/fossify-gallery", ".apk", "Fossify Gallery"),
    ("FossifyOrg/fossify-contacts", ".apk", "Fossify Contacts"),
    ("briarproject/briar-android", ".apk", "Briar"),
    ("guardianproject/torbrowser-android", ".apk", "Tor Browser"),
    ("guardianproject/orbot", ".apk", "Orbot"),
    ("raphaelwisneski/open-keychain", ".apk", "Open Keychain"),
    ("lineageos/LineageOS", ".apk", "LineageOS"),
    ("GrapheneOS/Auditor", ".apk", "Auditor"),
    ("getsignal/Signal-Android", ".apk", "Signal"),
    ("froosty/fdroid", ".apk", "Froosty"),
    ("odedshalev/OpenGApps", ".apk", "OpenGApps"),
    ("y20k/srcery-terminal", ".apk", "Srcery Terminal"),
    ("awesomeopensource/awesome-android", ".apk", "Awesome Android"),
    ("k3d3/android-common", ".apk", "Android Common"),
    # Additional repos known to publish APKs
    ("f-droid/F-Droid", ".apk", "F-Droid"),
    ("AdAway/AdAway", ".apk", "AdAway"),
    ("termux/termux-app", ".apk", "Termux"),
    ("AuroraOSS/AuroraStore", ".apk", "Aurora Store"),
    ("LibreTube/LibreTube", ".apk", "LibreTube"),
    ("InnerTune-Inc/InnerTune", ".apk", "InnerTune"),
    ("retronotes/retromusic", ".apk", "Retro Music"),
    ("MatsuriDayo/Matsuri", ".apk", "Matsuri"),
    ("bannedbook/fanqiang", ".apk", "Fanqiang"),
    ("yujinyan001/LavaPlayer", ".apk", "Lava Player"),
]

HEADERS = {"User-Agent": "MalGuard-Parity-Research/1.0 (research contact: malguard@example.com)"}


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_github_release_assets(repo: str) -> list[dict]:
    """Fetch release assets from GitHub API."""
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(url, headers=HEADERS)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            release = json.loads(resp.read().decode())
    except Exception as e:
        print(f"  API error for {repo}: {e}")
        return []
    assets = release.get("assets", [])
    return [
        {
            "name": a["name"],
            "url": a["browser_download_url"],
            "size": a["size"],
            "download_count": a["download_count"],
        }
        for a in assets
    ]


def main() -> None:
    os.makedirs(OUTPUT, exist_ok=True)
    downloaded: list[dict] = []

    for repo, match, label in GITHUB_RELEASES:
        print(f"\n{label} ({repo})")
        assets = fetch_github_release_assets(repo)
        if not assets:
            print("  No assets found")
            continue

        # Find APK assets matching the pattern
        apk_assets = [a for a in assets if match in a["name"].lower()]
        if not apk_assets:
            print(
                f"  No APK assets matching '{match}'. "
                f"Available: {[a['name'] for a in assets[:5]]}"
            )
            continue

        # Pick the first APK (usually the main one)
        asset = apk_assets[0]
        out_path = OUTPUT / f"{label.replace(' ', '_')}.apk"

        if out_path.exists():
            print(f"  EXISTS {out_path.name}")
            downloaded.append({
                "label": label,
                "repo": repo,
                "asset": asset["name"],
                "url": asset["url"],
                "path": str(out_path),
                "sha256": sha256_file(out_path),
                "size": out_path.stat().st_size,
            })
            continue

        print(f"  Downloading {asset['name']} ({asset['size']:,} bytes)")
        try:
            req = urllib.request.Request(asset["url"], headers=HEADERS)
            with urllib.request.urlopen(req, timeout=300) as resp:
                data = resp.read()
            out_path.write_bytes(data)
            sha = sha256_file(out_path)
            downloaded.append({
                "label": label,
                "repo": repo,
                "asset": asset["name"],
                "url": asset["url"],
                "path": str(out_path),
                "sha256": sha,
                "size": len(data),
            })
            print(f"  OK {len(data):,} bytes, SHA-256: {sha[:16]}...")
        except Exception as e:
            print(f"  FAIL: {e}")

    manifest = {
        "source": "GitHub releases (open-source Android applications)",
        "download_count": len(downloaded),
        "samples": downloaded,
    }
    manifest_path = OUTPUT / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))
    print(f"\n=== Downloaded {len(downloaded)} APKs ===")
    print(f"Manifest: {manifest_path}")


if __name__ == "__main__":
    main()
