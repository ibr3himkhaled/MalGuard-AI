"""Prove the installed ``thrember`` is the one MalGuard was trained against.

Recovery is only meaningful if the thing that ends up installed is the thing
that was recovered. This compares the live installation against the manifest
written when the surviving environment was backed up, and sorts the differences
into two buckets, because not every file is expected to match:

  must match
      ``.py`` sources. These are the behaviour. Any difference here means the
      installed vectorizer is not the recovered one and every model that
      consumes it is suspect.

  expected to differ
      ``__pycache__/*.pyc``   CPython embeds the absolute source path and
                              timestamp, so recompiling in a new prefix
                              produces different bytes from identical source.
      ``RECORD``             Lists this install's own hashes and paths.
      ``WHEEL``              Differs only in the ``Generator`` field, which
                              records the setuptools that built the wheel.
      ``direct_url.json``    Must differ: it should now name the recovered
                              local wheel rather than the original temporary
                              source checkout. Asserted separately, because a
                              *silent* reappearance of the temp path would mean
                              the recovery was bypassed.

Anything differing outside those buckets is a failure.

    python scripts\\ml\\verify_vectorizer_install.py
    python scripts\\ml\\verify_vectorizer_install.py --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from importlib import metadata
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = REPO_ROOT / "artifacts" / "m9_2" / "thrember_backup" / "thrember_backup_manifest.json"
WHEEL = REPO_ROOT / "artifacts" / "m9_2" / "thrember_dist" / "thrember-0.1.0-py3-none-any.whl"
EXPECTED_WHEEL_SHA = "412109e22110a1a5dbf8aeee5f667dc2a2cb3b1326307f3709321609dcaf3265"

#: Install-metadata files that legitimately differ between the original
#: checkout install and the recovered wheel install, with the reason.
EXPECTED_TO_DIFFER = {
    "direct_url.json": "must now name the recovered local wheel, not the temp checkout",
    "RECORD": "lists this install's own paths and hashes",
    "WHEEL": "Generator records the setuptools that built the wheel",
}
PYC_SUFFIX = ".pyc"

#: Substrings that must NOT appear in the live direct_url.json, because their
#: presence would mean an unpinned temp checkout was installed instead.
FORBIDDEN_IN_DIRECT_URL = ("/Temp/ember2024", "EMBER2024-main")


def is_expected_to_differ(rel: str) -> str | None:
    if rel.endswith(PYC_SUFFIX) or "__pycache__" in rel.replace("\\", "/"):
        return "recompiled bytecode embeds the source path and timestamp"
    name = rel.replace("\\", "/").rsplit("/", 1)[-1]
    if name in EXPECTED_TO_DIFFER:
        return EXPECTED_TO_DIFFER[name]
    return None


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    groups = {k: v for k, v in manifest["backup_contents"].items() if isinstance(v, list)}

    dist = metadata.distribution("thrember")
    root = Path(str(dist.locate_file("")))

    must_match: list[dict] = []
    unexpected: list[dict] = []
    expected_diff: list[dict] = []
    for group, entries in groups.items():
        for e in entries:
            rel = e["path"]
            live = root / rel.replace("/", "\\")
            present = live.is_file()
            actual = sha256(live) if present else None
            same = present and actual == e["sha256"]
            row = {
                "group": group,
                "path": rel,
                "present": present,
                "matches_backup": same,
                "backup_sha256": e["sha256"],
                "live_sha256": actual,
            }
            if same:
                continue
            reason = is_expected_to_differ(rel)
            if reason:
                row["reason"] = reason
                expected_diff.append(row)
            else:
                must_match.append(row)
                unexpected.append(row)

    # The installed package must be the version the manifest recorded.
    want_version = manifest["package"]["version"]
    version_ok = dist.version == want_version

    # The installed package must have come from the recovered wheel.
    du = json.loads(dist.read_text("direct_url.json") or "{}")
    direct_url = du.get("url", "")
    url_is_wheel = WHEEL.name in direct_url
    forbidden = [s for s in FORBIDDEN_IN_DIRECT_URL if s in direct_url]

    # The license must have travelled with the code.
    license_path = Path(
        str(dist.locate_file(f"thrember-{dist.version}.dist-info/licenses/LICENSE"))
    )
    license_ok = license_path.is_file()

    wheel_sha = sha256(WHEEL) if WHEEL.is_file() else None
    wheel_ok = wheel_sha == EXPECTED_WHEEL_SHA

    ok = (
        not unexpected and version_ok and url_is_wheel and not forbidden and license_ok and wheel_ok
    )

    result = {
        "version": dist.version,
        "version_ok": version_ok,
        "install_root": str(root),
        "direct_url": direct_url,
        "direct_url_is_recovered_wheel": url_is_wheel,
        "direct_url_forbidden_markers": forbidden,
        "license_present": license_ok,
        "wheel_sha256": wheel_sha,
        "wheel_sha256_ok": wheel_ok,
        "source_files_identical": sum(
            1 for g in groups for e in groups[g] if (root / e["path"].replace("/", "\\")).is_file()
        )
        - len(expected_diff)
        - len(unexpected),
        "unexpected_differences": unexpected,
        "expected_differences": expected_diff,
        "ok": ok,
    }

    if args.json:
        print(json.dumps(result, indent=2))
        return 0 if ok else 1

    print(f"installed version    : {result['version']} (manifest {want_version})")
    print(f"version matches      : {version_ok}")
    print(f"install root         : {result['install_root']}")
    print(f"direct_url           : {direct_url}")
    print(f"  is recovered wheel : {url_is_wheel}")
    print(f"  temp-checkout leak : {forbidden or 'none'}")
    print(f"license present      : {license_ok}")
    print(f"recovered wheel sha  : {wheel_sha}")
    print(f"  matches lock       : {wheel_ok}")

    identical = sum(len(v) for v in groups.values()) - len(expected_diff) - len(unexpected)
    print(f"\nfiles identical      : {identical}")
    print(f"expected to differ   : {len(expected_diff)}")
    for r in expected_diff:
        print(f"    {r['path']}")
        print(f"        {r['reason']}")
    print(f"UNEXPECTED DIFFERENCES: {len(unexpected)}")
    for r in unexpected:
        print(f"    {r['path']}  (group {r['group']})")

    verdict = "IDENTICAL TO THE RECOVERED SOURCE" if ok else "NOT THE RECOVERED VECTORIZER"
    print(f"\nVERDICT: {verdict}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
