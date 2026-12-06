#!/usr/bin/env python
"""Patch the pinned thrember wheel for the Signify 0.9 Authenticode API.

The vendored thrember wheel and its preserved source backup remain unchanged
and SHA-256 verified. This script applies a narrow, verified compatibility
transformation only to the installed package. It fails closed if the upstream source no longer matches
the known API boundary.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import tempfile
from pathlib import Path


OLD_IMPORT = "from signify.authenticode import SignedPEFile"
NEW_IMPORT = "from signify.authenticode import AuthenticodeFile"
OLD_CONSTRUCTOR = "SignedPEFile(io.BytesIO(bytez))"
NEW_CONSTRUCTOR = "AuthenticodeFile.from_stream(io.BytesIO(bytez))"
OLD_ITERATOR = "iter_signed_datas()"
NEW_ITERATOR = "iter_embedded_signatures()"

PATCH_ID = "malguard-signify-0.9-authenticode-api-v1"


def locate_features() -> Path:
    spec = importlib.util.find_spec("thrember")
    if spec is None or spec.origin is None:
        raise RuntimeError(
            "thrember is not installed; install requirements.lock.txt first"
        )
    path = Path(spec.origin).resolve().parent / "features.py"
    if not path.is_file():
        raise RuntimeError(f"installed thrember features.py was not found: {path}")
    return path


def transform(source: str) -> str:
    required = (OLD_IMPORT, OLD_CONSTRUCTOR, OLD_ITERATOR)
    current_api = (NEW_IMPORT, NEW_CONSTRUCTOR, NEW_ITERATOR)

    if PATCH_ID in source:
        missing_current = [needle for needle in current_api if needle not in source]
        remaining_legacy = [needle for needle in required if needle in source]
        if missing_current or remaining_legacy:
            raise RuntimeError(
                "thrember carries the Signify patch marker but its API fragments "
                f"do not match; missing={missing_current}, legacy={remaining_legacy}"
            )
        return source

    missing = [needle for needle in required if needle not in source]
    if missing:
        if all(needle in source for needle in current_api):
            raise RuntimeError(
                "thrember already contains the Signify 0.9 API but is missing "
                f"the required patch marker {PATCH_ID!r}"
            )
        raise RuntimeError(
            "installed thrember source does not match the reviewed Signify API "
            f"boundary; missing expected fragment(s): {missing}"
        )

    patched = source.replace(OLD_IMPORT, NEW_IMPORT)
    patched = patched.replace(OLD_CONSTRUCTOR, NEW_CONSTRUCTOR)
    patched = patched.replace(OLD_ITERATOR, NEW_ITERATOR)
    if PATCH_ID not in patched:
        # Keep a versioned marker adjacent to the implementation change so
        # --check can prove which compatibility patch is present.
        patched = patched.replace(
            NEW_IMPORT,
            NEW_IMPORT + "\n# " + PATCH_ID,
            1,
        )
    if any(fragment in patched for fragment in required):
        raise RuntimeError("thrember Signify patch did not replace every old API call")
    return patched


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the installed source is patched without changing it",
    )
    args = parser.parse_args()

    path = locate_features()
    original = path.read_text(encoding="utf-8")
    updated = transform(original)

    if args.check:
        if updated != original:
            raise SystemExit(
                "thrember Signify compatibility patch is missing; run this script "
                "without --check after installing the locked wheel"
            )
        print(f"thrember Signify compatibility patch verified: {path}")
        return 0

    if updated == original:
        print(f"thrember already uses the Signify 0.9 API: {path}")
        return 0

    mode = path.stat().st_mode & 0o777
    fd, temporary = tempfile.mkstemp(
        prefix=".features.", suffix=".py.tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(updated)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise

    for cache in path.parent.glob("__pycache__/features.*.pyc"):
        try:
            cache.unlink()
        except OSError:
            pass

    if transform(path.read_text(encoding="utf-8")) != path.read_text(encoding="utf-8"):
        raise RuntimeError("thrember Signify patch failed post-write verification")
    print(f"patched thrember for Signify 0.9 Authenticode API: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
