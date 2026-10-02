"""Prove that an environment matches ``requirements.lock.txt`` exactly.

Installing from a lockfile proves nothing on its own. pip resolves, and a
constraint like ``lightgbm>=4.5.0`` arriving through a dependency will happily
resolve to whatever is newest on the day, so a successful install can still
leave a different environment than the one the lock describes. The assertion
that matters is equality of the installed version set with the pinned set.

Reports, rather than raises, on drift so that a human can see the whole picture
in one run:

    python scripts\\ml\\verify_env.py
    python scripts\\ml\\verify_env.py --json

Exit status is 0 only when the environment matches and nothing is extra.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from importlib import metadata
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "ml"))

from audit_lockfile import EXPECTED_ABSENT, normalise, parse_lock  # noqa: E402

LOCKFILE = REPO_ROOT / "requirements.lock.txt"
TOOLCHAIN = REPO_ROOT / "requirements-toolchain.txt"
#: Installed on purpose and deliberately not part of the runtime closure.
TOOLCHAIN_ONLY = EXPECTED_ABSENT - {"thrember"}


def installed() -> dict[str, str]:
    out: dict[str, str] = {}
    for dist in metadata.distributions():
        name = dist.metadata["Name"]
        if not name:
            continue
        out[normalise(name)] = dist.version
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument(
        "--allow-extra",
        default="",
        help="comma separated names permitted to exist beyond the lock",
    )
    args = ap.parse_args()

    text = LOCKFILE.read_text(encoding="utf-8")
    pins, malformed, _commented, direct_refs = parse_lock(text)
    toolchain_text = TOOLCHAIN.read_text(encoding="utf-8")
    tool_pins = {
        normalise(n): v
        for n, v in re.findall(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)$", toolchain_text, re.M)
    }
    direct_names = {d["name"] for d in direct_refs}

    have = installed()
    allow_extra = {normalise(n.strip()) for n in args.allow_extra.split(",") if n.strip()}
    allow_extra |= TOOLCHAIN_ONLY | set(tool_pins) | {"malguard"}

    missing = sorted(n for n in pins if n not in have)
    mismatched = sorted(
        f"{n}: lock {pins[n]} != installed {have[n]}"
        for n in pins
        if n in have and have[n] != pins[n]
    )
    extra = sorted(
        f"{n}=={have[n]}"
        for n in have
        if n not in pins and n not in direct_names and n not in allow_extra
    )
    bad_toolchain = sorted(
        f"{n}: pinned {v} != installed {have.get(n, 'absent')}"
        for n, v in tool_pins.items()
        if have.get(n) != v
    )

    result = {
        "locked": len(pins) + len(direct_names),
        "pins": len(pins),
        "direct_references": sorted(direct_names),
        "installed_distributions": len(have),
        "malformed_lock_lines": malformed,
        "missing": missing,
        "mismatched": mismatched,
        "unexpected_extra": extra,
        "toolchain": {"pinned": tool_pins, "mismatched": bad_toolchain},
    }
    result["ok"] = not (missing or mismatched or extra or bad_toolchain or malformed)

    if args.json:
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1

    print(
        f"locked entries        : {result['locked']} ({len(pins)} == pins, "
        f"{len(direct_names)} direct reference(s))"
    )
    print(f"installed dists       : {result['installed_distributions']}")
    print(f"malformed lock lines  : {len(malformed)}")
    print(f"missing from env      : {len(missing)}")
    for n in missing:
        print(f"    {n}=={pins[n]}")
    print(f"version mismatches    : {len(mismatched)}")
    for m in mismatched:
        print(f"    {m}")
    print(f"unexpected extras     : {len(extra)}")
    for e in extra:
        print(f"    {e}")
    print("toolchain             :")
    for n, v in tool_pins.items():
        got = have.get(n, "absent")
        mark = "ok" if got == v else "MISMATCH"
        print(f"    {n:<10} {v:<10} installed {got:<10} {mark}")
    print(f"\nVERDICT: {'MATCHES THE LOCK' if result['ok'] else 'DRIFT DETECTED'}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
