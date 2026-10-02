"""Audit ``requirements.lock.txt`` for completeness and well-formedness.

M9.1 produced a lockfile by dumping ``pip list`` output. That approach has two
failure modes this script exists to catch:

1. a **direct** dependency declared in ``pyproject.toml`` can be missing from
   the lock entirely, because it is only recorded if it happened to be
   installed;
2. a **malformed** line -- a stray comment, a missing newline gluing a comment
   onto the first pin, duplicate or unsorted entries -- passes ``pip install``
   while silently changing what gets installed.

Neither shows up as an install error, so both have to be checked explicitly.

Usage::

    .venv\\Scripts\\python.exe scripts\\ml\\audit_lockfile.py
    .venv\\Scripts\\python.exe scripts\\ml\\audit_lockfile.py --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
LOCKFILE = REPO_ROOT / "requirements.lock.txt"
PYPROJECT = REPO_ROOT / "pyproject.toml"

PIN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9._+!-]*)$")
#: PEP 508 direct reference, e.g. ``thrember @ file:path/to/x.whl``. May be
#: continued on the next line with a trailing backslash, where the only legal
#: continuation is a --hash option.
DIRECT_REF_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s+@\s+(\S+?)(?:\s+--hash=sha256:([A-Za-z0-9]{64}))?\s*$"
)
#: ``#   expected sha256: <hex>`` recorded immediately above a direct reference.
EXPECTED_SHA_RE = re.compile(r"^#\s*expected sha256:\s*([A-Za-z0-9]{64})\s*$")

#: Build-time / installer tooling that is expected to be absent from a runtime
#: lock. Absent is correct; present is worth knowing about.
EXPECTED_ABSENT = {"pip", "setuptools", "wheel", "thrember"}


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_lock(text: str) -> tuple[dict[str, str], list[str], list[str], list[dict]]:
    """Return (pins, malformed, commented_out_pins, direct_references).

    Handles both ``name==version`` pins and PEP 508 direct references such as
    ``name @ file:...whl`` including their ``--hash`` continuations, because
    M9.2 pins the EMBER vectorizer to a local hash-verified wheel.
    """
    pins: dict[str, str] = {}
    malformed: list[str] = []
    commented_pins: list[str] = []
    direct: list[dict] = []

    lines = text.splitlines()
    i = 0
    pending_sha: str | None = None
    while i < len(lines):
        lineno = i + 1
        line = lines[i].rstrip()
        i += 1
        if not line.strip():
            continue
        if line.lstrip().startswith("#"):
            m_sha = EXPECTED_SHA_RE.match(line.strip())
            if m_sha:
                pending_sha = m_sha.group(1)
            body = line.lstrip().lstrip("#").strip()
            if "==" in body and PIN_RE.match(body):
                commented_pins.append(f"line {lineno}: {body}")
            continue

        m = DIRECT_REF_RE.match(line.strip())
        if m:
            name, url, inline_hash = m.group(1), m.group(2), m.group(3)
            entry: dict = {"name": normalise(name), "url": url, "line": lineno}
            if inline_hash:
                entry["hash"] = inline_hash
            elif line.strip().endswith("\\"):
                # legacy backslash continuation: the only legal next line is a
                # --hash option
                if i >= len(lines):
                    malformed.append(f"line {lineno}: {name} @ ... ends with a continuation")
                    continue
                nxt = lines[i].strip()
                i += 1
                if not nxt.startswith("--hash=sha256:"):
                    malformed.append(
                        f"line {lineno}: continuation is {nxt!r}, expected --hash=sha256:"
                    )
                    continue
                entry["hash"] = nxt.split("sha256:", 1)[1]
            if pending_sha:
                entry["expected_sha256"] = pending_sha
            pending_sha = None
            direct.append(entry)
            continue

        m = PIN_RE.match(line.strip())
        if not m:
            malformed.append(f"line {lineno}: {line!r}")
            continue
        key = normalise(m.group(1))
        if key in pins:
            malformed.append(f"line {lineno}: duplicate pin for {m.group(1)}")
        pins[key] = m.group(2)

    return pins, malformed, commented_pins, direct


def direct_dependencies() -> dict[str, list[str]]:
    data = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    project = data.get("project", {})
    out = {"runtime": [normalise(d) for d in project.get("dependencies", [])]}
    for extra, deps in (project.get("optional-dependencies") or {}).items():
        out[f"extra:{extra}"] = [normalise(d) for d in deps]
    return out


def verify_direct_references(direct_refs: list[dict]) -> list[dict]:
    """Recompute the digest of every local artefact a direct reference names.

    A local ``file:`` pin is a path, not a version. If that file is replaced the
    lock still installs cleanly and silently, so the only thing standing between
    a tampered artefact and a reproducible build is a check that actually reads
    the bytes. A pip ``--hash`` option is not usable here: one hash anywhere in
    a requirements file switches pip into ``--require-hashes`` mode for the whole
    file, which then rejects every unhashed PyPI pin alongside it.
    """
    results = []
    for ref in direct_refs:
        url = ref["url"]
        if not url.startswith("file:"):
            ref.update(path=None, ok=None, note="not a local file reference")
            results.append(ref)
            continue
        raw = url[len("file:") :]
        path = Path(raw.removeprefix("/") if raw.startswith("/") else raw)
        if not path.is_absolute():
            path = REPO_ROOT / path
        entry = {
            "name": ref["name"],
            "url": url,
            "path": str(path),
            "exists": path.is_file(),
        }
        if not path.is_file():
            entry.update(ok=False, note="referenced artefact is missing")
            ref.update(entry)
            results.append(ref)
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        entry["actual_sha256"] = actual
        expected = ref.get("hash") or ref.get("expected_sha256")
        if not expected:
            entry.update(ok=False, note="no digest recorded in the lock")
        elif expected != actual:
            entry.update(ok=False, note=f"digest mismatch, lock says {expected[:16]}...")
        else:
            entry.update(ok=True, note="digest verified")
        ref.update(entry)
        results.append(ref)
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()

    text = LOCKFILE.read_text(encoding="utf-8")
    pins, malformed, commented, direct_refs = parse_lock(text)
    direct_refs = verify_direct_references(direct_refs)
    direct = direct_dependencies()

    missing: dict[str, list[str]] = {}
    for group, deps in direct.items():
        absent = []
        for dep in deps:
            # Strip extras and version specifiers: "uvicorn[standard]>=0.27.0"
            name = normalise(re.split(r"[\[<>=!~ ]", dep, maxsplit=1)[0])
            if name not in pins and name not in EXPECTED_ABSENT:
                absent.append(name)
        if absent:
            missing[group] = absent

    order = [k for k in pins]
    unsorted = order != sorted(order)

    local_file_pins = sorted(d["url"] for d in direct_refs if d["url"].startswith("file:"))
    unexpected_absent = sorted(n for n in EXPECTED_ABSENT if n in pins and n != "thrember")

    result = {
        "lockfile": LOCKFILE.name,
        "pin_count": len(pins),
        "malformed_lines": malformed,
        "commented_out_pins": commented,
        "duplicate_or_bad": [m for m in malformed if "duplicate" in m],
        "unsorted": unsorted,
        "direct_references": direct_refs,
        "direct_dependency_groups": {k: len(v) for k, v in direct.items()},
        "missing_direct_dependencies": missing,
        "expected_absent_but_present": unexpected_absent,
        "local_file_pins": local_file_pins,
    }

    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    print(f"lockfile            : {result['lockfile']}")
    print(f"pins                : {result['pin_count']}")
    print(f"malformed lines     : {len(malformed)}")
    for m in malformed:
        print("    " + m)
    print(f"commented-out pins  : {len(commented)}")
    for c in commented:
        print("    " + c)
    print(f"sorted              : {not unsorted}")
    print(f"local file pins     : {len(local_file_pins)}")
    for line in local_file_pins:
        print("    " + line)
    print(f"direct references   : {len(direct_refs)}")
    for d in direct_refs:
        if d.get("ok") is None:
            print(f"    {d['name']} @ {d['url']}  ({d.get('note')})")
        elif d["ok"]:
            print(f"    {d['name']} @ {d['url']}")
            print(f"        {d['note']}: {d['actual_sha256']}")
        else:
            print(f"    {d['name']} @ {d['url']}")
            print(f"        FAILED: {d['note']}")

    total_direct = sum(len(v) for v in direct.values())
    print(f"\ndirect dependencies declared in pyproject.toml: {total_direct}")
    for group, deps in direct.items():
        print(f"  {group:<14} {len(deps):>3}")
    if missing:
        print("\nMISSING direct dependencies:")
        for group, names in missing.items():
            for name in names:
                print(f"    {group}: {name}")
    else:
        print("\nOK: every direct dependency is present in the lock")

    if unexpected_absent:
        print("\npresent but expected to be absent: " + ", ".join(unexpected_absent))

    problems = (
        len(malformed)
        + len(commented)
        + len(missing)
        + (1 if unsorted else 0)
        + sum(1 for d in direct_refs if d.get("ok") is False)
    )
    print(f"\nVERDICT: {'PASS' if problems == 0 else f'{problems} problem(s) found'}")
    return 0 if problems == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
