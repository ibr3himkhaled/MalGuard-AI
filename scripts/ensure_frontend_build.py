"""Build the React console used by the local Windows GUI launcher.

This helper intentionally uses only the Python standard library so it can run
from the project's existing virtual environment before the API is started.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "frontend"
PACKAGE_JSON = FRONTEND / "package.json"
PACKAGE_LOCK = FRONTEND / "package-lock.json"
DIST_INDEX = FRONTEND / "dist" / "index.html"
MIN_NODE = (22, 12, 0)


def _run(command: Sequence[str], *, cwd: Path, label: str) -> None:
    print(f"==> {label}", flush=True)
    subprocess.run(list(command), cwd=cwd, check=True)


def _run_npm(npm: str, arguments: Sequence[str]) -> None:
    # npm is distributed as npm.cmd on Windows. Batch files require cmd.exe;
    # all arguments here are fixed literals, never user-provided input.
    if os.name == "nt":
        # cmd.exe resolves npm.cmd through PATHEXT using the PATH configured
        # by Node's installer. The command and arguments are fixed constants.
        command = "npm " + " ".join(arguments)
        subprocess.run(command, cwd=FRONTEND, check=True, shell=True)
    else:
        _run([npm, *arguments], cwd=FRONTEND, label=" ".join(arguments))


def main() -> int:
    node = shutil.which("node.exe") or shutil.which("node")
    npm = (
        shutil.which("npm.cmd") or shutil.which("npm")
        if os.name == "nt"
        else shutil.which("npm")
    )
    if not node:
        raise RuntimeError(
            "Node.js is required. Install Node.js 22.12.0 or newer, then reopen the terminal."
        )
    if not npm:
        raise RuntimeError("npm was not found. Install the Node.js distribution that includes npm.")
    if not PACKAGE_JSON.is_file() or not PACKAGE_LOCK.is_file():
        raise RuntimeError("frontend/package.json or frontend/package-lock.json is missing.")

    version = subprocess.run(
        [node, "--version"], check=True, capture_output=True, text=True
    ).stdout.strip()
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", version)
    if not match:
        raise RuntimeError(f"Could not parse the Node.js version: {version!r}")
    actual = tuple(map(int, match.groups()))
    if actual < MIN_NODE:
        raise RuntimeError(
            f"Node.js {'.'.join(map(str, MIN_NODE))} or newer is required; found {version}."
        )

    fingerprint = hashlib.sha256(
        PACKAGE_JSON.read_bytes() + b"\0" + PACKAGE_LOCK.read_bytes()
    ).hexdigest()
    node_modules = FRONTEND / "node_modules"
    stamp = node_modules / ".malguard-package-fingerprint.sha256"
    vite = node_modules / "vite" / "bin" / "vite.js"
    installed_fingerprint = stamp.read_text(encoding="ascii").strip() if stamp.is_file() else ""

    if installed_fingerprint != fingerprint or not vite.is_file():
        _run_npm(npm, ["ci", "--no-audit", "--no-fund"])
        stamp.write_text(fingerprint, encoding="ascii")

    _run_npm(npm, ["run", "build"])
    if not DIST_INDEX.is_file():
        raise RuntimeError(
            "React build did not produce frontend/dist/index.html; refusing to start without a console."
        )

    print(f"React console build is ready: {DIST_INDEX}", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"[ERROR] React console build failed: {exc}", file=sys.stderr, flush=True)
        raise SystemExit(1)
