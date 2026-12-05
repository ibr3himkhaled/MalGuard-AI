"""Baseline-aware ratchet for Ruff/Mypy findings.

Fails only when new findings appear compared to a committed baseline. Existing
baseline findings are reported but do not fail the check.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _norm_path(value: str) -> str:
    path = value.replace("\\", "/")
    root = str(ROOT).replace("\\", "/")
    if path.lower().startswith(root.lower()):
        path = path[len(root):].lstrip("/")
    return path


def _load_baseline(path: Path) -> list[dict[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"baseline must be a JSON list: {path}")
    out: list[dict[str, str]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        out.append(
            {
                "code": str(item.get("code", "")),
                "file": _norm_path(str(item.get("file", ""))),
                "message": str(item.get("message", "")),
            }
        )
    return out


def _fingerprint(item: dict[str, str]) -> tuple[str, str, str]:
    return (item["file"], item["code"], item["message"])


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace"
    )


def _collect_ruff(targets: list[str]) -> list[dict[str, str]]:
    proc = _run(
        [sys.executable, "-m", "ruff", "check", *targets, "--output-format", "json", "--no-cache"]
    )
    if proc.returncode not in (0, 1):
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise RuntimeError(f"ruff failed with exit code {proc.returncode}")
    raw = proc.stdout.strip() or "[]"
    data = json.loads(raw)
    items = []
    for d in data:
        items.append(
            {
                "code": str(d.get("code", "")),
                "file": _norm_path(str(d.get("filename", ""))),
                "message": str(d.get("message", "")),
            }
        )
    return items


_MYPY_RE = re.compile(r"^(.*?):\d+(?::\d+)?: error: (.*?)(?:\s+\[([^\]]+)\])?$")


def _in_scope(file: str, targets: list[str]) -> bool:
    """Whether ``file`` belongs to one of the requested target paths.

    Mypy follows imports and reports errors from the whole import graph. A
    per-target baseline must only cover the target itself; otherwise the
    ``config main.py`` baseline silently measures malguard and drifts
    whenever malguard changes. Malguard errors stay owned by their own
    baseline.
    """
    for target in targets:
        norm = _norm_path(target).rstrip("/")
        if file == norm or file.startswith(norm + "/"):
            return True
    return False


def _collect_mypy(targets: list[str]) -> list[dict[str, str]]:
    cmd = [
        sys.executable, "-m", "mypy", *targets,
        "--ignore-missing-imports", "--no-site-packages", "--no-error-summary",
    ]
    proc = _run(cmd)
    # mypy returns 1 on type errors, 2 on blocking/config errors.
    if proc.returncode not in (0, 1):
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise RuntimeError(f"mypy failed with exit code {proc.returncode}")
    items = []
    for line in (proc.stdout + "\n" + proc.stderr).splitlines():
        m = _MYPY_RE.match(line)
        if not m:
            continue
        file, msg, code = m.group(1), m.group(2), m.group(3) or ""
        normalized = _norm_path(file)
        if not _in_scope(normalized, targets):
            continue
        items.append({"code": code, "file": normalized, "message": msg.strip()})
    return items


def _compare(
    current: list[dict[str, str]], baseline: list[dict[str, str]]
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    cur_counts: dict[tuple[str, str, str], int] = {}
    base_counts: dict[tuple[str, str, str], int] = {}
    for item in current:
        fp = _fingerprint(item)
        cur_counts[fp] = cur_counts.get(fp, 0) + 1
    for item in baseline:
        fp = _fingerprint(item)
        base_counts[fp] = base_counts.get(fp, 0) + 1

    new_items: list[dict[str, str]] = []
    fixed_items: list[dict[str, str]] = []
    for fp, count in cur_counts.items():
        extra = count - base_counts.get(fp, 0)
        for _ in range(max(0, extra)):
            new_items.append({"file": fp[0], "code": fp[1], "message": fp[2]})
    for fp, count in base_counts.items():
        extra = count - cur_counts.get(fp, 0)
        for _ in range(max(0, extra)):
            fixed_items.append({"file": fp[0], "code": fp[1], "message": fp[2]})
    new_items.sort(key=_fingerprint)
    fixed_items.sort(key=_fingerprint)
    return new_items, fixed_items


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tool", choices=["ruff", "mypy"], required=True)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--target", action="append", default=[])
    parser.add_argument("--max-new", type=int, default=0)
    parser.add_argument(
        "--write-baseline", action="store_true", help="Overwrite baseline with current findings."
    )
    args = parser.parse_args()

    targets = args.target or ["malguard"]
    if Path(args.baseline).is_absolute():
        baseline_path = Path(args.baseline)
    else:
        baseline_path = (ROOT / args.baseline).resolve()
    current = _collect_ruff(targets) if args.tool == "ruff" else _collect_mypy(targets)
    if args.write_baseline:
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_text(
            json.dumps(current, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(f"[{args.tool}] wrote baseline {baseline_path} with {len(current)} findings")
        return 0

    baseline = _load_baseline(baseline_path)
    new_items, fixed_items = _compare(current, baseline)

    print(
        f"[{args.tool}] targets={','.join(targets)} baseline={len(baseline)} "
        f"current={len(current)} new={len(new_items)} fixed={len(fixed_items)}"
    )
    if new_items:
        print("NEW FINDINGS:")
        for item in new_items[:100]:
            loc = item["file"]
            code = f"[{item['code']}] " if item["code"] else ""
            print(f"  - {loc}: {code}{item['message']}")
        if len(new_items) > 100:
            print(f"  ... {len(new_items) - 100} more")
    if fixed_items:
        print(
            f"Fixed/resolved vs baseline: {len(fixed_items)} "
            "(baseline can be refreshed intentionally)."
        )

    if len(new_items) > args.max_new:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
