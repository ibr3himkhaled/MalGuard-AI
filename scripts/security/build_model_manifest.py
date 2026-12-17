"""Build a digest manifest for registered model artifacts.

Store the printed digest outside the model directory. Artifact bytes are
verified against the adjacent sidecar before being included.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

_SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def build_manifest(model_dir: Path, output: Path | None = None) -> tuple[Path, str]:
    root = model_dir.expanduser().resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(root)
    artifacts: dict[str, str] = {}
    sidecars: dict[str, str] = {}
    for sidecar in sorted(root.glob("*_v*.json")):
        if sidecar.name == "model-manifest.json":
            continue
        try:
            sidecar_bytes = sidecar.read_bytes()
            metadata = json.loads(sidecar_bytes.decode("utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"cannot parse {sidecar.name}: {exc}") from exc
        if not isinstance(metadata, dict):
            continue
        name, version = metadata.get("name"), metadata.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise ValueError(f"{sidecar.name} has no valid model identity")
        if (
            not _SAFE.fullmatch(name)
            or not _SAFE.fullmatch(version)
            or ".." in name
            or ".." in version
        ):
            raise ValueError(f"{sidecar.name} contains an unsafe model identity")
        stem = f"{name}_v{version}"
        if sidecar.stem != stem:
            raise ValueError(f"{sidecar.name} identity does not match its filename")
        provenance = metadata.get("provenance")
        expected = provenance.get("artifact_sha256") if isinstance(provenance, dict) else None
        if not isinstance(expected, str) or len(expected) != 64:
            raise ValueError(f"{sidecar.name} has no valid artifact SHA-256")
        try:
            int(expected, 16)
        except ValueError as exc:
            raise ValueError(f"{sidecar.name} has a non-hexadecimal artifact SHA-256") from exc
        artifact = (root / f"{stem}.joblib").resolve(strict=True)
        if artifact.parent != root or not artifact.is_file():
            raise ValueError(f"{artifact.name} is not a regular artifact inside {root}")
        actual = hashlib.sha256(artifact.read_bytes()).hexdigest()
        if actual != expected.lower():
            raise ValueError(f"{artifact.name} does not match its sidecar digest")
        artifacts[artifact.name] = actual
        sidecars[sidecar.name] = hashlib.sha256(sidecar_bytes).hexdigest()
    if not artifacts:
        raise ValueError(f"no verified model artifacts found in {root}")
    raw = (json.dumps(
        {
            "schema_version": 1,
            "artifacts": dict(sorted(artifacts.items())),
            "sidecars": dict(sorted(sidecars.items())),
        },
        indent=2, sort_keys=True,
    ) + "\n").encode("utf-8")
    target = output.expanduser().resolve() if output else root / "model-manifest.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".model-manifest-", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    return target, hashlib.sha256(raw).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model_dir", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    path, digest = build_manifest(args.model_dir, args.output)
    print(f"Manifest: {path}")
    print(f"SHA-256: {digest}")
    print("Set MALGUARD_MODEL_MANIFEST_SHA256 to this digest outside the model directory.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
