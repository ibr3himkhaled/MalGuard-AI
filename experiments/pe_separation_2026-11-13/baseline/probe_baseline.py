# Probe: capture the pre-change PE routing/prediction baseline.
# Static analysis only; PE fixtures are synthetic and never executed.
from __future__ import annotations

import hashlib
import json
import struct
import sys
import tempfile
from pathlib import Path

REPO = Path(r"D:\MalGuard")
sys.path.insert(0, str(REPO))
OUT = REPO / "experiments" / "pe_separation_2026-11-13" / "baseline"
OUT.mkdir(parents=True, exist_ok=True)

MACHINE_AMD64 = 0x8664


def build_win64_pe() -> bytes:
    e_lfanew = 0x80
    opt_off = e_lfanew + 4 + 20
    opt_size = 0xF0
    headers_size = 0x200
    sect_align = 0x1000
    file_align = 0x200
    sect_raw_ptr = 0x200
    sect_raw_size = 0x200
    buf = bytearray(sect_raw_ptr + sect_raw_size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\0\0"
    coff = e_lfanew + 4
    struct.pack_into("<HHIIIHH", buf, coff, MACHINE_AMD64, 1, 0x60000000, 0, 0, opt_size, 0x0102)

    def _w(fmt, off, *vals):
        struct.pack_into(fmt, buf, off, *vals)

    o = opt_off
    _w("<H", o + 0, 0x20B)
    buf[o + 2] = 14
    buf[o + 3] = 0
    _w("<I", o + 4, 0x200)
    _w("<I", o + 8, 0x200)
    _w("<I", o + 12, 0)
    _w("<I", o + 16, 0x1000)
    _w("<I", o + 20, 0x1000)
    _w("<Q", o + 24, 0x140000000)
    _w("<I", o + 32, sect_align)
    _w("<I", o + 36, file_align)
    _w("<H", o + 40, 6)
    _w("<H", o + 42, 0)
    _w("<H", o + 44, 0)
    _w("<H", o + 46, 0)
    _w("<H", o + 48, 6)
    _w("<H", o + 50, 0)
    _w("<I", o + 52, 0)
    _w("<I", o + 56, sect_align * 2)
    _w("<I", o + 60, headers_size)
    _w("<I", o + 64, 0)
    _w("<H", o + 68, 3)
    _w("<H", o + 70, 0x8140)
    _w("<Q", o + 72, 0x100000)
    _w("<Q", o + 80, 0x1000)
    _w("<Q", o + 88, 0x100000)
    _w("<Q", o + 96, 0x1000)
    _w("<I", o + 104, 0)
    _w("<I", o + 108, 16)
    sect = opt_off + opt_size
    buf[sect : sect + 8] = b".text\0\0\0"
    _w("<I", sect + 8, 0x100)
    _w("<I", sect + 12, sect_align)
    _w("<I", sect + 16, sect_raw_size)
    _w("<I", sect + 20, sect_raw_ptr)
    _w("<I", sect + 36, 0x60000020)
    for i in range(sect_raw_ptr, sect_raw_ptr + sect_raw_size, 4):
        buf[i : i + 4] = b"\x90\x90\xc3\x00"
    return bytes(buf)


def build_win32_pe() -> bytes:
    e_lfanew = 0x80
    opt_off = e_lfanew + 4 + 20
    opt_size = 0xE0
    headers_size = 0x200
    sect_align = 0x1000
    file_align = 0x200
    sect_raw_ptr = 0x200
    sect_raw_size = 0x200
    buf = bytearray(sect_raw_ptr + sect_raw_size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\0\0"
    coff = e_lfanew + 4
    struct.pack_into("<HHIIIHH", buf, coff, 0x014C, 1, 0x60000000, 0, 0, opt_size, 0x0102)

    def _w(fmt, off, *vals):
        struct.pack_into(fmt, buf, off, *vals)

    o = opt_off
    _w("<H", o + 0, 0x10B)
    buf[o + 2] = 14
    buf[o + 3] = 0
    _w("<I", o + 4, 0x200)
    _w("<I", o + 8, 0x200)
    _w("<I", o + 12, 0)
    _w("<I", o + 16, 0x1000)
    _w("<I", o + 20, 0x1000)
    _w("<I", o + 24, 0x2000)
    _w("<I", o + 28, 0x400000)
    _w("<I", o + 32, sect_align)
    _w("<I", o + 36, file_align)
    _w("<H", o + 40, 6)
    _w("<H", o + 42, 0)
    _w("<H", o + 44, 0)
    _w("<H", o + 46, 0)
    _w("<H", o + 48, 6)
    _w("<H", o + 50, 0)
    _w("<I", o + 52, 0)
    _w("<I", o + 56, sect_align * 2)
    _w("<I", o + 60, headers_size)
    _w("<I", o + 64, 0)
    _w("<H", o + 68, 3)
    _w("<H", o + 70, 0x8140)
    _w("<I", o + 72, 0x100000)
    _w("<I", o + 76, 0x1000)
    _w("<I", o + 80, 0x100000)
    _w("<I", o + 84, 0x1000)
    _w("<I", o + 88, 0)
    _w("<I", o + 92, 16)
    sect = opt_off + opt_size
    buf[sect : sect + 8] = b".text\0\0\0"
    _w("<I", sect + 8, 0x100)
    _w("<I", sect + 12, sect_align)
    _w("<I", sect + 16, sect_raw_size)
    _w("<I", sect + 20, sect_raw_ptr)
    _w("<I", sect + 36, 0x60000020)
    for i in range(sect_raw_ptr, sect_raw_ptr + sect_raw_size, 4):
        buf[i : i + 4] = b"\x90\x90\xc3\x00"
    return bytes(buf)


def build_dotnet_pe() -> bytes:
    pe64 = bytearray(build_win64_pe())
    e_lfanew = struct.unpack_from("<I", pe64, 0x3C)[0]
    opt_off = e_lfanew + 4 + 20
    dd14_offset = opt_off + 112 + 14 * 8
    struct.pack_into("<II", pe64, dd14_offset, 0x2000, 72)
    return bytes(pe64)


def build_unknown_pe() -> bytes:
    return b"MZ" + b"\x00" * 64


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def artifact_sha(p: Path) -> str | None:
    if not p.is_file():
        return None
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    from malguard.core.analyzer_router import analyzer_router
    from malguard.analyzers.pe.context import PEExtractionContext  # noqa: F401
    from malguard.analyzers.pe.analyzer import PEAnalyzer
    from malguard.ml.inference import InferenceService
    from malguard.ml.pe_subtypes import detect_pe_subtype

    samples = {
        "win32": build_win32_pe(),
        "win64": build_win64_pe(),
        "dotnet": build_dotnet_pe(),
        "unknown_stub": build_unknown_pe(),
    }
    # Persist the exact sample bytes so post-change verification can re-extract
    # the identical feature vectors (parity on the same inputs, not similar ones).
    samples_dir = OUT / "samples"
    samples_dir.mkdir(exist_ok=True)
    for name, blob in samples.items():
        (samples_dir / f"{name}.exe").write_bytes(blob)
    analyzer = analyzer_router.get_analyzer("pe")
    assert isinstance(analyzer, PEAnalyzer)
    service = InferenceService()
    results = {
        "probe": "pre-change PE routing baseline",
        "stage": "phase2_baseline",
        "universal_registry_state": {
            "active_universal": service.engine.registry.get_active_name("universal"),
            "production_dir": str(service.engine.registry.model_dir),
        },
        "pe_models": [
            {"label": label, "capability": capability.to_dict()}
            for label, capability in service.pe_models()
        ],
        "artifacts_sha256": {
            "models/xgboost_v1.0.joblib": artifact_sha(REPO / "models" / "xgboost_v1.0.joblib"),
            "models/win32_candidate_v0.3.0.joblib": artifact_sha(REPO / "models" / "win32_candidate_v0.3.0.joblib"),
            "models/win64_candidate_v0.3.0.joblib": artifact_sha(REPO / "models" / "win64_candidate_v0.3.0.joblib"),
            "experiments/dotnet_candidate_v0.1.0.joblib": artifact_sha(REPO / "experiments" / "dotnet_candidate_v0.1.0.joblib"),
        },
        "samples": [],
    }
    for name, blob in samples.items():
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / f"{name}.exe"
            p.write_bytes(blob)
            features = analyzer.extract_features(p, defaults_out=set(), contract_defaults_out=set())
        detection = detect_pe_subtype(features)
        entry: dict = {
            "sample": name,
            "sha256": sha(blob),
            "size_bytes": len(blob),
            "detected_subtype": detection.subtype.value,
            "detection_reason": detection.reason,
            "n_features_extracted": len(features),
        }
        try:
            res = service.predict(features, file_type="pe", target_analyzer="pe")
            entry["outcome"] = "predicted"
            entry["model_name"] = res.model_name
            entry["model_version"] = res.model_version
            entry["prediction"] = res.prediction
            entry["confidence"] = res.confidence
            entry["feature_schema_id"] = res.feature_schema_id
            entry["schema_id"] = res.schema_id
        except Exception as exc:  # noqa: BLE001 - refusals are recorded outcomes
            entry["outcome"] = "refused"
            entry["error_type"] = type(exc).__name__
            entry["error_message"] = str(exc)[:500]
        results["samples"].append(entry)
        print(name, "->", entry["outcome"], entry.get("model_name"), entry.get("error_type"))

    (OUT / "baseline_results.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    print("saved:", OUT / "baseline_results.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
