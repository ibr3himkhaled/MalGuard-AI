"""Build reference fixtures for M9.2 vectorizer compatibility verification.

Run this with the *working* MalGuard environment (the ``.venv`` that still has
the original ``thrember``). It writes two things:

``artifacts/m9_2/fixtures/cases/``
    Raw inputs. Real EMBER2024 APK and PDF feature records plus PE byte cases,
    stored verbatim. These are the fixture *data*; they are committed so the
    comparison in the fresh environment runs against the same bytes rather than
    against a re-derivation of them by the code under test.

``artifacts/m9_2/fixtures/vectorizer_reference.json``
    The expected result of vectorizing every case, recorded from the working
    environment: the ordered feature-block layout, the total feature count, and
    a digest per case.

Usage::

    .venv\\Scripts\\python.exe scripts\\ml\\build_vectorizer_reference.py
    .venv\\Scripts\\python.exe scripts\\ml\\build_vectorizer_reference.py --check
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import struct
import sys
from pathlib import Path
from typing import Any

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = REPO_ROOT / "artifacts" / "m9_2" / "fixtures"
CASE_DIR = FIXTURE_DIR / "cases"
REFERENCE = FIXTURE_DIR / "vectorizer_reference.json"
CORPUS = REPO_ROOT / "datasets" / "ember2024"

RECORDS_PER_FORMAT = 12
PE_BLOCKS = (
    "header",
    "section",
    "imports",
    "exports",
    "datadirectories",
    "richheader",
    "authenticode",
    "pefilewarnings",
)


# --------------------------------------------------------------------------
# PE byte cases. Built here rather than imported from tests/conftest.py so the
# fixture data does not depend on the test suite it is meant to validate.
# --------------------------------------------------------------------------
def build_minimal_pe() -> bytes:
    """A structurally valid PE32 image: DOS + COFF + optional header + .text."""
    e_lfanew = 0x80
    opt_off = e_lfanew + 4 + 20
    opt_size = 0xE0
    sect_raw_ptr = 0x200
    sect_raw_size = 0x200
    buf = bytearray(sect_raw_ptr + sect_raw_size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\0\0"

    coff = e_lfanew + 4
    struct.pack_into(
        "<HHIIIHH", buf, coff, 0x014C, 1, 0x60000000, 0, 0, opt_size, 0x0102
    )

    def _w(fmt: str, off: int, *vals: int) -> None:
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
    _w("<I", o + 32, 0x1000)
    _w("<I", o + 36, 0x200)
    _w("<H", o + 40, 6)
    _w("<H", o + 42, 0)
    _w("<H", o + 44, 0)
    _w("<H", o + 46, 0)
    _w("<H", o + 48, 6)
    _w("<H", o + 50, 0)
    _w("<I", o + 52, 0)
    _w("<I", o + 56, 0x2000)
    _w("<I", o + 60, 0x200)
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
    _w("<I", sect + 12, 0x1000)
    _w("<I", sect + 16, sect_raw_size)
    _w("<I", sect + 20, 0x200)
    _w("<I", sect + 24, 0x1000)
    _w("<I", sect + 28, 0x60000020)
    _w("<I", sect + 32, 0x10000000)
    return bytes(buf)


def pe_byte_cases() -> dict[str, bytes]:
    minimal = build_minimal_pe()
    return {
        "pe_minimal": minimal,
        "pe_truncated_64": minimal[:64],
        "pe_truncated_300": minimal[:300],
        "pe_header_only": minimal[:0x90],
        "mz_only": b"MZ",
        "pe_sig_only": b"PE\0\0",
        "non_pe_random": bytes(range(256)) * 8,
        "non_pe_pdf_magic": b"%PDF-1.4" + b"\x00" * 512,
        "non_pe_empty": b"",
        "non_pe_text": b"hello world, not an executable at all" * 16,
    }


# --------------------------------------------------------------------------
# Fixture loading
# --------------------------------------------------------------------------
def sample_records(fmt: str, n: int) -> list[dict[str, Any]]:
    """First ``n`` real records of the first train file for ``fmt``."""
    src = CORPUS / fmt.lower() / "raw"
    if not src.is_dir():
        raise SystemExit(f"corpus missing for {fmt}: {src}")
    first = sorted(src.glob(f"*{fmt.upper()}_train.jsonl"))[0]
    with first.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in itertools.islice(fh, n)]


def synthetic_edge_records(real: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Missing-value cases derived from a real record.

    These exist because the interesting compatibility question is not "does a
    well-formed record vectorize the same" but "does a *degenerate* one behave
    the same". A replaced vectorizer that silently zero-fills would pass a
    happy-path digest and still be wrong.
    """
    base = json.loads(json.dumps(real[0]))
    cases: dict[str, dict[str, Any]] = {}

    stripped = json.loads(json.dumps(base))
    for key in PE_BLOCKS:
        stripped.pop(key, None)
    cases["missing_pe_blocks_absent"] = stripped

    nulled = json.loads(json.dumps(base))
    for key in PE_BLOCKS:
        nulled[key] = None
    cases["missing_pe_blocks_null"] = nulled

    empty_lists = json.loads(json.dumps(base))
    empty_lists["histogram"] = []
    empty_lists["byteentropy"] = []
    cases["empty_histograms"] = empty_lists

    no_strings = json.loads(json.dumps(base))
    no_strings["strings"] = {}
    cases["empty_strings_block"] = no_strings

    many_sections = json.loads(json.dumps(base))
    many_sections["section"] = [
        {
            "name": f"s{i}",
            "size": 4096 * (i + 1),
            "entropy": 0.1 * i,
            "raw_data": list(range(16)),
        }
        for i in range(40)
    ]
    cases["many_sections_overflow"] = many_sections

    unicode_strings = json.loads(json.dumps(base))
    unicode_strings["strings"] = dict(base["strings"])
    unicode_strings["strings"]["printables"] = "é中文\u2028" * 8
    cases["unicode_strings"] = unicode_strings

    return cases


# --------------------------------------------------------------------------
# Reference generation
# --------------------------------------------------------------------------
def vector_digest(vectors: np.ndarray) -> str:
    return hashlib.sha256(np.ascontiguousarray(vectors, dtype=np.float32).tobytes()).hexdigest()


def build_reference() -> dict[str, Any]:
    from malguard.ml.universal_features import (
        _ensure_thrember_signify_compatibility,
    )

    _ensure_thrember_signify_compatibility()
    import thrember  # imported here so --check can report a clean error

    extractor = thrember.PEFeatureExtractor()

    # Probe widths against a real record rather than a synthetic empty payload:
    # an all-zero histogram makes the extractor divide by zero and emit NaN,
    # and a NaN width would be a meaningless thing to compare later.
    probe_record = sample_records("apk", 1)[0]
    layout = []
    for fe in extractor.features:
        width = int(
            np.atleast_1d(fe.process_raw_features(probe_record[fe.name])).size
        )
        layout.append({"block": fe.name, "width": width})

    cases: dict[str, Any] = {}

    for fmt in ("apk", "pdf"):
        records = sample_records(fmt, RECORDS_PER_FORMAT)
        path = CASE_DIR / f"{fmt}_records.jsonl"
        with path.open("w", encoding="utf-8") as fh:
            for rec in records:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
        vecs = np.vstack([extractor.process_raw_features(r) for r in records])
        cases[fmt] = {
            "kind": "record",
            "source": path.relative_to(REPO_ROOT).as_posix(),
            "n_records": len(records),
            "labels": [r["label"] for r in records],
            "file_types": sorted({r["file_type"] for r in records}),
            "feature_count": int(vecs.shape[1]),
            "vector_digest": vector_digest(vecs),
            "nonzero_per_block": _nonzero_per_block(extractor, records[0]),
        }

    for name, rec in synthetic_edge_records(sample_records("apk", 1)).items():
        path = CASE_DIR / f"edge_{name}.jsonl"
        path.write_text(json.dumps(rec, sort_keys=True) + "\n", encoding="utf-8")
        try:
            vec = np.atleast_1d(extractor.process_raw_features(rec))
            cases[f"edge_{name}"] = {
                "kind": "edge",
                "source": path.relative_to(REPO_ROOT).as_posix(),
                "raises": None,
                "feature_count": int(vec.size),
                "vector_digest": vector_digest(vec),
            }
        except Exception as exc:  # noqa: BLE001 - recording the failure is the point
            cases[f"edge_{name}"] = {
                "kind": "edge",
                "source": path.relative_to(REPO_ROOT).as_posix(),
                "raises": f"{type(exc).__name__}: {exc}",
                "feature_count": None,
                "vector_digest": None,
            }

    for name, data in pe_byte_cases().items():
        path = CASE_DIR / f"bytes_{name}.bin"
        path.write_bytes(data)
        try:
            vec = np.atleast_1d(extractor.feature_vector(data))
            cases[f"bytes_{name}"] = {
                "kind": "byte",
                "source": path.relative_to(REPO_ROOT).as_posix(),
                "input_sha256": hashlib.sha256(data).hexdigest(),
                "input_len": len(data),
                "raises": None,
                "feature_count": int(vec.size),
                "vector_digest": vector_digest(vec),
            }
        except Exception as exc:  # noqa: BLE001
            cases[f"bytes_{name}"] = {
                "kind": "byte",
                "source": path.relative_to(REPO_ROOT).as_posix(),
                "input_sha256": hashlib.sha256(data).hexdigest(),
                "input_len": len(data),
                "raises": f"{type(exc).__name__}: {exc}",
                "feature_count": None,
                "vector_digest": None,
            }

    return {
        "generated_by": "scripts/ml/build_vectorizer_reference.py",
        "recorded_from": "the working MalGuard .venv (original thrember 0.1.0)",
        "thrember_version": thrember.__version__
        if hasattr(thrember, "__version__")
        else _dist_version(),
        "python": sys.version.split()[0],
        "numpy": np.__version__,
        "feature_block_order": [entry["block"] for entry in layout],
        "feature_block_widths": layout,
        "total_feature_count": sum(e["width"] for e in layout),
        "pe_structural_width": sum(
            e["width"] for e in layout if e["block"] in PE_BLOCKS
        ),
        "non_pe_width": sum(
            e["width"] for e in layout if e["block"] not in PE_BLOCKS
        ),
        "cases": cases,
    }


def _nonzero_per_block(extractor: Any, record: dict[str, Any]) -> dict[str, int]:
    out = {}
    for fe in extractor.features:
        v = np.atleast_1d(fe.process_raw_features(record[fe.name]))
        out[fe.name] = int(np.count_nonzero(v))
    return out


def _dist_version() -> str:
    from importlib.metadata import version

    return version("thrember")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--check",
        action="store_true",
        help="verify the committed reference matches this environment",
    )
    args = ap.parse_args()

    if args.check:
        if not REFERENCE.exists():
            print(f"FAIL: missing {REFERENCE}", file=sys.stderr)
            return 1
        expected = json.loads(REFERENCE.read_text(encoding="utf-8"))
        actual = build_reference()
        problems = _diff(expected, actual)
        if problems:
            print("FAIL: this environment does not match the recorded reference:")
            for p in problems:
                print("  " + p)
            return 1
        print(f"OK: {REFERENCE.relative_to(REPO_ROOT)} matches this environment")
        print(
            f"    thrember {actual['thrember_version']}, "
            f"{actual['total_feature_count']} features, "
            f"{len(actual['cases'])} cases identical"
        )
        return 0

    CASE_DIR.mkdir(parents=True, exist_ok=True)
    ref = build_reference()
    REFERENCE.write_text(json.dumps(ref, indent=2, sort_keys=True), encoding="utf-8")
    print(f"wrote {REFERENCE}")
    print(f"  thrember        : {ref['thrember_version']}")
    print(f"  feature blocks  : {' -> '.join(ref['feature_block_order'])}")
    print(f"  total features  : {ref['total_feature_count']}")
    print(f"    PE-structural : {ref['pe_structural_width']}")
    print(f"    non-PE        : {ref['non_pe_width']}")
    print(f"  cases recorded  : {len(ref['cases'])}")
    return 0


def _diff(expected: dict, actual: dict) -> list[str]:
    problems: list[str] = []
    for key in (
        "thrember_version",
        "feature_block_order",
        "total_feature_count",
        "pe_structural_width",
        "non_pe_width",
    ):
        if expected.get(key) != actual.get(key):
            problems.append(f"{key}: expected {expected.get(key)!r}, got {actual.get(key)!r}")
    exp_widths = {e["block"]: e["width"] for e in expected.get("feature_block_widths", [])}
    act_widths = {e["block"]: e["width"] for e in actual.get("feature_block_widths", [])}
    if exp_widths != act_widths:
        problems.append(f"feature_block_widths differ: {exp_widths} != {act_widths}")
    exp_cases = expected.get("cases", {})
    for name, exp in exp_cases.items():
        act = actual.get("cases", {}).get(name)
        if act is None:
            problems.append(f"case {name}: missing in this environment")
            continue
        for key in ("feature_count", "vector_digest", "raises", "labels"):
            if key in exp and exp.get(key) != act.get(key):
                problems.append(
                    f"case {name}.{key}: expected {exp.get(key)!r}, got {act.get(key)!r}"
                )
    return problems


if __name__ == "__main__":
    raise SystemExit(main())
