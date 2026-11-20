"""Differential verification: official LAMDA apktool extractor vs Androguard adapter.

Runs both pipelines on the same 10 APKs and compares tokens and vectors.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np

sys.path.insert(0, str(Path(".").resolve()))
sys.path.insert(0, str(Path("experiments/apk_lamda_parity").resolve()))

from adapters.lamda_adapter import LamdaApkAdapter  # noqa: E402
from extractors.apktool_lamda_extractor import ApktoolLamdaExtractor  # noqa: E402

APK_DIR = Path("experiments/apk_lamda_parity/reference_apks")
MAPPING_CSV = Path("experiments/apk_lamda_parity/sources/feature_mapping.csv")
PSCOUT_JSON = Path("experiments/apk_lamda_parity/sources/SmallCasePScoutPermApiDict.json")
VOCAB_TXT = Path("experiments/apk_lamda_parity/sources/vocabulary_selected.txt")
RESULTS_DIR = Path("experiments/apk_lamda_parity/differential_results")
RESULTS_DIR.mkdir(parents=True, exist_ok=True)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def compare_tokens(off: list[str], adj: list[str]) -> dict[str, Any]:
    off_set = set(off)
    adj_set = set(adj)
    common = off_set & adj_set
    union = off_set | adj_set
    return {
        "official_count": len(off),
        "official_unique": len(off_set),
        "adapter_count": len(adj),
        "adapter_unique": len(adj_set),
        "common": len(common),
        "off_only": sorted(off_set - adj_set),
        "adj_only": sorted(adj_set - adj_set),
        "token_match_ratio": round(len(common) / len(union), 6) if union else 1.0,
        "exact_token_match": off_set == adj_set,
    }


def compare_vectors(v1: np.ndarray, v2: np.ndarray) -> dict[str, Any]:
    idx1 = set(np.nonzero(v1)[0].tolist())
    idx2 = set(np.nonzero(v2)[0].tolist())
    intersection = idx1 & idx2
    union = idx1 | idx2
    return {
        "n_active_ref": len(idx1),
        "n_active_adapter": len(idx2),
        "identical_indices": idx1 == idx2,
        "missing_indices": sorted(idx1 - idx2),
        "extra_indices": sorted(idx2 - idx1),
        "exact_vector_equality": bool(np.array_equal(v1, v2)),
        "jaccard_similarity": round(len(intersection) / len(union), 6) if union else 1.0,
    }


def main() -> None:
    apktool_adapter = ApktoolLamdaExtractor(MAPPING_CSV, PSCOUT_JSON, VOCAB_TXT)
    androguard_adapter = LamdaApkAdapter(MAPPING_CSV, PSCOUT_JSON, VOCAB_TXT)

    apks = sorted(APK_DIR.glob("*.apk"))
    print(f"Found {len(apks)} APKs\n")

    results: list[dict[str, Any]] = []

    for i, apk_path in enumerate(apks):
        print(f"[{i+1}/{len(apks)}] {apk_path.name}")
        sha = sha256_file(apk_path)
        print(f"  SHA-256: {sha}")
        print(f"  Size: {apk_path.stat().st_size:,} bytes")

        comparison: dict[str, Any] = {
            "apk_name": apk_path.name,
            "apk_sha256": sha,
            "apk_size": apk_path.stat().st_size,
        }

        # Apktool (official LAMDA pipeline)
        print("  Apktool pipeline...", end=" ")
        t0 = time.perf_counter()
        apktool_result = apktool_adapter.extract(apk_path)
        t1 = time.perf_counter()
        if apktool_result.extraction_ok:
            print(f"OK ({apktool_result.n_tokens} tokens, {t1-t0:.2f}s)")
        else:
            print(f"FAILED: {apktool_result.error_message}")

        # Androguard adapter
        print("  Androguard pipeline...", end=" ")
        t0 = time.perf_counter()
        ag_result = androguard_adapter.extract(apk_path)
        t1 = time.perf_counter()
        if ag_result.extraction_ok:
            print(f"OK ({ag_result.n_tokens} tokens, {t1-t0:.2f}s)")
        else:
            print(f"FAILED: {ag_result.error_message}")

        comparison["apktool"] = {
            "ok": apktool_result.extraction_ok,
            "error": apktool_result.error_message,
            "n_tokens": apktool_result.n_tokens,
            "n_features": apktool_result.n_features,
            "decode_seconds": apktool_result.decode_seconds,
            "extract_seconds": apktool_result.extract_seconds,
            "total_seconds": t1 - t0,
            "version": apktool_result.apktool_version,
        }
        comparison["androguard"] = {
            "ok": ag_result.extraction_ok,
            "error": ag_result.error_message,
            "n_tokens": ag_result.n_tokens,
            "n_features": ag_result.n_features,
            "total_seconds": t1 - t0,
        }

        if apktool_result.extraction_ok and ag_result.extraction_ok:
            tok_comp = compare_tokens(apktool_result.tokens, ag_result.tokens)
            vec_comp = compare_vectors(apktool_result.vector, ag_result.vector)
            comparison["token_comparison"] = tok_comp
            comparison["vector_comparison"] = vec_comp

            adj_only = tok_comp["adj_only"]
            tok_denom = tok_comp["official_unique"] + len(adj_only)
            print(
                "  Token match: %d/%d (%.4f), exact=%s"
                % (
                    tok_comp["common"],
                    tok_denom,
                    tok_comp["token_match_ratio"],
                    tok_comp["exact_token_match"],
                )
            )
            print(
                f"  Vector equality: {vec_comp['exact_vector_equality']}, "
                f"Jaccard={vec_comp['jaccard_similarity']:.4f}, "
                f"active ref={vec_comp['n_active_ref']}, adapter={vec_comp['n_active_adapter']}"
            )
        else:
            comparison["token_comparison"] = None
            comparison["vector_comparison"] = None

        results.append(comparison)

    # Summary
    print("\n" + "=" * 70)
    print("DIFFERENTIAL VERIFICATION SUMMARY (Apktool vs Androguard)")
    print("=" * 70)

    both_ok = [r for r in results if r["apktool"]["ok"] and r["androguard"]["ok"]]
    exact_token = [r for r in both_ok if r["token_comparison"]["exact_token_match"]]
    exact_vector = [r for r in both_ok if r["vector_comparison"]["exact_vector_equality"]]

    print(f"Total samples: {len(results)}")
    print(f"Both backends OK: {len(both_ok)}")
    print(f"Exact token match: {len(exact_token)}/{len(both_ok)}")
    print(f"Exact vector equality: {len(exact_vector)}/{len(both_ok)}")

    if both_ok:
        avg_jaccard = sum(
            r["vector_comparison"]["jaccard_similarity"] for r in both_ok
        ) / len(both_ok)
        avg_tok_ratio = sum(
            r["token_comparison"]["token_match_ratio"] for r in both_ok
        ) / len(both_ok)
        avg_decode = sum(
            r["apktool"]["decode_seconds"] for r in both_ok
        ) / len(both_ok)
        avg_extract = sum(
            r["apktool"]["extract_seconds"] for r in both_ok
        ) / len(both_ok)
        avg_ag = sum(
            r["androguard"]["total_seconds"] for r in both_ok
        ) / len(both_ok)
        print(f"Average Jaccard similarity: {avg_jaccard:.4f}")
        print(f"Average token match ratio: {avg_tok_ratio:.4f}")
        print(f"Average apktool decode: {avg_decode:.2f}s")
        print(f"Average apktool extract: {avg_extract:.2f}s")
        print(f"Average apktool total: {avg_decode + avg_extract:.2f}s")
        print(f"Average androguard total: {avg_ag:.2f}s")

    # Write results
    results_path = RESULTS_DIR / "apktool_differential_results.json"
    results_path.write_text(json.dumps(results, indent=2))
    print(f"\nResults written to {results_path}")


if __name__ == "__main__":
    import time

    main()
