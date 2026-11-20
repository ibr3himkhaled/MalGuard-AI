# Official LAMDA Reference Pipeline vs MalGuard Apktool Backend
# Differential Verification Script
#
# Runs BOTH pipelines independently on the same 10 APKs:
#   1. Reference: Official LAMDA extractor.py (from GitHub iqsec-lab/lamda)
#   2. Candidate: MalGuard's apktool_lamda_extractor.py
#
# Compares tokens and 4,561-dim feature vectors element by element.

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import numpy as np

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
APK_DIR = Path("E:/MalGuard_External/android/lamda_parity/reference_apks")
OFFICIAL_REPO = Path("D:/MalGuard/experiments/apk_lamda_parity/reference_lamda")
OFFICIAL_EXTRACTOR = OFFICIAL_REPO / "code" / "dataset_preparation" / "drebin-feature-extractor" / "extractor.py"
APKTOOL_JAR = Path("D:/MalGuard/experiments/apk_lamda_parity/tools/apktool.jar")
PSCOUT_JSON = Path("D:/MalGuard/experiments/apk_lamda_parity/reference_lamda/code/dataset_preparation/drebin-feature-extractor/PScount/SmallCasePScoutPermApiDict.json")
MAPPING_CSV = Path("D:/MalGuard/experiments/apk_lamda_parity/sources/feature_mapping.csv")
VOCAB_TXT = Path("D:/MalGuard/experiments/apk_lamda_parity/sources/vocabulary_selected.txt")
RESULTS_DIR = Path("D:/MalGuard/experiments/apk_lamda_parity/results")
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Candidate import
# ---------------------------------------------------------------------------
sys.path.insert(0, str(Path("D:/MalGuard").resolve()))
sys.path.insert(0, str(Path("D:/MalGuard/experiments/apk_lamda_parity").resolve()))
from extractors.apktool_lamda_extractor import ApktoolLamdaExtractor  # noqa: E402

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_mapping() -> dict[str, int]:
    import csv

    mapping: dict[str, int] = {}
    with open(MAPPING_CSV, "r", encoding="utf-8", newline="") as fh:
        import csv as csv_mod
        reader = csv_mod.DictReader(fh)
        for row in reader:
            mapped = row["mapped_name"]
            idx = int(mapped[len("feat_"):])
            mapping[row["feature_name"]] = idx
    return mapping


MAPPING = load_mapping()
EXPECTED_FEATURES = 4561


def tokens_to_vector(tokens: list[str]) -> np.ndarray:
    vector = np.zeros(EXPECTED_FEATURES, dtype=np.float32)
    for token in tokens:
        idx = MAPPING.get(token)
        if idx is not None:
            vector[idx] = 1.0
    return vector


def compare_tokens(ref: list[str], cand: list[str]) -> dict[str, Any]:
    ref_set = set(ref)
    cand_set = set(cand)
    common = ref_set & cand_set
    union = ref_set | cand_set
    return {
        "ref_count": len(ref),
        "ref_unique": len(ref_set),
        "cand_count": len(cand),
        "cand_unique": len(cand_set),
        "common": len(common),
        "ref_only": sorted(ref_set - cand_set),
        "cand_only": sorted(cand_set - ref_set),
        "token_match_ratio": round(len(common) / len(union), 6) if union else 1.0,
        "exact_token_match": ref_set == cand_set,
    }


def compare_vectors(v1: np.ndarray, v2: np.ndarray) -> dict[str, Any]:
    idx1 = set(np.nonzero(v1)[0].tolist())
    idx2 = set(np.nonzero(v2)[0].tolist())
    intersection = idx1 & idx2
    union = idx1 | idx2
    return {
        "ref_active": len(idx1),
        "cand_active": len(idx2),
        "identical_indices": idx1 == idx2,
        "missing_indices": sorted(idx1 - idx2),
        "extra_indices": sorted(idx2 - idx1),
        "exact_vector_equality": bool(np.array_equal(v1, v2)),
        "jaccard_similarity": round(len(intersection) / len(union), 6) if union else 1.0,
    }


# ---------------------------------------------------------------------------
# Official reference pipeline (independent, no imports from candidate)
# ---------------------------------------------------------------------------


def run_reference_extraction(apk_path: Path, work_dir: Path) -> dict[str, Any]:
    """Run the official LAMDA extractor independently.

    Uses apktool to decode, then the official extractor.py's SmaliFeatures
    to extract tokens. Completely independent of MalGuard's candidate code.
    """
    apk_name = apk_path.stem
    decode_dir = work_dir / f"{apk_name}_decode"
    decode_dir.mkdir(parents=True, exist_ok=True)

    result: dict[str, Any] = {
        "apk_name": apk_path.name,
        "apk_sha256": sha256_file(apk_path),
        "apk_size": apk_path.stat().st_size,
        "decode_ok": False,
        "extract_ok": False,
        "decode_seconds": None,
        "extract_seconds": None,
        "tokens": [],
        "token_count": 0,
        "error": None,
        "vector": None,
    }

    # Step 1: apktool decode
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [
                "java", "-jar", str(APKTOOL_JAR),
                "d", str(apk_path),
                "-o", str(decode_dir),
                "--force", "-q",
            ],
            capture_output=True,
            timeout=300,
        )
        if proc.returncode != 0:
            result["error"] = f"apktool failed (rc={proc.returncode}): {proc.stderr.decode()[:300]}"
            return result
    except subprocess.TimeoutExpired:
        result["error"] = "apktool timeout"
        return result
    t1 = time.perf_counter()
    result["decode_ok"] = True
    result["decode_seconds"] = t1 - t0

    # Verify manifest exists
    manifest = decode_dir / "AndroidManifest.xml"
    if not manifest.exists():
        result["error"] = "apktool did not produce AndroidManifest.xml"
        return result

    # Step 2: Run official extractor logic independently
    # We import the official extractor module directly from the reference repo
    sys.path.insert(0, str(OFFICIAL_REPO / "code" / "dataset_preparation" / "drebin-feature-extractor"))

    import extractor as official_extractor  # noqa: E402

    t0 = time.perf_counter()
    try:
        # Bypass SmaliFeatures.__init__ (hardcoded PScout path)
        sf = official_extractor.SmaliFeatures.__new__(official_extractor.SmaliFeatures)
        sf.network_address: set[str] = set()
        sf.used_permission: set[str] = set()
        sf.suspicious_apicall: set[str] = set()
        sf.restricted_apicall: set[str] = set()
        sf.required_permissions: set[str] = set()
        sf.activities: set[str] = set()
        sf.services: set[str] = set()
        sf.content_providers: set[str] = set()
        sf.broadcast_receivers: set[str] = set()
        sf.hardware_components: set[str] = set()
        sf.intent_filters: set[str] = set()

        # Load PScout mapping from the reference repo's copy
        sf.PMap = official_extractor.PScoutMapping(pscout_path=str(PSCOUT_JSON))

        # Parse manifest
        sf.parse_manifest(str(manifest))

        # Walk smali directories
        for root, _dirs, files in os.walk(decode_dir):
            for fname in files:
                if fname.endswith(".smali"):
                    smali_path = Path(root) / fname
                    try:
                        net, perm, susp, restr = sf.find_feature(str(smali_path))
                        sf.network_address.update(net)
                        sf.used_permission.update(perm)
                        sf.suspicious_apicall.update(susp)
                        sf.restricted_apicall.update(restr)
                    except Exception:
                        continue

        # Build output in official order
        output: list[str] = []
        for perm in sorted(sf.required_permissions):
            output.append(f"RequestedPermissionList_{perm}")
        for activity in sorted(sf.activities):
            output.append(f"ActivityList_{activity}")
        for service in sorted(sf.services):
            output.append(f"ServiceList_{service}")
        for receiver in sorted(sf.broadcast_receivers):
            output.append(f"BroadcastReceiverList_{receiver}")
        for hw in sorted(sf.hardware_components):
            output.append(f"HardwareComponentsList_{hw}")
        for intent in sorted(sf.intent_filters):
            output.append(f"IntentFilterList_{intent}")
        for perm in sorted(sf.used_permission):
            output.append(f"UsedPermissionsList_{perm}")
        for api_call in sorted(sf.restricted_apicall):
            output.append(f"RestrictedApiList_{api_call}")
        for api_call in sorted(sf.suspicious_apicall):
            output.append(f"SuspiciousApiList_{api_call}")
        for url in sorted(sf.network_address):
            output.append(f"URLDomainList_{url}")

        result["tokens"] = output
        result["token_count"] = len(output)
        result["extract_ok"] = True
    except Exception as exc:
        result["error"] = f"extraction failed: {type(exc).__name__}: {exc}"
        return result
    finally:
        t1 = time.perf_counter()
        result["extract_seconds"] = t1 - t0

    # Step 3: Vectorize using the verified Baseline mapping
    vector = tokens_to_vector(output)
    result["vector"] = vector

    # Step 4: Cleanup decode dir
    shutil.rmtree(decode_dir, ignore_errors=True)

    return result


# ---------------------------------------------------------------------------
# Candidate pipeline (apktool backend)
# ---------------------------------------------------------------------------


def run_candidate_extraction(adapter: ApktoolLamdaExtractor, apk_path: Path) -> dict[str, Any]:
    result = adapter.extract(apk_path)
    return {
        "apk_name": apk_path.name,
        "apk_sha256": result.apk_sha256,
        "apk_size": apk_path.stat().st_size,
        "decode_ok": result.extraction_ok,
        "extract_ok": result.extraction_ok,
        "decode_seconds": result.decode_seconds,
        "extract_seconds": result.extract_seconds,
        "tokens": result.tokens,
        "token_count": result.n_tokens,
        "error": result.error_message,
        "vector": result.vector,
        "apktool_version": result.apktool_version,
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    adapter = ApktoolLamdaExtractor(MAPPING_CSV, PSCOUT_JSON, VOCAB_TXT)

    apks = sorted(APK_DIR.glob("*.apk"))
    print(f"Found {len(apks)} APKs\n")

    results: list[dict[str, Any]] = []

    for i, apk_path in enumerate(apks):
        print(f"\n[{i+1}/{len(apks)}] {apk_path.name}")
        sha = sha256_file(apk_path)
        print(f"  SHA-256: {sha}")
        print(f"  Size: {apk_path.stat().st_size:,} bytes")

        comparison: dict[str, Any] = {
            "apk_name": apk_path.name,
            "apk_sha256": sha,
            "apk_size": apk_path.stat().st_size,
        }

        # Create isolated work directories
        work_dir = Path(tempfile.mkdtemp(prefix="lamda_diff_"))

        try:
            # Reference pipeline
            print("  Reference (official extractor)...", end=" ")
            ref = run_reference_extraction(apk_path, work_dir)
            if ref["extract_ok"]:
                print(f"OK ({ref['token_count']} tokens, {ref['decode_seconds']:.2f}s decode + {ref['extract_seconds']:.2f}s extract)")
            else:
                print(f"FAILED: {ref['error']}")

            # Candidate pipeline
            print("  Candidate (apktool backend)...", end=" ")
            cand = run_candidate_extraction(adapter, apk_path)
            if cand["extract_ok"]:
                print(f"OK ({cand['token_count']} tokens, {cand['decode_seconds']:.2f}s decode + {cand['extract_seconds']:.2f}s extract)")
            else:
                print(f"FAILED: {cand['error']}")

            comparison["reference"] = ref
            comparison["candidate"] = cand

            if ref["extract_ok"] and cand["extract_ok"]:
                tok_comp = compare_tokens(ref["tokens"], cand["tokens"])
                vec_comp = compare_vectors(ref["vector"], cand["vector"])
                comparison["token_comparison"] = tok_comp
                comparison["vector_comparison"] = vec_comp

                print(
                    f"  Tokens: {tok_comp['common']} common, {len(tok_comp['ref_only'])} ref-only, "
                    f"{len(tok_comp['cand_only'])} cand-only, ratio={tok_comp['token_match_ratio']:.4f}, "
                    f"exact={tok_comp['exact_token_match']}"
                )
                print(
                    f"  Vector: exact={vec_comp['exact_vector_equality']}, "
                    f"Jaccard={vec_comp['jaccard_similarity']:.4f}, "
                    f"ref_active={vec_comp['ref_active']}, cand_active={vec_comp['cand_active']}"
                )
            else:
                comparison["token_comparison"] = None
                comparison["vector_comparison"] = None

            results.append(comparison)
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)

    # Summary
    print("\n" + "=" * 70)
    print("OFFICIAL LAMDA vs MALGUARD APKTOOL BACKEND - DIFFERENTIAL RESULTS")
    print("=" * 70)

    both_ok = [r for r in results if r["reference"]["extract_ok"] and r["candidate"]["extract_ok"]]
    exact_token = [r for r in both_ok if r["token_comparison"]["exact_token_match"]]
    exact_vector = [r for r in both_ok if r["vector_comparison"]["exact_vector_equality"]]

    print(f"\nTotal samples: {len(results)}")
    print(f"Both pipelines OK: {len(both_ok)}")
    print(f"Exact token match: {len(exact_token)}/{len(both_ok)}")
    print(f"Exact vector equality: {len(exact_vector)}/{len(both_ok)}")

    if both_ok:
        avg_jaccard = sum(r["vector_comparison"]["jaccard_similarity"] for r in both_ok) / len(both_ok)
        avg_tok_ratio = sum(r["token_comparison"]["token_match_ratio"] for r in both_ok) / len(both_ok)
        avg_ref_decode = sum(r["reference"]["decode_seconds"] for r in both_ok) / len(both_ok)
        avg_ref_extract = sum(r["reference"]["extract_seconds"] for r in both_ok) / len(both_ok)
        avg_cand_decode = sum(r["candidate"]["decode_seconds"] for r in both_ok) / len(both_ok)
        avg_cand_extract = sum(r["candidate"]["extract_seconds"] for r in both_ok) / len(both_ok)
        print(f"\nAverage Jaccard similarity: {avg_jaccard:.4f}")
        print(f"Average token match ratio: {avg_tok_ratio:.4f}")
        print(f"Average reference decode: {avg_ref_decode:.2f}s")
        print(f"Average reference extract: {avg_ref_extract:.2f}s")
        print(f"Average reference total: {avg_ref_decode + avg_ref_extract:.2f}s")
        print(f"Average candidate decode: {avg_cand_decode:.2f}s")
        print(f"Average candidate extract: {avg_cand_extract:.2f}s")

        # Category analysis
        print("\nPer-category analysis (apktool-only vs cand-only):")
        all_ref_only = {}
        all_cand_only = {}
        for r in both_ok:
            tc = r["token_comparison"]
            for t in tc["ref_only"]:
                cat = t.split("_", 1)[0]
                all_ref_only[cat] = all_ref_only.get(cat, 0) + 1
            for t in tc["cand_only"]:
                cat = t.split("_", 1)[0]
                all_cand_only[cat] = all_cand_only.get(cat, 0) + 1
        print(f"  Reference-only categories: {dict(sorted(all_ref_only.items()))}")
        print(f"  Candidate-only categories: {dict(sorted(all_cand_only.items()))}")

    # Write results
    results_path = RESULTS_DIR / "official_reference_differential.json"
    results_path.write_text(json.dumps(results, indent=2))
    print(f"\nResults written to {results_path}")


if __name__ == "__main__":
    main()
