"""Verify LAMDA configuration provenance across all artifacts.

Checks that the downloaded Parquet dataset, vocabulary, feature_mapping.csv,
and adapter's loaded mapping all belong to the same LAMDA configuration.
"""

from __future__ import annotations

import csv
import hashlib
from pathlib import Path

BASE = Path("E:/Malguard_External/android/lamda_baseline")
SOURCES = Path("D:/MalGuard/experiments/apk_lamda_parity/sources")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def count_parquet_feature_cols(p: Path) -> int:
    import polars as pl

    df = pl.read_parquet(str(p))
    return sum(1 for c in df.columns if c.startswith("feat_"))


def count_mapping_rows(p: Path) -> int:
    with open(p, newline="", encoding="utf-8") as fh:
        return sum(1 for _ in csv.DictReader(fh))


def count_vocab_tokens(p: Path) -> int:
    with open(p, encoding="utf-8") as fh:
        return sum(1 for line in fh if line.strip())


def main() -> None:
    print("=== LAMDA Configuration Provenance Verification ===\n")

    # 1. Parquet dataset configuration
    print("--- Parquet dataset (Baseline config on HF) ---")
    sample_parquet = BASE / "Baseline" / "2013" / "2013_train.parquet"
    n_cols = count_parquet_feature_cols(sample_parquet)
    print(f"Sample file: {sample_parquet.name}")
    print(f"  Feature columns: {n_cols}")
    print(f"  File SHA-256: {sha256_file(sample_parquet)}")
    print(f"  File size: {sample_parquet.stat().st_size:,} bytes")

    # 2. Vocabulary
    print("\n--- Vocabulary artifacts ---")
    for name in ["vocabulary_selected.txt", "vocabulary.txt"]:
        p = SOURCES / name
        n = count_vocab_tokens(p)
        print(f"{name}: {n:,} tokens, SHA-256: {sha256_file(p)}, size: {p.stat().st_size:,} bytes")

    # 3. Feature mappings (all three configs)
    print("\n--- Feature mapping artifacts (all configs) ---")
    for name in [
        "feature_mapping.csv",
        "feature_mapping_var0001.csv",
        "feature_mapping_var001.csv",
    ]:
        p = SOURCES / name
        n = count_mapping_rows(p)
        print(f"{name}: {n:,} rows, SHA-256: {sha256_file(p)}, size: {p.stat().st_size:,} bytes")

    # 4. Cross-validate: Parquet columns vs mapping rows vs vocab tokens
    print("\n--- Cross-validation ---")
    print(f"Parquet feature columns: {n_cols}")
    print(f"Baseline mapping rows: {count_mapping_rows(SOURCES / 'feature_mapping.csv')}")
    print(f"Var0.0001 mapping rows: {count_mapping_rows(SOURCES / 'feature_mapping_var0001.csv')}")
    print(f"Var0.01 mapping rows: {count_mapping_rows(SOURCES / 'feature_mapping_var001.csv')}")
    print(f"Vocabulary_selected tokens: {count_vocab_tokens(SOURCES / 'vocabulary_selected.txt')}")

    # 5. Verify Baseline mapping token->feat_i completeness
    print("\n--- Baseline mapping integrity ---")
    mapping = {}
    with open(SOURCES / "feature_mapping.csv", newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            mapping[row["feature_name"]] = row["mapped_name"]
    indices = set()
    for mapped in mapping.values():
        idx = int(mapped.split("_")[1])
        indices.add(idx)
    expected = set(range(4561))
    print(f"  Mapping entries: {len(mapping)}")
    print(f"  Unique indices: {len(indices)}")
    print(f"  Indices match 0..4560: {indices == expected}")
    print(f"  Missing indices: {sorted(expected - indices)[:10]}")
    print(f"  Extra indices: {sorted(indices - expected)[:10]}")

    # 6. Verify all vocab tokens are in Baseline mapping
    with open(SOURCES / "vocabulary_selected.txt", encoding="utf-8") as fh:
        vocab_tokens = {line.rstrip("\n") for line in fh if line.strip()}
    mapping_tokens = set(mapping.keys())
    print(f"\n  Vocab tokens in mapping: {len(vocab_tokens & mapping_tokens)}")
    print(f"  Vocab tokens NOT in mapping: {len(vocab_tokens - mapping_tokens)}")
    print(f"  Mapping tokens NOT in vocab: {len(mapping_tokens - vocab_tokens)}")

    # Conclusion
    print("\n=== CONCLUSION ===")
    baseline_rows = count_mapping_rows(SOURCES / "feature_mapping.csv")
    var0001_rows = count_mapping_rows(SOURCES / "feature_mapping_var0001.csv")
    var001_rows = count_mapping_rows(SOURCES / "feature_mapping_var001.csv")
    vocab_count = count_vocab_tokens(SOURCES / "vocabulary_selected.txt")

    all_match = (
        n_cols == 4561
        and baseline_rows == 4561
        and vocab_count == 4561
        and vocab_tokens == mapping_tokens
    )
    print(f"All artifacts consistent with Baseline config (4,561 features): {all_match}")
    print(
        f"  Baseline: {baseline_rows} rows, "
        f"Var0.0001: {var0001_rows} rows, Var0.01: {var001_rows} rows"
    )
    print(f"  Parquet cols: {n_cols}, Vocab: {vocab_count} tokens")


if __name__ == "__main__":
    main()
