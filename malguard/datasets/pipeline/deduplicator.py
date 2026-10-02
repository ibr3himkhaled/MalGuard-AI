from __future__ import annotations

import hashlib

import pandas as pd


class Deduplicator:
    def __init__(self, hash_algorithm: str = "sha256") -> None:
        self.hash_algorithm = hash_algorithm

    def deduplicate(self, X: pd.DataFrame, y: pd.Series) -> tuple[pd.DataFrame, pd.Series]:
        hashes = X.apply(
            lambda row: hashlib.sha256(
                row.values.astype(str).tobytes()
            ).hexdigest(),
            axis=1,
        )
        mask = ~hashes.duplicated(keep="first")
        duplicate_count = (~mask).sum()
        if duplicate_count > 0:
            return X[mask], y[mask]
        return X, y

    @staticmethod
    def cross_dataset_deduplicate(
        datasets: list[tuple[pd.DataFrame, pd.Series]],
    ) -> list[tuple[pd.DataFrame, pd.Series]]:
        all_hashes: set[str] = set()
        results: list[tuple[pd.DataFrame, pd.Series]] = []

        for X, y in datasets:
            hashes = X.apply(
                lambda row: hashlib.sha256(
                    row.values.astype(str).tobytes()
                ).hexdigest(),
                axis=1,
            )
            mask = ~hashes.isin(all_hashes)
            all_hashes.update(hashes[mask].values)
            results.append((X[mask], y[mask]))

        return results
