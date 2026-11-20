import numpy as np
import json
from pathlib import Path

DATA_DIR = Path("E:/Malguard_External/android/lamda_baseline/processed")

def load_data():
    """Load the LAMDA Baseline dataset."""
    data = np.load(str(DATA_DIR / "lamda_baseline.npz"), allow_pickle=True)
    X = csr_matrix((data['data'], data['indices'], data['indptr']), shape=data['shape'])
    
    meta = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz", allow_pickle=True)
    y = meta['y'].astype(np.int64)
    hashes = meta['hashes']
    year_months = meta['year_months']
    splits = meta['splits']
    families = meta['families']
    vt_counts = meta['vt_counts']
    
    return X, y, year_months, hashes, splits, families, vt_counts

import numpy as np
from scipy.sparse import csr_matrix

if __name__ == "__main__":
    X, y, year_months, hashes, splits, families, vt_counts = load_data()
    
    print("=== Overall Stats ===")
    print(f"Total samples: {len(y)}")
    print(f"Benign: {np.sum(y == 0)}")
    print(f"Malicious: {np.sum(y == 1)}")
    print(f"Malware prevalence: {np.sum(y == 1) / len(y):.4f}")
    print(f"Features: {X.shape[1]}")
    
    # Year-month distribution
    print("\n=== Year-Month Distribution ===")
    unique_ym, counts = np.unique(year_months, return_counts=True)
    for ym, cnt in zip(unique_ym, counts):
        mal = np.sum((year_months == ym) & (y == 1))
        ben = np.sum((year_months == ym) & (y == 0))
        print(f"  {ym}: total={cnt}, mal={mal}, ben={ben}, mal%={mal/cnt*100:.2f}%")
    
    # Split distribution
    print("\n=== Split Distribution ===")
    unique_splits, split_counts = np.unique(splits, return_counts=True)
    for s, c in zip(unique_splits, split_counts):
        mask = splits == s
        mal = np.sum(y[mask] == 1)
        ben = np.sum(y[mask] == 0)
        print(f"  {s}: total={c}, mal={mal}, ben={ben}, mal%={mal/c*100:.2f}%")
