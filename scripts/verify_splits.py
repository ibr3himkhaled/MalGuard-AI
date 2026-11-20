import numpy as np
from scipy.sparse import csr_matrix

# Load data
data = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline.npz", allow_pickle=True)
X = csr_matrix((data['data'], data['indices'], data['indptr']), shape=data['shape'])
meta = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz", allow_pickle=True)
y = meta['y'].astype(np.int64)
hashes = meta['hashes']
year_months = meta['year_months']
splits = meta['splits']
families = meta['families']
vt_counts = meta['vt_counts']

# Check unique split labels
print("Split values:", np.unique(splits))
for s in np.unique(splits):
    mask = splits == s
    mal = np.sum(y[mask] == 1)
    ben = np.sum(y[mask] == 0)
    print(f"  {s}: total={np.sum(mask)}, mal={mal}, ben={ben}, mal%={mal/len(y[mask])*100:.2f}%")

# Check year-month distribution per split
print("\n=== Year-Month per Split ===")
for s in np.unique(splits):
    mask = splits == s
    ym_subset = year_months[mask]
    unique_ym = np.unique(ym_subset)
    print(f"\n  Split '{s}': {len(unique_ym)} year-months")
    for ym in sorted(unique_ym):
        ym_mask = year_months == ym
        mal = np.sum((ym_mask) & (y == 1))
        ben = np.sum((ym_mask) & (y == 0))
        print(f"    {ym}: total={np.sum(ym_mask)}, mal={mal}, ben={ben}")
