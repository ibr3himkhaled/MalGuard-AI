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

test_mask = splits == 'test'
year_month_str = np.array([str(ym) for ym in year_months])

print("=" * 70)
print("1. YEAR-MONTH DISTRIBUTION BY SPLIT (TEST SET ONLY)")
print("=" * 70)

for year in range(2022, 2026):
    year_mask = np.array([str(ym).startswith(str(year)) for ym in year_month_str])
    mask = test_mask & year_mask
    if np.sum(mask) == 0:
        continue
    
    y_test_year = y[mask]
    vt_year = vt_counts[mask]
    fam_year = families[mask]
    
    print(f"\n{year}: {np.sum(mask)} samples")
    print(f"  Malware: {np.sum(y_test_year==1)} ({np.sum(y_test_year==1)/np.sum(mask)*100:.2f}%)")
    print(f"  Benign: {np.sum(y_test_year==0)} ({np.sum(y_test_year==0)/np.sum(mask)*100:.2f}%)")
    
    # VT count distribution for malware
    mal_mask = y_test_year == 1
    if np.sum(mal_mask) > 0:
        mal_vt = vt_year[mal_mask]
        print(f"  Malware VT distribution:")
        for vt_val in sorted(np.unique(mal_vt)):
            count = np.sum(mal_vt == vt_val)
            print(f"    VT={vt_val}: {count} ({count/np.sum(mal_mask)*100:.1f}%)")
    
    # Top families
    mal_families = fam_year[mal_mask]
    if len(mal_families) > 0:
        unique_fams, fam_counts = np.unique(mal_families, return_counts=True)
        print(f"  Top malware families:")
        for fam, count in zip(unique_fams[:5], fam_counts[:5]):
            print(f"    {fam}: {count}")

print("\n" + "=" * 70)
print("2. FEATURE DRIFT ANALYSIS (by year, TEST SET)")
print("=" * 70)

for year in range(2020, 2026):
    year_mask = np.array([str(ym).startswith(str(year)) for ym in year_month_str])
    mask = test_mask & year_mask
    if np.sum(mask) == 0:
        continue
    
    y_year = y[mask]
    X_year = X[mask]
    
    mal_mask = y_year == 1
    ben_mask = y_year == 0
    
    if np.sum(mal_mask) == 0:
        print(f"\n  {year}: No malware samples")
        continue
    
    X_mal = X_year[mal_mask]
    X_ben = X_year[ben_mask] if np.sum(ben_mask) > 0 else None
    
    mal_means = np.array(X_mal.mean(axis=0)).flatten()
    
    print(f"\n  {year}: {np.sum(mask)} samples, {np.sum(mal_mask)} malware")
    print(f"    Malware mean feature activation: {mal_means.mean():.6f}")
    print(f"    Malware nonzero feature ratio: {(mal_means > 0).mean():.4f}")
    
    if X_ben is not None and np.sum(ben_mask) > 0:
        ben_means = np.array(X_ben.mean(axis=0)).flatten()
        diff = mal_means - ben_means
        top_diff_idx = np.argsort(diff)[::-1][:10]
        print(f"    Benign mean feature activation: {ben_means.mean():.4f}")
        print(f"    Benign nonzero feature ratio: {(ben_means > 0).mean():.4f}")
        print(f"    Top differentiating features (mal - benign):")
        for idx in top_diff_idx:
            print(f"    feat_{idx}: mal={mal_means[idx]:.4f}, ben={ben_means[idx]:.4f}, diff={diff[idx]:.4f}")
    else:
        print(f"    No benign samples in {year}")
