# ruff: noqa: E402
"""Investigate training data distributions for key features."""
import numpy as np
from pathlib import Path

# Load LAMDA baseline data
meta = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz", allow_pickle=True)
from scipy.sparse import csr_matrix
sp = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline.npz")
X_train = csr_matrix((sp['data'], sp['indices'], sp['indptr']), shape=tuple(sp['shape']))
y_train = meta['y']
years = meta['year_months']

print(f"Training data: {X_train.shape}, malware={y_train.sum()}, benign={len(y_train)-y_train.sum()}")

# Vocabulary
vocab = []
with open("experiments/apk_lamda_parity/sources/vocabulary_selected.txt") as f:
    vocab = [line.strip() for line in f]

# Key features
key_feats = {
    'f3102': vocab.index("SuspiciousApiList_Landroid/view/KeyEvent.getDeviceId"),
    'f4415': vocab.index("URLDomainList_www.googleapis.com"),
    'f3074': vocab.index("SuspiciousApiList_Landroid/app/Activity.getSystemService"),
    'f3975': vocab.index("URLDomainList_pagead2.googlesyndication.com"),
    'f4087': vocab.index("URLDomainList_schemas.android.com"),
    'f3082': vocab.index("SuspiciousApiList_Landroid/content/pm/PackageManager.getPackageInfo"),
    'f3086': vocab.index("SuspiciousApiList_Landroid/os/Environment.getExternalStorageDirectory"),
    'f3080': vocab.index("SuspiciousApiList_Landroid/content/Context.getSystemService"),
}

# Overall activation rates
for name, idx in key_feats.items():
    act = X_train[:, idx]
    mal_rate = act[y_train==1].mean()
    ben_rate = act[y_train==0].mean()
    print(f"{name} ({vocab[idx][:50]}): mal={mal_rate:.3f}, ben={ben_rate:.3f}, diff={mal_rate-ben_rate:.3f}")

# By year
print("\n=== Activation by year ===")
for name, idx in key_feats.items():
    print(f"\n{vocab[idx][:60]}:")
    for yr in range(2013, 2026):
        mask = np.array([str(y).startswith(str(yr)) for y in years])
        if mask.sum() > 0:
            mal_rate = X_train[mask & (y_train==1), idx].mean() if (mask & (y_train==1)).any() else 0
            ben_rate = X_train[mask & (y_train==0), idx].mean() if (mask & (y_train==0)).any() else 0
            total = mask.sum()
            print(f"  {yr}: n={total}, mal={mal_rate:.3f}, ben={ben_rate:.3f}")

# Class balance by year
print("\n=== Class balance by year ===")
for yr in range(2013, 2026):
    mask = np.array([str(y).startswith(str(yr)) for y in years])
    if mask.sum() > 0:
        n = mask.sum()
        mal = y_train[mask].sum()
        print(f"  {yr}: n={n}, mal={mal} ({mal/n:.2%})")

# v0.1.0 training: 2013-2020, v0.2.0 training: 2018-2022
print("\n=== v0.1.0 training period (2013-2020) ===")
mask_010 = np.array([int(str(y)[:4]) <= 2020 for y in years])
mal_010 = y_train[mask_010].sum()
tot_010 = mask_010.sum()
print(f"  n={tot_010}, mal={mal_010} ({mal_010/tot_010:.2%})")
for name, idx in key_feats.items():
    mal_rate = X_train[mask_010 & (y_train==1), idx].mean()
    ben_rate = X_train[mask_010 & (y_train==0), idx].mean()
    print(f"  {name}: mal={mal_rate:.3f}, ben={ben_rate:.3f}")

print("\n=== v0.2.0 training period (2018-2022) ===")
mask_020 = np.array([2018 <= int(str(y)[:4]) <= 2022 for y in years])
mal_020 = y_train[mask_020].sum()
tot_020 = mask_020.sum()
print(f"  n={tot_020}, mal={mal_020} ({mal_020/tot_020:.2%})")
for name, idx in key_feats.items():
    mal_rate = X_train[mask_020 & (y_train==1), idx].mean()
    ben_rate = X_train[mask_020 & (y_train==0), idx].mean()
    print(f"  {name}: mal={mal_rate:.3f}, ben={ben_rate:.3f}")

# Check f3102 specifically in 2018-2022
print("\n=== f3102 detail in 2018-2022 ===")
idx = key_feats['f3102']
for yr in range(2018, 2023):
    mask = np.array([str(y).startswith(str(yr)) for y in years])
    if mask.sum() > 0:
        n = mask.sum()
        mal = y_train[mask].sum()
        act_mal = X_train[mask & (y_train==1), idx].mean() if (mask & (y_train==1)).any() else 0
        act_ben = X_train[mask & (y_train==0), idx].mean() if (mask & (y_train==0)).any() else 0
        print(f"  {yr}: n={n}, mal={mal} ({mal/n:.2%}), f3102_mal={act_mal:.3f}, f3102_ben={act_ben:.3f}")

# Check what the "missing" means in training - sparse zeros vs explicit
# In LAMDA training, features are binary. Let's check if there are explicit zeros
print("\n=== Feature density in training ===")
for name, idx in key_feats.items():
    act = X_train[:, idx]
    nnz = act.sum()
    print(f"  {name}: nnz={nnz}/{len(act)} ({nnz/len(act):.2%})")