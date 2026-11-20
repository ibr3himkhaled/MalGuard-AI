import numpy as np
import json

# Load data
data = np.load('E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline.npz', allow_pickle=True)
print('Data keys:', list(data.keys()))
for k, v in data.items():
    if hasattr(v, 'shape'):
        print(f'  {k}: shape={v.shape}, dtype={v.dtype}')
    elif isinstance(v, np.ndarray):
        print(f'  {k}: array shape={v.shape}')
    else:
        print(f'  {k}: {type(v)} len={len(v) if hasattr(v, "__len__") else "N/A"}')

meta = np.load('E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz', allow_pickle=True)
print()
print('Meta keys:', list(meta.keys()))
for k, v in meta.items():
    if hasattr(v, 'shape'):
        print(f'  {k}: shape={v.shape}, dtype={v.dtype}')
    else:
        print(f'  {k}: {type(v)} len={len(v) if hasattr(v, "__len__") else "N/A"}')