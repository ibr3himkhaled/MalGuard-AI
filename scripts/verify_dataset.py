import numpy as np

# Load meta
meta = np.load('E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz', allow_pickle=True)

y = meta['y']
hashes = meta['hashes']
families = meta['families']
vt_counts = meta['vt_counts']
year_months = meta['year_months']
splits = meta['splits']

print('Total samples:', len(y))
print('Benign (0):', np.sum(y == 0))
print('Malicious (1):', np.sum(y == 1))
print('Unique hashes:', len(set(hashes)))
print('Duplicate hashes:', len(hashes) - len(set(hashes)))

# Check vt_counts distribution
print('\nVT Count distribution:')
unique_vt = np.unique(vt_counts)
for vt in sorted(unique_vt):
    count = np.sum(vt_counts == vt)
    print(f'  vt_count={vt}: {count}')

# Check year_month distribution
print('\nYear-month distribution:')
ym_unique = np.unique(year_months)
for ym in sorted(ym_unique):
    count = np.sum(year_months == ym)
    mal = np.sum((year_months == ym) & (y == 1))
    ben = np.sum((year_months == ym) & (y == 0))
    print(f'  {ym}: total={count}, malicious={mal}, benign={ben}')

# Check splits
print('\nSplit distribution:')
split_unique = np.unique(splits)
for s in sorted(split_unique):
    count = np.sum(splits == s)
    mal = np.sum((splits == s) & (y == 1))
    ben = np.sum((splits == s) & (y == 0))
    print(f'  {s}: total={count}, malicious={mal}, benign={ben}')

# Check family distribution
print('\nFamily distribution (top 20):')
fam_unique = np.unique(families)
for fam in fam_unique[:20]:
    count = np.sum(families == fam)
    print(f'  {fam}: {count}')
print(f'... Total families: {len(fam_unique)}')

# Check label conflicts (same hash, different labels)
print('\nLabel conflict check:')
hash_to_labels = {}
for i, h in enumerate(hashes):
    if h not in hash_to_labels:
        hash_to_labels[h] = set()
    hash_to_labels[h].add(y[i])
conflicts = {h: labels for h, labels in hash_to_labels.items() if len(labels) > 1}
print(f'Hashes with label conflicts: {len(conflicts)}')
if conflicts:
    for h, labels in list(conflicts.items())[:5]:
        print(f'  {h}: {labels}')

# Check hash overlaps between splits
print('\nHash overlap between splits:')
split_to_hashes = {}
for i, h in enumerate(hashes):
    s = splits[i]
    if s not in split_to_hashes:
        split_to_hashes[s] = set()
    split_to_hashes[s].add(h)

for s1 in split_to_hashes:
    for s2 in split_to_hashes:
        if s1 < s2:
            overlap = split_to_hashes[s1] & split_to_hashes[s2]
            if overlap:
                print(f'  {s1} & {s2}: {len(overlap)} overlapping hashes')