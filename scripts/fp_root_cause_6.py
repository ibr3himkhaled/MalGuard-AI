# ruff: noqa: E402
"""Investigate tree structure for key features - missing value behavior."""
import json
import joblib

m2 = joblib.load("experiments/apk_candidate/apk_candidate_v0.2.0.joblib")
booster2 = m2.get_booster()
dump = booster2.get_dump(dump_format='json')

# Vocabulary
vocab = []
with open("experiments/apk_lamda_parity/sources/vocabulary_selected.txt") as f:
    vocab = [line.strip() for line in f]

# Find f3102 index
f3102_idx = vocab.index("SuspiciousApiList_Landroid/view/KeyEvent.getDeviceId")
print(f"f3102 index: {f3102_idx}")

# Search all trees for splits on f3102
for i, d in enumerate(dump):
    tree = json.loads(d)
    def search(node, path=""):
        if 'split' in node and node['split'] == f'f{f3102_idx}':
            print(f"\nTree {i}, {path}:")
            print(f"  split: {node['split']}, condition: {node['split_condition']}")
            print(f"  yes (feature present): {node['yes']}")
            print(f"  no (feature absent): {node['no']}")
            print(f"  missing: {node['missing']}")
            return
        if 'children' in node:
            search(node['children'][0], path + "/yes")
            search(node['children'][1], path + "/no")
    search(tree)

# Now let's look at the first tree in detail (root is f3102)
print("\n=== Tree 0 (root is f3102) ===")
tree0 = json.loads(dump[0])
print(json.dumps(tree0, indent=2))

# Also check what the missing branch leads to
def find_missing_leaf(tree, target_feature):
    """Find leaf value when target_feature is missing (follow missing branch)"""
    if 'split' in tree and tree['split'] == target_feature:
        # Follow missing branch
        missing_node = tree['children'][tree['missing'] - 1] if isinstance(tree['missing'], int) else tree['missing']
        # Actually missing is a nodeid, need to find it
        print(f"  missing goes to nodeid: {tree['missing']}")
        return tree['missing']
    if 'children' in tree:
        for child in tree['children']:
            result = find_missing_leaf(child, target_feature)
            if result:
                return result
    return None

# Let's also check f3082, f3975, f4415, f4087, f3080, f3086, f3074
key_features = [
    "SuspiciousApiList_Landroid/view/KeyEvent.getDeviceId",
    "SuspiciousApiList_Landroid/content/pm/PackageManag",
    "URLDomainList_pagead2.googlesyndication.com",
    "URLDomainList_www.googleapis.com",
    "URLDomainList_schemas.android.com",
    "SuspiciousApiList_Landroid/content/Context.getSyst",
    "SuspiciousApiList_Landroid/os/Environment.getExter",
    "SuspiciousApiList_Landroid/app/Activity.getSystemS",
]
for feat in key_features:
    if feat in vocab:
        idx = vocab.index(feat)
        print(f"\nf{idx} ({feat[:50]}):")
        for i, d in enumerate(dump[:5]):  # Check first 5 trees
            tree = json.loads(d)
            def check(node, depth=0):
                if 'split' in node and node['split'] == f'f{idx}':
                    print(f"  Tree {i}, depth {depth}: split_cond={node['split_condition']}, yes={node['yes']}, no={node['no']}, missing={node['missing']}")
                    return
                if 'children' in node:
                    check(node['children'][0], depth+1)
                    check(node['children'][1], depth+1)
            check(tree)

# Now let's understand the missing value behavior better
# In XGBoost, when feature is missing (NaN), it follows the 'missing' branch
# But in our case, features are binary (0/1) and sparse - 0 means absent
# The 'no' branch is for feature=0, 'missing' branch is for feature=NaN
# But we're using sparse CSR with explicit zeros - are they treated as missing or as 0?

# Let's check: in the DMatrix, what is the missing value?
print("\n=== XGBoost missing value handling ===")
import xgboost as xgb
from scipy.sparse import csr_matrix
import numpy as np

# Create test data
X_test = csr_matrix((3, 4561), dtype=np.float32)
# Sample 0: all zeros (sparse - no entries)
# Sample 1: f3102 = 1
X_test[1, f3102_idx] = 1
# Sample 2: f3102 = 0 (explicit zero)
X_test[2, f3102_idx] = 0
X_test[2, 100] = 1  # another feature to keep it sparse

dtest = xgb.DMatrix(X_test)
preds = booster2.predict(dtest, pred_contribs=True)
print(f"Sample 0 (all sparse zeros): margin={booster2.predict(dtest, output_margin=True)[0]:.4f}, contrib_f3102={preds[0, f3102_idx]:.4f}")
print(f"Sample 1 (f3102=1): margin={booster2.predict(dtest, output_margin=True)[1]:.4f}, contrib_f3102={preds[1, f3102_idx]:.4f}")
print(f"Sample 2 (f3102=0 explicit): margin={booster2.predict(dtest, output_margin=True)[2]:.4f}, contrib_f3102={preds[2, f3102_idx]:.4f}")

# Also check v0.1.0
m1 = joblib.load("experiments/apk_candidate/apk_candidate_v0.1.0.joblib")
booster1 = m1.get_booster()
preds1 = booster1.predict(dtest, pred_contribs=True)
print(f"\nv0.1.0:")
print(f"Sample 0 (all sparse zeros): margin={booster1.predict(dtest, output_margin=True)[0]:.4f}, contrib_f3102={preds1[0, f3102_idx]:.4f}")
print(f"Sample 1 (f3102=1): margin={booster1.predict(dtest, output_margin=True)[1]:.4f}, contrib_f3102={preds1[1, f3102_idx]:.4f}")
print(f"Sample 2 (f3102=0 explicit): margin={booster1.predict(dtest, output_margin=True)[2]:.4f}, contrib_f3102={preds1[2, f3102_idx]:.4f}")