# ruff: noqa: E402
"""Deep dive into base_score and tree structure differences."""
import json
import joblib
import numpy as np
import xgboost as xgb
from scipy.sparse import csr_matrix

m1 = joblib.load("experiments/apk_candidate/apk_candidate_v0.1.0.joblib")
m2 = joblib.load("experiments/apk_candidate/apk_candidate_v0.2.0.joblib")

# Check raw margin predictions (before sigmoid)
X_zero = csr_matrix((1, 4561), dtype=np.float32)
d_zero = xgb.DMatrix(X_zero)

for ver, m in [("v0.1.0", m1), ("v0.2.0", m2)]:
    booster = m.get_booster()
    # Get raw margin (logit)
    margin = booster.predict(d_zero, output_margin=True)
    prob = 1 / (1 + np.exp(-margin))
    print(f"{ver}: margin={margin[0]:.6f}, prob={prob[0]:.6f}")
    # Base margin (intercept)
    base_margin = booster.predict(d_zero, output_margin=True, iteration_range=(0, 0))
    print(f"  base_margin (intercept): {base_margin[0]:.6f}")

# Check tree dump for first few trees
print("\n=== First tree of v0.2.0 ===")
booster2 = m2.get_booster()
dump = booster2.get_dump(dump_format='json')
tree0 = json.loads(dump[0])
print(json.dumps(tree0, indent=2)[:2000])

# Check if there's a base_score parameter
print("\n=== XGBoost params ===")
for ver, m in [("v0.1.0", m1), ("v0.2.0", m2)]:
    print(f"{ver} params: {m.get_params()}")

# Check the training objective params
print("\n=== Booster attributes ===")
for ver, m in [("v0.1.0", m1), ("v0.2.0", m2)]:
    booster = m.get_booster()
    attrs = booster.attributes()
    print(f"{ver}: {attrs}")

# Get feature names used in each model
print("\n=== Features used in each model ===")
for ver, m in [("v0.1.0", m1), ("v0.2.0", m2)]:
    booster = m.get_booster()
    fmap = booster.get_score(importance_type='weight')
    print(f"{ver}: {len(fmap)} features used")

# Now let's check what the actual base_margin is for v0.2.0
# by predicting with zero trees
print("\n=== Zero-tree prediction ===")
print(f"v0.1.0 (0 trees): {m1.get_booster().predict(d_zero, output_margin=True, iteration_range=(0, 0))}")
print(f"v0.2.0 (0 trees): {m2.get_booster().predict(d_zero, output_margin=True, iteration_range=(0, 0))}")

# Let's check the actual tree structure to understand why v0.2.0 has different base
print("\n=== Tree leaf values analysis ===")
for ver, m in [("v0.1.0", m1), ("v0.2.0", m2)]:
    booster = m.get_booster()
    dump = booster.get_dump(dump_format='json')
    leaf_values = []
    for i, d in enumerate(dump):
        tree = json.loads(d)
        def collect_leaves(node):
            if 'leaf' in node:
                leaf_values.append(node['leaf'])
            else:
                collect_leaves(node['children'][0])
                collect_leaves(node['children'][1])
        collect_leaves(tree)
    print(f"{ver}: {len(leaf_values)} leaves, mean={np.mean(leaf_values):.6f}, std={np.std(leaf_values):.6f}")
    print(f"  min={np.min(leaf_values):.6f}, max={np.max(leaf_values):.6f}")