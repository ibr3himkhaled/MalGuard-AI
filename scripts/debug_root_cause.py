import sys
import joblib
import numpy as np
from pathlib import Path

MODEL_PATH = Path('D:/MalGuard/experiments/apk_candidate/apk_candidate_v0.1.0.joblib')
model = joblib.load(MODEL_PATH)

booster = model.get_booster()

# Print first few tree dumps to see actual tree structure
print("=== FIRST 3 TREE DUMPS ===")
for i in range(min(3, len(booster.get_dump()))):
    dump = booster.get_dump()[i]
    print(f"\n--- Tree {i} (first 500 chars) ---")
    print(dump[:500])
    print(f"  [Total lines: {len(dump.split(chr(10)))}]")

print(f"\n{'='*80}")
print(f"Total trees: {len(booster.get_dump())}")

# Count trees with actual splits (more than 1 line in dump)
single_node = 0
multi_node = 0
for i, tree_dump in enumerate(booster.get_dump()):
    lines = tree_dump.split('\n')
    if len(lines) <= 1:
        single_node += 1
    else:
        multi_node += 1

print(f"Single-node trees: {single_node}")
print(f"Multi-node trees: {multi_node}")

# Show a multi-node tree if any exist
if multi_node > 0:
    for i, tree_dump in enumerate(booster.get_dump()):
        lines = tree_dump.split('\n')
        if len(lines) > 1:
            print(f"\n--- First multi-node tree (Tree {i}) ---")
            print(tree_dump[:500])
            break
else:
    print("\nALL trees are single-node (leaf only)")

# Check feature importances
importance = model.feature_importances_
print(f"\nFeature importance stats:")
print(f"  Non-zero importances: {np.sum(importance > 0)}")
print(f"  Zero importance features: {np.sum(importance == 0)}")
print(f"  Max importance: {importance.max():.6f}")
print(f"  Min importance: {importance.min():.6f}")
print(f"  Mean importance: {importance.mean():.6f}")

# Check what the actual prediction output looks like
print(f"\n=== Prediction Tests ===")
X_zero = np.zeros((1, 4561))
X_one = np.ones((1, 4561])
X_random = np.random.RandomState(42).binomial(1, 0.1, (1, 4561))

for name, X in [('All zeros', X_zero), ('All ones', X_one), ('Random 10%', X_random)]:
    prob = float(model.predict_proba(X)[0][0])
    pred = int(prob >= 0.2149)
    print(f"  {name}: prob={prob:.10f}, pred={y_pred}")
