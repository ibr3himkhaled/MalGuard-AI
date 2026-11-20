import joblib
import numpy as np

model = joblib.load('experiments/apk_candidate/apk_candidate_v0.1.0.joblib')
booster = model.get_booster()

print(f"Model type: {type(model)}")
print(f"n_features_in_: {model.n_features_in_}")
print(f"n_classes_: {model.n_classes_}")

booster_dump = booster.get_dump()
print(f"Number of trees: {len(booster_dump)}")

single_node = 0
multi_node = 0
for i, tree_dump in enumerate(booster_dump):
    lines = tree_dump.split('\n')
    if len(lines) <= 1:
        single_node += 1
    else:
        multi_node += 1

print(f"Single-node trees: {single_node}")
print(f"Multi-node trees: {multi_node}")

# Show first tree dump
print(f"\nFirst tree dump (first 500 chars):")
print(booster_dump[0][:500])

# Feature importance
importance = model.feature_importances_
print(f"\nFeature importance:")
print(f"  Non-zero: {np.sum(importance > 0)}")
print(f"  Zero: {np.sum(importance == 0)}")
print(f"  Max: {importance.max():.6f}")
print(f"  Mean: {importance.mean():.6f}")

# Test predictions
print(f"\nPrediction tests:")
X_zero = np.zeros((1, 4561))
X_one = np.ones((1, 4561))
X_random = np.random.RandomState(42).binomial(1, 0.1, (1, 4561))

for name, X in [('zeros', X_zero), ('ones', X_one), ('random', X_random)]:
    prob = float(model.predict_proba(X)[0][0])
    pred = int(prob >= 0.2149)
    print(f"  {name}: prob={prob:.6f}, pred={y_pred}")
