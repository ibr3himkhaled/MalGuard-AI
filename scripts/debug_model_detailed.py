import joblib
import numpy as np
from pathlib import Path

MODEL_PATH = Path('D:/MalGuard/experiments/apk_candidate/apk_candidate_v0.1.0.joblib')

model = joblib.load(MODEL_PATH)

print(f"Model type: {type(model)}")
print(f"Model n_features_in_: {getattr(model, 'n_features_in_', 'N/A')}")
print(f"Model classes_: {model.classes_ if hasattr(model, 'classes_') else 'N/A'}")
print(f"Model n_classes_: {getattr(model, 'n_classes_', 'N/A')}")
print(f"Model base_score: {getattr(model, 'base_score', 'N/A')}")

# Check if it's XGBoost
if hasattr(model, 'get_booster'):
    booster = model.get_booster()
    print(f"\\nXGBoost booster info:")
    print(f"  Number of trees: {len(booster.get_dump())}")
    print(f"  Feature names: {booster.feature_names[:10] if booster.feature_names else 'N/A'}")
    
    # Check if all trees are trivial (single leaf)
    total_trees = len(booster.get_dump())
    single_node_trees = 0
    multi_node_trees = 0
    for i, tree_dump in enumerate(booster.get_dump()):
        lines = tree_dump.split('\\n')
        # A single-node tree typically has just one line with 'leaf'
        if len(lines) <= 1:
            single_node_trees += 1
        else:
            multi_node_trees += 1
    
    print(f"  Single-node trees: {single_node_trees}")
    print(f"  Multi-node trees: {multi_node_trees}")
    
    # Check feature importances
    importance = model.feature_importances_
    print(f"\\nFeature importance stats:")
    print(f"  Non-zero importances: {np.sum(importance > 0)}")
    print(f"  Zero importance features: {np.sum(importance == 0)}")
    print(f"  Max importance: {importance.max():.6f}")
    print(f"  Mean importance: {importance.mean():.6f}")
    print(f"  Min importance: {importance.min():.6f}")
    
    # Top 10 most important features
    top_idx = np.argsort(importance)[::-1][:10]
    print(f"  Top 10 important features:")
    for idx in top_idx:
        print(f"    Feature {idx}: importance={importance[idx]:.6f}")

# Test with various inputs
print(f"\n=== Prediction Tests ===")

# All zeros
X_zero = np.zeros((1, 4561))
prob_zero = model.predict_proba(X_zero)[0]
print(f"All zeros: prob={prob_zero:.6f}, pred={int(prob_zero >= 0.2149)}")

# All ones  
X_one = np.ones((1, 4561))
prob_one = model.predict_proba(X_one)[0][0]
print(f"All ones: prob={prob_one:.6f}, pred={int(prob_one >= 0.2149)}")

# Single feature active
X_single = np.zeros((1, 4561))
X_single[0, 0] = 1.0
prob_single = model.predict_proba(X_single)[0][0]
print(f"Single feat: prob={prob_single:.6f}, pred={int(prob_single >= 0.2149)}")

# Random features
np.random.seed(42)
X_random = np.random.binomial(1, 0.1, (1, 4561))
prob_random = model.predict_proba(X_random)[0][0]
print(f"Random 10%: prob={prob_random:.6f}, pred={int(prob_random >= 0.2149)}")

# All ones
X_all = np.ones((1, 4561))
prob_all = model.predict_proba(X_all)[0][0]
print(f"All ones: prob={prob_all:.6f}, pred={int(prob_all >= 0.2149)}")
