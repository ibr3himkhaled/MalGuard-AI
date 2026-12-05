import json
from pathlib import Path

f = json.loads(
    Path("experiments/msi_candidate/v0.2.0/training/feature_importance.json").read_text(encoding="utf-8")
)
print("TOP GAIN:")
for r in f["model_gain"][:25]:
    print(f"{r['feature']:<50} gain={r['gain_share']:.4f}")
print()
print("TOP PERMUTATION (validation ROC-AUC drop):")
for r in f["permutation_validation_roc_auc"][:25]:
    print(
        f"{r['feature']:<50} drop={r['mean_roc_auc_drop']:.4f} +- {r['std']:.4f}"
    )
