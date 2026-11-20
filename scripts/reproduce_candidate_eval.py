import numpy as np
import json
from pathlib import Path
from scipy.sparse import csr_matrix
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, confusion_matrix,
    f1_score, precision_score, recall_score, roc_auc_score,
    average_precision_score, brier_score_loss, matthews_corrcoef
)
import pickle

# Load model
with open('experiments/apk_candidate/apk_candidate_v0.1.0.joblib', 'rb') as f:
    model = pickle.load(f)

print(f"Model type: {type(model)}")
print(f"Model n_features_in_: {model.n_features_in_ if hasattr(model, 'n_features_in_') else 'N/A'}")

# Load data
data = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline.npz", allow_pickle=True)
X = csr_matrix((data['data'], data['indices'], data['indptr']), shape=data['shape'])
meta = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz", allow_pickle=True)
y = meta['y'].astype(np.int64)
hashes = meta['hashes']
year_months = meta['year_months']
splits = meta['splits']

print(f"\nX shape: {X.shape}")
print(f"y shape: {y.shape}")
print(f"Model n_features_in_: {model.n_features_in_ if hasattr(model, 'n_features_in_') else 'N/A'}")

# Check feature count match
if hasattr(model, 'n_features_in_'):
    print(f"Feature count match: {X.shape[1] == model.n_features_in_}")

# Evaluate on full test set
test_mask = splits == 'test'
X_test = X[test_mask]
y_test = y[test_mask]

print(f"\nTest set size: {X_test.shape[0]}")
print(f"Test malware: {np.sum(y_test == 1)}, benign: {np.sum(y_test == 0)}")

# Predict
y_prob = model.predict_proba(X_test)[:, 1]
y_pred = (y_prob >= 0.21490493416786194).astype(int)

tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()

print(f"\n=== Overall Test Results ===")
print(f"Threshold: 0.21490493416786194")
print(f"TP: {tp}, FP: {fp}, TN: {tn}, FN: {fn}")
print(f"Accuracy: {accuracy_score(y_test, y_pred):.6f}")
print(f"Balanced Accuracy: {balanced_accuracy_score(y_test, y_pred):.6f}")
print(f"Precision: {precision_score(y_test, y_pred, zero_division=0):.6f}")
print(f"Recall: {recall_score(y_test, y_pred, zero_division=0):.6f}")
print(f"F1: {f1_score(y_test, y_pred, zero_division=0):.6f}")
print(f"MCC: {matthews_corrcoef(y_test, y_pred):.6f}")
print(f"ROC-AUC: {roc_auc_score(y_test, y_prob):.6f}")
print(f"PR-AUC: {average_precision_score(y_test, y_prob):.6f}")
print(f"Brier: {brier_score_loss(y_test, y_prob):.6f}")
print(f"FPR: {fp/(fp+tn):.6f}")
print(f"FNR: {fn/(fn+tp):.6f}")

# Per-year evaluation
print("\n=== Per-Year Evaluation ===")
year_month_str = np.array([str(ym) for ym in year_months[test_mask]])
for year in range(2022, 2026):
    year_mask = np.array([str(ym).startswith(str(year)) for ym in year_month_str])
    if np.sum(year_mask) == 0:
        print(f"  {year}: no samples")
        continue
    y_test_year = y_test[year_mask]
    y_prob_year = y_prob[year_mask]
    y_pred_year = (y_prob_year >= 0.21490493416786194).astype(int)
    
    tn, fp, fn, tp = confusion_matrix(y_test_year, y_pred_year).ravel()
    
    mcc = matthews_corrcoef(y_test_year, y_pred_year) if len(np.unique(y_test_year)) > 1 else float('nan')
    roc_auc = roc_auc_score(y_test_year, y_prob_year) if len(np.unique(y_test_year)) > 1 else float('nan')
    pr_auc = average_precision_score(y_test_year, y_prob_year) if len(np.unique(y_test_year)) > 1 else float('nan')
    
    fpr = fp/(fp+tn) if (fp+tn) > 0 else float('nan')
    recall = tp/(tp+fn) if (tp+fn) > 0 else float('nan')
    precision = tp/(tp+fp) if (tp+fp) > 0 else float('nan')
    
    print(f"  {year}: n={np.sum(year_mask)}, mal={np.sum(y_test_year==1)}, ben={np.sum(y_test_year==0)}, "
          f"TP={tp}, FP={fp}, TN={tn}, FN={fn}, "
          f"MCC={mcc:.4f}, FPR={fpr:.4f}, "
          f"Recall={recall:.4f}, Precision={precision:.4f}, "
          f"ROC-AUC={roc_auc:.4f}, PR-AUC={pr_auc:.4f}")
