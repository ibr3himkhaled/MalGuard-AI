#!/usr/bin/env python3
"""Run EMBER2024 PE evaluation on the full test set.

This script evaluates the xgboost v1.0 model on the EMBER2024 PE heldout test set
using the production feature extraction and inference pipeline.
"""

import json
import glob
import numpy as np
from pathlib import Path

from malguard.ml.universal_features import flatten_features
from malguard.ml.universal_schema import FEATURE_NAMES
from malguard.ml.registry.model_registry import ModelRegistry
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, average_precision_score, confusion_matrix,
    matthews_corrcoef
)


def main():
    # Load model
    registry = ModelRegistry()
    record = registry.load('xgboost', version='1.0')
    if record is None:
        print("ERROR: Model not found in registry")
        return 1
    model = record.model
    print(f"Loaded model: {record.name} v{record.version}")

    threshold = 0.46  # Rebaseline threshold

    # Find test files
    test_files = sorted(glob.glob('datasets/ember2024/pe_win32_test/raw/*_Win32_test.jsonl'))
    print(f"Found {len(test_files)} test files")

    all_labels = []
    all_probas = []

    for filepath in test_files:
        print(f"Processing {filepath}...")
        batch_features = []
        batch_labels = []

        with open(filepath) as f:
            for line in f:
                record = json.loads(line)
                raw = {
                    'general': record.get('general', {}),
                    'histogram': record.get('histogram', []),
                    'byteentropy': record.get('byteentropy', []),
                    'strings': record.get('strings', {}),
                    'header': record.get('header', {}),
                    'section': record.get('section', {}),
                    'imports': record.get('imports', {}),
                    'exports': record.get('exports', []),
                    'datadirectories': record.get('datadirectories', []),
                    'richheader': record.get('richheader', []),
                    'authenticode': record.get('authenticode', {}),
                    'pefilewarnings': record.get('pefilewarnings', []),
                }
                flat = flatten_features(raw)
                feature_vector = np.array([flat.get(name, 0.0) for name in FEATURE_NAMES], dtype=np.float64)
                batch_features.append(feature_vector)
                batch_labels.append(record.get('label', 0))

                if len(batch_features) >= 1000:
                    batch_array = np.vstack(batch_features)
                    probas = model.predict_proba(batch_array)[:, 1]
                    all_probas.extend(probas)
                    all_labels.extend(batch_labels)
                    batch_features = []
                    batch_labels = []

        if batch_features:
            batch_array = np.vstack(batch_features)
            probas = model.predict_proba(batch_array)[:, 1]
            all_probas.extend(probas)
            all_labels.extend(batch_labels)

    print(f"Total samples: {len(all_labels)}")
    print(f"Labels: malicious={sum(all_labels)}, benign={len(all_labels)-sum(all_labels)}")

    # Compute metrics
    labels = np.array(all_labels)
    probas = np.array(all_probas)
    predictions = (probas >= 0.46).astype(int)

    from sklearn.metrics import (
        accuracy_score, precision_score, recall_score, f1_score,
        roc_auc_score, average_precision_score, confusion_matrix,
        matthews_corrcoef
    )

    accuracy = accuracy_score(all_labels, predictions)
    precision = precision_score(all_labels, predictions)
    recall = recall_score(all_labels, predictions)
    f1 = f1_score(all_labels, predictions)
    roc_auc = roc_auc_score(all_labels, all_probas)
    pr_auc = average_precision_score(all_labels, all_probas)
    mcc = matthews_corrcoef(all_labels, predictions)

    print(f"Accuracy: {accuracy:.4f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall: {recall:.4f}")
    print(f"F1: {f1:.4f}")
    print(f"ROC-AUC: {roc_auc:.4f}")
    print(f"PR-AUC: {pr_auc:.4f}")
    print(f"MCC: {mcc:.4f}")

    cm = confusion_matrix(all_labels, (np.array(all_probas) >= 0.46).astype(int))
    print(f"Confusion matrix:")
    print(cm)
    print(f"TP={cm[1,1]}, TN={cm[0,0]}, FP={cm[0,1]}, FN={cm[1,0]}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())