import json
import os
import sys
import time

sys.path.insert(0, 'E:/MalGuard')
import numpy as np
from joblib import dump
from sklearn.ensemble import RandomForestClassifier

base = 'E:/MalGuard/datasets/ember2024/apk/flat'
dim = 2568

X = np.memmap(os.path.join(base, 'X_train.dat'), dtype=np.float32, mode='r').reshape(-1, dim)
y = np.memmap(os.path.join(base, 'y_train.dat'), dtype=np.int32, mode='r')
print(f'APK full train: {X.shape}, pos={y.sum()}/{len(y)}')

t0 = time.time()
clf = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=42, verbose=1)
clf.fit(X, y)
t1 = time.time()
print(f'Training done in {t1-t0:.1f}s')

X_test = np.memmap(os.path.join(base, 'X_test.dat'), dtype=np.float32, mode='r').reshape(-1, dim)
y_test = np.memmap(os.path.join(base, 'y_test.dat'), dtype=np.int32, mode='r')
acc = clf.score(X_test, y_test)
print(f'Test accuracy: {acc:.4f}')

model_dir = 'E:/MalGuard/models'
dump(clf, os.path.join(model_dir, 'random_forest-apk_v2.0.joblib'))

meta = {
    "name": "random_forest-apk",
    "version": "2.0",
    "model_type": "random_forest",
    "target_analyzer": "apk",
    "feature_names": [],
    "metrics": {
        "test_accuracy": round(acc, 4),
        "train_samples": int(len(y)),
        "num_features": dim,
        "dataset": "ember2024_apk_full",
        "train_time_seconds": round(t1 - t0, 1)
    },
    "is_active": True
}
with open(os.path.join(model_dir, 'random_forest-apk_v2.0.json'), 'w') as f:
    json.dump(meta, f, indent=2)
print('APK v2.0 model updated (full training)')
