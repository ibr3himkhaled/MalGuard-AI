import sys
import hashlib
from pathlib import Path
import numpy as np
import joblib

sys.path.insert(0, str(Path('D:/MalGuard').resolve()))
sys.path.insert(0, str(Path('D:/MalGuard/experiments/apk_lamda_parity').resolve()))

from extractors.apktool_lamda_extractor import ApktoolLamdaExtractor

APK_DIR = Path('E:/Malguard_External/android/lamda_parity/reference_apks')
MAPPING_CSV = Path('D:/MalGuard/experiments/apk_lamda_parity/sources/feature_mapping.csv')
PSCOUT_JSON = Path('D:/MalGuard/experiments/apk_lamda_parity/sources/SmallCasePScoutPermApiDict.json')
VOCAB_TXT = Path('D:/MalGuard/experiments/apk_lamda_parity/sources/vocabulary_selected.txt')
MODEL_PATH = Path('D:/MalGuard/experiments/apk_candidate/apk_candidate_v0.1.0.joblib')

adapter = ApktoolLamdaExtractor(MAPPING_CSV, PSCOUT_JSON, VOCAB_TXT)
model = joblib.load(MODEL_PATH)

apks = sorted(APK_DIR.glob('*.apk'))

print(f"{'APK':<25} {'SHA-256':<16} {'N Non-Zero':<12} {'Mean Val':<12} {'Min':<12} {'Max':<12} {'Prediction'}")
print("-" * 100)

for apk_path in sorted(APK_DIR.glob('*.apk')):
    result = adapter.extract(apk_path)
    if result.extraction_ok:
        vec = result.vector
        sha = hashlib.sha256(apk_path.read_bytes()).hexdigest()[:16]
        non_zero = np.sum(vec > 0)
        mean_val = vec[vec > 0].mean() if np.sum(vec > 0) > 0 else 0.0
        min_val = vec[vec > 0].min() if np.sum(vec > 0) > 0 else 0.0
        max_val = vec.max()
        
        y_prob = float(model.predict_proba(result.vector.reshape(1, -1))[:, 1][0])
        y_pred = int(y_prob >= 0.21490493416786194)
        
        print(f'{apk_path.name:<25} {sha:<16} {non_zero:<8} {mean_val:<12.6f} {min_val:<12.6f} {max_val:<12.6f} {"MALICIOUS" if y_pred == 1 else "BENIGN"}')
    else:
        print(f'{apk_path.name:<25} EXTRACTION FAILED: {result.error_message}')