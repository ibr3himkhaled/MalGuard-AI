import sys
import hashlib
import json
import time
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
RESULTS_DIR = Path('D:/MalGuard/experiments/apk_candidate/validation')
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# Load model once
print('Loading model...')
model = joblib.load(MODEL_PATH)
print(f'Model type: {type(model)}')
print(f'Model n_features_in_: {model.n_features_in_ if hasattr(model, "n_features_in_") else "N/A"}')

# Initialize adapter
adapter = ApktoolLamdaExtractor(MAPPING_CSV, PSCOUT_JSON, VOCAB_TXT)

apks = sorted(APK_DIR.glob('*.apk'))
print(f'Found {len(apks)} APKs\n')

results = []

for i, apk_path in enumerate(apks):
    print(f'[{i+1}/{len(apks)}] {apk_path.name}')
    sha = hashlib.sha256(apk_path.read_bytes()).hexdigest()
    print(f'  SHA-256: {sha}')
    print(f'  Size: {apk_path.stat().st_size:,} bytes')
    
    t0 = time.perf_counter()
    result = adapter.extract(apk_path)
    t1 = time.perf_counter()
    
    if result.extraction_ok:
        y_prob = float(model.predict_proba(result.vector.reshape(1, -1))[:, 1][0])
        y_pred = int(y_prob >= 0.21490493416786194)
        
        print(f'  Prediction: {"MALICIOUS" if y_pred == 1 else "BENIGN"} (prob={y_prob:.6f}, threshold=0.2149)')
        print(f'  Extraction: {result.extract_seconds:.2f}s')
        print(f'  Tokens: {result.n_tokens}, Active features: {int(result.vector.sum())}')
        
        results.append({
            'apk_name': apk_path.name,
            'apk_sha256': sha,
            'apk_size': apk_path.stat().st_size,
            'extraction_ok': True,
            'extraction_seconds': result.extract_seconds,
            'n_tokens': result.n_tokens,
            'n_features': result.n_features,
            'prediction': y_pred,
            'probability': y_prob,
            'threshold': 0.21490493416786194,
            'is_malicious': bool(y_pred == 1)
        })
    else:
        print(f'  EXTRACTION FAILED: {result.error_message}')
        results.append({
            'apk_name': apk_path.name,
            'apk_sha256': sha,
            'apk_size': apk_path.stat().st_size,
            'extraction_ok': False,
            'error': result.error_message
        })
    print()

# Summary
print('=' * 70)
print('EXTERNAL VALIDATION RESULTS')
print('=' * 70)

successful = [r for r in results if r.get('extraction_ok')]
failed = [r for r in results if not r.get('extraction_ok')]

print(f'Total APKs: {len(results)}')
print(f'Successful extractions: {len(successful)}')
print(f'Extraction failures: {len(failed)}')

if successful:
    predictions = [r['prediction'] for r in results]
    probs = [r['probability'] for r in results]
    print(f'Malicious predictions: {sum(predictions)}')
    print(f'Benign predictions: {len(predictions) - sum(predictions)}')
    print(f'Probability range: {min(probs):.6f} - {max(probs):.6f}')
    print(f'Mean probability: {np.mean(probs):.6f}')

results_path = RESULTS_DIR / 'external_validation_results.json'
results_path.write_text(json.dumps(results, indent=2))
print(f'\nResults written to {results_path}')
