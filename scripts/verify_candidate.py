import json
import hashlib
from pathlib import Path

# Check candidate sidecar
sidecar_path = Path('experiments/apk_candidate/apk_candidate_v0.1.0.json')
with open(sidecar_path) as f:
    sc = json.load(f)
print('Sidecar contents:')
for k, v in sc.items():
    print(f'  {k}: {v}')

# Verify model hash
with open('experiments/apk_candidate/apk_candidate_v0.1.0.joblib', 'rb') as f:
    model_hash = hashlib.sha256(f.read()).hexdigest()
print(f'\nModel SHA-256: {model_hash}')
expected_model = '38235f887ad84c9b1abc3d944d994d8d88e2d77773ed25e5c54baba23a013570'
print(f'Model hash match: {model_hash == expected_model}')

# Verify sidecar hash
with open('experiments/apk_candidate/apk_candidate_v0.1.0.json', 'rb') as f:
    sidecar_hash = hashlib.sha256(f.read()).hexdigest()
expected_sidecar = '7bcb80e94fc9b76ce65c8896184077da05e054f346a3d1c7fcd581ced49899f7'
print(f'Sidecar SHA-256: {sidecar_hash}')
print(f'Sidecar hash match: {sidecar_hash == expected_sidecar}')

# Check reference APKs
apk_dir = Path('experiments/apk_lamda_parity/reference_apks')
apk_files = list(apk_dir.glob('*.apk'))
print(f'\nReference APKs: {len(apk_files)} files')
for apk in sorted(apk_files):
    sha = hashlib.sha256(apk.read_bytes()).hexdigest()
    print(f'  {apk.name}: {sha[:16]}... ({apk.stat().st_size:,} bytes)')
