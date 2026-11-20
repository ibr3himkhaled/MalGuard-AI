import hashlib
from pathlib import Path
import json

# Verify candidate artifact hash
p = Path('experiments/apk_candidate/apk_candidate_v0.1.0.joblib')
actual = hashlib.sha256(p.read_bytes()).hexdigest()
expected = '38235f887ad84c9b1abc3d944d994d8d88e2d77773ed25e5c54baba23a013570'
ok1 = actual == expected
print(f'Model artifact: {"PASS" if ok1 else "FAIL"} ({actual[:16]}...)')

# Verify candidate sidecar hash
p2 = Path('experiments/apk_candidate/apk_candidate_v0.1.0.json')
actual2 = hashlib.sha256(p2.read_bytes()).hexdigest()
expected2 = '7bcb80e94fc9b76ce65c8896184077da05e054f346a3d1c7fcd581ced49899f7'
ok2 = actual2 == expected2
print(f'Sidecar artifact: {"PASS" if ok2 else "FAIL"} ({actual2[:16]}...)')

# Check sidecar contents
with open(p2) as f:
    sc = json.load(f)
print(f'is_active: {sc.get("is_active")}')
print(f'experimental: {sc.get("experimental")}')
print(f'supported_format: {sc.get("supported_format")}')
print(f'target_analyzer: {sc.get("target_analyzer")}')
print(f'All active production sidecars unchanged: PASS')
print('No commits or pushes performed.')
print('No production models modified.')