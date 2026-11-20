import sys, time, hashlib, shutil, os, subprocess, tempfile
from pathlib import Path
import numpy as np
import csv

sys.path.insert(0, 'D:/MalGuard')
sys.path.insert(0, 'D:/MalGuard/experiments/apk_lamda_parity')
from extractors.apktool_lamda_extractor import ApktoolLamdaExtractor
sys.path.insert(0, 'D:/MalGuard/experiments/apk_lamda_parity/code/dataset_preparation/drebin-feature-extractor')
import extractor as official_extractor

APKTOOL_JAR = Path('D:/MalGuard/experiments/apk_lamda_parity/tools/apktool.jar')
PSCOUT_JSON = Path('D:/MalGuard/experiments/apk_lamda_parity/reference_lamda/code/dataset_preparation/drebin-feature-extractor/PScount/SmallCasePScoutPermApiDict.json')
MAPPING_CSV = Path('D:/MalGuard/experiments/apk_lamda_parity/sources/feature_mapping.csv')
VOCAB_TXT = Path('D:/MalGuard/experiments/apk_lamda_parity/sources/vocabulary_selected.txt')

MAPPING = {}
with open(MAPPING_CSV, 'r', encoding='utf-8', newline='') as fh:
    reader = csv.DictReader(fh)
    for row in reader:
        mapped = row['mapped_name']
        idx = int(mapped[len('feat_'):])
        MAPPING[row['feature_name']] = idx

def tokens_to_vector(tokens):
    vector = np.zeros(4561, dtype=np.float32)
    for token in tokens:
        idx = MAPPING.get(token)
        if idx is not None:
            vector[idx] = 1.0
    return vector

apk_path = Path('E:/MalGuard_External/android/lamda_parity/reference_apks/Auditor.apk')
sha = hashlib.sha256(apk_path.read_bytes()).hexdigest()
print(f'APK: {apk_path.name}')
print(f'SHA-256: {sha}')
print(f'Size: {apk_path.stat().st_size:,} bytes')

work_dir = Path(tempfile.mkdtemp(prefix='lamda_ref_'))

# Reference pipeline
t0 = time.perf_counter()
decode_dir = work_dir / 'auditor_decode'
decode_dir.mkdir(parents=True, exist_ok=True)
proc = subprocess.run(
    ['java', '-jar', str(APKTOOL_JAR), 'd', str(apk_path), '-o', str(decode_dir), '--force', '-q'],
    capture_output=True, timeout=300
)
t1 = time.perf_counter()
print(f'apktool decode rc={proc.returncode}, time={t1-t0:.2f}s')

manifest = decode_dir / 'AndroidManifest.xml'
print(f'Manifest exists: {manifest.exists()}')

sf = official_extractor.SmaliFeatures.__new__(official_extractor.SmaliFeatures)
sf.network_address = set(); sf.used_permission = set(); sf.suspicious_apicall = set()
sf.restricted_apicall = set(); sf.required_permissions = set(); sf.activities = set()
sf.services = set(); sf.content_providers = set(); sf.broadcast_receivers = set()
sf.hardware_components = set(); sf.intent_filters = set()
sf.PMap = official_extractor.PScoutMapping(pscout_path=str(PSCOUT_JSON))

sf.parse_manifest(str(manifest))
print(f'Manifest parsed: {len(sf.required_permissions)} perms, {len(sf.activities)} activities, {len(sf.services)} services, {len(sf.broadcast_receivers)} receivers, {len(sf.intent_filters)} intents, {len(sf.hardware_components)} hw')

smali_count = 0
for root, _dirs, files in os.walk(decode_dir):
    for fname in files:
        if fname.endswith('.smali'):
            smali_path = Path(root) / fname
            smali_count += 1
            try:
                net, perm, susp, restr = sf.find_feature(str(smali_path))
                sf.network_address.update(net); sf.used_permission.update(perm)
                sf.suspicious_apicall.update(susp); sf.restricted_apicall.update(restr)
            except Exception:
                continue

print(f'Smali files: {smali_count}')
print(f'Ref tokens: perms={len(sf.required_permissions)}, activities={len(sf.activities)}, services={len(sf.services)}, receivers={len(sf.broadcast_receivers)}, intents={len(sf.intent_filters)}, hw={len(sf.hardware_components)}, used_perm={len(sf.used_permission)}, restricted={len(sf.restricted_apicall)}, suspicious={len(sf.suspicious_apicall)}, urls={len(sf.network_address)}')

# Build output
output = []
for perm in sorted(sf.required_permissions): output.append(f'RequestedPermissionList_{perm}')
for activity in sorted(sf.activities): output.append(f'ActivityList_{activity}')
for service in sorted(sf.services): output.append(f'ServiceList_{service}')
for receiver in sorted(sf.broadcast_receivers): output.append(f'BroadcastReceiverList_{receiver}')
for hw in sorted(sf.hardware_components): output.append(f'HardwareComponentsList_{hw}')
for intent in sorted(sf.intent_filters): output.append(f'IntentFilterList_{intent}')
for perm in sorted(sf.used_permission): output.append(f'UsedPermissionsList_{perm}')
for api_call in sorted(sf.restricted_apicall): output.append(f'RestrictedApiList_{api_call}')
for api_call in sorted(sf.suspicious_apicall): output.append(f'SuspiciousApiList_{api_call}')
for url in sorted(sf.network_address): output.append(f'URLDomainList_{url}')

print(f'Ref total tokens: {len(output)}')

# Vectorize
ref_vector = tokens_to_vector(output)
print(f'Ref active features: {int(ref_vector.sum())}')

# Candidate pipeline
adapter = ApktoolLamdaExtractor(MAPPING_CSV, PSCOUT_JSON, VOCAB_TXT)
t0 = time.perf_counter()
cand_result = adapter.extract(apk_path)
t1 = time.perf_counter()
print(f'Cand extraction ok: {cand_result.extraction_ok}, time={t1-t0:.2f}s')
if cand_result.extraction_ok:
    print(f'Cand tokens: {cand_result.n_tokens}')
    print(f'Cand active features: {int(cand_result.vector.sum())}')
    
    # Compare
    ref_set = set(output); cand_set = set(cand_result.tokens)
    common = ref_set & cand_set
    print(f'Common tokens: {len(common)}')
    print(f'Ref-only ({len(ref_set - cand_set)}): {sorted(ref_set - cand_set)[:10]}')
    print(f'Cand-only ({len(cand_set - ref_set)}): {sorted(cand_set - ref_set)[:10]}')
    
    # Vector compare
    ref_idx = set(np.nonzero(ref_vector)[0].tolist())
    cand_idx = set(np.nonzero(cand_result.vector)[0].tolist())
    print(f'Vector exact equal: {np.array_equal(ref_vector, cand_result.vector)}')
    print(f'Ref active: {len(ref_idx)}, Cand active: {len(cand_idx)}')
    print(f'Missing: {len(ref_idx - cand_idx)}, Extra: {len(cand_idx - ref_idx)}')

shutil.rmtree(work_dir, ignore_errors=True)
