import sys, time, hashlib, shutil, os, subprocess, tempfile
from pathlib import Path
import numpy as np
import csv
import json

sys.path.insert(0, 'D:/MalGuard')
sys.path.insert(0, 'D:/MalGuard/experiments/apk_lamda_parity')
from extractors.apktool_lamda_extractor import ApktoolLamdaExtractor
sys.path.insert(0, 'D:/MalGuard/experiments/apk_lamda_parity/code/dataset_preparation/drebin-feature-extractor')
import extractor as official_extractor

APKTOOL_JAR = Path('D:/MalGuard/experiments/apk_lamda_parity/tools/apktool.jar')
PSCOUT_JSON = Path('D:/MalGuard/experiments/apk_lamda_parity/reference_lamda/code/dataset_preparation/drebin-feature-extractor/PScount/SmallCasePScoutPermApiDict.json')
MAPPING_CSV = Path('D:/MalGuard/experiments/apk_lamda_parity/sources/feature_mapping.csv')
VOCAB_TXT = Path('D:/MalGuard/experiments/apk_lamda_parity/sources/vocabulary_selected.txt')
APK_DIR = Path('E:/MalGuard_External/android/lamda_parity/reference_apks')
RESULTS_DIR = Path('D:/MalGuard/experiments/apk_lamda_parity/results')
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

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

def run_reference(apk_path, work_dir):
    """Run official LAMDA extractor independently."""
    apk_name = apk_path.stem
    decode_dir = work_dir / f'{apk_name}_decode'
    decode_dir.mkdir(parents=True, exist_ok=True)
    
    result = {
        'apk_name': apk_path.name,
        'apk_sha256': hashlib.sha256(apk_path.read_bytes()).hexdigest(),
        'apk_size': apk_path.stat().st_size,
        'decode_ok': False,
        'extract_ok': False,
        'decode_seconds': None,
        'extract_seconds': None,
        'tokens': [],
        'token_count': 0,
        'error': None,
        'vector': None,
    }
    
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            ['java', '-jar', str(APKTOOL_JAR), 'd', str(apk_path), '-o', str(decode_dir), '--force', '-q'],
            capture_output=True, timeout=300
        )
        if proc.returncode != 0:
            result['error'] = f'apktool rc={proc.returncode}: {proc.stderr.decode()[:300]}'
            return result
    except subprocess.TimeoutExpired:
        result['error'] = 'apktool timeout'
        return result
    t1 = time.perf_counter()
    result['decode_ok'] = True
    result['decode_seconds'] = t1 - t0
    
    manifest = decode_dir / 'AndroidManifest.xml'
    if not manifest.exists():
        result['error'] = 'no AndroidManifest.xml'
        return result
    
    t0 = time.perf_counter()
    try:
        sf = official_extractor.SmaliFeatures.__new__(official_extractor.SmaliFeatures)
        sf.network_address = set(); sf.used_permission = set(); sf.suspicious_apicall = set()
        sf.restricted_apicall = set(); sf.required_permissions = set(); sf.activities = set()
        sf.services = set(); sf.content_providers = set(); sf.broadcast_receivers = set()
        sf.hardware_components = set(); sf.intent_filters = set()
        sf.PMap = official_extractor.PScoutMapping(pscout_path=str(PSCOUT_JSON))
        sf.parse_manifest(str(manifest))
        
        for root, _dirs, files in os.walk(decode_dir):
            for fname in files:
                if fname.endswith('.smali'):
                    smali_path = Path(root) / fname
                    try:
                        net, perm, susp, restr = sf.find_feature(str(smali_path))
                        sf.network_address.update(net); sf.used_permission.update(perm)
                        sf.suspicious_apicall.update(susp); sf.restricted_apicall.update(restr)
                    except Exception:
                        continue
        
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
        
        result['tokens'] = output
        result['token_count'] = len(output)
        result['extract_ok'] = True
    except Exception as exc:
        result['error'] = f'extraction failed: {type(exc).__name__}: {exc}'
        return result
    finally:
        t1 = time.perf_counter()
        result['extract_seconds'] = t1 - t0
    
    result['vector'] = tokens_to_vector(output)
    shutil.rmtree(decode_dir, ignore_errors=True)
    return result

def run_candidate(adapter, apk_path):
    result = adapter.extract(apk_path)
    return {
        'apk_name': apk_path.name,
        'apk_sha256': result.apk_sha256,
        'apk_size': apk_path.stat().st_size,
        'decode_ok': result.extraction_ok,
        'extract_ok': result.extraction_ok,
        'decode_seconds': result.decode_seconds,
        'extract_seconds': result.extract_seconds,
        'tokens': result.tokens,
        'token_count': result.n_tokens,
        'error': result.error_message,
        'vector': result.vector,
        'apktool_version': result.apktool_version,
    }

def compare_tokens(ref, cand):
    ref_set = set(ref); cand_set = set(cand)
    common = ref_set & cand_set
    union = ref_set | cand_set
    return {
        'ref_count': len(ref), 'ref_unique': len(ref_set),
        'cand_count': len(cand), 'cand_unique': len(cand_set),
        'common': len(common),
        'ref_only': sorted(ref_set - cand_set),
        'cand_only': sorted(cand_set - ref_set),
        'token_match_ratio': round(len(common) / len(union), 6) if union else 1.0,
        'exact_token_match': ref_set == cand_set,
    }

def compare_vectors(v1, v2):
    idx1 = set(np.nonzero(v1)[0].tolist())
    idx2 = set(np.nonzero(v2)[0].tolist())
    intersection = idx1 & idx2
    union = idx1 | idx2
    return {
        'ref_active': len(idx1), 'cand_active': len(idx2),
        'identical_indices': idx1 == idx2,
        'missing_indices': sorted(idx1 - idx2),
        'extra_indices': sorted(idx2 - idx1),
        'exact_vector_equality': bool(np.array_equal(v1, v2)),
        'jaccard_similarity': round(len(intersection) / len(union), 6) if union else 1.0,
    }

adapter = ApktoolLamdaExtractor(MAPPING_CSV, PSCOUT_JSON, VOCAB_TXT)
apks = sorted(APK_DIR.glob('*.apk'))
print(f'Found {len(apks)} APKs\n')

results = []
for i, apk_path in enumerate(apks):
    print(f'[{i+1}/{len(apks)}] {apk_path.name}', flush=True)
    sha = hashlib.sha256(apk_path.read_bytes()).hexdigest()
    print(f'  SHA-256: {sha}', flush=True)
    
    comparison = {
        'apk_name': apk_path.name,
        'apk_sha256': sha,
        'apk_size': apk_path.stat().st_size,
    }
    
    work_dir = Path(tempfile.mkdtemp(prefix='lamda_diff_'))
    try:
        ref = run_reference(apk_path, work_dir)
        if ref['extract_ok']:
            print(f'  Ref: OK ({ref["token_count"]} tokens, {ref["decode_seconds"]:.2f}s+{ref["extract_seconds"]:.2f}s)', flush=True)
        else:
            print(f'  Ref: FAILED - {ref["error"]}', flush=True)
        
        cand = run_candidate(adapter, apk_path)
        if cand['extract_ok']:
            print(f'  Cand: OK ({cand["token_count"]} tokens, {cand["decode_seconds"]:.2f}s+{cand["extract_seconds"]:.2f}s)', flush=True)
        else:
            print(f'  Cand: FAILED - {cand["error"]}', flush=True)
        
        comparison['reference'] = ref
        comparison['candidate'] = cand
        
        if ref['extract_ok'] and cand['extract_ok']:
            tc = compare_tokens(ref['tokens'], cand['tokens'])
            vc = compare_vectors(ref['vector'], cand['vector'])
            comparison['token_comparison'] = tc
            comparison['vector_comparison'] = vc
            print(f'  Tokens: {tc["common"]} common, {len(tc["ref_only"])} ref-only, {len(tc["cand_only"])} cand-only, ratio={tc["token_match_ratio"]:.4f}, exact={tc["exact_token_match"]}', flush=True)
            print(f'  Vector: exact={vc["exact_vector_equality"]}, Jaccard={vc["jaccard_similarity"]:.4f}, ref_active={vc["ref_active"]}, cand_active={vc["cand_active"]}', flush=True)
        else:
            comparison['token_comparison'] = None
            comparison['vector_comparison'] = None
        
        results.append(comparison)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

# Summary
both_ok = [r for r in results if r['reference']['extract_ok'] and r['candidate']['extract_ok']]
exact_token = [r for r in both_ok if r['token_comparison']['exact_token_match']]
exact_vector = [r for r in both_ok if r['vector_comparison']['exact_vector_equality']]

print(f'\n{"="*70}')
print('OFFICIAL LAMDA vs MALGUARD APKTOOL - FINAL RESULTS')
print(f'{"="*70}')
print(f'Total samples: {len(results)}')
print(f'Both pipelines OK: {len(both_ok)}')
print(f'Exact token match: {len(exact_token)}/{len(both_ok)}')
print(f'Exact vector equality: {len(exact_vector)}/{len(both_ok)}')

if both_ok:
    avg_jaccard = sum(r['vector_comparison']['jaccard_similarity'] for r in both_ok) / len(both_ok)
    avg_tok_ratio = sum(r['token_comparison']['token_match_ratio'] for r in both_ok) / len(both_ok)
    print(f'Average Jaccard: {avg_jaccard:.4f}')
    print(f'Average token ratio: {avg_tok_ratio:.4f}')
    
    # Per-category analysis
    all_ref_only = {}
    all_cand_only = {}
    for r in both_ok:
        tc = r['token_comparison']
        for t in tc['ref_only']:
            cat = t.split('_', 1)[0]
            all_ref_only[cat] = all_ref_only.get(cat, 0) + 1
        for t in tc['cand_only']:
            cat = t.split('_', 1)[0]
            all_cand_only[cat] = all_cand_only.get(cat, 0) + 1
    print(f'Reference-only categories: {dict(sorted(all_ref_only.items()))}')
    print(f'Candidate-only categories: {dict(sorted(all_cand_only.items()))}')

results_path = RESULTS_DIR / 'official_reference_differential.json'
results_path.write_text(json.dumps(results, indent=2))
print(f'\nResults written to {results_path}')
