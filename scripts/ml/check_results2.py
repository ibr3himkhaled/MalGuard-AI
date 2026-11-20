import json
p = 'E:/MalGuard_External/android/lamda_parity/official_run/results/differential_results.json'
data = json.load(open(p))
print(f'Total results: {len(data)}')
for r in data:
    name = r['apk_name']
    status = r['status']
    if status == 'COMPARED':
        print(f'{name}: COMPARED, common={r["common_tokens"]}, off_only={r["off_only_count"]}, adj_only={r["adj_only_count"]}, vec_eq={r["exact_vector_equality"]}, jaccard={r["jaccard_similarity"]}')
    else:
        print(f'{name}: {status}')
