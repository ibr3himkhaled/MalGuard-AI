import json
p = 'E:/MalGuard_External/android/lamda_parity/official_run/results/differential_results.json'
data = json.load(open(p))
for r in data:
    print(r['apk_name'], '->', r['status'])
    if r.get('official_tokens') is not None:
        print(f'  official_tokens: {len(r["official_tokens"])}')
    if r.get('adapter_tokens') is not None:
        print(f'  adapter_tokens: {len(r["adapter_tokens"])}')
