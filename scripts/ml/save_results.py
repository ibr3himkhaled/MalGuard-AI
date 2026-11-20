import json
import numpy as np

class NumpyEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, np.ndarray):
            return obj.tolist()
        if isinstance(obj, (np.integer,)):
            return int(obj)
        if isinstance(obj, (np.floating,)):
            return float(obj)
        return super().default(obj)

with open('D:/MalGuard/experiments/apk_lamda_parity/results/apktool_differential_results.json') as f:
    results = json.load(f)

# Convert numpy arrays in vectors to lists for JSON serialization
for r in results:
    if r.get('reference', {}).get('vector') is not None:
        r['reference']['vector'] = r['reference']['vector'].tolist() if hasattr(r['reference']['vector'], 'tolist') else r['reference']['vector']
    if r.get('candidate', {}).get('vector') is not None:
        r['candidate']['vector'] = r['candidate']['vector'].tolist() if hasattr(r['candidate']['vector'], 'tolist') else r['candidate']['vector']

results_path = 'D:/MalGuard/experiments/apk_lamda_parity/results/official_reference_differential.json'
with open(results_path, 'w') as f:
    json.dump(results, f, indent=2, cls=NumpyEncoder)
print(f'Results written to {results_path}')
