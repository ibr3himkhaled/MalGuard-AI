import json
j = json.load(open(r'experiments\dotnet_model_improvement_2026-11-14\candidate_c_external_validation\external_detection_evaluation.json', encoding='utf-8'))
KEYS = ('n_eligible', 'n_processed', 'extraction_or_inference_failures', 'true_positives', 'false_negatives', 'recall')
def pr(d):
    return {k: d.get(k) for k in KEYS}
print('FAILURES:', j['failures'])
print('OVERALL:', pr(j['overall']))
print('TIER A:', pr(j['by_tier']['tier_a']))
print('TIER B:', pr(j['by_tier']['tier_b']))
mb = j['by_cohort']['malwarebazaar']
for k in ('all', 'i386', 'amd64', 'exe', 'dll'):
    print('BAZAAR', k + ':', pr(mb[k]))
oo = j['by_cohort']['oosa']
for k in ('all', 'managed_valid', 'tier_a_corroborated', 'i386', 'amd64'):
    print('OOSA', k + ':', pr(oo[k]))
print('OBF flagged:', pr(j['by_obfuscation_indicator']['flagged']))
print('OBF not:', pr(j['by_obfuscation_indicator']['not_flagged']))
print()
print('FAMILIES:')
for f, d in sorted(j['by_family'].items()):
    r = d['recall'] or {}
    print('  %-20s n=%3d tp=%3d fn=%2d recall=%s' % (f, d['n_processed'], d['true_positives'], d['false_negatives'], r.get('point')))
