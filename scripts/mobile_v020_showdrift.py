import json
d = json.load(open('experiments/apk_candidate/v020/drift_analysis.json'))
vocab = {}
try:
    vocab = {i: t for i, t in enumerate(open('experiments/apk_lamda_parity/sources/vocabulary_selected.txt', encoding='utf-8').read().splitlines())}
except Exception as e:
    print('vocab err', e)
for yr in ['2022', '2023', '2024', '2025']:
    for cls in ['benign', 'malware']:
        key = f'psi_top_{cls}'
        tops = d['years'][yr].get(key, [])
        print(f'--- {yr} {cls}')
        for it in tops[:6]:
            name = str(vocab.get(it['feat'], '?'))[:32]
            print('   feat %d %-33s psi=%.3f p_base=%.4f p_year=%.4f'
                  % (it['feat'], name, it['psi'], it['p_base'], it['p_year']))
