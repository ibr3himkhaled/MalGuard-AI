import pandas as pd
df = pd.read_csv('experiments/apk_candidate/external_validation/results/feature_fp_analysis.csv')
print('Top 30 by enrichment:')
for _, r in df.head(30).iterrows():
    feat = r['feature']
    fp = r['fp_activation_rate']
    corr = r['correct_activation_rate']
    enrich = r['enrichment']
    or_val = r['odds_ratio']
    fdr = r['p_value_fdr']
    print(f"  {feat:<60} fp={fp:.3f} corr={corr:.3f} enrich={enrich:.1f}x OR={or_val:.1f} FDR={fdr:.3f}")