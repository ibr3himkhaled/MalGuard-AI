import json

d = json.load(open(r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14\candidate_c\evaluation\b2_failure_attribution.json", encoding="utf-8"))
print("top shifts:")
for s in d["top_distribution_shifts"][:12]:
    print(f"  {s['feature']:28} z={s['z_shift']:+8.1f} benign_mu={s['benign_mu']:8.2f} holdout_mu={s['holdout_mu']:8.2f} outside10-90={s['frac_outside_benign_10_90']}")
print()
print("top FPs:")
for f in d["top_false_positives"][:6]:
    print(" ", f["package"], f["tfm"], "p=", f["p_b2"])
    for dev in f["largest_deviations"][:4]:
        print("    ", dev["feature"], dev["value"], "z=", dev["z_vs_corpus_benign"])
