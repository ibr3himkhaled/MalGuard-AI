import json

b = json.load(open(r"D:\MalGuard\experiments\final_release_demo\release_baseline.json", encoding="utf-8"))
for r in b["production_registry"]:
    print(
        f"{r['name']:32s} v{r['version']:6s} target={str(r['target_analyzer']):18s} "
        f"active={r['is_active']} report_only={r['report_only']} exp={r['experimental']} "
        f"thr={r['threshold']} schema={r['schema_id']} n={r['n_features']} "
        f"subtypes={r['supported_pe_subtypes']} ext={r['supported_extensions']}"
    )
