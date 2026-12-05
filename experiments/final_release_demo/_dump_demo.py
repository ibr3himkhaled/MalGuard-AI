import json

d = json.load(open(r"D:\MalGuard\experiments\final_release_demo\demo_results.json", encoding="utf-8"))
for r in d["per_scenario"]:
    a = r.get("actual") or {}
    exp = r["expected"]["outcome"]
    if exp == "refused":
        print(f"{r['scenario']:22s} refused HTTP {r['submit']['status_code']} detail={str(r['submit'].get('error_detail'))[:80]}")
        continue
    print(
        f"{r['scenario']:22s} {exp:9s} pred={a.get('ml_prediction')} p={a.get('ml_confidence')} "
        f"verdict={a.get('verdict')} risk={a.get('risk_score')} level={a.get('risk_level')} basis={a.get('risk_score_basis')}"
    )
print("run:", d["run_started_utc"], "->", d["run_finished_utc"])
print("matches:", d["routes_matched"], "/", d["scenarios_total"])
