import io
sel = []
for l in open(r"experiments\dotnet_model_improvement_2026-11-14\final_report_quality_audit\reviewed_dump.txt", encoding="utf-8"):
    parts = l.split("|", 2)
    if len(parts) < 3:
        continue
    try:
        i = int(parts[0])
    except ValueError:
        continue
    if (340 <= i <= 440) or (224 <= i <= 273) or (273 <= i <= 300):
        sel.append(l.rstrip())
open(r"experiments\dotnet_model_improvement_2026-11-14\final_report_quality_audit\dump_sel.txt", "w", encoding="utf-8").write("\n".join(sel))
print(len(sel), "lines selected")
