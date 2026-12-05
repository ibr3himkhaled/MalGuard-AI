import re
import docx
d = docx.Document(r"I:\Graduation Project Report\MalGuard_TM471B_PartB_Final_Reviewed.docx")
paras = d.paragraphs
out = []
for i, p in enumerate(paras):
    t = p.text.strip()
    if t:
        out.append(f"{i}|{p.style.name}|{t}")
Path = None
import io, sys
open(r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14\final_report_quality_audit\reviewed_dump.txt", "w", encoding="utf-8").write("\n".join(out))
print("dumped", len(out), "non-empty paragraphs")
