"""Append the v0.6.0 benign-macro-validation update to the two main reports."""
from pathlib import Path

spec = Path(
    r"D:\MalGuard\docs\reports\MALGUARD_POWERPOINT_MODEL_DEVELOPMENT_REPORT.md")
c = spec.read_text(encoding="utf-8")
addition = '''

## 10. Independent benign-macro validation and v0.6.0 (2026-11-17, second update)

`docs/reports/MALGUARD_POWERPOINT_BENIGN_MACRO_VALIDATION_REPORT.md` documents
the independent benign macro-enabled collection (32 new benign
pptm/ppam/potm files from 13 source groups) and an independent malicious
holdout (47 verified pptx-family samples). Key measured results:

- `pptx_candidate v0.5.0` on the never-trained benign holdout: **15/17
  flagged (FPR 0.882)** - its in-sample 1/7 benign result did not generalize.
- `pptx_candidate v0.6.0` (benign-macro training split added, lightgbm,
  threshold 0.995888): **0/17 flagged**; independent malicious recall 0.830;
  corpus test MCC 0.9595 / FPR 0.0.
- Serving: `pptx_candidate v0.6.0` now holds the shadow (report-only) slot
  with the independent metrics in its sidecar note; **full enforcement is
  not promoted** - a ~300-file independent benign macro corpus is needed for
  a 1% FPR bound at 95% confidence.
- Artifact: `D:\\MalGuard\\models\\pptx_candidate_v0.6.0.joblib`
  (SHA-256 `9fd6055a7bf3198f…`); v0.5.0 artifact preserved unchanged.
'''
if "## 10. Independent benign-macro validation" not in c:
    c = c.rstrip() + addition
spec.write_text(c, encoding="utf-8")

office = Path(
    r"D:\MalGuard\docs\reports\MALGUARD_POWERPOINT_OFFICE_ML_DEVELOPMENT_REPORT.md")
c = office.read_text(encoding="utf-8")
addition2 = '''

## 12. Post-report update: independent benign-macro validation (2026-11-17)

`docs/reports/MALGUARD_POWERPOINT_BENIGN_MACRO_VALIDATION_REPORT.md`:
independent benign macro-family holdout (17 files, source groups never seen
in training) showed `pptx_candidate v0.5.0` flags 15/17 (FPR 0.882) while the
new `pptx_candidate v0.6.0` flags 0/17 with independent malicious recall
0.830. v0.6.0 now holds the shadow slot; the shared candidate remains
inactive; full enforcement of the pptx branch is pending a ~300-file
independent benign macro corpus.
'''
if "## 12. Post-report update" not in c:
    c = c.rstrip() + addition2
office.write_text(c, encoding="utf-8")
print("reports updated")
