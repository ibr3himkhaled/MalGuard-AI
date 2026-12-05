"""Update integrate_powerpoint.py: pptx branch -> v0.6.0 shadow with the
independent-evaluation shadow note."""
import re
from pathlib import Path

P = Path(r"D:\MalGuard\experiments\powerpoint_model\integrate_powerpoint.py")
c = P.read_text(encoding="utf-8")
c = c.replace('"version": "0.5.0",', '"version": "0.6.0",')
c = c.replace('    version = "0.5.0" if branch == "pptx" else "0.1.0"',
              '    version = "0.6.0" if branch == "pptx" else "0.1.0"')
start = c.index('        "shadow_note": (')
end = c.index("        ),", start) + len("        ),")
note = '''        "shadow_note": (
            "v0.6.0 (pptx schema 0.2.0, 62 features; lightgbm, threshold "
            "0.995888 from validation MCC): corpus test MCC 0.9595, FPR 0.0, "
            "recall 0.9429. INDEPENDENT evaluation "
            "(experiments/powerpoint_benign_macro_expansion/): benign "
            "macro-family holdout 0/17 flagged (15 pptm + 2 potm from source "
            "groups never seen in training; FPR CI95 upper 18.4% at n=17), "
            "independent malicious 39/47 recall 0.830 (ppam 34/40, pptx "
            "5/7). v0.5.0 measured 15/17 (88%) benign-FPR on the same "
            "holdout and was displaced from the shadow slot. Full "
            "enforcement remains pending: a larger independent benign "
            "macro-enabled corpus (~300 files for a 1% FPR bound at 95% "
            "confidence) and real-traffic shadow evidence are required."
        ),
'''
c = c[:start] + note + c[end:]
P.write_text(c, encoding="utf-8")
import py_compile
py_compile.compile(str(P), doraise=True)
print("OK")
