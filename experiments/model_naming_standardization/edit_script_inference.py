"""Update script_inference.py to the canonical powershell_candidate naming."""
from pathlib import Path

P = Path(r"D:\MalGuard\malguard\mobile\script_inference.py")
t = P.read_text(encoding="utf-8")

pairs = [
    ('ARTIFACT_NAME = "exp-009-script-model.joblib"',
     'ARTIFACT_NAME = "powershell_candidate_v0.1.0.joblib"'),
    ('SIDECAR_NAME = "script_candidate.sidecar.json"',
     'SIDECAR_NAME = "powershell_candidate_v0.1.0.sidecar.json"'),
    ('"""Static script inference for script_candidate v0.1.0.',
     '"""Static script inference for powershell_candidate v0.1.0.'),
    ("#: Protected artifact SHA-256 of the script_candidate v0.1.0 release.",
     "#: Protected artifact SHA-256 of the powershell_candidate v0.1.0 release."),
    ('model: str = "script_candidate_v0.1.0"',
     'model: str = "powershell_candidate_v0.1.0"'),
    ('"""Raised when the script_candidate v0.1.0 artifact cannot be loaded or verified."""',
     '"""Raised when the powershell_candidate v0.1.0 artifact cannot be loaded or verified."""'),
    ('"""Load the script_candidate v0.1.0 model, sidecar and threshold.',
     '"""Load the powershell_candidate v0.1.0 model, sidecar and threshold.'),
    ("# Only PowerShell is compatible with the script_candidate model.",
     "# Only PowerShell is compatible with the powershell_candidate model."),
    ('model="script_candidate_v0.1.0",',
     'model="powershell_candidate_v0.1.0",'),
]
for old, new in pairs:
    count = t.count(old)
    assert count >= 1, f"not found: {old[:60]!r}"
    t = t.replace(old, new)
    print(f"replaced x{count}: {old[:55]!r}")
P.write_text(t, encoding="utf-8")
print("script_inference.py updated")
