"""Update current tooling + root verification helpers to canonical names."""
from pathlib import Path

ROOT = Path(r"D:\MalGuard")

def sub(rel: str, pairs: list[tuple[str, str, int]]) -> None:
    p = ROOT / rel
    t = p.read_text(encoding="utf-8")
    for old, new, expected in pairs:
        n = t.count(old)
        assert n == expected, f"{rel}: expected {expected} of {old[:50]!r}, found {n}"
        t = t.replace(old, new)
    p.write_text(t, encoding="utf-8")
    print("updated", rel)

sub(r"scripts\evaluation\script_engine_evaluator.py",
    [('ai_model_version: str = "script_candidate_v0.1.0"',
      'ai_model_version: str = "powershell_candidate_v0.1.0"', 1)])
sub(r"check_models.py",
    [("('experiments/exp-009-script-model/exp-009-script-model.joblib', 'SCRIPT model')",
      "('experiments/exp-009-script-model/powershell_candidate_v0.1.0.joblib', 'SCRIPT model')", 2)])
sub(r"check_models_after.py",
    [("('experiments/exp-009-script-model/script_candidate.sidecar.json', 'SCRIPT')",
      "('experiments/exp-009-script-model/powershell_candidate_v0.1.0.sidecar.json', 'SCRIPT')", 1)])
sub(r"verify_artifacts.py",
    [("('experiments/exp-009-script-model/exp-009-script-model.joblib', 'SCRIPT v0.1.0 model')",
      "('experiments/exp-009-script-model/powershell_candidate_v0.1.0.joblib', 'SCRIPT v0.1.0 model')", 1),
     ("('experiments/exp-009-script-model/script_candidate.sidecar.json', 'SCRIPT sidecar')",
      "('experiments/exp-009-script-model/powershell_candidate_v0.1.0.sidecar.json', 'SCRIPT sidecar')", 1)])
print("tooling updates done")
