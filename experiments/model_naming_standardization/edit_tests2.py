"""Apply remaining test edits (acceptance/validation/elf/metrics/fixtures/script)."""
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

sub(r"tests\integration\test_legacy_office_acceptance.py",
    [("legacy_word_macro_robust_candidate", "word_candidate", 5),
     ("legacy_excel_macro_robust_candidate", "excel_candidate", 3)])
sub(r"tests\integration\test_legacy_office_validation.py",
    [("legacy_word_macro_robust_candidate", "word_candidate", 4),
     ("legacy_excel_macro_robust_candidate", "excel_candidate", 1)])
sub(r"tests\integration\test_win64_in_process_integration.py",
    [('ModelPredictionSpy("ember_elf_candidate", "0.2.0", "production")',
      'ModelPredictionSpy("elf_candidate", "0.2.0", "production")', 1),
     ('result["model_name"] == "ember_elf_candidate"', 'result["model_name"] == "elf_candidate"', 1),
     ('"ember_elf_candidate" in result.get("ml_error", "").lower()',
      '"elf_candidate" in result.get("ml_error", "").lower()', 1),
     ('open("models/ember_elf_candidate_v0.2.0.json", "r", encoding="utf-8-sig")',
      'open("models/elf_candidate_v0.2.0.json", "r", encoding="utf-8-sig")', 1),
     ('open("models/ember_elf_candidate_v0.2.0.joblib", "rb")',
      'open("models/elf_candidate_v0.2.0.joblib", "rb")', 1),
     ('"SPY VERIFIED - Routing selects ember_elf_candidate v0.2.0"',
      '"SPY VERIFIED - Routing selects elf_candidate v0.2.0"', 1)])
sub(r"tests\integration\test_win64_lifecycle_refresh.py",
    [('(models / "ember_elf_candidate_v0.2.0.json").read_bytes()',
      '(models / "elf_candidate_v0.2.0.json").read_bytes()', 2)])
sub(r"tests\integration\test_win64_metrics_process_scope.py",
    [('metrics.record_routing("ember_elf_candidate")',
      'metrics.record_routing("elf_candidate")', 1)])
sub(r"tests\unit\test_ml\test_registry_subtype_deactivation.py",
    [('(models / "ember_elf_candidate_v0.2.0.json").read_bytes()',
      '(models / "elf_candidate_v0.2.0.json").read_bytes()', 2),
     ('production.get_active_name("elf") == "ember_elf_candidate"',
      'production.get_active_name("elf") == "elf_candidate"', 1)])
sub(r"tests\unit\test_ml\test_subtype_candidates.py",
    [('"ember_elf_candidate_v0.2.0.json"', '"elf_candidate_v0.2.0.json"', 1),
     ('"legacy_excel_macro_robust_candidate_v0.3.0.json"', '"excel_candidate_v0.3.0.json"', 1),
     ('"legacy_word_macro_robust_candidate_v0.3.0.json"', '"word_candidate_v0.3.0.json"', 1),
     ('"pdf_malware_candidate_v0.3.0.json"', '"pdf_candidate_v0.3.0.json"', 1)])
sub(r"tests\unit\test_monitoring\test_metrics.py",
    [('metrics.record_routing("ember_elf_candidate")',
      'metrics.record_routing("elf_candidate")', 1)])
sub(r"tests\model_lifecycle_fixtures.py",
    [('name="ember_elf_candidate",', 'name="elf_candidate",', 1)])
sub(r"tests\unit\test_datasets\test_powershell_supplemental.py",
    [('"script_candidate.sidecar.json"', '"powershell_candidate_v0.1.0.sidecar.json"', 1)])
sub(r"tests\unit\test_ml\test_script_language_routing.py",
    [('"""Language-aware routing tests for script_candidate v0.1.0.',
      '"""Language-aware routing tests for powershell_candidate v0.1.0.', 1)])

print("ALL REMAINING TEST EDITS APPLIED")
