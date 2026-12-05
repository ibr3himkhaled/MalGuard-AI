"""Apply the remaining test edits (round 3)."""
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

sub(r"tests\integration\test_win64_metrics_process_scope.py",
    [('worker_b.ask("record_routing", model_family="ember_elf_candidate")',
      'worker_b.ask("record_routing", model_family="elf_candidate")', 1)])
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
