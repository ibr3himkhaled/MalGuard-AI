"""Update compatibility.py rationale strings to canonical model names."""
from pathlib import Path

P = Path(r"D:\MalGuard\malguard\ml\compatibility.py")
t = P.read_text(encoding="utf-8")

pairs = [
    ('"script_candidate v0.1.0 was trained and evaluated on the "',
     '"powershell_candidate v0.1.0 (formerly script_candidate) was trained and evaluated on the "'),
    ('"legacy_excel_macro_robust_candidate v0.3.0 was trained and validated on "',
     '"excel_candidate v0.3.0 (formerly legacy_excel_macro_robust_candidate) was trained and validated on "'),
    ('"legacy_word_macro_robust_candidate v0.3.0 was trained and validated on "',
     '"word_candidate v0.3.0 (formerly legacy_word_macro_robust_candidate) was trained and validated on "'),
    ('"ember_elf_candidate trained on EMBER2024 ELF rows through the official "',
     '"elf_candidate (formerly ember_elf_candidate) trained on EMBER2024 ELF rows through the official "'),
]
for old, new in pairs:
    assert t.count(old) == 1, f"not unique/missing: {old[:60]!r}"
    t = t.replace(old, new, 1)
    print("updated:", old[:55])
P.write_text(t, encoding="utf-8")
print("compatibility.py updated")
