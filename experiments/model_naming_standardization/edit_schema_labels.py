"""Apply small text edits to production code references (naming mission)."""
from pathlib import Path

EDITS = [
    (r"D:\MalGuard\malguard\ml\ember_elf_schema.py",
     'label="ELF/Linux EMBER2024 features (ember_elf_candidate v0.2.0)"',
     'label="ELF/Linux EMBER2024 features (elf_candidate v0.2.0)"'),
    (r"D:\MalGuard\malguard\analyzers\elf\ember_analyzer.py",
     "the ~619 features expected by the\nember_elf_candidate model.",
     "the ~619 features expected by the\nelf_candidate model (formerly registered as ember_elf_candidate)."),
]

for path, old, new in EDITS:
    t = Path(path).read_text(encoding="utf-8")
    assert old in t, f"not found in {path}: {old[:60]!r}"
    Path(path).write_text(t.replace(old, new, 1), encoding="utf-8")
    print("updated", path)
