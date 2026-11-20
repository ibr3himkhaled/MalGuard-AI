# ruff: noqa: E501  # one-off linter-correction script
"""Truncate trailing garbage after the final valid code line of two scripts."""
import ast

FIX = {
    "scripts/mobile_v020_1.py":
        "    print(f\"  expB train_seen={c['n_expB_train_seen']} expC train_seen={c['n_expC_train_seen']}\")",
    "scripts/mobile_v020_2.py":
        'print("\\nDONE - results saved to", f"{OUT}/experiment_results.json")',
}
for name, marker in FIX.items():
    text = open(name, encoding="utf-8", errors="surrogateescape").read()
    pos = text.find(marker)
    assert pos != -1, name
    new = text[:pos + len(marker)] + "\n"
    try:
        ast.parse(new)
    except SyntaxError as e:  # noqa: PERF203
        print(name, "still unparsable:", e)
        continue
    open(name, "w", encoding="utf-8", newline="\n").write(new)
    print(name, "truncated ok")
