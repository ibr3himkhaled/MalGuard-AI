import sys

p = r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14\candidate_b\extractor\extract.py"
t = open(p, encoding="utf-8").read()
old = """            vec[idx["asm_flags"]] = float(row.Flags.value if hasattr(row.Flags, "value") else row.Flags)
            vec[idx["asm_hashalg"]] = float(row.HashAlgId.value if hasattr(row.HashAlgId, "value") else row.HashAlgId)"""
new = """            # ClrAssemblyFlags exposes named booleans; encode them numerically
            _f = row.Flags
            _enc = 0
            for bit, name in enumerate((
                    "afPublicKey", "afPA_None", "afPA_MSIL", "afPA_x86",
                    "afPA_IA64", "afPA_AMD64", "afPA_Specified",
                    "afEnableJITcompileTracking", "afDisableJITcompileOptimizer",
                    "afRetargetable")):
                if getattr(_f, name, False):
                    _enc |= 1 << bit
            vec[idx["asm_flags"]] = float(_enc)
            vec[idx["asm_hashalg"]] = float(int(row.HashAlgId))"""
assert old in t
t = t.replace(old, new)
open(p, "w", encoding="utf-8").write(t)
print("patched")
