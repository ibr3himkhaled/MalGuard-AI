import sys

p = r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14\candidate_b\extractor\extract.py"
t = open(p, encoding="utf-8").read()
t = t.replace(
    'vstr = (md.Version or "").encode("latin-1", "ignore")\n'
    '        vec[idx["md_version_len"]] = float(len(vstr))',
    'vstr = md.struct.Version or b""\n'
    '        vec[idx["md_version_len"]] = float(len(vstr))')
t = t.replace(
    'try:\n'
    '            parts = md.Version.lstrip("v").split(".")',
    'try:\n'
    '            parts = (md.struct.Version.decode("latin-1", "ignore").lstrip("v").split("."))')
t = t.replace('names = {k.lower() for k in streams}',
              'names = {k.lower() if isinstance(k, str) else k.lower() for k in streams}')
t = t.replace('def slen(key: str) -> float:\n'
              '            for k, st in streams.items():\n'
              '                if k.lower() == key.lower():\n'
              '                    return float(st.Struct.Size)\n'
              '            return 0.0',
              'def slen(key: str) -> float:\n'
              '            kb = key.encode("latin-1", "ignore")\n'
              '            for k, st in streams.items():\n'
              '                kk = k if isinstance(k, bytes) else k.encode("latin-1", "ignore")\n'
              '                if kk.lower() == kb.lower():\n'
              '                    return float(st.struct.Size)\n'
              '            return 0.0')
open(p, "w", encoding="utf-8").write(t)
print("patched")
