import io
t = io.open(r"D:\MalGuard\tests\unit\test_ml\test_subtype_candidates.py", encoding="utf-8").read()
i = t.find('for axis in ("Trained on"')
print(t[i:i + 900])
