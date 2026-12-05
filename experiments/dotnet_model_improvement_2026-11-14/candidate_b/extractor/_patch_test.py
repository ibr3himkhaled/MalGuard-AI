import sys

p = r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14\candidate_b\extractor\extract.py"
t = open(p, encoding="utf-8").read()
t = t.replace("pe.pe.get_data", "pe.get_data")
t = t.replace("(pe.pe.PE_TYPE", "(pe.PE_TYPE")
old_root = 'md.struct.StreamCount * 0 + getattr(md.struct, "StreamsSize", 0) or 0'
t = t.replace(old_root, "md.struct.NumberOfStreams")
old_streams = 'streams = dict(md.streams.values()) if hasattr(md.streams, "values") else dict(md.streams.items())'
t = t.replace(old_streams, "streams = md.streams")
open(p, "w", encoding="utf-8").write(t)
print("patched OK")

sys.path.insert(0, r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14\candidate_b")
from schema.dotnet_metadata_v1 import FEATURE_NAMES  # noqa: E402
from extractor.extract import extract_features  # noqa: E402

data = open(r"D:\MalGuard-ResearchData\dotnet_improvement\canadian_ai_2023\Benign\Benign exe\1.exe", "rb").read()
vec, diag = extract_features(data)
print("ok:", diag["ok"], "| len:", len(vec), "| runtime:", diag.get("runtime"))
nonzero = [(FEATURE_NAMES[i], round(v, 3)) for i, v in enumerate(vec) if v != 0]
print("nonzero:", len(nonzero))
for k, v in nonzero[:30]:
    print(" ", k, v)
