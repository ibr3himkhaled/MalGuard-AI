import sys, time
sys.path.insert(0, r"D:\MalGuard")
sys.path.insert(0, r"D:\MalGuard\src")
from malguard.ml.powerpoint_schema import PPT_SCHEMA, PPTX_SCHEMA, PPT_SCHEMA_ID, PPTX_SCHEMA_ID, SCHEMA_SUMMARY
from malguard.ml.powerpoint_features import extract_ppt_features, extract_pptx_features, feature_vector

print("ppt features:", len(PPT_SCHEMA.feature_names), "pptx:", len(PPTX_SCHEMA.feature_names))
print("ids:", PPT_SCHEMA_ID, PPTX_SCHEMA_ID)
import json
print(json.dumps(SCHEMA_SUMMARY, indent=1))

# synthetic benign pptx
import io, zipfile
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>')
    z.writestr("ppt/presentation.xml", "<x/>")
    z.writestr("ppt/slides/slide1.xml", "<x/>")
    z.writestr("_rels/.rels", '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Target="ppt/presentation.xml" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"/></Relationships>')
pptx_bytes = buf.getvalue()

# synthetic ole ppt (real CFB header shape, invalid deep structure -> zeros path)
ole_bytes = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 2000

for name, data, branch, fn in (("pptx", pptx_bytes, "pptx", extract_pptx_features), ("ole", ole_bytes, "ppt", extract_ppt_features)):
    t = time.perf_counter()
    d = fn(data)
    v = feature_vector(data, branch)
    dt = time.perf_counter() - t
    nz = {k: val for k, val in d.items() if val}
    print(name, "vector_len:", len(v), "all_finite:", all(x == x and abs(x) != float("inf") for x in v), "took_ms:", round(dt * 1000, 1))
    print("  nonzero:", nz)

# determinism
assert extract_pptx_features(pptx_bytes) == extract_pptx_features(pptx_bytes)
assert feature_vector(pptx_bytes, "pptx") == feature_vector(pptx_bytes, "pptx")
# empty input
assert all(v == 0.0 for v in feature_vector(b"", "ppt"))
assert all(v == 0.0 for v in feature_vector(b"", "pptx"))
print("determinism + empty-input OK")
