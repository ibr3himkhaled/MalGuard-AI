"""Inventory scan of production model sidecars."""
import hashlib
import json
from pathlib import Path

MODELS = Path(r"D:\MalGuard\models")
for meta in sorted(MODELS.glob("*.json")):
    art = meta.with_suffix(".joblib")
    try:
        j = json.loads(meta.read_text(encoding="utf-8-sig"))
    except Exception as e:
        print(meta.name, "PARSE FAIL", e)
        continue
    h = hashlib.sha256(art.read_bytes()).hexdigest()[:16] if art.exists() else "MISSING"
    prov = j.get("provenance") or {}
    print(
        f"{j.get('name')} v{j.get('version')} | "
        f"{j.get('target_analyzer')}/{j.get('supported_pe_subtypes')} | "
        f"type={j.get('model_type')} | active={j.get('is_active')} | "
        f"thr={j.get('threshold')} | prov_thr={prov.get('threshold')} | "
        f"n={len(j.get('feature_names', []))} | {h}"
    )
print("model_refresh.gen:", (MODELS / "model_refresh.gen").read_text().strip())
