"""Read-only audit: inventory the production registry and routing targets."""
import json
import sys
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")
from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402

print("=== production registry models ===")
for sc in sorted(Path(r"D:\MalGuard\models").glob("*.json")):
    m = json.loads(sc.read_text(encoding="utf-8-sig"))
    print(f"{m.get('name', '?'):42s} v{m.get('version', '?'):6s} "
          f"target={m.get('target_analyzer', '?'):24s} "
          f"active={m.get('is_active')} report_only={m.get('report_only')}")

print("\n=== active per analyzer ===")
r = ModelRegistry(Path(r"D:\MalGuard\models"))
for a in sorted({m.get("target_analyzer")
                 for m in (json.loads(sc.read_text(encoding="utf-8-sig"))
                           for sc in Path(r"D:\MalGuard\models").glob("*.json"))
                 if m.get("target_analyzer")}):
    try:
        rec = r.get_active_for_analyzer(a)
        print(f"{a:28s} -> {rec.name if rec else None} "
              f"v{rec.version if rec else '-'}")
    except Exception as e:  # noqa: BLE001
        print(f"{a:28s} -> ERROR {type(e).__name__}: {e}")

print("\n=== routing table / analyzers ===")
import malguard.ml.routing as routing  # noqa: E402
names = [n for n in dir(routing) if not n.startswith("_")]
print("routing module symbols:", names[:40])
