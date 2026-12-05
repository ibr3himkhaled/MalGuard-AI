"""Read-only audit: routing coverage per file format."""
import sys
sys.path.insert(0, r"D:\MalGuard")
import malguard.ml.routing as rt  # noqa: E402

print("=== FileFormat enum ===")
for f in rt.FileFormat:
    print(f"  {f.name:28s} value={f.value}")

print("\n=== route() over synthetic format probes ===")
# route() signature check
import inspect
print("route signature:", inspect.signature(rt.route))
