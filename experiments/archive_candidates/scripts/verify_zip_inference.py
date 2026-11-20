import sys
from pathlib import Path as _P

REPO = _P("D:/MalGuard").resolve()
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malguard.execution.executor import AnalysisExecutor
from pathlib import Path
import json

e = AnalysisExecutor()

# Test 1: Check that the registry finds the active ZIP model
record = e.inference_service.engine.registry.get_active_for_analyzer("zip")
print("Active ZIP model:", record.name, "v", record.version)
print("  report_only:", record.provenance.get("report_only") if record.provenance else None)
print("  is_active:", record.provenance.get("is_active") if record.provenance else None)

# Test 2: Score a benign ZIP
benign = Path("E:/MalGuard_Datasets/Archive_Research/zip/benign/maven-3.9.9.zip")
result, error, outcome = e._predict_archive(str(benign), benign.name)
print()
print("Benign ZIP result:")
print("  outcome:", outcome)
print("  error:", error)
if result:
    print("  prediction:", result.prediction, "confidence:", result.confidence, "report_only:", result.report_only, "shadow:", result.shadow_prediction)

# Test 3: Score a malicious ZIP
mal_rows = []
for line in open("E:/MalGuard_Datasets/Archive_Research/zip/zip_manifest.jsonl"):
    r = json.loads(line)
    if r["label"] != "benign":
        mal_rows.append(r)
        break

mal_path = Path("E:/MalGuard_Datasets/Archive_Research/zip/malicious_high_confidence") / f"{mal_rows[0]['sha256']}_{mal_rows[0]['original_filename']}"
print()
print("Malicious ZIP:", mal_path.name)
result, error, outcome = e._predict_archive(str(mal_path), mal_path.name)
print("  outcome:", outcome)
print("  error:", error)
if result:
    print("  prediction:", result.prediction, "confidence:", result.confidence, "report_only:", result.report_only, "shadow:", result.shadow_prediction)

# Test 4: Non-archive file should be withheld
txt = Path("C:/Windows/System32/drivers/etc/hosts")
result, error, outcome = e._predict_archive(str(txt), txt.name)
print()
print("Non-archive file result:")
print("  outcome:", outcome)
print("  error:", error)

# Test 5: Check compatibility check works
from malguard.ml.compatibility import get_compatibility, is_supported
print()
print("Compatibility check:")
print("  zip supports archive:", is_supported("zip", "archive"))
print("  zip supports pe:", is_supported("zip", "pe"))
record = get_compatibility("zip")
print("  zip target_analyzer:", record.target_analyzer)
print("  zip supported_file_types:", record.supported_file_types)
