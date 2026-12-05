"""Confirm the legacy Word/Excel production path is unchanged by the PowerPoint work."""
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402

registry = ModelRegistry()
report = {}
for analyzer, expected in (("legacy_office", "excel_candidate"),
                           ("legacy_word", "word_candidate"),
                           ("legacy_powerpoint", "ppt_candidate")):
    rec = registry.get_active_for_analyzer(analyzer)
    report[analyzer] = None if rec is None else {
        "name": rec.name, "version": rec.version,
        "target_analyzer": rec.target_analyzer,
    }
    assert rec is not None, f"{analyzer} lost its active model!"
    assert rec.name == expected, f"{analyzer}: expected {expected}, got {rec.name}"

# sidecar thresholds present for all three
for name in ("excel_candidate_v0.3.0", "word_candidate_v0.3.0", "ppt_candidate_v0.1.0"):
    meta = json.loads((registry.model_dir / f"{name}.json").read_text(encoding="utf-8-sig"))
    assert isinstance(meta.get("threshold"), float), f"{name} has no threshold"

print(json.dumps(report, indent=2))
print("LEGACY_PATHS_OK")
