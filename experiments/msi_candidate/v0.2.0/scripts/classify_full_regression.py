"""Classify full-project pytest failures against the recorded pre-existing baseline.

This script is evidence tooling for the MSI v0.2.0 mission.  It does not run
tests.  It reads the JUnit XML produced by the full-suite regression run and
compares failing test keys with the failure IDs recorded in the Office
dedicated-candidates triage, which predates the MSI work.
"""

from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
FULL_XML = ROOT / "experiments/msi_candidate/v0.2.0/regression/full_suite.xml"
BASELINE = (
    ROOT
    / "experiments/office_dedicated_candidates/reports/full_regression_final_failed_ids.json"
)
OUT = ROOT / "experiments/msi_candidate/v0.2.0/regression/failure_classification.json"
if len(sys.argv) > 1:
    FULL_XML = Path(sys.argv[1]).resolve()
    OUT = FULL_XML.with_name("failure_classification_after_fixes.json")


def baseline_key(node_id: str) -> str:
    parts = node_id.split("::")
    if len(parts) >= 3:
        return f"{parts[-2]}::{parts[-1]}"
    return parts[-1]


def testcase_key(classname: str, name: str) -> str:
    parts = classname.split(".")
    cls = parts[-1] if parts and parts[-1][:1].isupper() else ""
    return f"{cls}::{name}" if cls else name


#: Failures that are not in the Office-mission baseline but are also unrelated
#: to MSI.  They are working-tree APK defects that predate this mission: the
#: apktool subprocess crashes with Windows status 0xC0000409, and the APK
#: v0.3.0 deployment lives under ``experiments/`` while the production
#: ``models/`` directory has no APK artifact.  No MSI code path is involved.
UNRELATED_APK_WORKING_TREE = {
    "test_apktool_extract_produces_4561_vector": "apktool subprocess crashed (0xC0000409)",
    "test_apktool_vector_binary_values": "apktool subprocess crashed (0xC0000409)",
    "test_apktool_tokens_follow_lamda_naming": "apktool subprocess crashed (0xC0000409)",
    "test_apktool_temporary_dir_cleanup": "apktool subprocess crashed (0xC0000409)",
    "test_apktool_find_more_tokens_than_androguard": "apktool subprocess crashed (0xC0000409)",
    "TestRealFileRegression::test_real_apk_keeps_production_inference": (
        "APK v0.3.0 sidecar/artifact are under experiments/, not the production "
        "models/ directory; no MSI code path is involved"
    ),
}


def main() -> int:
    if not FULL_XML.exists():
        print(f"missing JUnit XML: {FULL_XML}", file=sys.stderr)
        return 2
    baseline_ids = json.loads(BASELINE.read_text(encoding="utf-8"))
    baseline_keys = {baseline_key(item): item for item in baseline_ids}

    root = ET.parse(FULL_XML).getroot()
    counts = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    failed: list[dict[str, str]] = []
    seen_keys: set[str] = set()
    for case in root.iter("testcase"):
        counts["tests"] += 1
        classname = case.attrib.get("classname", "")
        name = case.attrib.get("name", "")
        bad = case.find("failure")
        if bad is None:
            bad = case.find("error")
        if bad is not None:
            counts["failures" if bad.tag == "failure" else "errors"] += 1
            key = testcase_key(classname, name)
            seen_keys.add(key)
            failed.append(
                {
                    "classname": classname,
                    "name": name,
                    "key": key,
                    "baseline_nodeid": baseline_keys.get(key, ""),
                }
            )
        elif case.find("skipped") is not None:
            counts["skipped"] += 1

    pre_existing = [row for row in failed if row["baseline_nodeid"]]
    unrelated = [
        row
        for row in failed
        if not row["baseline_nodeid"] and row["key"] in UNRELATED_APK_WORKING_TREE
    ]
    new = [
        row
        for row in failed
        if not row["baseline_nodeid"] and row["key"] not in UNRELATED_APK_WORKING_TREE
    ]
    for row in unrelated:
        row["unrelated_reason"] = UNRELATED_APK_WORKING_TREE[row["key"]]
    fixed = sorted(set(baseline_keys) - seen_keys)

    payload = {
        "generated_for": "msi_candidate v0.2.0 full-project regression classification",
        "full_suite_xml": str(FULL_XML.relative_to(ROOT)),
        "baseline_source": str(BASELINE.relative_to(ROOT)),
        "counts": counts,
        "actual_failed": len(failed),
        "pre_existing_failure_count": len(pre_existing),
        "unrelated_apk_working_tree_failure_count": len(unrelated),
        "unrelated_apk_working_tree_failures": unrelated,
        "new_failure_count": len(new),
        "new_failures": new,
        "pre_existing_failures": pre_existing,
        "baseline_failures_that_now_pass": fixed,
        "baseline_failures_that_now_pass_count": len(fixed),
        "note": (
            "Matching is by class-and-function key because JUnit XML does not "
            "record pytest node paths.  Parametrised identifiers include their "
            "parameter suffix.  APK working-tree failures are reported "
            "separately; they are not MSI regressions."
        ),
    }
    OUT.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                k: payload[k]
                for k in (
                    "counts",
                    "actual_failed",
                    "pre_existing_failure_count",
                    "unrelated_apk_working_tree_failure_count",
                    "new_failure_count",
                    "baseline_failures_that_now_pass_count",
                )
            },
            indent=2,
        )
    )
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
