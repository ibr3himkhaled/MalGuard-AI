"""End-to-end test of the SecurityIntelligenceService.

Tests the full analysis pipeline: YARA scan, IOC extraction, capa capability
analysis, ATT&CK mapping, evidence correlation, double-counting prevention,
extended risk assessment, and explainable AI.

Uses harmless synthetic fixtures only - no real malware is used or executed.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, "D:/MalGuard")
sys.path.insert(0, "D:/MalGuard/tests/unit/test_validation")

from pathlib import Path
from malguard.security_intelligence.pipeline import SecurityIntelligenceService
from test_pe_validator import build_valid_pe


def build_test_pe() -> bytes:
    """Build a harmless PE test fixture."""
    return build_valid_pe(num_sections=2, opt_size=0xF0, machine=0x8664)


def main() -> None:
    svc = SecurityIntelligenceService()

    # Build a harmless PE fixture
    pe_bytes = build_test_pe()
    file_sha256 = hashlib.sha256(pe_bytes).hexdigest()
    tmp = Path("D:/MalGuard/experiments/security_intelligence/operational_verification/e2e_test_pe.exe")
    tmp.write_bytes(pe_bytes)

    print("=" * 70)
    print("END-TO-END SECURITY INTELLIGENCE TEST")
    print("=" * 70)
    print(f"File: {tmp.name} ({len(pe_bytes)} bytes)")
    print(f"SHA-256: {file_sha256}")
    print()

    result = svc.analyze(
        analysis_id="e2e_test_001",
        file_sha256=file_sha256,
        file_type="pe",
        storage_path=str(tmp),
        features={},
        ml_result=None,
        baseline_risk_result=None,
    )

    # Print engine verdicts
    print("\n--- Engine Verdicts ---")
    for name, v in result.engine_verdicts.items():
        print(f"  {name}: status={v.status}, evidence_count={v.evidence_count}, error={v.error}")

    # Print extended risk
    er = result.extended_risk
    print("\n--- Extended Risk Assessment ---")
    print(f"  Enforcement: {er.enforcement_state}")
    print(f"  Severity: {er.severity}")
    print(f"  Confidence: {er.confidence}")
    print(f"  Evidence coverage: {er.evidence_coverage}")
    print(f"  Baseline score: {er.baseline_score}")
    print(f"  Evidence score: {er.evidence_score}")
    print(f"  Combined score: {er.combined_score}")
    print(f"  Score basis: {er.score_basis}")
    print(f"  Limitations: {er.limitations}")

    # Print evidence summary
    ev = result.evidence_store
    print(f"\n--- Evidence ---")
    print(f"  Total evidence: {ev.count()}")
    by_engine = {}
    for e in ev.all():
        by_engine.setdefault(e.engine, 0)
        by_engine[e.engine] += 1
    for engine, count in sorted(by_engine.items()):
        print(f"  {engine}: {count} evidence items")

    # Print per-engine details
    for e in ev.all():
        print(f"  [{e.engine}] {e.finding_type}: {e.description[:60]} (severity={e.severity}, confidence={e.confidence.value})")

    # Print model explanation
    me = result.model_explanation
    print(f"\n--- Model Explanation (Layer A) ---")
    print(f"  Available: {me.available}")
    print(f"  Method: {me.method}")
    print(f"  Reason: {me.reason}")
    print(f"  Top positive: {[f.feature_name for f in me.top_positive[:3]]}")
    print(f"  Top negative: {[f.feature_name for f in me.top_negative[:3]]}")

    # Print security explanation
    se = result.security_explanation
    print(f"\n--- Security Explanation (Layer B) ---")
    print(f"  Summary: {se.summary}")
    print(f"  Technical summary: {se.technical_summary}")
    print(f"  Findings: {len(se.findings)}")
    print(f"  Limitations: {se.limitations}")
    print(f"  Missing evidence: {se.missing_evidence}")

    # Print runtime
    print(f"\n--- Runtime ---")
    print(f"  Total runtime: {result.runtime_ms:.1f} ms")
    print(f"  Limitations: {result.limitations}")

    # Assertions
    assert result.engine_verdicts, "No engine verdicts"
    assert er is not None, "No extended risk assessment"
    assert er.severity in ("critical", "high", "medium", "low", "informational")
    assert not hasattr(er, "verdict"), "extended risk must not carry a system verdict"
    assert er.combined_score is not None
    assert ev.count() > 0, "No evidence collected"
    assert me is not None, "No model explanation"
    assert se is not None, "No security explanation"

    print("\n" + "=" * 70)
    print("ALL END-TO-END ASSERTIONS PASSED")
    print("=" * 70)


if __name__ == "__main__":
    main()
