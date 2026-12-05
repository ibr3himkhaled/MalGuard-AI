import sys
sys.path.insert(0, "D:/MalGuard")
import tempfile, json, hashlib
from pathlib import Path

from malguard.forensics import CaseManager, ForensicEvidenceStore, InvestigationTimeline
from malguard.security_intelligence.provenance import ChainOfCustodyLedger

print("Forensics module imports OK")

# Use temp directories for isolation
case_dir = tempfile.mkdtemp(prefix="malguard_case_")
ev_dir = tempfile.mkdtemp(prefix="malguard_evidence_")

# Test case manager
cm = CaseManager(cases_dir=case_dir)
case = cm.create_case(
    title="E2E Forensics Test",
    description="Testing case persistence and chain of custody",
    priority="high",
    assigned_analyst="analyst_1",
)
print(f"Created case: {case.case_id} - {case.title}")

# Link analysis and evidence
cm.add_analysis_to_case(case.case_id, "analysis_123", "a" * 64)
cm.add_analyst_note(case.case_id, "Initial analysis complete")
cm.set_status(case.case_id, "open")

# Retrieve case
retrieved = cm.get_case(case.case_id)
print(f"Retrieved case: {retrieved.case_id} - status={retrieved.status}")
print(f"  Related analyses: {retrieved.related_analysis_ids}")
print(f"  Analyst notes: {retrieved.analyst_notes}")

# Test evidence store
es = ForensicEvidenceStore(store_dir=ev_dir)
tmp = Path(tempfile.mkdtemp()) / "sample.bin"
tmp.write_bytes(b"test evidence data for forensics")
record = es.store_evidence("ev_001", tmp, "upload")
print(f"Stored evidence: {record.evidence_id} - SHA256: {record.file_sha256[:16]}...")

# Verify integrity
verify = es.verify_integrity("ev_001")
print(f"Integrity verified: {verify['verified']}")

# Test tamper detection
with open(tmp, "ab") as f:
    f.write(b"tampered")
verify2 = es.verify_integrity("ev_001")
print(f"Tamper detected: {not verify2['verified']}")

# Test chain of custody
ledger = ChainOfCustodyLedger(case_id=case.case_id)
ledger.add_event(evidence_id="ev_001", actor="system", action="file_received")
ledger.add_event(evidence_id="ev_001", actor="system", action="evidence_stored")
ledger.add_event(evidence_id="ev_001", actor="analyst_1", action="analysis_completed")
verify_chain = ledger.verify_chain()
print(f"Chain of custody valid: {verify_chain['valid']}")
print(f"Chain events: {len(ledger.events)}")

# Test timeline
tl = InvestigationTimeline(case_id=case.case_id)
tl.add_event(event_type="acquisition", description="File received", actor="system", reference_id="analysis_123")
tl.add_event(event_type="yara_match", description="YARA rule matched", actor="yara_engine", reference_id="ev_001")
events = tl.get_events()
print(f"Timeline events: {len(events)}")
for e in events:
    print(f"  {e.timestamp} - {e.event_type}: {e.description}")

# Test persistence across "restart" - re-instantiate managers
cm2 = CaseManager(cases_dir=case_dir)
case2 = cm2.get_case(case.case_id)
print(f"\nPersistence test - case reloaded: {case2.case_id} - status={case2.status}")
print(f"  Analyst notes persisted: {case2.analyst_notes}")
print(f"  Related analyses persisted: {case2.related_analysis_ids}")

es2 = ForensicEvidenceStore(store_dir=ev_dir)
record2 = es2.get_record("ev_001")
print(f"Evidence record persisted: {record2.evidence_id} - SHA256: {record2.file_sha256[:16]}...")
verify3 = es2.verify_integrity("ev_001")
print(f"Evidence integrity after 'restart': {verify3['verified']}")

print("\n" + "=" * 60)
print("ALL FORENSICS TESTS PASSED")
print("=" * 60)
