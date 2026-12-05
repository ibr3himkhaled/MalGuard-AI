# MalGuard Cybersecurity Intelligence Platform — Design Doc

## Intent and Why

Transform MalGuard from a file malware detection engine into an Explainable Cybersecurity Intelligence Platform that answers not just "is this file malicious?" but also:

- What suspicious evidence exists?
- Which detection engines found it?
- What malware capabilities are indicated?
- What known threat intelligence is related?
- Which IOCs were extracted?
- Which MITRE ATT&CK techniques are supported by the evidence?
- Why did the AI/ML model make its prediction?
- How did the Risk Engine reach its assessment?
- What evidence was preserved?
- Can an analyst reproduce and verify the investigation?

## Goals

1. Add independent evidence producers: YARA, IOC extraction, MISP threat intelligence, Mandiant capa, MITRE ATT&CK mapping.
2. Add a unified evidence model that preserves provenance across all engines.
3. Add an explainable risk assessment layer that correlates evidence without double-counting.
4. Add digital forensics: case management, evidence store, chain-of-custody ledger, integrity verification.
5. Add secure worker isolation for untrusted parsers.
6. Integrate everything into the existing API, frontend, and reporting without replacing any existing component.
7. Preserve every existing model artifact, sidecar, threshold, activation state, and enforcement mode.

## Non-Goals

- Do not retrain existing ML models.
- Do not change model thresholds or enforcement modes.
- Do not merge dedicated models into one universal model.
- Do not execute uploaded malware (static analysis only).
- Do not replace existing static analyzers with external tools.
- Do not delete historical reports, dataset provenance, or model reports.
- Do not create fake YARA matches, ATT&CK detections, or model explanations.
- Do not upload user samples to external services.
- Do not disable TLS verification.

## Constraints

- All existing production candidates retain current version, artifact, schema, threshold, activation status, enforcement mode.
- New YARA, TI, IOC, ATT&CK, capa, and forensic components remain independent evidence producers.
- Risk Assessment Engine correlates results; no engine overwrites another.
- MISP integration is optional, read-only by default, offline-first.
- capa runs only in static-analysis mode on supported executable formats.
- Worker isolation uses actual OS-level controls (not just a subprocess).
- All changes uncommitted unless explicitly requested.

## Approach (adapted to existing codebase)

The user's MASTER MISSION spec (21 parts) is the approved design. This design doc adapts it to the existing MalGuard architecture rather than inventing a new one.

**Module layout** (added under `malguard/security_intelligence/`):

```
malguard/security_intelligence/
  models.py          # Unified evidence model + evidence categories
  evidence.py        # Evidence storage, provenance, deduplication
  correlation.py     # Evidence correlation, double-counting prevention
  confidence.py      # Confidence levels, mapping confidence
  risk_engine.py     # Extended risk assessment (extends existing RiskEngine)
  explanations.py    # Analyst-friendly + technical explanations
  provenance.py      # Chain-of-custody helpers
```

**New security components** (adapters around existing executors/analyzers):

```
malguard/security/yara/          # YARA engine adapter, rule manager, scanner
malguard/security/ioc/           # IOC extraction, normalization, defanging
malguard/security/threat_intelligence/  # MISP client (optional, read-only)
malguard/security/stix/          # STIX 2.1 import/export
malguard/security/attack/        # MITRE ATT&CK dataset + mapping
malguard/security/capa/          # capa runner (static mode only)
malguard/forensics/              # Case manager, evidence store, chain-of-custody
malguard/security/workers/       # Isolated worker manager with resource limits
```

**Integration points** (no existing code modified except via additive wiring):

- `malguard/execution/executor.py` → add YARA/capa/static parser dispatch to workers
- `malguard/ml/inference.py` → ML results flow into evidence model unchanged
- `malguard/risk/engine.py` → extended to consume correlated evidence (existing scoring preserved)
- `malguard/api/routes/analyze.py` → new endpoints for YARA, IOC, TI, STIX, ATT&CK, forensics, explanations
- `malguard/dashboard/routes.py` → new UI panels for evidence, YARA, IOC, TI, ATT&CK, capa, forensics

**Phases** (per user spec Part 20):

- Phase 0: Architecture discovery + this design doc
- Phase 1: Unified evidence + explainability foundation
- Phase 2: YARA engine
- Phase 3: IOC extraction
- Phase 4: MISP threat intelligence
- Phase 5: STIX 2.1
- Phase 6: MITRE ATT&CK
- Phase 7: Mandiant capa
- Phase 8: Digital forensics
- Phase 9: Worker isolation
- Phase 10: Unified UI, API, investigation reports
- Phase 11: Final regression + acceptance report

## What's Left to the Builder

- Pin YARA vs YARA-X after testing compilation against actual rules.
- Select MISP/PyMISP version compatible with current Python environment.
- Determine OS-level isolation primitives available on Windows (Job Objects) vs target deployment.
- Select STIX 2.1 library or hand-roll minimal validator.
- Determine capa CLI availability and supported formats in this environment.

## Approval Requested

This design doc adapts the user's 21-part MASTER MISSION spec to the existing MalGuard codebase. The user's spec is the approved design; this document captures how it maps to actual files and modules.

**Open question:** The spec is extremely large (21 parts, ~dozens of new modules, multiple external integrations). Should I implement all phases sequentially, or would you prefer I focus on a specific subset first (e.g., Phase 1 evidence foundation + Phase 2 YARA + Phase 3 IOC, then pause for review)?
