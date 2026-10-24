# M31 Dataset Candidate Assessment

Source: primary documentation (EMBER, BODMAS, SOREL-20M) reviewed 2026-10-24.
No samples downloaded; no external execution.

## Mode definitions (from M31 §2)
- Mode A (end-to-end): requires original binary files + ground-truth + production inference pipeline.
- Mode B (precomputed-feature): requires feature vectors matching current feature-contract version/digest exactly.

## Candidates

### EMBER / EMBER2024
- Source: Endgame/emoji (EMBER 2017/2018); Kaggle / endpoint.io (EMBER2024).
- Use: PE malware detection benchmark.
- Representations: raw PE binaries + precomputed feature vectors (LIEF-derived, 2351 dims + histograms).
- Original binaries: yes for both classes (malicious from VirusTotal, benign curated).
- Precomputed features: yes; feature schema documented.
- Feature-contract compatibility: **partial / unverified** — EMBER features are LIEF-based numeric; MalGuard uses `FastStringExtractor.raw_features` (string-pattern contract, 77-pattern inventory from M28). Schema identity not established; dimensions/types differ.
- Label schema: binary (malicious/benign). Clear mapping.
- Size: ~1.1M (EMBER 2018); EMBER2024 larger.
- Sampling: time-windowed by date of first appearance.
- Duplicates/family contamination: documented; family-level duplicates present; time-split required.
- License/terms: research-use / Kaggle terms; attribution required; redistribution restricted by source terms. Not auto-authorized.
- Registration/access: EMBER 2018 download via endpoint.io (request/compliance); EMBER2024 via Kaggle (account + terms).
- Suitability: Mode A possible with binaries; Mode B **rejected** without confirmed feature-contract identity / conversion test.
- Status: **Not authorized; pending feature-contract verification + access approval + authorization_ref + split_digest.**

### BODMAS
- Source: Bytecode / open dataset papers (BODMAS: A Dataset ...).
- Use: Windows PE malware classification.
- Representations: raw PE binaries + feature vectors (PE-file-header/static features).
- Original binaries: yes.
- Precomputed features: partial (not a single standardized feature matrix comparable to EMBER's numeric schema).
- Feature-contract compatibility: **unverified / likely incompatible** — different static-feature set; no mapping to string-pattern contract.
- Label schema: binary (malicious/benign) with family annotations.
- Size: ~100k+ samples.
- Sampling: time-windowed.
- License/terms: research / academic; attribution; no automatic commercial authorization.
- Access: public download / request depending on mirror; terms must be recorded.
- Suitability: Mode A possible; Mode B rejected.
- Status: **Not authorized; pending access + authorization_ref + feature-contract verification (if Mode B attempted).**

### SOREL-20M
- Source: Sophos (SOREL-20M dataset).
- Use: large-scale PE malware dataset.
- Representations: primarily metadata + labels; binary access restricted / not always redistributed.
- Original binaries: often unavailable; metadata-rich rather than file-rich.
- Precomputed features: limited / proprietary format.
- Feature-contract compatibility: **unknown / incompatible** — no documented mapping to MalGuard feature contract.
- Label schema: binary with family/detail metadata.
- Size: ~20M records (mostly metadata).
- License/terms: Sophos research dataset; access by request; strict usage terms; attribution required.
- Access: registration + approval; not automatic.
- Suitability: Mode A unlikely (binary availability limited); Mode B unsupported.
- Status: **Not authorized; access approval required; not compatible with current inference contract without further evidence.**

### Already-configured dataset
- Project contains only `DEMO_SYNTHETIC_MANIFEST` (explicit synthetic = true; label_evidence absent or synthetic-only).
- Status: synthetic-only; not a real-world labeled dataset.

## Compatibility-check conclusion (M31 §5)
- Mode A compatible with EMBER/BODMAS if binaries acquired and feature-contract unchanged.
- Mode B rejected for all candidates until exact feature schema, ordering, types, dimensions, and digest are verified against current `FeatureContract`.
- No foreign feature schema should be silently mapped.

## Admission workflow next steps
1. Operator selects candidate (recommended: EMBER raw-file for Mode A due to binary availability and documentation).
2. Record admission with source, terms, intended mode (Mode A), authorization_ref placeholder.
3. Verify feature-contract identity if Mode B attempted (separate conversion test required; do not reuse Mode A adapter).
4. Obtain `authorization_ref` / external approval.
5. Provide `model_artifact_digest`, `split_digest`, `label_provenance`, `origin_source`, `structural_evidence`.
6. Stage dataset; verify manifest; detect duplicates; confirm digest; run preflight.
7. Only when `authorization.authorized` is true (with prerequisites met + external approval), execute real evaluation.

## Outcome (M31 §10)
**Outcome C — Access / authorization missing.** No authorized real-world dataset available; compatibility verified only at metadata level; preflight code delivered; real evaluation blocked by missing prerequisites (authorization_reference, label_provenance, origin_source, structural_evidence, split_digest, external_approval, model_artifact_digest).
