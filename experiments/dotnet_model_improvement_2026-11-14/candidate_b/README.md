# Candidate B — .NET Metadata Feature Model

## What this is

Experimental, research-only extraction, training, and evaluation code for
**Candidate B**: a .NET malware detection model built on `dotnet_metadata_v1`,
a new 96-feature static contract derived from the CLR data directory and the
.NET metadata structures (root, streams, tables, method bodies, resources).

**Nothing here is wired into production. Nothing is activated or registered.**

## Layout

- `schema/dotnet_metadata_v1.py` — feature names, order, missing-vector
  semantics, stable schema ID (`schema_id()` = 16-hex from name + ordered
  names).
- `extractor/extract.py` — `extract_features(data: bytes) -> (vec, diag)`.
  Pure static parsing via `dnfile` + `pefile`. Deterministic; fails safe to
  the documented all-zero vector on malformed input.
- `extractor/run_extraction.py` — batch extraction over the accepted 8,408
  sample corpus; writes `features/X_meta.f64` (headerless f64, row i = parent
  `features/rows.jsonl` row i; hash round-trip asserted) and
  `features/meta_rows.jsonl` (per-row ok/error, runtime, imphash, PE32+).
- `tests/test_extractor.py` — 18 determinism / fail-safe / path-independence
  checks (no sample execution).
- `splits/build_splits.py` — B-specific leakage-resistant splits: malicious
  grouped by imphash (whole group per split), benign source-stratified hash
  buckets. Writes `splits/split_manifest.jsonl` with label-confidence
  categories.
- `external_holdout/acquire_nuget_holdout.py` — benign external holdout from
  the official NuGet feed (120 CLR-validated assemblies, 0 overlap with any
  prior data). Malicious external holdout could NOT be acquired (MalwareBazaar
  requires an auth key; none authorized) — disclosed in the report.
- `candidate_b1/`, `candidate_b2/` — training scripts and frozen artifacts.
- `evaluation/` — metric suites, ablations, AMD64 slices.

## Reproduce (no samples are ever executed)

```powershell
$env:PYTHONIOENCODING = "utf-8"
D:\MalGuard\.venv\Scripts\python.exe -X utf8 `
  experiments/dotnet_model_improvement_2026-11-14/candidate_b/tests/test_extractor.py
D:\MalGuard\.venv\Scripts\python.exe -X utf8 `
  experiments/dotnet_model_improvement_2026-11-14/candidate_b/extractor/run_extraction.py
D:\MalGuard\.venv\Scripts\python.exe -X utf8 `
  experiments/dotnet_model_improvement_2026-11-14/candidate_b/splits/build_splits.py
# then, in order:
#   candidate_b1/train_b1.py  -> candidate_b2/train_b2.py
#   evaluation/ablate.py
#   evaluation/evaluate_b.py
```

Raw binaries live outside the repository in
`D:\MalGuard-ResearchData\dotnet_improvement\` and
`D:\MalGuard-ResearchData\dotnet_improvement\nuget_holdout\`. Only hashes,
manifests, and metrics are stored in Git.

## Dependencies added (research environment only)

`dnfile==0.18.0` (pip, into `.venv`) — pure-python .NET metadata parser; no
native code, no execution. Production dependencies untouched.
