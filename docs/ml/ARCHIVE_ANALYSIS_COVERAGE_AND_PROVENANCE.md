# Archive Analysis Coverage, Provenance and Engine Limits

This document describes the actual behavior of archive analysis in MalGuard AI.
It is written for analysts reading an archive result and for maintainers changing
the archive pipeline. Nothing here documents planned capabilities as shipped.

## Scope of archive inspection

Archives are inspected statically and never executed. The archive analyzer and
the five dedicated archive-format feature extractors (`zip`, `rar`, `7zip`,
`tar`, `gzip`) perform a **bounded metadata walk** under `ArchiveBudget`:

- container identification from magic bytes (not the extension alone);
- member enumeration: names, directories, declared sizes, links, PAX/GNU long
  names, sparse-file markers and archive nesting names;
- unsafe-path, duplicate-name, executable/script-name and suspicious-filename
  observations;
- declared entry, total-uncompressed-size, compression-ratio, depth and
  wall-clock budget checks.

The walk is one inspection level deep. Nested archives are counted by name and
never expanded. TAR members are read from the stream; no archive is extracted
to a filesystem directory, no member is executed, and no member payload is
recursively unpacked or scanned as a member.

Consequences that every result surface must preserve:

- **Structural validation is not content inspection.** `validated` means the
  header walk completed and every enumerated member path is safe. It does not
  mean member payloads were read, that an archive is malware-free, or that the
  bytes are cryptographically verified.
- **Member content coverage is explicit and partial.** `Archive member contents
  were not recursively unpacked or scanned as members` is recorded in the
  security limitations, the finding-evidence limitations, and the format
  capability panel. The Evidence coverage panel displays `Member contents: not
  inspected (metadata-only walk; no recursive unpacking)` for archives.
- **YARA scans only the outer uploaded file.** `YaraScanner` never recursively
  extracts archive members (`scan_archives_recursively = False`), so no YARA
  finding is attributed to an archive member.
- A truncated or malformed TAR archive (body read error or bad header) sets
  `limits_truncated = true` with a `*_read_error` reason and makes structural
  validation `indeterminate`; it is never validated as a complete container.
  Escaping symlink/hardlink targets are counted as unsafe paths and make the
  container `invalid`; link targets are never followed.
- An empty all-zero TAR has no `ustar` header to recognize and is not validated
  as a complete archive.

## YARA size limit and engine states

YARA's outer-file limit is `YaraScanConfig.max_file_size_bytes` (50 MiB =
52,428,800 bytes). It is a deliberate resource policy, not an execution
failure. When an upload exceeds it, YARA reports:

- `status = "skipped_size_limit"`;
- an error naming the file size and configured limit;
- no matches and no evidence.

`skipped_size_limit` is a dedicated `EngineStatus`. It remains in the
applicable-and-configured engine denominator and is **not** counted as a
completed scan, so coverage is partial (for example, 1 of 2 configured engines
completed when IOC completed and YARA was size-skipped). Unsupported inputs
(CAPA on archives), not-applicable engines (ATT&CK without capability input)
and not-configured integrations (MISP) are excluded from that denominator and
reported separately. A size-limit skip is never rendered as
`completed_no_findings` and never counted as a success.

## Extraction provenance and feature diagnostics

Archive analysis has two distinct feature vectors and must not conflate their
provenance:

1. **Generic archive analyzer vector** (`malguard/analyzers/archive/features.py`):
   17 keys such as `num_files`, `num_dirs`, `unsafe_path_count` and the dormant
   `max_nested_depth` reserve. The walk never descends more than one level, so
   `max_nested_depth` is always recorded in `default_value_names` as a
   **policy-filled** value, not a measurement. Its extraction envelope therefore
   reports `status = partial` with `max_nested_depth` named.
2. **Dedicated archive model-input vector** (`malguard/ml/archive_*_features.py`):
   one 19–23-key contract per archive format (19 for TAR). The worker builds it
   in `secondary_features._archive` and records its own `ExtractionRecord`
   envelope under `secondary.archive.extraction_provenance`. When the walk is
   readable and untruncated, all contract keys are genuinely measured and the
   envelope is `complete` with no policy fills.

Feature diagnostics (`feature_diagnostics`) describe the vector the routed
model actually scored: the dedicated format vector and its contract. Its
`model_input_status`, `measured_count`, `policy_filled_count`, `missing_count`
and warnings are derived from that vector's own extraction envelope. The
primary analyzer's `extraction_provenance` remains in the evidence envelope and
continues to name its own policy fills. Risk coverage reports
`static_extraction` from the primary envelope and `model_input` from the model
input envelope, so a fully measured TAR input can be `model_input = complete`
while generic `static_extraction = partial` due to `max_nested_depth`.

A policy-filled feature is never counted as measured. A policy-filled feature
that is part of the model contract is counted in `policy_filled_count` with its
reason/value detail and reduces `measured_count`; a policy fill outside the
model contract is not a model-input fill and is not counted there.

## Completeness, risk and advisory ML

- `overall_evidence_completeness` is `partial` when engine execution is not full
  (for example YARA size-skipped), when static extraction is partial
  (`max_nested_depth` policy fill), or when structural validation is not
  validated. `analysis_complete` requires full engine execution, complete static
  extraction and validated structure together. Archive analyses additionally
  remain `partial` / `analysis_complete = false` while member contents are not
  inspected, even when the bounded metadata walk completed.
- A zero static risk score is a static-score classification only. It is not a
  clean verdict; the UI and PDF state that absence of findings is not proof of
  safety. Archive member content remains uninspected by policy.
- Archive ML predictions are report-only. Model confidence never enters the
  authoritative static risk score, never changes `authoritative_score` /
  `score_basis`, and is marked advisory; `combined_score` remains diagnostic.

## SHAP explanation availability

Local SHAP explanations are verified for additivity against the model's own
output before shown. For scikit-learn tree/forest classifiers, TreeExplainer
returns probability-space contributions, so the verifier compares them with
`predict_proba` and records `unit = probability`. XGBoost/LightGBM/linear
margin models remain on their raw-margin (`log_odds`) scale. If verification
fails, or the explainer/model pair is unsupported, the explanation is refused
with a reason (and the prediction remains available); the additivity check is
never disabled and no substitute attribution is fabricated.
