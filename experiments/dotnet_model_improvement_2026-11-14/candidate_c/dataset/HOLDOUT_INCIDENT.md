# Reserved NuGet holdout — path-collision incident (found & fixed, 2026-11-14)

## What happened

The Candidate B acquisition script (`candidate_b/external_holdout/acquire_nuget_holdout.py`)
wrote every package's TFM variants to the same output file:

```
out = OUT / f"{pkg}_{ver}" / Path(name).name      # name = "Lib.dll" for all TFMs
```

All `lib/<tfm>/<Pkg>.dll` entries of a package collapsed onto one path; the last
variant written won. The Candidate B "120-assembly holdout" was therefore
**34 unique on-disk files**, and its evaluation scored 120 manifest rows against
shared/wrong files.

## Detection

Candidate C preflight re-hashed the holdout: 86/120 manifest entries mismatched
disk content, none missing. Each disk file was verified against the official
NuGet package contents: **34/34 matched an authentic zip entry of its package**
— files were genuine NuGet assemblies, just not the entry each manifest row
claimed.

## Impact on Candidate B reported results

Recomputed on the true 120 unique assemblies (candidate_c/evaluation/
candidate_b_holdout_corrected.json):

| model | reported (defective) | corrected (120 unique files) |
|---|---:|---:|
| baseline | 0.00 % | 0.00 % (0/120) |
| candidate_a | 0.00 % | 0.00 % (0/120) |
| candidate_b1 | 21.7 % | 20.83 % (25/120) |
| candidate_b2 | 58.3 % | 52.50 % (63/120) |

All qualitative conclusions of the Candidate B report are unchanged.

## Remediation

1. Original layout archived to `dotnet_improvement/nuget_holdout_colliding_backup/`.
2. All 120 manifest entries re-extracted from api.nuget.org into
   `dotnet_improvement/nuget_holdout_v2/` with TFM-qualified filenames
   (`<tfm>__<Name>.dll`) — **120/120 SHA-256 verified** against the original
   manifest (candidate_c/dataset/holdout_rebuild_stats.json).
3. Corrected manifest: `candidate_b/external_holdout/nuget_holdout_manifest_v2.json`
   (original preserved as `..._original_colliding.json`).
4. The set remains **permanently reserved**: benign-only, never used in training.
