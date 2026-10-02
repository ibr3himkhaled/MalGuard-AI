# PE Evaluation Readiness

**Scope:** what has actually been measured on PE inputs, and what has not.

**Verdict: not evaluation-ready.** The feature extractor is characterized and
deterministic. No malware-detection claim is supported for PE.

---

## 1. What exists

| Artifact | Contents |
| --- | --- |
| `docs/audit/evidence/m3/pe_inference_samples.json` | 12 System32 binaries, per-sample feature keys, predictions, contract diffs |
| `scripts/evaluation/collect_pe_evidence.py` | the harness that produced it |
| `scripts/ml/stamp_provenance.py` | the provenance binding for the shipped model |

The 12 samples are **clean, legitimate Microsoft binaries** from
`C:\Windows\System32`: `kernel32.dll`, `ntdll.dll`, `cmd.exe`, `shell32.dll`,
`advapi32.dll`, `user32.dll`, `ws2_32.dll`, `crypt32.dll`, and four more.

## 2. What that evidence proves

- The extractor runs on real PE images and returns contract-conformant vectors.
- Every sample satisfies the universal contract: all 55 required keys present,
  no missing required key.
- The bulk vectorization path and the shipped single-row path agree to within
  `1e-6` on sampled rows, so batching does not change a verdict.
- Extraction is **deterministic across processes**: identical vector SHA-256
  under `PYTHONHASHSEED` values `1`, `987654321`, and `31337`.

That last point is why the legacy `machine`/`subsystem` deviation was fixed at
all — it was measurable, and the measurement is preserved.

## 3. What it does not prove

- **No accuracy, precision, recall, F1, or AUC on PE.** Every sample is benign,
  so a confusion matrix is not constructible. A model that labelled all 12 as
  benign would score "perfectly" on this set.
- **No malware coverage.** Zero malicious samples.
- **No PE-specific per-format metrics.** The only per-format metrics in the
  sidecars are PDF and APK; the PE slice exists solely inside the pooled
  six-format figure, which is class C.
- **No packaging behaviour.** No obfuscation, packing, UPX, or compiler
  diversity is represented.

Presenting this set as PE validation would be a category error. It is extractor
characterization.

---

## 4. PE-specific feature concerns

Two contract features are affected by the documented deviation:

| Feature | Issue |
| --- | --- |
| `machine` | was derived from salted `hash()`; now deterministic |
| `subsystem` | same |

The consequence is precise: a model trained on legacy values cannot be exactly
reproduced for these two features, and they carry the largest material gain in
the importance ranking (**426449.4**). A PE evaluation that ignores this would
overstate reproducibility. The deviation is documented rather than patched over,
and `machine`/`subsystem` are excluded from any class-A claim.

---

## 5. What a PE evaluation would require

1. **A labelled malicious PE corpus.** None is present locally. EMBER2024's PE
   split is configured but the data is absent.
2. **A held-out split** the model never saw, with the selection leak of §2 of
   `METRIC_PROVENANCE.md` avoided — choose the model on validation data, never
   on test data.
3. **A durable harness** kept in this repository, so the numbers can be
   re-derived rather than trusted.
4. **Artifact binding**, so the evaluation provably describes the shipped
   `.joblib` and not a retrained one.
5. **Packed and obfuscated samples**, since that is where PE detection
   actually fails.

Until (1) exists, PE metrics are unavailable. The correct UI behaviour — and
the current behaviour — is to show PE as unevaluated rather than to show a
number.

---

## 6. Reproducing the evidence

```powershell
python -m scripts.evaluation.collect_pe_evidence
python -m scripts.evaluation.eval_heldout_split
```

The reproduction assertion lives in `tests/unit/test_m8_provenance.py`; the
suite fails if a stored class-A value stops matching the artifact.
