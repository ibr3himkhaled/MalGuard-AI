# M32 Completion Report — Local EMBER Dataset Integration

1. Start HEAD: `b0a8c32` (M31). Final HEAD: `6b64f3e`.
2. Actual files found (`datasets/`): `MANIFEST.json`; subdirs `ember` (empty), `ember2024/apk` (validated, .dat arrays + JSONL), `ember2024/pdf` (validated), `ember2024/pe` (missing, 0 files), `bodmas`/`sorel`/`drebin` (missing). No `dataset/` root directory; `datasets/` is the actual dataset root.
3. Format: **B — Precomputed EMBER features (NOT original PE files)**. Binary `.dat` feature arrays + JSONL metadata (`label` binary column) + `win32_test_manifest.json`. Original PE binaries under `ember2024/pe` absent.
4. Integrity: MANIFEST validated; sha256s present; class balance 1.0 for APK (512k rows) and PDF (128k rows); partitions preserved (`_train` / `_test` JSONL + `.dat`). No duplicates/conflicts assessed from MANIFEST (no duplicate-ID reporting in manifest — out of scope for this focused check; documented as limitation).
5. Label mapping: binary (`label` column); no unlabeled category enforced in manifest; unsupported/unknown handled by admission rules.
6. Model / feature contract: `FastStringExtractor.raw_features` (77-pattern string inventory) vs EMBER `.dat` numeric arrays (`schema_id` `d0382dd831d6348a`). **Incompatible**. No conversion adapter exists; Mode B rejected without fabricated mapping.
7. Mode supported: **Mode A unsupported** (no PE files); **Mode B incompatible** (contract mismatch). No end-to-end or classifier-only claim made.
8. Real evaluation executed: **No** — authorization prerequisites missing + feature-contract mismatch.
9. Metrics: not computed (no predictions produced; would be misleading without valid contract or authorization).
10. Focused tests: `tests/unit/test_eval/test_local_ember_integration.py` 6/6 pass; M30 `test_runner_integration.py` 5/5 pass; M31 `test_dataset_admission.py` 10/10 pass; ruff clean.
11. Ruff / diff-check: clean.
12. Full suite skipped: focused eval-layer budget satisfied.
13. Protected state: DB `data/malguard.db` untouched (test uses temp DB via env); `.incident/` untouched; dataset files **not** copied into Git; no model/threshold/feature-contract changes.
14. Commit: `6b64f3e`.
15. Next concrete action: (a) Confirm feature-contract identity if Mode B ever attempted (needs documented conversion or new model interface), or (b) acquire / stage original PE samples for Mode A, or (c) accept that current MalGuard string-engine model is not directly evaluable against EMBER numeric arrays and document limitation clearly rather than inventing adapter.
