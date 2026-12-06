# M33 Completion Report — Authoritative Model Contract & EMBER Compatibility Resolution

1. Start HEAD: `6b64f3e`. Final: `23cf749`.
2. Traced code sources: `malguard/ml/universal_features.py` (training/inference mirror), `train_universal.py` (training source), `malguard/ml/models/*.py` (classifier inputs `NDArray[np.float64]`).
3. Critical finding (Workstream A): `FastStringExtractor.raw_features` is ONLY the `StringExtractor` subcomponent (77 patterns, M28). Full classifier input = `flatten_features()` output over `thrember.PEFeatureExtractor` (general, histogram, byteentropy, strings, sections) → flattened float64 vector.
4. Training/export consistency: `universal_features.py` docstring explicitly mirrors `train_universal.py`; `EXTRACTOR_NAME` = `thrember.PEFeatureExtractor`; `FEATURE_DTYPE` = `float64`.
5. Contract descriptor (`model_contract.py`): `thrember-0.1.0-flat-v1`; digest stable; includes complete component list; string subcomponent explicitly named; never substitutes 77-pattern for full contract.
6. EMBER2024 APK/PDF (.dat arrays, schema `d0382dd...`): **completely incompatible** with current model; not convertible without unsupported guesswork.
7. EMER original PE (`datasets/ember/` empty): Mode A unsupported locally; no conversion needed.
8. Mode B approval conditions not met (no exact feature schema identity, no matching inference interface, authorization missing).
9. Authorization prerequisites remain missing (`authorization_reference`, etc.).
10. Real evaluation executed: **No** — contract mismatch + authorization missing.
11. Focused tests: 21 passed (new contract + M30 + M31 + M32); ruff clean; `git diff --check` clean;
    DB untouched; dataset files not added; `authorization.py` untouched.
12. Next concrete action: either (a) establish documented feature-contract conversion/test for EMBER if a separate numeric-feature classifier is supported independently, or (b) accept that current MalGuard string-engine model requires `thrember` extraction and document the limitation; for valid detection-quality evidence, stage original PE files for Mode A or await authorized dataset with matching contract.
