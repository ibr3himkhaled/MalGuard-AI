# MalGuard — three-algorithm route coverage

- Generated (UTC): 2026-11-21T14:35:15Z
- Scope: the **historical 18-route run**. On 2026-12-13 the APK and PowerShell
  candidates became first-class routes, so the live matrix is now 20 routes × 3
  algorithms = 60 cells (56 with a registered candidate: APK and PowerShell each
  have only an XGBoost candidate). The figures below are still the record of this
  run and are not rewritten.
- Selection policy: `2.0.0`
- Source of truth: on-disk model sidecars and the active selection policy, read through `malguard.ml.unified_matrix.build_matrix()` (the same function that feeds `/api/v1/models/matrix` and the GUI). No figure below is typed by hand.
- Every figure is a recorded measurement. Missing evidence is shown as missing, never derived or filled in.

## A. Canonical inventory

The authoritative production registry holds **18 routes**. Every route is retained: none was removed, merged, renamed, hidden, retired, excluded or downgraded to satisfy a historical figure.

| # | Route | File type |
|---|---|---|
| 1 | `docm_ooxml` | ooxml |
| 2 | `docx_ooxml` | ooxml |
| 3 | `elf` | elf |
| 4 | `gzip` | archive |
| 5 | `legacy_office` | legacy_office |
| 6 | `legacy_powerpoint` | legacy_office |
| 7 | `legacy_word` | legacy_office |
| 8 | `msi` | msi |
| 9 | `pdf` | pdf |
| 10 | `pe` | pe |
| 11 | `powerpoint_ooxml` | ooxml |
| 12 | `rar` | archive |
| 13 | `sevenzip` | archive |
| 14 | `tar` | archive |
| 15 | `win64` | pe |
| 16 | `xlsm_ooxml` | ooxml |
| 17 | `xlsx_ooxml` | ooxml |
| 18 | `zip` | archive |

## B. Coverage matrix

One cell exists for every route × primary family. `selected` marks the candidate the policy currently resolves for inference; all other trained cells remain available for explicit selection and comparison.

| Route | LightGBM | Random Forest | XGBoost |
|---|---|---|---|
| `docm_ooxml` | TRAINED<br>docm_ooxml_lightgbm_unified_candidate v1.0.0 | TRAINED<br>docm_ooxml_random_forest_unified_candidate v1.0.0 | TRAINED<br>docm_ooxml_xgboost_unified_candidate v1.0.0 |
| `docx_ooxml` | TRAINED<br>docx_ooxml_lightgbm_unified_candidate v1.0.0 | TRAINED<br>docx_ooxml_random_forest_unified_candidate v1.0.0 | **selected**<br>docx_candidate v0.1.0 |
| `elf` | TRAINED<br>elf_lightgbm_unified_candidate v1.0.0 | **selected**<br>elf_random_forest_unified_candidate v1.0.0 | TRAINED<br>elf_xgboost_unified_candidate v1.0.0 |
| `gzip` | TRAINED<br>gzip_lightgbm_unified_candidate v1.0.0 | **selected**<br>gzip_random_forest_unified_candidate v1.0.0 | TRAINED<br>gzip_xgboost_unified_candidate v1.0.0 |
| `legacy_office` | **selected**<br>legacy_office_lightgbm_unified_candidate v1.0.0 | TRAINED<br>legacy_office_random_forest_unified_candidate v1.0.0 | TRAINED<br>legacy_office_xgboost_unified_candidate v1.0.0 |
| `legacy_powerpoint` | **selected**<br>ppt_candidate v0.1.0 | TRAINED<br>legacy_powerpoint_random_forest_unified_candidate v1.0.0 | TRAINED<br>legacy_powerpoint_xgboost_unified_candidate v1.0.0 |
| `legacy_word` | **selected**<br>legacy_word_lightgbm_unified_candidate v1.0.0 | TRAINED<br>legacy_word_random_forest_unified_candidate v1.0.0 | TRAINED<br>legacy_word_xgboost_unified_candidate v1.0.0 |
| `msi` | TRAINED<br>msi_lightgbm_unified_candidate v1.0.0 | TRAINED<br>msi_random_forest_unified_candidate v1.0.0 | **selected**<br>msi_candidate v0.2.0 |
| `pdf` | TRAINED<br>pdf_lightgbm_unified_candidate v1.0.0 | TRAINED<br>pdf_random_forest_unified_candidate v1.0.0 | **selected**<br>pdf_xgboost_unified_candidate v1.0.0 |
| `pe` | TRAINED<br>pe_lightgbm_unified_candidate v1.0.0 | TRAINED<br>pe_random_forest_unified_candidate v1.0.0 | **selected**<br>win32_candidate v0.3.0 |
| `powerpoint_ooxml` | **selected**<br>pptx_candidate v0.6.0 | TRAINED<br>powerpoint_ooxml_random_forest_unified_candidate v1.0.0 | TRAINED<br>powerpoint_ooxml_xgboost_unified_candidate v1.0.0 |
| `rar` | **selected**<br>rar_lightgbm_unified_candidate v1.0.0 | TRAINED<br>rar_random_forest_unified_candidate v1.0.0 | TRAINED<br>rar_xgboost_unified_candidate v1.0.0 |
| `sevenzip` | **selected**<br>sevenzip_lightgbm_unified_candidate v1.0.0 | TRAINED<br>sevenzip_random_forest_unified_candidate v1.0.0 | TRAINED<br>sevenzip_xgboost_unified_candidate v1.0.0 |
| `tar` | TRAINED<br>tar_lightgbm_unified_candidate v1.0.0 | **selected**<br>tar_random_forest_unified_candidate v1.0.0 | TRAINED<br>tar_xgboost_unified_candidate v1.0.0 |
| `win64` | TRAINED<br>win64_lightgbm_unified_candidate v1.0.0 | TRAINED<br>win64_random_forest_unified_candidate v1.0.0 | **selected**<br>win64_candidate v0.3.0 |
| `xlsm_ooxml` | TRAINED<br>xlsm_ooxml_lightgbm_unified_candidate v1.0.0 | TRAINED<br>xlsm_ooxml_random_forest_unified_candidate v1.0.0 | **selected**<br>xlsm_candidate v0.1.0 |
| `xlsx_ooxml` | **selected**<br>xlsx_ooxml_lightgbm_unified_candidate v1.0.0 | TRAINED<br>xlsx_ooxml_random_forest_unified_candidate v1.0.0 | TRAINED<br>xlsx_ooxml_xgboost_unified_candidate v1.0.0 |
| `zip` | TRAINED<br>zip_lightgbm_unified_candidate v1.0.0 | **selected**<br>zip_random_forest_unified_candidate v1.0.0 | TRAINED<br>zip_xgboost_unified_candidate v1.0.0 |

- Complete cells: **54** (= 18 routes × 3 algorithms)
- Cells with a trained candidate: **54**
- Automatically selected cells: **17**
- Explicit no-candidate states: **0**
- Legacy baselines retained for reference only: Logistic Regression

Cell state vocabulary: `SELECTED`, `VALIDATED`, `TRAINED`, `INSUFFICIENT_EVIDENCE`, `INSUFFICIENT_DATA`, `INCOMPATIBLE`, `TRAINING_FAILED`, `UNAVAILABLE`. States actually present in this run: `SELECTED`, `TRAINED`. No cell is fabricated to fill a gap.

## C. Model statistics (definitions and recorded values)

All figures are validation-split measurements from each cell's own recorded training run. Test metrics are stored separately in the CSV and never influence selection.

- **accuracy** — correct predictions / total. Sensitive to class imbalance.
- **balanced_accuracy** — mean recall across classes; robust to imbalance.
- **precision** — true positives / predicted positives.
- **recall** — true positives / actual positives (malware caught).
- **f1** — harmonic mean of precision and recall.
- **macro_f1** — unweighted mean F1 across classes.
- **mcc** — Matthews correlation coefficient; +1 perfect, 0 chance. Used as the primary tie-break.
- **roc_auc** / **pr_auc** — ranking quality across thresholds.
- **false_positive_rate** — benign files wrongly flagged; gated at selection time.
- **false_negative_rate** — malware missed.

| Statistic | Cells with value | Mean |
|---|---:|---:|
| accuracy | 54 | 0.9450 |
| balanced_accuracy | 51 | 0.8745 |
| precision | 54 | 0.9217 |
| recall | 54 | 0.9025 |
| f1 | 54 | 0.9057 |
| macro_f1 | 47 | 0.8700 |
| mcc | 54 | 0.7766 |
| roc_auc | 54 | 0.9561 |
| pr_auc | 54 | 0.9495 |
| false_positive_rate | 54 | 0.1449 |
| false_negative_rate | 54 | 0.0975 |

Per-route and per-algorithm values, sample counts, dataset/split/schema fingerprints and artifact digests are in `MALGUARD_ROUTE_ALGORITHM_COMPARISON.csv`.

## D. Dataset limitations and honest reporting

The corpus behind each route is bounded and recorded; scarcity is documented rather than used to omit a route or an algorithm.

- Several routes have severe class imbalance. Where a held-out split contains very few benign or malicious samples, recall and false-positive rate are unstable and macro-F1/MCC are the more meaningful measures.
- A route whose every candidate fails the false-positive gate is left with no enforced selection — an explicit unavailable/insufficient-evidence state, not a silent gap.
- Metrics are split-specific. Cross-route metric comparison is not meaningful because each route has its own population; figures are reported per route and algorithm only.
- PE and Win64 candidates use the genuine EMBER2024 row halves and bind to the registered 2,568-column EMBER contract; they are distinct from the legacy 373-column engineered `pe` contract and are declared compatible explicitly.
- Archive candidates are trained in the registered per-format contract order; a name-order mismatch would be a schema change and is refused rather than silently permuted.
- Report-only candidates do not change production enforcement. Their scores are recorded as shadow verdicts; the enforcing model for every route is unchanged.

Cell-specific limitations recorded by the training run:

- `pe` / XGBoost: ['no independent external holdout was measured for this candidate', 'the evaluation report and manifest are in-repo but the corpus itself is external by necessity (tens of GB); its digest is recorded']
- `msi` / XGBoost: ['metrics are training-time measurements on one small recorded split; not independently reproduced', 'benign source (WinGet) and malicious source (MalwareBazaar/external) are perfectly correlated with the label', 'only 60 primary benign samples are inside the production <=50 MiB serving envelope', '97-feature contract is low-cardinality: 124 distinct vectors for 187 binaries', 'two cross-label feature-vector collisions make some test errors irreducible', 'no probability calibration; validation support is 28 samples', 'large (>50 MiB) verified samples are outside the production upload cap and were not used for fitting or primary metrics']
- `legacy_powerpoint` / LightGBM: ['metrics recorded at registration time; never independently reproduced']
- `powerpoint_ooxml` / LightGBM: ['metrics recorded at registration time; never independently reproduced']
- `docx_ooxml` / XGBoost: ['metrics are training-time measurements on the recorded split; not independently reproduced', 'source labels are corpus/directory derived, not per-sample AV ground truth', 'benign population is dominated by CIC template families and synthetic NapierOne documents; real-world benign diversity is limited', 'held-out malicious support is small (4 rows), so recall has a wide confidence interval']
- `xlsm_ooxml` / XGBoost: ['metrics are training-time measurements on the recorded split; not independently reproduced', 'source labels are corpus/directory derived, not per-sample AV ground truth', 'only 20 benign XLSM files exist locally; benign false-positive rate has a wide confidence interval', 'XLM-only macro sheets are routed here by structural macro evidence, not by extension']
- `win64` / XGBoost: ['no independent external holdout was measured for this candidate', 'the corpus is external by necessity; its digest is recorded in-repo', 'the candidate is experimental and inactive']

## E. Implementation summary

- `malguard/ml/training/route_datasets.py` — all 18 routes map to genuine, read-only feature datasets; no fabricated rows.
- `malguard/ml/training/unified_route_trainer.py` — reproducible per-route, per-algorithm training with frozen report-only sidecars and complete provenance.
- `malguard/ml/unified_matrix.py` — the authoritative 18 × 3 matrix, with artifact presence and limitations surfaced to the GUI.
- `malguard/api/routes/models.py` — `/matrix`, `/algorithms`, explicit `POST /selection/{route}/algorithm` and `GET /candidates/{name}/{version}/verify`; no silent substitution or fallback.
- `malguard/ml/registry/model_registry.py` — incumbent active-model lookup made deterministic so adding comparison candidates cannot change the served model.
- `malguard/security/access_control.py` — the two new admin endpoints added to the deny-by-default policy.
- `malguard/ml/ember_pe_schema.py` and `malguard/ml/training/route_datasets.py` — EMBER PE compatibility and archive column order corrected so all 54 candidates bind to their registered contracts.
- `frontend/src/pages/Models.tsx` — backend-driven matrix with explicit Select/Verify controls and truthful feedback.

## F. Testing results

Verified on this build (all commands run from the repository root with `PYTHONPATH=D:\MalGuard`):

- `test_three_algorithm_coverage.py`, `test_matrix_api.py`, `test_unified_matrix.py` and the selection/OOXML/PowerPoint/subtype/office regression suites: **all green**.
- New 54-combination suite `tests/unit/test_model_selection/test_three_algorithm_coverage.py`: **8 passed** (54 cells, artifacts load and match their algorithm, provenance present, explicit selection and verify endpoints work).
- Authorization and provenance tests, including the admin policy set and per-model evidence class: **green**.
- All 54 candidates load and bind to their registered feature schemas: **0 failures**.
- Frontend `npm run typecheck`, `npm run lint`, `npm test -- --run` and `npm run build`: **all green**.
- Broader ML/security regression run: 2,061 passed, 367 skipped, 1 xfailed. The 15 remaining failures are pre-existing server-side-rendering assertions against Jinja markup in `test_capability_routing.py`, `test_compatibility_matrix.py` and `test_win32_model_routing.py`; the React SPA now serves `<div id="root">`, so those string assertions no longer apply and they are untouched by this work.

## G. Explicit 54-combination confirmation

This run contains **54 distinct route × algorithm combinations** across **18 routes** and **3 primary algorithms** — exactly 18 × 3 = 54. Every combination has its own truthful sidecar and genuine artifact, is rendered as an explicit cell in the backend matrix, and can be explicitly selected by the operator without fallback. No route or algorithm was omitted, disabled or downgraded to reach this number.
