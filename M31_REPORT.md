# M31 Completion Report — Dataset Admission & Authorized Evaluation Workflow

1. Start HEAD: `2178ba2` (M30). Final HEAD: `b0a8c32` (one ordinary commit; no amend/rebase).
2. Work delivered: dataset-candidate inventory (`DATASET_CANDIDATES.md`), admission module (`dataset_admission.py`), compatibility checker (`dataset_compatibility.py`), preflight planner (`preflight.py`), focused tests (`test_dataset_admission.py`: 10 pass + M30 runner 5 pass = 15 focused; full suite skipped per budget).
3. Candidates assessed: EMBER / EMBER2024, BODMAS, SOREL-20M (primary sources only). Mode A (raw-file) possible for EMBER/BODMAS; Mode B (precomputed-feature) rejected for all unless exact feature-contract identity verified.
4. Source/usage/terms recorded; no datasets downloaded; no malware executed.
5. Raw-file vs feature-vector separation enforced (Mode A / Mode B distinct); no silent feature-schema mapping.
6. Admission statuses explicit (`not_assessed` ... `authorized_for_use`); not authorization grants. Active eligibility requires `external_approval` + prerequisites + independent authorization gate.
7. Authorization behavior preserved: `authorization.py` unmodified; `authorized` constant unchanged; no bypass, no env override, no default change.
8. Real evaluation executed: **No.** Outcome C — access/authorization missing.
9. If executed: not applicable.
10. Exact missing prerequisites: `authorization_reference`, `label_provenance`, `origin_source`, `structural_evidence`, `split_digest`, `model_artifact_digest`, `external_approval`; plus Mode B feature-contract identity if feature evaluation attempted. No authorized labeled dataset available.
11. Focused tests: `tests/unit/test_eval/test_dataset_admission.py` + existing M30 `test_runner_integration.py`; ruff clean; `git diff --check` clean.
12. Ruff/diff-check: all clean.
13. Full suite skipped: budget satisfied by focused eval-layer tests (M30 193 + M31 focused); no cross-module risk requiring full suite.
14. Protected state: DB (`data/malguard.db`) untouched (0 modified); `.incident/20261022/` untouched; model/threshold/feature-contract/thrember inventory unchanged; no dependency changes.
15. Commit: `b0a8c32`.
16. Next concrete action: obtain authorized labeled dataset (recommended EMBER raw-file for Mode A); record `authorization_ref`; stage dataset; verify manifest + digest + duplicates; supply `model_artifact_digest`, `split_digest`, `label_provenance`, `structural_evidence`, `origin_source`; run preflight; only then execute `authorized_real`. Do not claim detection quality until that evaluation completes.
17. Honest statement (per §9 / §14): genuine detection quality remains unmeasured. Synthetic fixtures and admission/preflight infrastructure are verified only.
