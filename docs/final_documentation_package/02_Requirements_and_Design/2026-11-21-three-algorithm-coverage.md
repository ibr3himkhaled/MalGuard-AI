# Implementation plan — three-algorithm route coverage

1. **Matrix module (TDD)** — tests first for `unified_matrix.build_matrix`, family summary, legacy
   baselines, explicit missing states, and no duplicate route-algorithm identity. Implement module.
2. **Selection policy v2 (TDD)** — tests for recall/FPR gates, MCC ranking, validation-only access,
   deterministic ties, dynamic routes. Update `model_selection.py`.
3. **Training workflow (TDD)** — tests for identical splits/groups across the three estimators,
   artifact reload, schema compatibility, failure isolation, resume. Implement trainer + dataset
   discovery, then run real training for feature-ready routes.
4. **Inference integration (TDD)** — tests that inference uses the recorded selection and reports
   metadata; preserve enforcement gates.
5. **API + GUI** — `/models/matrix` endpoint; Models page matrix; E2E check for exactly three family
   cards and complete matrix.
6. **Reports + regressions** — CSV, report doc, full test suites, git-safety and diff review.
