# MalGuard Pre-Refactoring GitHub Backup Report

**Date:** 2026-11-13
**Purpose:** Preserve all current MalGuard work on GitHub before the upcoming PE Model Separation & Universal Model Retirement task.

---

## 1. Repository Information

| Item | Value |
|---|---|
| Repository | MalGuard-AI |
| Remote URL | `https://github.com/ibr3himkhaled/MalGuard-AI.git` (credentials not stored) |
| Original branch | `main` (was **39 commits ahead** of `origin/main`, remote 0 ahead → safe fast-forward) |
| Backup branch (local) | `backup/malguard-full-work-2026-11-13` → `4210676` (broad artifact backup, kept **locally only**) |
| Final local commit | `4385131144889acbf4bea631763ba220ee94c683` |
| Verified remote commit | `4385131144889acbf4bea631763ba220ee94c683` (verified via `git fetch` + `git ls-remote origin`) — **identical** |
| Push result | `d20a28b..4385131 main -> main` — 40 commits (39 pre-existing unpushed + 1 new backup commit), no force-push, fast-forward only |
| Final git status | `## main...origin/main` — fully synced; working tree contains only intentionally-uncommitted local work (ignored artifacts, experiment evidence, docs) |

## 2. Backup Summary

**Pushed to GitHub (commit `4385131` "chore: backup main source, tests, and modified code (code-only backup)"):**

- **47 modified tracked files** — core source updates from the PDF pipeline / Win64 / compatibility missions: `malguard/execution/executor.py`, `malguard/ml/{capability,compatibility,engine,inference,script_features}.py`, `malguard/ml/registry/model_registry.py`, `malguard/analyzers/{pe,script}/`, API routes, dashboard, security, DB bootstrap, `config/settings.py`, `docker-compose.yml`, `.env.example`, `.gitignore`, release docs.
- **86 new source/test files** — `malguard/analyzers/script/{batch,javascript,risk_analyzer}.py`, `malguard/ml/model_refresh.py`, `malguard/ml/wrappers/`, `malguard/mobile/` (code only), `malguard/monitoring/{drift,metrics}.py`, `src/mobile/` (code only), `scripts/android_corpus/` (6 scripts), plus new tests: PDF routing, dedicated PDF pipeline e2e, final-office e2e, 12 Win64 integration tests, script-language-quality unit/integration tests, monitoring tests, APK/CSR/LAMDA tests, and all script-language test fixtures (text bat/js/ps1/vbs files).
- Totals: **133 files changed, 20,991 insertions, 696 deletions** in the backup commit; plus the 39 pre-existing unpushed commits (Win64 EMBER2024 lifecycle, ELF v0.2.0 activation, defect-register work) now on the remote.

**Also preserved locally (branch `backup/malguard-full-work-2026-11-13`, commit `4210676`, not pushed per user instruction to keep huge binaries off GitHub):** model sidecars + joblib artifacts (≤11 MB each), experiment evidence (JSON/MD/CSV), reference APKs, apktool jars, dataset-derived npz artifacts, report assets, and root utility scripts.

**Recovery snapshot:** full copy of the repository (excluding `.git`, `.venv`, `datasets/`, caches, runtime dirs) at `D:\MalGuard_recovery_snapshot_2026-11-13` — 2,819 files, 7.9 GB. Only failure: the empty, corrupted directory `experiments/govdocs1_macro_robustness/word_activation_2026-11-12/backup/` (filesystem-level corruption, contains no files; nothing lost).

## 3. Files Intentionally Not Pushed (with reasons)

| Path / pattern | Size | Reason |
|---|---|---|
| `datasets/` (entire directory) | ~100+ GB | User instruction + gitignored: raw corpora, huge archives |
| `models/random_forest_v1.0.joblib` | 1,376 MB | Exceeds GitHub's 100 MB/file hard limit; no LFS config in repo — cannot push without changing storage strategy (its sidecar `random_forest_v1.0.json` **is** on the backup branch; unchanged on remote) |
| `experiments/apk_lamda_parity/sources/vocabulary.txt` | 577 MB | Exceeds 100 MB limit |
| `experiments/exp-001-dotnet-pe/cache/X-*.f64` | 1,839 MB | Exceeds 100 MB limit (regenerable vector cache) |
| `experiments/exp-007-apk-model/cache/X-*.f64` | 902 MB | Exceeds 100 MB limit |
| `experiments/*/cache/` (all) | ≤118 MB each | Regenerable vector caches (gitignored by design) |
| `experiments/apk_lamda_parity/reference_lamda/` | — | Nested git clone (its own `.git`); cloneable separately |
| `experiments/pdf_pipeline_2026-11-13/training/cand_rf_{d16,d24}_n400.joblib` | 59 / 82 MB | Removed from the pushed commit per user instruction (">50 MB files: do not push"); kept on local backup branch + recovery snapshot |
| `scripts/datasets/fetch_malwarebazaar_ooxml.py`, `test_download.py` | small | **Contain a hardcoded MalwareBazaar API key — security exclusion.** Not in any prior commit. ⚠ Recommend rotating this key. Present in the local snapshot only. |
| `data/`, `uploads/`, `quarantine/`, `logs/` | — | Runtime state: production SQLite DB, real `users.json` credential store (Argon2id hashes) — never publish |
| `.env` | — | Secrets |
| `test.exe`, `test_pe64.exe` (root) | 324 B / 1 KB | Synthetic PE test stubs (executables not pushed; kept locally) |
| Root scratch/debug scripts, debug screenshots, experiment reports, PDF dataset npz/CSV artifacts, docs/reports (new) | — | Excluded from the pushed code-only commit per user instruction ("only the main test script and main code"); all present on the local backup branch + recovery snapshot |

## 4. Verification

1. `git fetch origin` — clean.
2. `git ls-remote origin main` → `4385131144889acbf4bea631763ba220ee94c683`.
3. `git rev-parse HEAD` → identical hash. ✅
4. `git status` → `main...origin/main` in sync, no pending commits on the pushed branch. ✅
5. Pushed history is a pure fast-forward; no force-push, no rewrite, no remote commits lost.
6. Local working tree untouched throughout; all uncommitted work preserved locally.

## 5. Remaining Limitations

- The **broad artifact backup** (model joblibs ≤50 MB, experiment evidence, reports, reference APKs) exists **only locally**: on branch `backup/malguard-full-work-2026-11-13` and in the recovery snapshot `D:\MalGuard_recovery_snapshot_2026-11-13`. It is not on GitHub (per user instruction).
- Files >50 MB or containing secrets cannot be backed up to GitHub without rotating the exposed key and/or configuring Git LFS — both are documented above and left for a follow-up decision.
- The backup commit was rebuilt once before pushing (unpushed commit only; no pushed history was rewritten).
