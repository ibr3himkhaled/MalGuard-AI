# Database isolation contract

Added 2026-09-29 after the incident recorded in
[the incident report](DATABASE_INCIDENT_REPORT.md).

## The problem this solves

Before this change there was one setting, `Settings.sqlalchemy_url`, computed from
two inputs, and it silently preferred one of them:

```python
# the old behaviour
if self.database_url:
    return self.database_url          # .env pinned this to the production file
if self.data_dir:
    return f"sqlite:///{self.data_dir / 'malguard.db'}"
```

Setting `MALGUARD_DATA_DIR` therefore *looked* like it moved the database --
the setting was read, it appeared in the environment, `settings.data_dir`
returned the new directory -- and every component that actually opened a
connection ignored it. Nothing printed the target file, so nothing contradicted
the wrong assumption either. `MALGUARD_DATA_DIR` was not broken; it was
ignored, and it failed silently.

## Precedence

One resolver, `config.database.resolve_database`, is the only thing that decides
where the database is. Highest priority first:

| # | Source | Example |
|---|--------|---------|
| 1 | `MALGUARD_DATABASE_URL` (process environment) | `sqlite:///D:/tmp/x.db` |
| 2 | `MALGUARD_DATA_DIR` (process environment) | any directory |
| 3 | `database_url` from settings / `.env` | |
| 4 | `data_dir` from settings / `.env` | |
| 5 | built-in default | `D:\MalGuard\data\malguard.db` |

An explicit URL always beats a data directory, in both the environment and
`.env`. A data directory in the *process* environment beats a URL in `.env`,
because the process environment is the more immediate expression of operator
intent; a data directory only in `.env` does not, because `.env` ships with the
repository and must not outrank what the current shell is asking for.

`.env` is no longer a place where a database is configured. `MALGUARD_DATABASE_URL`
is empty there. Setting it is still supported -- for instance to point at a
PostgreSQL deployment -- but it is a deliberate act, not a default.

## Parsing, and the failure that shaped it

SQLite URLs are notoriously ambiguous across platforms, and getting the parse
wrong here is not a cosmetic problem: **a mis-parsed path that fails to match
the production file means the guard allows the write.** The first draft of
`resolve_database` read `sqlite:///./data/malguard.db` as `/data/malguard.db`,
which on Windows resolves to the *drive root* `D:\data\malguard.db`. The
comparison against `D:\MalGuard\data\malguard.db` failed to match, so the
refusal never fired.

`config.database.resolve_sqlite_path` now handles the forms that actually occur:

| URL | Resolves to |
|-----|-------------|
| `sqlite:///./data/malguard.db` | `<repo>/data/malguard.db` |
| `sqlite:///data/malguard.db` | `<repo>/data/malguard.db` |
| `sqlite:////tmp/abs.db` | `/tmp/abs.db` |
| `sqlite:///C:/temp/b.db` | `C:\temp\b.db` |
| `sqlite:////C:/temp/b.db` | `C:\temp\b.db` |

That last row is a repair, not a standard form. SQLAlchemy reads a leading
`//` as a POSIX absolute path, so it hands back `/C:/temp/b.db`, which `Path`
turns into the *drive-relative* `C:temp\b.db` -- a path that resolves against
whatever the current directory on C: happens to be, and so would never match
the production file. Operators write the four-slash form out of habit, so it is
normalised rather than left to resolve somewhere unexpected.

Relative paths are anchored to the repository root, never to the process
working directory, so the target does not change depending on which directory a
tool happened to be launched from. Non-SQLite URLs (`postgresql://`, …) carry no
path and are never subject to filesystem checks.

## Failing closed

Every operation that writes -- migrations, seeds, destructive test fixtures,
benchmarks -- announces its target before doing anything:

```
  [database] about to seed the browser-verification fixture data into ...
    resolved database url : sqlite:///D:/MalGuard/data/malguard.db
      decided by          : MALGUARD_DATA_DIR (process environment)
      canonical path      : D:\MalGuard\data\malguard.db
      file exists         : yes
      production default  : YES
      protected + existing: YES
```

and refuses, with a non-zero exit and nothing written, when the target is:

* the default production database **and it exists** -- refusing only on
  existence is deliberate, so that a fresh checkout can still create its own
  database; and/or
* not what the caller said it wanted (`expect_path` mismatch); and/or
* production at all, when the run declared itself disposable via
  `MALGUARD_REQUIRE_DISPOSABLE_DB=1`.

A mismatch is always a refusal, never a warning. During development of the seed
guard it fired on its own author, who passed `--database <copy>` while the
configuration still pointed at production; that is the behaviour we want.

The guard is always applied to the file that is *about to be opened*, never to
a separately re-resolved one. That distinction was a real bug: `alembic -x
url=...` picked a target outside the environment, the announcement then
re-resolved from the environment, and the two disagreed -- so the guard checked
the production file while the migration opened the copy. `assert_disposable_run`
therefore accepts an already-resolved target rather than recomputing one.

`MALGUARD_ALLOW_PRODUCTION_DB=1` is the single override. It exists so that
incident response is possible without editing code. It is deliberately
unpleasant: it is a distinct env var, it is not settable per-call, and any
migrations it enables print the target before running.

## Making the target explicit

`scripts/seed_browser_env.py` now requires `--database`, and refuses unless the
configuration resolves to exactly that path. A seed script that can infer its
own target is a seed script that can write to production by accident -- which is
what happened on 2026-09-29, when the script was run with no target argument at
all. The same requirement applies to `scripts/recover_production_db.py`.

## The database is not the only store

Everything above guards SQLite. It was still not sufficient, and the reason is
worth stating plainly: **redirecting `MALGUARD_DATABASE_URL` does not redirect
authentication.**

In this deployment the credential store is `data/users.json`, resolved from
`MALGUARD_DATA_DIR`, not from the database URL. On 2026-09-29 a *guarded* run --
explicit `--database` pointing at a disposable copy, with
`MALGUARD_REQUIRE_DISPOSABLE_DB=1` set -- passed every check above and still
wrote `browser-admin` and `browser-analyst` into **production's** `users.json`,
because the seed step it invoked took the credential path from the data
directory. The database was clean throughout. The accounts would have been
accepted, and the application would have skipped first-run initialisation,
because the auth service consults that file rather than the database.

`MALGUARD_DATA_DIR` redirects both; `MALGUARD_DATABASE_URL` redirects one.

`require_disposable_stores()` closes this. It resolves `users.json`,
`sessions.json`, and `api_tokens.json`, and refuses when the data directory is
the production one and the caller declared the run disposable via
`MALGUARD_REQUIRE_DISPOSABLE_STORES=1`. Every write path that can create or read
credentials calls it -- `scripts/seed_browser_env.py` and
`scripts/benchmark_history.py` both do, and the browser verification script sets
the flag. The environment constant is `CREDENTIAL_STORE_ENV`; the files are
listed in `CREDENTIAL_STORES`.

Two consequences worth being explicit about:

* The flag is **opt-in**, and a caller that forgets it gets the old behaviour.
  Both scripts set it themselves rather than relying on the environment, which is
  why the benchmark run could not repeat the failure.
* `MALGUARD_REQUIRE_DISPOSABLE_DB=1` originally meant "refuse *every* target",
  which made it unusable for its actual purpose. It now means "refuse
  production", so a disposable run is still possible with the guard on.

## Starting on a stale schema

`Settings.migrate_on_startup` (default `false`) decides whether the app
auto-migrates at startup. With it off, the app starts normally on a stale schema
and health reports `schema_current: false` and `ok: false` -- it does not crash,
and it does not silently migrate. This is what keeps production at revision
`8c1d4f2a9b30` while `f1a7c93be204` remains available for a separately
authorised migration. Covered by `tests/integration/test_stale_schema_startup.py`
(7 tests).

## Tests

`tests/integration/test_database_isolation.py` -- 27 tests covering the six
properties the fix has to guarantee: data-directory redirection, URL precedence,
Alembic targeting, seed refusal, fail-closed behaviour for destructive
operations, and an assertion that the production database hash is unchanged.
Each test that shells out uses its own `tmp_path`, so they are safe to run
concurrently and share no database.

Three of them are worth singling out:

* `test_the_shipped_relative_form_resolves_to_the_real_production_file` -- the
  one that would have failed against the mis-parsing described above.
* `test_windows_absolute_forms_agree` -- `sqlite:///C:/x.db` and
  `sqlite:////C:/x.db` must not resolve to different files.
* `test_alembic_x_override_cannot_bypass_the_guard` -- an `-x url=` override
  selects the target by a route other than the environment, so a guard that
  re-resolves from the environment checks a file that is not the one about to be
  opened. The first draft of this fix had exactly that hole.
* `test_protected_artifacts_are_unchanged` -- hashes `data/malguard.db` and the
  six other protected artifacts after the rest of the module has run, so any
  test that accidentally writes to production fails the suite.

The database baseline is the **recovered** hash
`06f2f6cc3b32708549ff9aea9edefcb67fc85db8df6b94633738d0c16d964949`, with a
comment recording the incident. It is deliberately *not* the original
pre-incident `8f00cad9...`: SQLite file layout depends on insertion and
free-page history, so a correct recovery cannot reproduce it.
