# Dataset Validation

**Scope:** what each validation tier proves, what it does not, and why a
partial result is reported as partial.

---

## 1. States and tiers are separate axes

A validation runs two things at once: a **state** (how the dataset stands) and
a **tier** (how far the check actually got). Reporting only one of them is how
a bounded scan gets mistaken for a clean bill of health.

### States

| State | Means |
| --- | --- |
| `missing` | the data directory is not present |
| `available` | files are present; nothing has been checked beyond stat |
| `validation_pending` | a check started but did not finish (budget exhausted, or nothing to hash) |
| `validated` | every check that ran, passed |
| `validation_failed` | a check ran and failed |
| `unsupported` | the layout is not one this analyzer can read |

**`available` is not success.** It means "there are files here". It is the state
of a directory listing, not a judgement about data.

### Tiers

| Tier | Cost | Proves |
| --- | --- | --- |
| `none` | free | nothing |
| `probe` | stat only | the directory exists and holds files |
| `structure` | directory walk | files exist, layouts are recognised |
| `schema` | reads file heads | a declared feature contract is satisfied |
| `labels` | reads records | class labels parse and are countable |
| `integrity` | hashes all bytes | content is readable; duplicates are measured |
| `full` | everything | all of the above, exhaustively |

Tiers are ordered and cumulative: a `schema` report includes the `structure`
and `probe` checks that preceded it, so one report answers "how far did you get"
and "what did you find".

---

## 2. Aggregation rules

A report's state is the **worst** state among its own checks, unless an earlier
tier already failed, in which case the failure is inherited rather than
recomputed. Two consequences worth stating:

- A later tier cannot launder an earlier failure. If `structure` failed, the
  `schema` report says so instead of quietly reporting only its own result.
- A tier that ran out of budget contributes `validation_pending`. It does not
  contribute a pass.

The `truncated` flag is independent of the state and is the honest signal that
coverage was partial. When both are set, the report is not evidence of
completeness and must not be cited as such.

---

## 3. What each tier actually checks

### `probe` — stat only

Recursive listing via `os.scandir` (not `Path.rglob`, so a deep or huge tree can
be abandoned mid-walk). Returns file count and total bytes. Deliberately cheap
enough for a list endpoint.

### `structure`

Walks the tree, classifies each file by suffix against a known-layout table, and
reports how many files were recognised. Unrecognised suffixes are reported, not
failed — a dataset with a README is not broken.

Byte-level sanity follows, using the reader that matches the layout:

| Layout | Reader | Pass condition |
| --- | --- | --- |
| `.jsonl` | first *N* lines, each `json.loads` | at least one record parses |
| `.json` | whole document (bounded read) | document parses |
| `.csv` | `csv.DictReader` | a header row exists |

`.json` is a whole-document format, not a line format. It is parsed with a
document reader; handing it to `csv.DictReader` would "succeed" on almost any
byte sequence and manufacture a false pass.

### `schema`

Derives a feature contract from a sample and compares it to the declared one.
Only **required** keys are conformance-critical. Absent *optional* keys are
reported and zero-filled, because that is what the training pipeline did:

```
all 55 required feature(s) present; 38 optional key(s) absent and
zero-filled (coverage 83.5%)
```

The report carries a `schema_id`, the digest of the resolved feature set, so a
contract change is detectable rather than silent.

### `labels`

Parses records to count positives and negatives. **This is the only tier that
can produce a sample count.** If it did not run, `num_samples` is `null`, and
`null` renders as "unknown" — never as `0`. A dataset with unknown size must not
look like an empty one.

### `integrity`

Hashes file contents and detects duplicates by content hash. Duplicate
detection is exact, never sampled. Bounded to 2 GiB by default; see
`DATASET_INVENTORY.md` §5 for the bounded-versus-exhaustive results.

### `full`

All of the above, with the bounds lifted.

---

## 4. Bounded by default, on purpose

Every tier that reads bytes takes a limit. Exceeding it sets `truncated` and
downgrades the state to `validation_pending`:

```
[validation_pending] integrity  hashed 53 file(s) then hit
                                max_bytes=2147483648; integrity incomplete
```

This is reachable from an admin endpoint, so an unbounded hash of a 14 GB
collection is a denial-of-service vector. The bound is the mitigation, and
`truncated` is the receipt.

Lifting a bound is explicit and offline-only: `max_bytes=None` (integrity) and
`max_rows=None` (labels).

`validate_full` composes the two tiers, so it inherits **both** bounds: a
`max_rows` limit alone is enough to make the combined report
`truncated=True`, because every label-derived number in it is then a partial
count. The flag is a union, not a property of whichever tier ran first.

---

## 5. Unknown is a value

The metadata layer separates "measured zero" from "not measured":

| Field | Meaning |
| --- | --- |
| `num_samples` | `null` until the `labels` tier completes |
| `file_count_known` | whether the file count is a measurement or an absence |
| `malware_count_known` / `benign_count_known` | per-class count provenance |

`DatasetManager.metadata()` performs a stat-only probe by default and therefore
leaves counts `null`. A count is published only when a scan actually completed;
a scan that hit its row budget contributes nothing rather than a partial total.

The same rule reaches the API and the dashboard. Unknown is rendered as
"unknown" or omitted — never as `0`.

---

## 6. Training requires positive evidence

`DatasetManager.prepare_for_training()` refuses to split a dataset unless the
`schema` tier reports **`validated`**. It does not merely reject failure:

| Schema state | Split allowed? | Why |
| --- | --- | --- |
| `validated` | yes | contract proven against the data |
| `validation_pending` | **no** | a bounded or unrun check proves nothing |
| `validation_failed` | no | the contract is contradicted |
| `missing` / `available` / `unsupported` | **no** | no evidence at all |

Accepting "not failed" is the defect this closes: it is how a dataset nobody
validated ends up training a model. The refusal names the state, the tier
reached, and the failing check's detail.

Two further preconditions apply: the adapter must declare an `expected_features`
contract, and the load must return at least one row.

---

## 7. Persistence

`DatasetVersion` records the outcome of a validation, including the vocabulary
above, and the database enforces the invariants:

| Constraint | Enforces |
| --- | --- |
| `ck_dataset_versions_validation_state_is_known` | state is in the closed set |
| `ck_dataset_versions_validation_tier_is_known` | tier is in the closed set |
| `ck_dataset_versions_non_negative` | counts and bytes are `>= 0` |
| `ck_dataset_versions_coverage_is_fraction` | coverage in `[0, 1]` |
| `ck_dataset_versions_ready_requires_validated` | `is_ready` implies `validated` |

`is_ready` is `false` or the state is `validated`. The check is written with
`COALESCE` so that SQL's three-valued logic cannot admit a row: without it,
`is_ready = 1 AND state IS NULL` evaluates to `NULL`, the constraint is not
violated, and an unknown state slips through as "ready".

The migration is `8c1d4f2a9b30`, and the legacy `health_status` column is
retained and backfilled rather than dropped, so older rows keep a meaning.

---

## 8. Reproducing these numbers

```powershell
# per-dataset state, cheap
python -c "from malguard.datasets.manager import DatasetManager; \
  from malguard.datasets.registry import register_default_datasets; \
  m=DatasetManager(); register_default_datasets(m); \
  [print(x.name, x.validation_state, x.file_count) for x in m.list_datasets()]"

# bounded integrity (safe)
# unbounded integrity (offline, ~3.6 GB of hashing)
#   m.validate(name, ValidationTier.INTEGRITY, max_bytes=None)
```

Tests: `tests/unit/test_dataset_manifest.py` (18) for manifest coverage and
drift, and the dataset checks inside `tests/unit/test_m8_provenance.py`.
