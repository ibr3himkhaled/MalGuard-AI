# Feature Storage — what is stored, what is refused, and what is not there yet

**Milestone:** M7 (M19, optional feature persistence)
**Status:** implemented, **off by default**.
**Tables:** `feature_schemas`, `feature_vectors`, `shap_background_datasets`
(schema: `docs/database/SCHEMA.md` §7)

---

## 1. The one-paragraph version

Feature vectors are stored, but only if you turn them on, and only when the
names match a registered schema exactly. Storage is a record of what the
extractor produced, addressed by a digest of the schema's ordered feature names
so a vector can never be read against a schema it does not belong to. A stored
vector is never silently reused as a SHAP background distribution, and no
background dataset becomes usable for explanations without a human saying why.

---

## 2. Why store them at all

Three reasons, and one non-reason.

**Reasons:**

1. **Reproducibility.** A model score is a claim about an exact vector. Keeping
   the vector means the claim can be re-checked instead of taken on trust.
2. **Later comparison.** A drift check needs the old value, not a recollection
   of it.
3. **Debugging a disagreement.** When a re-run scores differently, the vectors
   are what you diff.

**Not a reason:** "so we can build a background distribution." That is a
different artefact with different requirements, and §6 explains why the two are
kept apart.

---

## 3. Configuration

| Setting | Default | Effect |
| --- | --- | --- |
| `MALGUARD_FEATURE_STORAGE_ENABLED` | `false` | Master switch. When false, nothing is written and no vector is read. |
| `MALGUARD_FEATURE_RETENTION_DAYS` | `90` | Vectors older than this are pruned. `0` disables age pruning. |
| `MALGUARD_FEATURE_STORAGE_MAX_VECTORS` | `10000` | Hard cap, enforced oldest-first. `0` disables the cap. |
| `MALGUARD_FEATURE_STORAGE_REQUIRE_SCHEMA_MATCH` | `true` | Not a supported setting — see below. |

With the switch off, the application never reaches the extract-and-store path
and the tables stay empty. Calling `store_feature_vector` directly while
disabled **raises** rather than returning quietly, and the error names the
setting to change — a silent drop would let a caller believe a vector was
persisted. Reading while disabled is allowed and simply returns nothing.

This is the default because storage is a decision with a privacy and retention
cost, and a default that quietly accumulates per-file feature data is the wrong
default for a system that analyses files its users uploaded.

Turning it on:

```bash
export MALGUARD_FEATURE_STORAGE_ENABLED=true
```

`feature_storage_require_schema_match` refuses a vector whose length disagrees
with the feature schema instead of storing a misaligned vector. Turning it off
would let a schema-drifted vector masquerade as comparable, so it is documented
here for completeness and is **not** something to change.

---

## 4. The exact-match rule

A vector is stored against a **registered schema**, and a registered schema is an
ordered list of names plus a digest of that list.

```
schema_id          the schema's logical name, e.g. "pe_ember_231"
extractor_version  which extractor produced it
feature_names      the exact ORDERED list
names_digest       sha256 of that ordered list
```

Three separate identifiers, because they answer different questions:

- `schema_id` — *which* contract.
- `extractor_version` — *which build* of the code honoured it.
- `names_digest` — *whether the contents still match*. Two schemas sharing a
  `schema_id` with different digests are different schemas, and the older
  vectors can no longer be compared to the newer ones.

On read, a vector is only returned when its schema digest matches the schema it
is being read against. A mismatch returns nothing rather than an approximate
answer, because a positional array read against a reordered schema produces
plausible numbers attached to the wrong features — the single most dangerous
failure mode in this area, and the reason M3 refuses out-of-schema input rather
than zero-filling.

`values` is stored as a **name → value mapping**, never a bare positional array,
so a row stays interpretable if the ordering is ever in question.

`values_digest` is stored alongside and checked on read, so a vector edited
directly in the database is detected rather than reported.

---

## 5. What is deliberately not stored

| Not stored | Why |
| --- | --- |
| File contents or any chunk of the sample | A feature vector is a numeric summary; the bytes are the user's file, not ours to copy into a second place |
| Paths to the sample | `feature_vectors` references the analysis, not a filesystem location |
| Anything derived from a schema that is not registered | An unanchored vector has nothing to be compared against |

The test suite asserts the absence of file content in stored vectors.

---

## 6. Background datasets are a separate thing

`shap_background_datasets` exists so a background set can be **registered and
justified**, never so one can be assembled from whatever vectors happen to be in
the table.

A SHAP background distribution is a modelling artefact: *which* baseline you
explain against changes the numbers, so it has to be a choice someone made and
can defend. Automatically using stored production vectors would produce a
baseline that drifts with user traffic and cannot be reproduced.

So the application never populates this table, and:

| Column | Purpose |
| --- | --- |
| `source_description` | where the set came from |
| `selection_rationale` | why these rows and not others |
| `known_biases` | what it is skewed toward |
| `status` | lifecycle state |
| `validated_at` / `validated_by` | who checked it |
| `usable_for_explanations` | defaults **false**; nothing sets it true automatically |

`usable_for_explanations = false` means a registered set is documented but not
yet trusted. Promotion requires a validated status **and** a written selection
rationale, and even a fully validated dataset is not usable for explanations
automatically — the last step is always explicit. The test suite asserts each of
these, and that no production code path builds one of these rows.

---

## 7. Retention

Feature vectors accumulate one row per analysis, so they are bounded on two
axes, **both of which are on by default**:

| Setting | Default | Effect |
| --- | --- | --- |
| `MALGUARD_FEATURE_RETENTION_DAYS` | `90` | Vectors older than this are pruned |
| `MALGUARD_FEATURE_STORAGE_MAX_VECTORS` | `10000` | The oldest are pruned above this count |

Age pruning runs first, then the count cap. Pruning removes only
`feature_vectors` rows; the analysis and its `detection_results` row are
unaffected, so a pruned vector never costs you the score or the verdict. The
schema rows themselves are never pruned — they are small, they are the anchor,
and deleting one would orphan everything that referenced it.

To retain indefinitely, set both to `0` — which is a deliberate choice, not a
default:

```bash
export MALGUARD_FEATURE_STORAGE_ENABLED=true
export MALGUARD_FEATURE_RETENTION_DAYS=0
export MALGUARD_FEATURE_STORAGE_MAX_VECTORS=0
```

---

## 8. API

`malguard/db/features.py`:

| Function | Returns |
| --- | --- |
| `is_enabled()` | Whether storage is switched on |
| `ensure_feature_schema(...)` | The registered `FeatureSchema`, reusing an identical one |
| `get_feature_schema(schema_id)` | The schema row, or `None` |
| `store_feature_vector(...)` | The stored `FeatureVector`, or a refusal |
| `get_feature_vector(analysis_id)` | The vector, or `None` on a schema/digest mismatch |
| `list_feature_vectors(analysis_id)` | Vectors for an analysis, digest-verified |
| `vector_as_mapping(vector)` | The vector as a `dict[str, float]` |
| `verify_round_trip(vector)` | Whether the stored digest still matches the stored values |
| `prune()` | `{"by_age": n, "by_count": n}` |
| `stats()` | Counts for the operator-facing health/summary output |

Reads eager-load the schema relationship. A vector read as a detached
instance with an unloaded relationship is a lazy-load that raises at the worst
possible moment, so it is done deliberately in the query.

A refusal is not an exception. A vector whose schema does not match is
**rejected at write time and absent at read time** — the caller gets `None`,
which is the same thing it would have got from a schema that was never
registered, and there is no way to accidentally treat a mismatched vector as a
match.

---

## 9. Tests

`tests/unit/test_db/test_features.py` — 36 tests, covering:

- storage is off by default
- vectors come back in schema order
- a schema mismatch is refused, not coerced
- round-trip integrity
- digest tampering is detected
- age and count retention
- schema reuse for an identical ordered list
- no file content is present in a stored vector
- stored vectors do not become a usable SHAP background set

---

## 10. Limitations, stated plainly

- **No automatic background-set construction.** By design (§6), but it does mean
  M8/M9 have to register one deliberately before SHAP explanations can cite a
  defended baseline.
- **Retention is coarse.** Vectors are pruned by age and count, not by analysis
  outcome. A high-value clean file's vector can age out alongside noise.
- **Schema churn invalidates comparison.** Correct — a reordered schema *should*
  invalidate it — but it means a vector from before an extractor change is not
  comparable to one after, and the digest is what tells you so.
- **Storage adds a per-file record.** With the switch on, every analysis writes a
  row containing that file's feature values. That is derived data about a user's
  file, which is why the default is off and why the retention settings exist.
- **`values` is JSON.** Right for portability and for reading a named value out
  by hand; wrong if you start doing arithmetic in the database over many
  millions of rows. That would want a different storage design, not a bigger
  JSON column.
