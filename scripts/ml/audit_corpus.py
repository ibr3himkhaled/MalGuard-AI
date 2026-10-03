"""Audit a prepared PE corpus and print the facts a report has to state.

Run *after* :func:`malguard.ml.training.preparation.prepare` has written a
cache, and *without* re-preparing: it reads the sidecars in place so it cannot
disturb a training run that is using the same directory.

    python -m scripts.ml.audit_corpus --cache experiments/<run>/cache

Every number this prints is one a reader of the results needs and cannot
otherwise check: what the source files were, how much of the corpus was
duplication, how the labels fall, whether the split is really temporal, and how
many *distinct samples* sit behind each row count. Row counts alone are the
trap -- with a duplication rate near 50% they overstate the evidence by 2x.

Deliberately reports the awkward findings rather than smoothing them:
a label distribution that is exactly 50/50 per file is a property of how EMBER2024
was built, and it does not match deployment, so it belongs in the output where
someone will see it.
"""

from __future__ import annotations

import argparse
import collections
import datetime
import itertools
import json
from pathlib import Path
from typing import Any

import numpy as np

from malguard.ml.training.preparation import _SPLIT_NAMES


def _as_str_array(arr: np.ndarray) -> np.ndarray:
    """Normalise a numpy string array to fixed-width bytes for set operations."""
    if arr.dtype.kind == "U":
        return np.char.encode(arr, "utf-8")
    return arr.astype("S")


def _week(monday_ordinal: int) -> str:
    return datetime.date.fromordinal(int(monday_ordinal)).isoformat()


def load_cache(cache: Path, want_key: str | None = None) -> dict[str, Any]:
    """Read every sidecar in ``cache`` that is not the feature matrix.

    The feature matrix is deliberately not opened. It is multi-gigabyte and
    nothing here needs a single feature value, so avoiding it keeps the audit
    from competing for memory with whatever else is running.

    An ablation writes several arms into one directory. Each arm has its own
    cache key and its own column count but the *same rows*, so a cache directory
    holds several corpora that differ only in columns. Guessing which one was
    meant -- by column count, by name, by recency -- would silently audit an
    extractor rather than the corpus, hence ``want_key`` with an explicit
    default and an error listing the alternatives.
    """
    metas = sorted(cache.glob("meta-*.json"))
    if not metas:
        raise SystemExit(f"no meta-*.json in {cache}; run the training entrypoint first")

    if want_key:
        chosen = cache / f"meta-{want_key}.json"
        if not chosen.exists():
            available = sorted(
                p.name[len("meta-") : -len(".json")] for p in metas
            )
            raise SystemExit(
                f"no meta-{want_key}.json in {cache}; available cache keys: "
                + ", ".join(available)
            )
    else:
        # Widest contract is the honest default: the audit describes rows, and
        # rows are identical across the arms, so any arm would do -- but the
        # widest is the one a reader will assume was meant.
        chosen = max(
            metas, key=lambda p: json.loads(p.read_text(encoding="utf-8"))["n_features"]
        )
    key = chosen.name[len("meta-") : -len(".json")]

    out: dict[str, Any] = {}
    missing: list[str] = []
    for stem in ("y", "id", "split", "week", "subtype"):
        path = cache / f"{stem}-{key}.npy"
        if path.exists():
            out[stem] = np.load(path)
        else:
            missing.append(stem)
    if missing:
        raise SystemExit(
            f"sidecars missing for cache key {key}: {missing}. The audit cannot "
            "report distinct-sample counts or temporal coverage without them."
        )

    out["meta"] = json.loads(chosen.read_text(encoding="utf-8"))
    out["key"] = key
    out["cache_keys_present"] = sorted(
        p.name[len("meta-") : -len(".json")] for p in metas
    )
    return out


def audit(cache: Path, want_key: str | None = None) -> dict[str, Any]:
    d = load_cache(cache, want_key)
    y, ids = d["y"], _as_str_array(d["id"])
    codes, weeks, subs = d["split"], d["week"], _as_str_array(d["subtype"])
    n = int(y.size)

    names = {code: name for code, name in _SPLIT_NAMES.items()}
    # Codes the mapping does not know are a finding, not a crash: an unmapped
    # code would silently vanish from every table below.
    unmapped_codes = sorted(set(codes.tolist()) - set(names))
    for code in unmapped_codes:
        names[code] = f"unmapped_{code}"

    _, inverse, multiplicity = np.unique(ids, return_inverse=True, return_counts=True)
    multiplicity = multiplicity[inverse]

    def slice_table() -> list[dict[str, Any]]:
        rows = []
        for code in sorted(names):
            for sub in sorted({s.decode() for s in subs[codes == code]}):
                m = (codes == code) & (subs == sub.encode())
                yy = y[m]
                w = np.unique(weeks[m])
                rows.append(
                    {
                        "split": names[code],
                        "subtype": sub,
                        "physical_rows": int(m.sum()),
                        "distinct_samples": int(np.unique(ids[m]).size),
                        "rows_removed_by_dedup": int(m.sum() - np.unique(ids[m]).size),
                        "benign": int((yy == 0).sum()),
                        "malicious": int((yy == 1).sum()),
                        "benign_share": round(float((yy == 0).mean()), 6),
                        "weeks": int(w.size),
                        "first_week": _week(w[0]) if w.size else None,
                        "last_week": _week(w[-1]) if w.size else None,
                    }
                )
        return rows

    table = slice_table()

    # Cross-split identity overlap, measured on the raw sidecars. After
    # de-duplication this is zero by construction, which makes it useless as a
    # check -- the interesting question is whether the *source data* would have
    # leaked had de-duplication not run first.
    per_split_ids = {
        names[code]: set(np.unique(ids[codes == code]).tolist()) for code in sorted(names)
    }
    overlap = {
        f"{a}__{b}": len(per_split_ids[a] & per_split_ids[b])
        for a, b in itertools.combinations(sorted(per_split_ids), 2)
    }

    week_sets = {
        names[code]: set(np.unique(weeks[codes == code]).tolist())
        for code in sorted(names)
    }
    train_w = sorted(week_sets.get("train", set()))
    valid_like = sorted(week_sets.get("test", set()))
    temporal = {
        "train_weeks": len(train_w),
        "test_weeks": len(valid_like),
        "train_last": _week(train_w[-1]) if train_w else None,
        "test_first": _week(valid_like[0]) if valid_like else None,
        "train_entirely_before_test": bool(
            train_w and valid_like and train_w[-1] < valid_like[0]
        ),
        "weeks_shared_between_train_and_test": len(
            week_sets.get("train", set()) & week_sets.get("test", set())
        ),
    }

    return {
        "cache_key": str(d["key"]),
        "cache_keys_present": d["cache_keys_present"],
        "meta": {
            k: v
            for k, v in d["meta"].items()
            if k not in ("source_files",)
        },
        "n_features": d["meta"].get("n_features"),
        "rows": {
            "physical": n,
            "distinct": int(np.unique(ids).size),
            "removed_by_dedup": n - int(np.unique(ids).size),
            "removed_fraction": round(
                (n - int(np.unique(ids).size)) / n if n else 0.0, 6
            ),
            "multiplicity_histogram": {
                str(k): v
                for k, v in sorted(
                    collections.Counter(multiplicity.tolist()).items()
                )
            },
            "largest_duplicate_group": int(multiplicity.max()),
        },
        "by_split_and_subtype": table,
        "label_conflicts": int(d["meta"].get("labels", {}).get("label_conflict_groups", 0)),
        "cross_split_identity_overlap_before_dedup": overlap,
        "temporal": temporal,
        "unmapped_split_codes": unmapped_codes,
    }


def _line(rule: str = "-") -> None:
    print(rule * 72)


def render(report: dict[str, Any]) -> None:
    r = report["rows"]
    _line("=")
    print(f"corpus audit   cache_key={report['cache_key']}")
    print(f"schema         {report['meta'].get('schema_id')} "
          f"({report['meta'].get('schema_version')})  "
          f"n_features={report['n_features']}")
    _line("=")

    print("\nVOLUME")
    print(f"  physical rows            {r['physical']:>10,}")
    print(f"  distinct samples         {r['distinct']:>10,}")
    print(f"  removed by de-duplication{r['removed_by_dedup']:>10,}  "
          f"({r['removed_fraction']:.2%})")
    print(f"  multiplicity histogram   {r['multiplicity_histogram']}")
    print(f"  largest duplicate group  {r['largest_duplicate_group']}")
    print(f"  label-conflict groups    {report['label_conflicts']}")

    print("\nBY SPLIT AND SUBTYPE  (physical rows before de-duplication)")
    print(f"  {'split':<10} {'subtype':<8} {'rows':>9} {'distinct':>9} {'removed':>8} "
          f"{'benign':>8} {'malicious':>10} {'benign%':>8}  weeks")
    for e in report["by_split_and_subtype"]:
        print(f"  {e['split']:<10} {e['subtype']:<8} {e['physical_rows']:>9,} "
              f"{e['distinct_samples']:>9,} "
              f"{e['rows_removed_by_dedup']:>8,} {e['benign']:>8,} "
              f"{e['malicious']:>10,} {e['benign_share']:>8.4f}  "
              f"{e['weeks']} ({e['first_week']} .. {e['last_week']})")

    print("\nCROSS-SPLIT IDENTITY OVERLAP  (measured before de-duplication)")
    for pair, n in report["cross_split_identity_overlap_before_dedup"].items():
        flag = "  <-- LEAK RISK" if n else ""
        print(f"  {pair:<24} {n:>8,}{flag}")

    print("\nTEMPORAL")
    t = report["temporal"]
    print(f"  train weeks {t['train_weeks']}, last {t['train_last']}")
    print(f"  test  weeks {t['test_weeks']}, first {t['test_first']}")
    print(f"  train entirely before test: {t['train_entirely_before_test']}")
    print(f"  weeks shared train/test:    {t['weeks_shared_between_train_and_test']}")

    if report["unmapped_split_codes"]:
        print("\n!! unmapped split codes (excluded from every table above): "
              f"{report['unmapped_split_codes']}")
    print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--cache-key", default=None,
                        help="which prepared corpus to audit. An ablation writes "
                             "several arms into one directory with different "
                             "column counts but the same rows; omitting this "
                             "audits the widest one.")
    parser.add_argument("--json", type=Path, default=None,
                        help="also write the report as JSON")
    args = parser.parse_args(argv)
    report = audit(args.cache, args.cache_key)
    render(report)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())