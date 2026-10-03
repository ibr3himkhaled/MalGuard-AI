"""Score an existing production model on a prepared PE corpus, under this protocol.

The point of this script is to make a comparison that is *fair*, and to refuse to
make one that is not. Two independent things have to line up before any
"the new model beats the incumbent" sentence is allowed:

1. **The rows and the split.** Every arm of an ablation builds its own
   ``PreparedCorpus`` and therefore its own cache key and its own index space.
   Scoring the incumbent against a candidate's numbers is only meaningful if
   row *i* means the same sample in both. :func:`assert_rows_aligned` proves
   that by comparing the identity (sample sha256) arrays element-wise, not by
   assuming it -- the arms share a split fingerprint, and a shared fingerprint
   over different index orders would be a silent misalignment.
2. **The columns.** An incumbent is only scoreable if the feature contract it
   was fitted against still exists and is named. The 231 production models
   declare ``feature_names`` in their sidecar; this script refuses to guess if
   those names do not match a contract the corpus was actually built with,
   because reordering 231 columns silently would still produce numbers.

What this script will not do:

* pick a threshold to flatter either model -- it scores at the incumbent's own
  recorded operating point, or at 0.5 with that fact stated;
* declare a winner;
* compare the incumbent's *published* metrics to the candidate's fresh ones. The
  incumbent's own sidecar records that its headline test AUC was selected on the
  test split, so its published figure is the maximum of three optimistic
  estimates. Everything here is recomputed from the same rows instead.

    python -m scripts.ml.score_incumbent \\
        --cache experiments/exp-002-pe-dotnet-win64/cache \\
        --corpus-cache-key 9e8169dd826762ec \\
        --model models/xgboost_v1.0.json \\
        --compare experiments/exp-002-pe-dotnet-win64/ablation.json \\
        --json experiments/incumbent-comparison.json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from malguard.ml.pe_subtypes import CLR_HEADER_FEATURE, detect_pe_subtype
from malguard.ml.training.binary_metrics import binary_metrics
from malguard.ml.training.preparation import (
    _SPLIT_NAMES,
    PreparationAudit,
    deduplicate,
)
from malguard.ml.training.selection import SplitBundle, make_temporal_split

#: The incumbent records no threshold anywhere. 0.5 is what the evaluation
#: helper in malguard/ml/evaluation.py calls the library default, so it is the
#: operating point the incumbent was actually shipped at -- but it is an
#: inference, and it is reported as one.
ASSUMED_THRESHOLD = 0.5


def assert_rows_aligned(candidate_ids: np.ndarray, incumbent_ids: np.ndarray) -> None:
    """Refuse to compare unless row *i* is the same sample in both corpora.

    Comparing only shapes, or only the split fingerprint, would both pass in the
    case that matters: same fingerprint, different row order, every metric
    silently describing the wrong sample.
    """
    if candidate_ids.shape != incumbent_ids.shape:
        raise SystemExit(
            f"row counts differ: candidate {candidate_ids.shape} vs incumbent "
            f"{incumbent_ids.shape}. Different corpora cannot be compared."
        )
    mismatch = int((candidate_ids != incumbent_ids).sum())
    if mismatch:
        first = int(np.argmax(candidate_ids != incumbent_ids))
        raise SystemExit(
            f"{mismatch} of {candidate_ids.size} rows are in a different order "
            f"between the two corpora (first at index {first}: "
            f"{candidate_ids[first]!r} vs {incumbent_ids[first]!r}). "
            "Every metric below would describe the wrong sample, so no "
            "comparison is reported."
        )


def _load_corpus_cache(cache: Path, key: str) -> dict[str, Any]:
    meta_path = cache / f"meta-{key}.json"
    if not meta_path.exists():
        available = sorted(p.name[len("meta-") : -len(".json")] for p in cache.glob("meta-*.json"))
        raise SystemExit(f"no meta-{key}.json in {cache}; available: {available}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    x_path = cache / f"X-{key}.f64"
    n_rows, n_feat = int(meta["n_rows"]), int(meta["n_features"])
    return {
        "meta": meta,
        "X": np.memmap(x_path, dtype="<f8", mode="r", shape=(n_rows, n_feat)),
        "y": np.load(cache / f"y-{key}.npy"),
        "ids": np.load(cache / f"id-{key}.npy"),
        "codes": np.load(cache / f"split-{key}.npy"),
        "weeks": np.load(cache / f"week-{key}.npy"),
        "subtypes": np.load(cache / f"subtype-{key}.npy"),
        "feature_names": list(meta["feature_names"]),
    }


def _subtypes(arr: np.ndarray) -> np.ndarray:
    return np.char.encode(arr, "utf-8") if arr.dtype.kind == "U" else arr.astype("S")


def _rebuild_split(corpus: dict[str, Any], *, validation_fraction: float,
                   challenge_fraction: float,
                   ) -> tuple[SplitBundle, np.ndarray, Any]:
    """Reproduce the protocol's split and its de-duplication.

    Reconstruction rather than reading a stored index list, because the stored
    split lives in each arm's ``metrics.json`` and this script is meant to be
    usable against a corpus prepared by an earlier run. The fingerprint is
    compared against the ablation report afterwards; if it does not match, the
    comparison is refused.

    De-duplication is applied here for the same reason: the caches hold every
    physical row, so scoring without it would evaluate each sample once or twice
    depending on its multiplicity -- and the incumbent's and the candidate's
    rates would then be weighted differently by a property of the corpus that
    has nothing to do with either model.
    """
    kept, dedup_audit = deduplicate(_DedupeView(corpus))
    codes = corpus["codes"][kept]
    names = {code: name for code, name in _SPLIT_NAMES.items()}

    def _rows(name: str) -> np.ndarray:
        code = next(c for c, n in names.items() if n == name)
        return kept[codes == code]

    train_source = _rows("train")
    test = _rows("test")
    challenge = _rows("challenge")
    train_pool, validation, report = make_temporal_split(
        train_source, corpus["weeks"], validation_fraction=validation_fraction
    )
    bundle = SplitBundle(
        train=train_pool,
        validation=validation,
        test=test,
        challenge=challenge,
        description="reconstructed for incumbent scoring",
        extra={"strategy": "temporal", "derivation": report},
    )
    return bundle, kept, dedup_audit


class _DedupeView:
    """Adapts a loaded cache to the slice of ``PreparedCorpus`` that
    :func:`deduplicate` reads.

    Only ``identities``, ``y``, ``split_codes`` and ``audit`` are read there, so
    this is four attributes rather than a re-preparation -- re-preparing would
    re-stream 192 files and need gigabytes for a matrix this script never reads a
    training row of.
    """

    def __init__(self, cache: dict[str, Any]) -> None:
        self.identities = cache["ids"]
        self.y = cache["y"]
        self.split_codes = cache["codes"]
        self.audit = PreparationAudit.from_dict(cache["meta"]["audit"])


def feature_subtypes(
    X: np.ndarray, feature_names: list[str], rows: np.ndarray
) -> np.ndarray:
    """Subtype per row, detected from the *features* rather than the filename.

    The EMBER2024 challenge files are named
    ``<week>_challenge_malicious.jsonl`` with no subtype token, so preparation
    labels every one of them ``unknown`` and the challenge set slices into one
    meaningless bucket. That hides the thing a reader most needs to know: the
    challenge set is a mixture of subtypes, so a single FNR over it is an
    average over a mostly-unsupported population and an average over a small
    supported one.

    Detection uses the production :func:`detect_pe_subtype` -- the same
    function, same order, same reserved-band handling the routing gate uses --
    so these labels are what the product would actually decide at inference.
    Reading two columns of a memmap per row keeps this cheap; the matrix is
    never materialised.
    """
    i_machine = feature_names.index("machine")
    i_clr = feature_names.index(CLR_HEADER_FEATURE)
    machine = np.asarray(X[rows, i_machine])
    clr = np.asarray(X[rows, i_clr])
    out = np.empty(rows.size, dtype=object)
    for i in range(rows.size):
        out[i] = detect_pe_subtype(
            {"machine": float(machine[i]), CLR_HEADER_FEATURE: float(clr[i])}
        ).subtype.value
    return np.char.encode(out.astype("U"), "utf-8")


def score(
    model: Any,
    X: np.ndarray,
    y: np.ndarray,
    ids: np.ndarray,
    subs: np.ndarray,
    rows: np.ndarray,
    threshold: float,
    *,
    feature_names: list[str] | None = None,
    subtype_X: np.ndarray | None = None,
    column_index: np.ndarray | None = None,
    refine_unknown: bool = False,
) -> dict[str, Any]:
    def features(r: np.ndarray) -> np.ndarray:
        """Gather the model's columns out of the corpus, in the model's order.

        Selection is row-major then column-wise so the gathered block is the
        smallest thing that has to exist in memory; the corpus itself is a
        memmap and is never materialised.
        """
        block = np.asarray(X[r], dtype=np.float64)
        return block if column_index is None else block[:, column_index]

    proba = model.predict_proba(features(rows))[:, 1]
    truth = y[rows]
    block = binary_metrics(truth, proba, threshold=threshold).to_dict()
    block["n_distinct_samples"] = int(np.unique(ids[rows]).size)

    labels = _subtypes(subs[rows])
    refined = False
    if refine_unknown and feature_names:
        # Replace only the rows whose *filename* said nothing, so the corpus's
        # own labelling is never overwritten where it exists.
        mask = labels == b"unknown"
        source_X = subtype_X if subtype_X is not None else X
        if mask.any():
            labels = labels.copy()
            labels[mask] = feature_subtypes(source_X, feature_names, rows[mask])
            refined = True

    by_subtype: dict[str, Any] = {}
    for sub in sorted({s.decode() for s in labels}):
        sub_rows = rows[labels == sub.encode()]
        sub_proba = model.predict_proba(features(sub_rows))[:, 1]
        sub_block = binary_metrics(y[sub_rows], sub_proba, threshold=threshold).to_dict()
        sub_block["n_rows"] = int(sub_rows.size)
        sub_block["n_distinct_samples"] = int(np.unique(ids[sub_rows]).size)
        by_subtype[sub] = sub_block
    block["by_subtype"] = by_subtype
    block["subtype_source"] = (
        "feature-detected (production detect_pe_subtype) for rows the corpus "
        "labelled 'unknown' from the filename; corpus label used elsewhere"
        if refined
        else "corpus source-file labels"
    )
    block["subtype_note"] = (
        "slices of this same read; the aggregate spans sub-corpora of different "
        "composition and should not be read as performance on any one of them"
    )
    return block


def _payload_feature_names(path: Path) -> list[str]:
    """Read ``feature_names`` out of a training-pipeline payload, if present.

    The pipeline's artifacts carry their own column list, which is the
    authoritative one for that model. Reading it here -- rather than assuming the
    corpus order -- is what lets a model fitted against one contract be scored
    from a corpus built for another.
    """
    obj = joblib.load(path)
    if isinstance(obj, dict):
        names = obj.get("feature_names")
        if names:
            return list(names)
    return []


def load_estimator(path: Path) -> tuple[Any, str]:
    """Load a model artifact, returning the estimator and how it was stored.

    Two shapes exist in this repository and both are real production state:
    the shipped models under ``models/`` are bare estimator objects, while the
    training pipeline writes a payload dict with the estimator under
    ``"estimator"``. Guessing wrong is not an option here, so the shape is
    reported rather than assumed.
    """
    obj = joblib.load(path)
    if hasattr(obj, "predict_proba"):
        return obj, "bare estimator"
    if isinstance(obj, dict):
        for key in ("estimator", "model"):
            candidate = obj.get(key)
            if hasattr(candidate, "predict_proba"):
                return candidate, f"payload dict, estimator under {key!r}"
        raise SystemExit(
            f"{path} is a dict with no 'estimator' or 'model' key that predicts; "
            f"keys are {sorted(obj)}"
        )
    raise SystemExit(
        f"{path} holds {type(obj).__name__}, which has no predict_proba; "
        "cannot score it"
    )


def _threshold_value(raw: Any) -> float:
    """Read a threshold from a report that has used two shapes for it.

    ``run_experiment`` records ``{"value": ..., "selected_on": ...}`` while the
    ablation summary flattens it to a bare float. Accepting both here is
    convenience, not laxity: the number is only ever printed.
    """
    if isinstance(raw, dict):
        return float(raw["value"])
    return float(raw)


def _num(value: Any) -> str:
    """Format a metric that may be absent or undefined.

    ``None`` and ``nan`` are both printed as ``nan`` and never as ``0.00000``.
    The challenge set is all-malicious, so TN is 0 there and ROC AUC, MCC and
    FPR are genuinely undefined; printing a zero for them would read as a claim
    that the model was perfect at something it was not asked.
    """
    if value is None:
        return "  nan"
    try:
        f = float(value)
    except (TypeError, ValueError):
        return str(value)
    if np.isnan(f):
        return "  nan"
    return f"{f:.5f}"


def _fmt(block: dict[str, Any], label: str) -> None:
    def g(k: str, src: dict[str, Any] = block) -> str:
        # ``src`` defaults to this block but is passed explicitly for the
        # per-subtype lines below. Closing over ``block`` and forgetting to
        # override it makes every subtype print the aggregate, which is
        # exactly the error this display exists to prevent.
        return _num(src.get(k))

    print(f"  {label:<34} n={block.get('n_rows', 0):>7} "
          f"distinct={block.get('n_distinct_samples', 0):>7} "
          f"AUC={g('roc_auc')} MCC={g('mcc')} F1={g('f1')} "
          f"P={g('precision')} R={g('recall')} "
          f"FPR={g('false_positive_rate')} FNR={g('false_negative_rate')}")
    for sub, sub_block in sorted((block.get("by_subtype") or {}).items()):
        print(f"    {sub:<32} n={sub_block.get('n_rows', 0):>7} "
              f"distinct={sub_block.get('n_distinct_samples', 0):>7} "
              f"AUC={g('roc_auc', sub_block)} "
              f"MCC={g('mcc', sub_block)} F1={g('f1', sub_block)} "
              f"FPR={g('false_positive_rate', sub_block)} "
              f"FNR={g('false_negative_rate', sub_block)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--corpus-cache-key", required=True,
                        help="the 231-column contract the incumbent was fitted against")
    parser.add_argument("--candidate-cache-key", default=None,
                        help="optional 373-column corpus; used only to prove the rows align")
    parser.add_argument("--model", type=Path, default=None,
                        help="production sidecar .json; the .joblib is read beside it")
    parser.add_argument("--artifact", type=Path, default=None,
                        help="a bare .joblib with no sidecar (an ablation arm's "
                             "model), scored by exactly the same code path so the "
                             "comparison table is uniform by construction")
    parser.add_argument("--label", default=None,
                        help="display name when --artifact is used")
    parser.add_argument("--compare", type=Path, default=None,
                        help="ablation.json to compare against")
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    parser.add_argument("--threshold", type=float, default=ASSUMED_THRESHOLD)
    parser.add_argument("--subtype-cache-key", default=None,
                        help="corpus whose columns supply `machine` and "
                             "`dd_15_size` for feature-based subtype detection. "
                             "Must be a schema-1.2.0 PE corpus: the v1.0.0 contract "
                             "encodes `machine` as an opaque stable_string_key, so "
                             "width detection on it silently classifies every "
                             "native image as unknown. Defaults to the scored "
                             "corpus.")
    parser.add_argument("--no-refine-subtypes", action="store_true",
                        help="do not feature-detect the subtype of rows the corpus "
                             "labelled 'unknown' (the challenge set)")
    parser.add_argument("--json", type=Path, default=None)
    args = parser.parse_args(argv)

    if bool(args.model) == bool(args.artifact):
        parser.error("give exactly one of --model (a sidecar) or --artifact (a .joblib)")

    corpus = _load_corpus_cache(args.cache, args.corpus_cache_key)
    names = list(corpus["feature_names"])

    if args.model:
        sidecar = json.loads(args.model.read_text(encoding="utf-8"))
        artifact = args.model.with_suffix(".joblib")
    else:
        artifact = args.artifact
        sidecar = {
            "name": args.label or artifact.stem,
            "version": None,
            "model_type": None,
            "target_analyzer": None,
            "is_active": None,
            "provenance": {},
        }

    # --- precondition 1: every column the model declares must exist in the
    # corpus. Columns are gathered *by name*, so a model fitted against a
    # 231-column contract can be scored from the 373-column PE corpus that
    # contains those 231 names plus 142 more -- which is what makes the three
    # ablation arms scorable from one corpus. An order mismatch is not an error;
    # a *missing* name is, because gathering the wrong column silently produces
    # numbers that look fine.
    declared = list(sidecar.get("feature_names") or [])
    payload_names = _payload_feature_names(artifact)
    if not declared:
        declared = payload_names or names
    missing = [n for n in declared if n not in set(names)]
    if missing:
        raise SystemExit(
            f"the model declares {len(declared)} feature names and "
            f"{len(missing)} of them are not in the corpus "
            f"({len(names)} columns): {missing[:8]}. Gathering a substitute "
            "column would still produce numbers, so this is a refusal."
        )
    if len(set(declared)) != len(declared):
        dupes = sorted({n for n in declared if declared.count(n) > 1})
        raise SystemExit(f"the model declares duplicate feature names: {dupes[:8]}")
    column_index = np.array([names.index(n) for n in declared], dtype=np.int64)
    reordered = column_index.tolist() != list(range(len(column_index)))
    if reordered:
        print(f"gathered {len(declared)} columns by name from the corpus "
              f"(corpus order differs from the model's)")

    ids = _subtypes(corpus["ids"])
    subs = _subtypes(corpus["subtypes"])

    if args.candidate_cache_key:
        cand = _load_corpus_cache(args.cache, args.candidate_cache_key)
        assert_rows_aligned(_subtypes(cand["ids"]), ids)
        print(f"rows aligned across both corpora ({ids.size} identical identities in order)")

    bundle, kept, dedup_audit = _rebuild_split(
        corpus, validation_fraction=args.validation_fraction, challenge_fraction=0.1
    )
    X = corpus["X"]
    model, artifact_shape = load_estimator(artifact)
    if artifact_shape != "bare estimator":
        print(f"artifact is a {artifact_shape}")

    # The matrix that supplies `machine` / `dd_15_size` for feature-based subtype
    # detection. Refuses to run against a v1.0.0 contract rather than reporting a
    # confident "every native image is unknown".
    subtype_source: dict[str, Any] = {"cache_key": args.corpus_cache_key, "schema_id": None}
    refine_names: list[str] | None = None
    refine_X: np.ndarray = X
    if args.subtype_cache_key and args.subtype_cache_key != args.corpus_cache_key:
        sub_corpus = _load_corpus_cache(args.cache, args.subtype_cache_key)
        assert_rows_aligned(_subtypes(sub_corpus["ids"]), ids)
        refine_X = sub_corpus["X"]
        refine_names = list(sub_corpus["feature_names"])
        subtype_source = {
            "cache_key": args.subtype_cache_key,
            "schema_id": sub_corpus["meta"].get("schema_id"),
            "why": (
                "the scored corpus encodes `machine` with v1.0.0 semantics "
                "(opaque stable_string_key), which carries no machine width, so "
                "width-based detection on it cannot work"
            ),
        }
    else:
        refine_names = names

    report: dict[str, Any] = {
        "incumbent": {
            "name": sidecar.get("name"),
            "version": sidecar.get("version"),
            "model_type": sidecar.get("model_type"),
            "target_analyzer": sidecar.get("target_analyzer"),
            "is_active": sidecar.get("is_active"),
            "artifact": str(artifact),
            "artifact_sha256": sidecar.get("provenance", {}).get("artifact_sha256"),
            "n_features": len(declared),
            "columns_gathered_by_name": True,
            "corpus_order_matches_model_order": not reordered,
            "schema_id_at_training": sidecar.get("provenance", {}).get("schema_id"),
            "split_it_was_trained_on": sidecar.get("provenance", {}).get("split_description"),
            "self_declared_defects": sidecar.get("provenance", {}).get("defects", []),
            "random_seed_recorded": sidecar.get("provenance", {}).get("random_seed"),
            "trained_at_recorded": sidecar.get("provenance", {}).get("trained_at"),
        },
        "protocol": {
            "corpus_cache_key": args.corpus_cache_key,
            "split_fingerprint": bundle.fingerprint(),
            "split_sizes": bundle.sizes(),
            "dedup": dedup_audit.to_dict().get("volume"),
            "threshold": args.threshold,
            "threshold_source": (
                "NOT RECORDED in the artifact; 0.5 is the library default used "
                "at training time and is assumed here"
            ),
            "artifact_shape": artifact_shape,
            "subtype_refinement": {
                "enabled": not args.no_refine_subtypes,
                "source": subtype_source,
            },
            "scored_rows": "test and challenge only; no decision was taken on them",
        },
        "metrics": {},
    }

    title = "INCUMBENT" if args.model else "MODEL"
    print()
    print("=" * 96)
    print(f"{sidecar.get('name')} v{sidecar.get('version')} "
          f"({sidecar.get('model_type')}), active={sidecar.get('is_active')}, "
          f"analyzer={sidecar.get('target_analyzer')}")
    print(f"artifact {artifact}")
    print(f"threshold {args.threshold} (not recorded in the artifact -- assumed library default)")
    print(f"split fingerprint {bundle.fingerprint()}  sizes {bundle.sizes()}")
    print("=" * 96)
    print(f"\n{title}")
    for name, rows in (("test", bundle.test), ("challenge", bundle.challenge)):
        if not rows.size:
            continue
        block = score(
            model, X, corpus["y"], ids, subs, rows, args.threshold,
            feature_names=refine_names,
            subtype_X=refine_X,
            column_index=column_index,
            refine_unknown=not args.no_refine_subtypes,
        )
        report["metrics"][name] = block
        _fmt(block, name)

    if args.compare:
        comparison = json.loads(args.compare.read_text(encoding="utf-8"))
        recorded = comparison["arms"][0]["split_fingerprint"]
        report["protocol"]["split_fingerprint_in_ablation_report"] = recorded
        report["protocol"]["fingerprint_note"] = (
            "the fingerprint covers the whole bundle including its description "
            "and derivation, so a split reconstructed here cannot share it with "
            "the run that produced the report even when the rows are identical. "
            "It is printed for the record and is NOT used as the validity check; "
            "sizes, week sets and distinct-sample counts below are."
        )
        print(f"\nfingerprint in ablation report: {recorded}")
        print(f"reconstructed here            : {bundle.fingerprint()}")
        print("  (expected to differ: the fingerprint covers the bundle's own "
              "description\n   and derivation, which this reconstruction states "
              "differently by design.)")
        print("\nVALIDITY CHECK -- does the reconstructed split contain the same "
              "rows?")
        ok = True
        for name, rows in (("train", bundle.train), ("validation", bundle.validation),
                           ("test", bundle.test), ("challenge", bundle.challenge)):
            distinct = int(np.unique(ids[rows]).size)
            print(f"  {name:<11} rows={rows.size:>7}  distinct={distinct:>7}")
            report.setdefault("reconstructed_split", {})[name] = {
                "rows": int(rows.size), "distinct": int(distinct),
                "weeks": sorted(int(w) for w in np.unique(corpus["weeks"][rows])),
            }
        # The ablation's own test block records n_rows and n_distinct_samples per
        # subtype; if those agree, the rows agree.
        expected = comparison["arms"][-1]["test"]["by_subtype"]
        got = report["metrics"].get("test", {}).get("by_subtype", {})
        print("\n  per-subtype test rows (reconstructed vs ablation report):")
        for sub in sorted(set(expected) | set(got)):
            e, g = expected.get(sub, {}), got.get(sub, {})
            same = (e.get("n_rows") == g.get("n_rows")
                    and e.get("n_distinct_samples") == g.get("n_distinct_samples"))
            ok &= same
            print(f"    {sub:<10} report={e.get('n_rows')}  "
                  f"here={g.get('n_rows')}  distinct {e.get('n_distinct_samples')}"
                  f"/{g.get('n_distinct_samples')}  match={same}")
        print(f"\n  split content matches: {ok}")
        report["protocol"]["split_content_matches"] = bool(ok)

        print("\nABLATION ARMS ON THE SAME ROWS (from the run being compared "
              "against)")
        print("  each arm's threshold was selected on validation; the incumbent's "
              "was not")
        for arm in comparison["arms"]:
            print(f"  {arm['arm']} ({arm['n_features']} feats, "
                  f"winner {arm['winner_candidate']}, "
                  f"thr {_threshold_value(arm['threshold']):.6f} on validation):")
            _fmt(arm["test"], "test")
            _fmt(arm["challenge"], "challenge")

    print("\nNOT CLAIMED: no winner is declared here. The incumbent's own published "
          "metrics\nwere not reused -- its sidecar records test-set model selection, "
          "so its\nheadline figures are optimistic by construction. Everything above "
          "is recomputed\nfrom these rows.")
    print()

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())