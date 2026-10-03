"""Diagnose whether fitted artifacts are bit-reproducible at a fixed seed.

Run with::

    python -m scripts.ml.probe_reproducibility --rows 100000 --cols 50

The question this answers is narrow and factual: **at a fixed seed and identical
inputs, does the saved artifact hash to the same bytes every time?**

It does not assume the answer. Each estimator is fitted under a ladder of
conditions -- same process twice, separate processes, and then single-threaded --
and the ladder localises *where* the divergence enters:

1. ``same_process``  -- two fits in one interpreter. A difference here is not
   threading or library state; it is the estimator's own path dependence on
   something in the input.
2. ``cross_process`` -- two fits in two fresh interpreters with a fixed
   ``PYTHONHASHSEED``. A difference here but not above points at process-global
   state: hash salt, RNG seeding order, thread-count discovery.
3. ``single_threaded`` -- the same as (2) with every thread knob at 1. If this
   removes the difference, the cause is concurrent accumulation; if it does not,
   the cause is inside the estimator and single-threading is not the answer.

Serialisation is separated from fitting. A model whose *parameters* are identical
but whose *bytes* differ is a pickle-dict-ordering or metadata problem, not a
training problem, and the two need different fixes.

Exit code is 0 when the ladder completes, regardless of findings: this is a
diagnostic, and a non-reproducible finding is a result, not an error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pickle
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]

#: Estimators exercised by the ladder. Chosen because the training protocol uses
#: all three and they fail in different ways: XGBoost and LightGBM both build
#: histograms (order-dependent accumulation under threading); logistic
#: regression uses a solver whose iteration path can depend on BLAS threading.
ESTIMATORS: dict[str, dict[str, Any]] = {
    "logistic_regression": {
        "model_type": "logistic_regression",
        "params": {"max_iter": 200},
        "thread_keys": (),
    },
    "xgboost": {
        "model_type": "xgboost",
        "params": {
            "n_estimators": 120,
            "max_depth": 6,
            "learning_rate": 0.3,
            "subsample": 1.0,
            "colsample_bytree": 1.0,
        },
        # Only ``n_jobs``. ``nthread`` is the native alias and setting both makes
        # the intent ambiguous about which one wins; ``build_model`` already
        # passes ``n_jobs=-1`` as a default that ``params`` now overrides.
        "thread_keys": ("n_jobs",),
    },
    "lightgbm": {
        "model_type": "lightgbm",
        "params": {
            "n_estimators": 120,
            "num_leaves": 64,
            "learning_rate": 0.1,
        },
        "thread_keys": ("n_jobs",),
    },
}

#: How to reach a fitted model's *actual* learned parameters, by estimator name.
#: Walking ``dir(model)`` is not enough: for the boosters it finds only the
#: logistic head (``classes_``, ``intercept_``) and never the trees, so a
#: divergence in tree structure would be invisible to a parameter digest.
PARAMETER_ACCESSORS: dict[str, tuple[str, ...]] = {
    "xgboost": ("get_booster",),
    "lightgbm": ("booster_",),
    "logistic_regression": (),
}


def make_data(rows: int, cols: int, seed: int) -> tuple[np.ndarray, np.ndarray]:
    """A fixed, non-degenerate classification problem.

    Deterministic by construction, so any difference downstream is attributable
    to the estimator rather than to the data.
    """
    rng = np.random.default_rng(seed)
    X = rng.normal(size=(rows, cols))
    signal = X[:, 0] * 2.0 + X[:, 1] * 1.5 + rng.normal(scale=0.5, size=rows)
    y = (signal > 0).astype(np.int8)
    return X, y


def fit_once(
    key: str, X: np.ndarray, y: np.ndarray, seed: int, *, threads: int | None
) -> Any:
    from malguard.ml.training.experiment import build_model

    spec = dict(ESTIMATORS[key])
    params = dict(spec["params"])
    if threads is not None:
        for tk in spec["thread_keys"]:
            params[tk] = threads
    model = build_model(spec["model_type"], params, seed=seed)
    model.fit(X, y)
    return model


def artifact_digest(model: Any) -> str:
    """SHA-256 over the canonical pickle of the fitted model."""
    return hashlib.sha256(pickle.dumps(model, protocol=5)).hexdigest()


def param_digest(model: Any, key: str | None = None) -> str | None:
    """SHA-256 over the model's *parameters*, independent of pickle layout.

    ``None`` when the estimator exposes no array attributes -- which is itself
    worth recording, because it means serialisation is the only thing left to
    compare.
    """
    arrays = parameter_arrays(model, key)
    if not arrays:
        return None
    h = hashlib.sha256()
    for name in sorted(arrays):
        arr = np.ascontiguousarray(arrays[name], dtype=np.float64)
        h.update(name.encode("utf-8"))
        h.update(str(arr.shape).encode("utf-8"))
        h.update(arr.tobytes())
    return h.hexdigest()


def parameter_arrays(model: Any, key: str | None = None) -> dict[str, np.ndarray]:
    """Every float/parameter array reachable from the model, by attribute name.

    ``dir()`` on a fitted booster's sklearn wrapper finds only the logistic head
    (``classes_``, ``intercept_``, ``feature_importances_``). The trees are held
    in C++ structures with no numpy attributes at all, so walking into the native
    booster via :data:`PARAMETER_ACCESSORS` still finds no arrays for XGBoost --
    measured, not assumed: 3 arrays on the wrapper, 0 on the booster.

    That is why :func:`raw_model_bytes` exists. Without it a digest described as
    "over the model's parameters" would be blind to every tree, i.e. to almost
    the entire model.
    """
    out: dict[str, np.ndarray] = {}
    roots: list[tuple[str, Any]] = [("model", model)]
    for accessor in PARAMETER_ACCESSORS.get(key or "", ()):
        try:
            value = getattr(model, accessor)
            roots.append((accessor, value() if callable(value) else value))
        except Exception:  # pragma: no cover - accessor absent in some versions
            continue
    for prefix, root in roots:
        out.update(_arrays_of(root, prefix))
    return out


def raw_model_bytes(model: Any, key: str | None = None) -> bytes | None:
    """The library's own serialisation of the *learned model*.

    XGBoost's ``save_raw()`` emits the binary tree model; LightGBM's
    ``model_to_string()`` emits the textual dump. Both are the vendor's own
    encoding of the fitted ensemble, so a byte comparison here is a direct test
    of whether the *trees* came out the same -- independent of pickle layout and
    of anything the sklearn wrapper contributes.

    ``None`` for an estimator with no such serialisation (the logistic
    regression), where :func:`parameter_arrays` is the sufficient comparison.
    """
    try:
        if key == "xgboost":
            return bytes(model.get_booster().save_raw())
        if key == "lightgbm":
            return model.booster_.model_to_string().encode("utf-8")
    except Exception:  # pragma: no cover - accessor absent in some versions
        return None
    return None


def tree_digest(model: Any, key: str | None = None) -> str | None:
    """SHA-256 over :func:`raw_model_bytes`, or ``None`` if unavailable."""
    raw = raw_model_bytes(model, key)
    if raw is None:
        return None
    return hashlib.sha256(raw).hexdigest()


def _arrays_of(root: Any, prefix: str) -> dict[str, np.ndarray]:
    out: dict[str, np.ndarray] = {}
    seen: set[int] = {id(root)}
    for name in dir(root):
        if name.startswith("__"):
            continue
        try:
            value = getattr(root, name)
        except Exception:  # pragma: no cover - property raising
            continue
        if id(value) in seen:
            continue
        if isinstance(value, np.ndarray) and value.dtype.kind in "fiub":
            seen.add(id(value))
            out[f"{prefix}.{name}"] = value
        elif isinstance(value, (list, tuple)) and value and all(
            isinstance(v, np.ndarray) for v in value
        ):
            seen.add(id(value))
            for i, arr in enumerate(value):
                out[f"{prefix}.{name}[{i}]"] = arr
    return out


def first_divergence(
    left: dict[str, np.ndarray], right: dict[str, np.ndarray]
) -> str | None:
    """Name of the first parameter whose bytes differ, for localisation."""
    for name in sorted(set(left) | set(right)):
        a, b = left.get(name), right.get(name)
        if a is None or b is None:
            return f"{name}: present in only one model"
        if a.shape != b.shape:
            return f"{name}: shape {a.shape} vs {b.shape}"
        if not np.array_equal(a, b):
            diff = np.abs(a.astype(np.float64) - b.astype(np.float64))
            where = np.unravel_index(int(np.argmax(diff)), diff.shape)
            return (
                f"{name}: {int((a != b).sum())}/{a.size} elements differ, "
                f"max |delta| {float(diff.max()):.3e} at index {where}"
            )
    return None


def _child_source() -> str:
    """Source for a fresh-interpreter fit, injected into ``python -c``.

    Built as a function rather than a module constant so the repo root and the
    entry-point path are interpolated from this module's own location rather than
    hard-coded, which is what lets the probe be run from any directory.
    """
    return (
        "import hashlib, json, sys\n"
        f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
        "import numpy as np\n"
        "from scripts.ml.probe_reproducibility import ("
        "artifact_digest, fit_once, make_data, param_digest, parameter_arrays,"
        " tree_digest)\n"
        "key, rows, cols, seed, threads = ("
        "sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]),"
        "None if sys.argv[5] == 'none' else int(sys.argv[5]))\n"
        "X, y = make_data(rows, cols, seed)\n"
        "m = fit_once(key, X, y, seed, threads=threads)\n"
        "print('@@' + json.dumps({'artifact': artifact_digest(m),"
        " 'params': param_digest(m, key), 'tree': tree_digest(m, key),"
        " 'n_parameter_arrays': len(parameter_arrays(m, key))}))\n"
    )


def run_child(
    key: str,
    rows: int,
    cols: int,
    seed: int,
    threads: int | None,
    hash_seeds: tuple[str, ...] = ("0", "1"),
) -> list[dict[str, Any]]:
    """Fit in fresh interpreters under fixed PYTHONHASHSEED values.

    Two seeds rather than one: a single child process cannot distinguish "the fit
    is deterministic" from "this interpreter happened to land on the same answer",
    and the whole point of the cross-process condition is to catch state that
    varies between runs.

    A child that fails returns ``{"artifact": None, ...}`` with stderr attached,
    and :func:`summarise_rung` then marks the rung **inconclusive**. Without that,
    every failing child lands on ``None``, the set of digests has size one, and a
    rung that never ran reports itself as reproducible -- which is exactly how the
    first version of this probe produced a confident false reading.
    """
    script = _child_source()
    results = []
    for hs in hash_seeds:
        env = {
            "PYTHONHASHSEED": hs,
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "PYTHONPATH": str(REPO_ROOT),
        }
        proc = subprocess.run(
            [
                sys.executable, "-c", script,
                key, str(rows), str(cols), str(seed),
                "none" if threads is None else str(threads),
            ],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(REPO_ROOT),
            timeout=1800,
        )
        marker = [ln for ln in proc.stdout.splitlines() if ln.startswith("@@")]
        if not marker:
            results.append(
                {
                    "pyhashseed": hs,
                    "artifact": None,
                    "params": None,
                    "error": (proc.stderr or proc.stdout)[-2000:],
                }
            )
            continue
        payload = json.loads(marker[0][2:])
        payload["pyhashseed"] = hs
        results.append(payload)
    return results


def summarise_rung(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Reduce one rung to a verdict separating 'equal' from 'never ran'.

    Three states, not two. A rung that ran and agreed, one that ran and
    disagreed, and one that did not run at all are different facts, and collapsing
    the third into the first is how a broken probe produces a clean report.
    """
    errors = [r["error"] for r in results if r.get("error")]
    if errors:
        return {
            "ran": False,
            "artifact_identical": None,
            "params_identical": None,
            "tree_identical": None,
            "n_parameter_arrays": None,
            "errors": errors,
        }
    artifacts = {r.get("artifact") for r in results}
    params = {r.get("params") for r in results}
    trees = {r.get("tree") for r in results}
    arrays = {r.get("n_parameter_arrays") for r in results}
    return {
        "ran": True,
        "artifact_identical": len(artifacts) == 1 and None not in artifacts,
        "params_identical": len(params) == 1 and None not in params,
        # ``None`` for an estimator with no native serialisation. Reported as
        # ``None`` rather than ``None == None -> True``, because "the trees
        # matched" and "there were no trees to compare" must not read alike.
        "tree_identical": (
            None if None in trees else len(trees) == 1
        ),
        "tree_digest_available": None not in trees,
        "n_parameter_arrays": sorted(a for a in arrays if a is not None),
        "errors": [],
    }


def probe_estimator(
    key: str, X: np.ndarray, y: np.ndarray, seed: int, rows: int, cols: int
) -> dict[str, Any]:
    """The full ladder for one estimator."""
    report: dict[str, Any] = {"estimator": key, "seed": seed}

    # 1. Same process, twice.
    a = fit_once(key, X, y, seed, threads=None)
    b = fit_once(key, X, y, seed, threads=None)
    arrays_a = parameter_arrays(a, key)
    arrays_b = parameter_arrays(b, key)
    report["same_process"] = {
        "ran": True,
        "artifact_identical": artifact_digest(a) == artifact_digest(b),
        "params_identical": param_digest(a, key) == param_digest(b, key),
        "tree_identical": (
            None
            if tree_digest(a, key) is None
            else tree_digest(a, key) == tree_digest(b, key)
        ),
        "tree_digest_available": tree_digest(a, key) is not None,
        "params_available": bool(arrays_a),
        "n_parameter_arrays": len(arrays_a),
        "first_divergence": first_divergence(arrays_a, arrays_b) if arrays_a else None,
    }

    # 2. Fresh processes, fixed and differing hash seeds. Separates "this fit
    #    depends on the interpreter's hash salt" from "this fit depends on the
    #    process at all".
    report["cross_process"] = summarise_rung(
        run_child(key, rows, cols, seed, None, ("0", "1"))
    )
    # 3. Single-threaded, fresh processes. Localises concurrency as the cause.
    report["single_threaded"] = summarise_rung(
        run_child(key, rows, cols, seed, 1, ("0", "1"))
    )

    report["verdict"] = _verdict(report)
    return report


def _verdict(report: dict[str, Any]) -> dict[str, Any]:
    """Reduce the ladder to the narrowest true statement.

    Deliberately does not collapse to a single boolean. "Not bit-reproducible"
    and "not bit-reproducible *because of threading*" are different findings with
    different fixes, and a one-word summary would lose the difference.

    An inconclusive rung propagates. If the single-threaded children never ran,
    nothing is attributed to concurrency, because the one condition that would
    test it is the missing one -- and the first version of this probe reported a
    clean ``bit_reproducible=True`` off the strength of rungs that had silently
    crashed.
    """
    same = report["same_process"]
    cross = report["cross_process"]
    single = report["single_threaded"]
    ran = [name for name, r in (("cross_process", cross), ("single_threaded", single))
           if r["ran"]]

    if not ran:
        # Only the in-process rung produced evidence. Say so rather than promoting
        # one condition to a general claim.
        agreed = bool(same["artifact_identical"])
        verdict: dict[str, Any] = {
            "bit_reproducible": agreed,
            "cause": None if agreed else "fit path dependence",
            "scope": "same process only; every fresh-process rung failed to run",
            "detail": (
                "two fits in one process produced identical bytes"
                if agreed
                else "two fits in one process disagreed: "
                + str(same["first_divergence"])
            ),
        }
    elif cross["artifact_identical"] and single["artifact_identical"]:
        verdict = {
            "bit_reproducible": True,
            "cause": None,
            "scope": (
                "within and across processes, single- and multi-threaded"
            ),
            "detail": (
                "identical artifact bytes at a fixed seed in every condition "
                "tested; thread count and PYTHONHASHSEED are not inputs to the "
                "result for this estimator"
            ),
        }
    elif not same["artifact_identical"] and same["params_available"]:
        if same["params_identical"]:
            verdict = {
                "bit_reproducible": False,
                "cause": "serialisation",
                "detail": (
                    "fitted parameters are identical but the pickled bytes are "
                    "not, so the difference is in dict/attribute ordering or "
                    "embedded metadata rather than in training"
                ),
            }
        else:
            verdict = {
                "bit_reproducible": False,
                "cause": "fit path dependence",
                "detail": (
                    "fitted parameters differ between two fits in one process "
                    f"with identical inputs: {same['first_divergence']}"
                ),
            }
    elif single["ran"] and cross["ran"] and (
        single["params_identical"] and not cross["params_identical"]
    ):
        verdict = {
            "bit_reproducible": False,
            "cause": "concurrent accumulation",
            "scope": "training, thread count dependent",
            "detail": (
                "parameters are identical when every thread count is pinned to "
                "1 and differ otherwise, so non-determinism enters through "
                "order-dependent accumulation across threads"
            ),
        }
    elif single["ran"] and cross["ran"] and (
        single["params_identical"] and single["artifact_identical"]
        and not cross["artifact_identical"]
    ):
        verdict = {
            "bit_reproducible": False,
            "cause": "concurrent accumulation (serialisation unaffected)",
            "scope": "training, thread count dependent",
            "detail": (
                "single-threading makes the artifact byte-identical; the "
                "default multi-threaded fit is not reproducible"
            ),
        }
    else:
        verdict = {
            "bit_reproducible": False,
            "cause": "unresolved",
            "scope": "unknown",
            "detail": (
                "not reproduced under any condition in this ladder; parameters "
                f"single-threaded identical={single['params_identical']}, "
                f"cross-process identical={cross['params_identical']}"
            ),
        }

    verdict["parameters_reproducible_single_threaded"] = single["params_identical"]
    verdict["parameters_reproducible_default"] = cross["params_identical"]
    verdict["rungs_that_ran"] = ran
    verdict["rungs_that_did_not_run"] = [
        name
        for name, r in (("cross_process", cross), ("single_threaded", single))
        if not r["ran"]
    ]
    return verdict


def library_versions() -> dict[str, str]:
    """Versions of everything that could move a number."""
    import importlib

    out: dict[str, str] = {"python": sys.version.split()[0], "numpy": np.__version__}
    for name in ("xgboost", "lightgbm", "sklearn", "scipy", "joblib"):
        try:
            module = importlib.import_module(name)
        except ImportError:
            out[name] = "not installed"
        else:
            out[name] = getattr(module, "__version__", "unknown")
    try:
        import platform

        out["platform"] = platform.platform()
        out["machine"] = platform.machine()
    except Exception:  # pragma: no cover
        pass
    return out


def run_all(rows: int, cols: int, seed: int, only: list[str]) -> dict[str, Any]:
    X, y = make_data(rows, cols, seed)
    report: dict[str, Any] = {
        "design": {
            "rows": rows,
            "cols": cols,
            "seed": seed,
            "data_digest": hashlib.sha256(X.tobytes()).hexdigest()
            + ":" + hashlib.sha256(y.tobytes()).hexdigest(),
            "conditions": [
                "same process, fitted twice",
                "fresh process per PYTHONHASHSEED in {0, 1}",
                "fresh process, all thread knobs pinned to 1",
            ],
            "digests_compared": [
                "artifact: SHA-256 of pickle(model, protocol=5)",
                "params: SHA-256 over float64 numpy attributes reachable from the "
                "model -- for the boosters this is the logistic head only, which "
                "is why it is not sufficient on its own",
                "tree: SHA-256 over the vendor's own serialisation of the learned "
                "ensemble (XGBoost save_raw / LightGBM model_to_string); the "
                "only digest that covers the trees",
            ],
            "note": (
                "a rung whose children all failed is recorded as ran=false with "
                "its stderr, and contributes no claim. A rung that never ran is "
                "not a rung that agreed."
            ),
        },
        "libraries": library_versions(),
        "cpu_count": os.cpu_count(),
        "estimators": [],
    }
    for key in ESTIMATORS:
        if only and key not in only:
            continue
        print(f"probing {key} ...", flush=True)
        report["estimators"].append(probe_estimator(key, X, y, seed, rows, cols))
        v = report["estimators"][-1]["verdict"]
        print(f"  bit_reproducible={v['bit_reproducible']} cause={v['cause']}", flush=True)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rows", type=int, default=100_000)
    parser.add_argument("--cols", type=int, default=50)
    parser.add_argument("--seed", type=int, default=20261004)
    parser.add_argument(
        "--only",
        nargs="*",
        choices=sorted(ESTIMATORS),
        help="restrict to these estimators",
    )
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)

    report = run_all(args.rows, args.cols, args.seed, list(args.only or []))
    text = json.dumps(report, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.output}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
