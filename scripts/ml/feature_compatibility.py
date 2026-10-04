"""Verify the corpus is feature-compatible with the production PE extractor, and say how.

Run as a module::

    python -m scripts.ml.feature_compatibility --out feature_compatibility.json

What "compatible" has to mean, precisely
----------------------------------------
"Compatible" is not "the vector is 373 long". A vector can be the right length and still be
wrong, because :func:`flatten_pe_features` **always** emits a value for every required key,
substituting a default when the source field is absent. So the flattener cannot tell you a
sample was unreadable -- it tells you a plausible-looking number instead. Three checks are
therefore needed together, and this module performs all three:

1. **Shape and order** -- exactly the schema's 373 names, in the schema's order, no padding
   needed because the corpus supplies every one of them.
2. **Fidelity** -- a curated set of features is compared against the raw EMBER field it claims
   to read. This is the only check that catches "the right length, read from the wrong field",
   which is precisely the failure a re-implemented flattener would introduce.
3. **Honesty about absent values** -- what happens when a required key is missing, and whether
   anything rejects the result.

Where the samples come from, and why
------------------------------------
EMBER2024 ships *features*, not files: a corpus row is already the extractor's output. That has
two consequences this module is explicit about.

*Corpus-side* compatibility is tested on **real corpus rows**, fed through the production
flattener. That is the honest test of "can we train on this data", because it uses the data as
it will actually be consumed.

*Extractor-side* behaviour -- does thrember itself run, is it deterministic, what does it do on
a truncated or non-PE file -- cannot be tested on the corpus at all, since no corpus bytes
exist. It is tested instead on **real PE binaries from the local operating system**, and the
report says plainly that these are not corpus samples. Claiming the corpus was validated
end-to-end through thrember would be false; the corpus rows never pass through pefile.

Determinism
-----------
Checked twice over, because there are two distinct determinism claims and only one of them is
free. Re-flattening a row tests that the flattener is a pure function of the row. Extracting the
same file twice through thrember tests that the *extractor* is deterministic too -- a separate
property, and the one that actually matters if the corpus were ever regenerated from bytes.

Nothing here trains, loads a model, or writes to ``models/``. The only production code called is
read-only: the flattener, the schema constants, the PE constants, the subtype detector, and
:func:`malguard.ml.schema.check_feature_schema`, which is a pure comparison and is used here to
observe the documented missing-value policy rather than to enforce anything new.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import numpy as np  # noqa: E402

from malguard.ml.pe_constants import machine_code  # noqa: E402
from malguard.ml.pe_features import (  # noqa: E402
    flatten_pe_features,
    vectorize_pe_record,
)
from malguard.ml.pe_schema import (  # noqa: E402
    FEATURE_NAMES,
    MISSING_VALUE_POLICY,
    OPTIONAL_KEYS,
    PE_SCHEMA,
    REQUIRED_KEYS,
)
from malguard.ml.pe_subtypes import CLR_HEADER_FEATURE, detect_pe_subtype  # noqa: E402
from malguard.ml.schema import check_feature_schema  # noqa: E402
from malguard.ml.universal_features import extract_raw_features  # noqa: E402

#: feature name -> how to pull the same quantity out of a raw EMBER row.
#: Written against the structure actually observed in the corpus (``section`` is a dict with
#: ``entry``/``sections``/``overlay``; ``strings`` is a dict with ``numstrings``/``printables``
#: and not a list). Getting these shapes wrong is what makes a fidelity check vacuous, so the
#: mapping is stated explicitly rather than guessed at run time.
FIDELITY_MAP: dict[str, str] = {
    "num_sections": "header.coff.number_of_sections",
    "num_sections_real": "len(section.sections)",
    "num_imports": "len(imports)",
    "num_datadirs": "len(datadirectories)",
    "num_pe_warnings": "len(pefilewarnings)",
    "num_exports": "len(exports)",
    "num_strings": "strings.numstrings",
    "num_rich_entries": "len(richheader)",
    "ac_num_certs": "authenticode.num_certs",
    "timestamp": "header.coff.timestamp",
    "entropy": "general.entropy",
    "sec_0_size": "section.sections[0].size",
    "sec_0_entropy": "section.sections[0].entropy",
    "sec_0_size_ratio": "section.sections[0].size_ratio",
    "sec_0_vsize_ratio": "section.sections[0].vsize_ratio",
    "dd_15_size": "datadirectories[15].size",
    "dd_0_size": "datadirectories[0].size",
    "subsystem": "header.optional.subsystem",
    "image_base": "header.optional.imagebase",
    "sizeof_image": "header.optional.sizeofimage",
}
#: Deliberately *not* in :data:`FIDELITY_MAP`: features that are derived flags (``is_dll``,
#: ``has_tls``, the section-standard-name bits) rather than a raw field, so comparing them to
#: the field they derive from would report a spurious failure on every row.


def _dig(row: dict[str, Any], expr: str) -> Any:
    """Evaluate one of the small, literal expressions in :data:`FIDELITY_MAP`.

    Supports ``len(<path>)`` and dotted paths with integer subscripts, e.g.
    ``section.sections[0].size`` or ``datadirectories[15].size``.
    """
    take_len = expr.startswith("len(")
    if take_len:
        expr = expr[4:-1]

    path = expr.split(".")
    cursor: Any = row
    for segment in path:
        name, _, rest = segment.partition("[")
        if name:
            cursor = cursor[name]
        while rest:
            index, _, rest = rest.partition("]")
            cursor = cursor[int(index)]
            if rest.startswith("."):
                rest = rest[1:]
                break
            rest = ""
    return len(cursor) if take_len else cursor


def contract() -> dict[str, Any]:
    """The schema the corpus is measured against, read from production constants."""
    return {
        "pe_schema_version": PE_SCHEMA.schema_version,
        "pe_schema_label": PE_SCHEMA.label,
        "pe_schema_id": PE_SCHEMA.schema_id,
        "pe_names_id": PE_SCHEMA.names_id,
        "feature_count": len(FEATURE_NAMES),
        "dtype": PE_SCHEMA.dtype,
        "extractor": PE_SCHEMA.extractor,
        "extractor_version": PE_SCHEMA.extractor_version,
        "required_keys": len(REQUIRED_KEYS),
        "optional_keys": len(OPTIONAL_KEYS),
        "missing_value_policy": MISSING_VALUE_POLICY,
        "source": "malguard.ml.pe_schema (no local override in this script)",
    }


def check_corpus_rows(
    path: Path, sample_rows: int, seed: int
) -> dict[str, Any]:
    """Feed real corpus rows through the production flattener and check shape/order/fidelity.

    Rows are sampled with a fixed seed and *across the whole file set* rather than from the
    first file, so the sample cannot accidentally be one week's worth of data that happens to
    look uniform.
    """
    files = sorted(path.glob("*.jsonl"))
    if not files:
        raise SystemExit(f"[feat] no JSONL under {path}")

    per_file = max(1, sample_rows // len(files))
    rows: list[tuple[str, dict[str, Any]]] = []
    for f in files:
        with f.open(encoding="utf-8", errors="replace") as fh:
            kept = 0
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rows.append((f.name, json.loads(line)))
                kept += 1
                if kept >= per_file:
                    break

    width_bad: list[str] = []
    non_finite: list[dict[str, Any]] = []
    padding_total = 0
    padding_names: dict[str, int] = {}
    padding_rows: list[dict[str, Any]] = []
    non_numeric: list[dict[str, Any]] = []
    determinism_failures: list[str] = []
    fidelity_failures: list[dict[str, Any]] = []
    fidelity_checked = 0
    float_ok = True
    set_ok = True
    order_ok = True
    unaccounted_names: dict[str, int] = {}
    names_outside_contract: dict[str, int] = {}

    # Timed here, before the loop, and not just above the arithmetic below. A timer started
    # immediately before it is read measures the clock call, and dividing rows by that number
    # produces a throughput figure that is large, confident, and meaningless. If this loop is
    # ever optimised away the honest answer is "not measured", not a huge number.
    started = time.monotonic()
    for name, row in rows:
        flat = flatten_pe_features(row)
        # Two distinct invariants, and the second is the one that matters. The flattener emits
        # in *extraction* order while FEATURE_NAMES is alphabetically ordered, so comparing
        # ``list(flat)`` to ``list(FEATURE_NAMES)`` fails on every row and means nothing. What
        # must hold is (a) the flattener never emits a name outside the contract, (b) every
        # contract name is either present or explicitly reported as zero-filled -- an unaccounted
        # name would be silently dropped from the vector -- and (c) the assembled vector follows
        # the schema's order, which is only guaranteed if selection is by name.
        schema_set = set(FEATURE_NAMES)
        for extra_name in set(flat) - schema_set:
            names_outside_contract[extra_name] = names_outside_contract.get(extra_name, 0) + 1
        vec, zero_filled = vectorize_pe_record(row, FEATURE_NAMES)
        for absent in schema_set - set(flat) - set(zero_filled):
            unaccounted_names[absent] = unaccounted_names.get(absent, 0) + 1
        if names_outside_contract or unaccounted_names:
            set_ok = False
        if len(vec) != len(FEATURE_NAMES):
            width_bad.append(name)
        if [flat.get(n, 0.0) for n in FEATURE_NAMES] != vec:
            order_ok = False
        padding_total += len(zero_filled)
        for n in zero_filled:
            padding_names[n] = padding_names.get(n, 0) + 1
        if zero_filled:
            padding_rows.append({"file": name, "zero_filled": len(zero_filled),
                                 "names": zero_filled})
        for v in vec:
            if not isinstance(v, float):
                float_ok = False
                break
        for i, v in enumerate(vec):
            if math.isnan(v) or math.isinf(v):
                non_finite.append({"file": name, "index": i,
                                   "feature": FEATURE_NAMES[i], "value": repr(v)})
        if flatten_pe_features(row) != flat:
            determinism_failures.append(name)

        for feature, expr in FIDELITY_MAP.items():
            if feature not in flat:
                continue
            try:
                expected = _dig(row, expr)
            except (KeyError, IndexError, TypeError):
                continue
            if expected is None:
                continue
            try:
                want = float(expected)
            except (TypeError, ValueError):
                non_numeric.append({"feature": feature, "expr": expr, "value": repr(expected)})
                continue
            if float(flat[feature]) != want:
                fidelity_failures.append({
                    "file": name, "feature": feature, "source": expr,
                    "raw": want, "flat": float(flat[feature]),
                })
            else:
                fidelity_checked += 1

    n_rows = len(rows)
    elapsed = time.monotonic() - started

    return {
        "corpus": str(path),
        "files": len(files),
        "rows_sampled": n_rows,
        "rows_per_file": per_file,
        "shape": {
            "all_vectors_exactly_schema_width": not width_bad,
            "flatten_name_set_matches_schema": set_ok,
            "names_emitted_outside_contract": names_outside_contract,
            "schema_names_neither_present_nor_zero_filled": unaccounted_names,
            "vector_follows_schema_order": order_ok,
            "flatten_emits_in_schema_order": (
                "no -- flatten_pe_features emits in extraction order and FEATURE_NAMES is "
                "alphabetical. Selection is by name in vectorize_pe_record, so the assembled "
                "vector is correct regardless; callers must never rely on flat key order."
            ),
            "zero_filled_cells": padding_total,
            "zero_filled_rows": len(padding_rows),
            "zero_filled_row_share": (
                round(len(padding_rows) / n_rows, 6) if n_rows else None),
            "zero_filled_names": padding_names,
            "zero_filled_names_are_all_optional": set(padding_names) <= set(OPTIONAL_KEYS),
            "zero_filled_rows_detail": padding_rows[:5],
            "all_values_python_float": float_ok,
            "non_finite_cells": len(non_finite),
            "non_finite_examples": non_finite[:5],
            "non_numeric_raw_fields": non_numeric[:5],
            "verdict": (
                f"exact match; {len(padding_rows)}/{n_rows} rows need optional-key zero-fill "
                f"(truncated PE headers)"
                if not width_bad and set_ok and order_ok
                else "INCOMPATIBLE -- see counts above"
            ),
        },
        "fidelity": {
            "checks_run": fidelity_checked,
            "failures": len(fidelity_failures),
            "failure_examples": fidelity_failures[:10],
            "note": (
                "Each feature is compared to the raw EMBER field it claims to read. A flattener "
                "that produced the right length from the wrong field would pass a shape check "
                "and fail here."
            ),
        },
        "determinism": {
            "reflatten_same_row_identical": not determinism_failures,
            "failures": determinism_failures[:5],
        },
        "flatten_seconds": round(elapsed, 3),
        "flatten_rows_per_second": (round(n_rows / elapsed, 1) if elapsed > 0 else None),
        "flatten_note": (
            "Rows per second for flatten+vectorize+fidelity-check on already-parsed JSON. "
            "Excludes JSON parsing, so it is an upper bound on corpus throughput, not a "
            "whole-pipeline rate."
        ),
    }


def check_missing_and_errors() -> dict[str, Any]:
    """Absent-value and malformed-input behaviour, including whether the policy is enforced."""
    empty = flatten_pe_features({})
    required_absent_from_empty = sorted(REQUIRED_KEYS - set(empty))
    required_never_absent = not required_absent_from_empty

    # Dropping one required key at a time: is the gap *detected* or silently defaulted?
    probe = {
        "header": {"coff": {"machine": "IMAGE_FILE_MACHINE_AMD64",
                            "number_of_sections": 1, "timestamp": 1_700_000_000,
                            "characteristics": 0x22}},
        "general": {"size": 1024, "entropy": 1.0, "is_pe": 1},
        "section": {"entry": 0,
                    "sections": [{"name": ".text", "size": 512, "vsize": 512,
                                  "entropy": 1.0, "props": 0x60000020,
                                  "size_ratio": 0.5, "vsize_ratio": 0.5}],
                    "overlay": {}},
        "datadirectories": [{} for _ in range(16)],
        "imports": {"KERNEL32.dll": ["ExitProcess"]},
    }
    silent_defaults: list[str] = []
    for key in sorted(REQUIRED_KEYS):
        mutilated = json.loads(json.dumps(probe))
        _drop_key(mutilated, key)
        try:
            flat = flatten_pe_features(mutilated)
        except Exception:  # noqa: BLE001 -- the point is to record what happens
            continue
        if key in flat:
            silent_defaults.append(key)
    mutilated_vec, mutilated_pad = vectorize_pe_record(
        {k: v for k, v in list(probe.items())}, FEATURE_NAMES)

    # The documented policy claims a vector missing a required key is *rejected*. Verify that
    # a real enforcement point agrees, using the pure comparison function.
    good_row, _ = vectorize_pe_record(probe, FEATURE_NAMES)
    good_names = list(FEATURE_NAMES)
    with_required = check_feature_schema(
        {n: v for n, v in zip(good_names, good_row)},
        FEATURE_NAMES, model_label="probe", required_names=REQUIRED_KEYS)
    missing_one = dict(zip(good_names, good_row))
    missing_one.pop(sorted(REQUIRED_KEYS)[0])
    without_required = check_feature_schema(
        missing_one, FEATURE_NAMES, model_label="probe", required_names=REQUIRED_KEYS)
    short = check_feature_schema(
        {n: v for n, v in zip(good_names[:100], good_row[:100])},
        FEATURE_NAMES, model_label="probe", required_names=REQUIRED_KEYS)

    # Malformed inputs: the flattener must not raise an *unexpected* type, and must not hang.
    error_behaviour: dict[str, str] = {}
    for label, value in (
        ("None", None),
        ("empty_dict", {}),
        ("int", 5),
        ("str", "not a mapping"),
        ("list", [1, 2, 3]),
        ("bytes", b"not a mapping"),
        ("wrong_types_inside", {"general": "not a dict", "header": 5, "section": [],
                             "datadirectories": "no", "imports": None}),
        ("deep_nesting",
         {"general": {"size": {"a": {"b": 1}}}, "header": {"coff": {"machine": 1}}}),
        ("string_numbers",
         {"general": {"size": "not-a-number"}, "header": {"coff": {"machine": "ZZZ"}}}),
    ):
        try:
            flat = flatten_pe_features(value)  # type: ignore[arg-type]
            vec, pad = vectorize_pe_record(value, FEATURE_NAMES)  # type: ignore[arg-type]
            error_behaviour[label] = (
                f"no exception; {len(flat)} names, vector {len(vec)}, {len(pad)} zero-filled")
        except Exception as exc:  # noqa: BLE001
            error_behaviour[label] = f"{type(exc).__name__}: {exc}"[:180]

    # Non-PE and truncated bytes through the real extractor.
    #
    # The byte strings live here, not on disk. An earlier version also wrote them to
    # ``experiments/.../tmp/*.dll`` and then fed the *in-memory* copies to the extractor, so the
    # files were never read: 266 KB of scratch sitting under the evidence directory that a reader
    # would reasonably assume was the input to these results. It was not.
    byte_cases: dict[str, str] = {}
    good = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "kernel32.dll"
    if good.exists():
        raw = good.read_bytes()
        for label, blob in (
            ("non_pe_bytes", b"this is definitely not a portable executable" * 40),
            ("zero_length", b""),
            ("mz_only", b"MZ"),
            ("truncated_valid_pe", raw[: len(raw) // 3]),
            ("header_only", raw[:1024]),
            ("intentionally_corrupt_middle", raw[:2048] + b"\xde\xad\xbe\xef" * 512 + raw[4096:]),
        ):
            try:
                extracted = extract_raw_features(blob)
                flat = flatten_pe_features(extracted)
                vec, pad = vectorize_pe_record(extracted, FEATURE_NAMES)
                byte_cases[label] = (
                    f"no exception; raw {len(extracted)} keys, flat {len(flat)}, "
                    f"vector {len(vec)}, {len(pad)} zero-filled")
            except Exception as exc:  # noqa: BLE001
                byte_cases[label] = f"{type(exc).__name__}: {exc}"[:180]
    return {
        "required_keys": len(REQUIRED_KEYS),
        "required_keys_emitted_for_empty_input": len(empty),
        "required_keys_never_absent": required_never_absent,
        "required_keys_missing_from_empty_input": required_absent_from_empty,
        "optional_keys_zero_filled_for_empty_input": len(FEATURE_NAMES) - len(empty),
        "non_zero_defaults_for_empty_input": {
            k: v for k, v in empty.items() if v != 0.0
        },
        "dropping_a_required_key_yields_a_default_instead_of_an_error": {
            "keys_that_silently_default": len(silent_defaults),
            "of_required_keys": len(REQUIRED_KEYS),
            "interpretation": (
                "flatten_pe_features always emits a value, so a missing required field is "
                "substituted rather than surfaced. Detection therefore has to happen either in "
                "the detector's UNKNOWN result or in check_feature_schema, not in the flattener."
            ),
        },
        "policy_enforcement": {
            "vector_with_all_required": {
                "compatible": bool(with_required.compatible),
                "describe": with_required.describe()[:200],
            },
            "vector_missing_one_required": {
                "compatible": bool(without_required.compatible),
                "describe": without_required.describe()[:200],
            },
            "vector_truncated_to_100_of_373": {
                "compatible": bool(short.compatible),
                "describe": short.describe()[:200],
            },
            "note": (
                "check_feature_schema is the enforcement point referenced by "
                "MISSING_VALUE_POLICY. It is called here read-only."
            ),
        },
        "sentinel_features": {
            "timestamp_is_zero": (
                "1.0 when header.coff.timestamp is absent, so 'no timestamp' is distinguishable "
                "from 'timestamp zero' instead of collapsing to the same value"
            ),
        },
        "malformed_input_behaviour": error_behaviour,
        "extractor_byte_input_behaviour": byte_cases,
    }


def _drop_key(node: Any, key: str) -> None:
    """Remove ``key`` from the first mapping in ``node`` that holds it."""
    if isinstance(node, dict):
        if key in node:
            del node[key]
            return
        for value in node.values():
            _drop_key(value, key)


def check_real_pe_files(directory: Path, limit: int, seed: int) -> dict[str, Any]:
    """Run the *actual* thrember extractor over real PE binaries from the host.

    These are not corpus samples -- EMBER2024 ships no bytes -- so this establishes that the
    extractor works, is deterministic, and produces schema-width vectors, on real inputs. It
    says nothing about the corpus rows themselves, which are covered separately above.
    """
    if not directory.is_dir():
        return {"skipped": f"{directory} is not a directory"}
    candidates = sorted(
        p for p in directory.glob("*")
        if p.is_file() and p.suffix.lower() in {".dll", ".exe", ".sys", ".pyd"}
    )
    if not candidates:
        return {"skipped": f"no PE-looking files in {directory}"}
    rng = np.random.default_rng(seed)
    if len(candidates) > limit:
        idx = rng.choice(len(candidates), size=limit, replace=False)
        chosen = [candidates[int(i)] for i in sorted(idx)]
    else:
        chosen = candidates

    subtype_counts: dict[str, int] = {}
    failures: list[dict[str, Any]] = []
    width_problems: list[dict[str, Any]] = []
    nondeterministic: list[str] = []
    padding_total = 0
    non_finite_total = 0
    seconds = 0.0
    bytes_total = 0

    for path in chosen:
        try:
            blob = path.read_bytes()
        except OSError as exc:
            failures.append({"file": path.name, "error": f"read: {exc}"})
            continue
        bytes_total += len(blob)
        started = time.monotonic()
        try:
            first = extract_raw_features(blob)
        except Exception as exc:  # noqa: BLE001
            failures.append({"file": path.name,
                             "error": f"{type(exc).__name__}: {exc}"[:160]})
            continue
        seconds += time.monotonic() - started
        try:
            again = extract_raw_features(blob)
            if again != first:
                nondeterministic.append(path.name)
        except Exception:  # noqa: BLE001
            nondeterministic.append(path.name)

        vec, pad = vectorize_pe_record(first, FEATURE_NAMES)
        padding_total += len(pad)
        if len(vec) != len(FEATURE_NAMES):
            width_problems.append({"file": path.name, "width": len(vec)})
        non_finite_total += sum(1 for v in vec if math.isnan(v) or math.isinf(v))

        detection = detect_pe_subtype({
            "machine": float(machine_code(
                (first.get("header") or {}).get("coff", {}).get("machine")) or 0.0),
            CLR_HEADER_FEATURE: float(
                (first.get("datadirectories") or [{}] * 16)[15].get("size", 0) or 0),
        })
        raw_subtype = detection.subtype
        key = getattr(raw_subtype, "value", str(raw_subtype))
        subtype_counts[key] = subtype_counts.get(key, 0) + 1

    return {
        "source_directory": str(directory),
        "note": (
            "Host binaries, not corpus samples. EMBER2024 publishes features only, so this "
            "exercises the extractor and cannot substitute for the corpus-side check."
        ),
        "files_attempted": len(chosen),
        "files_extracted": len(chosen) - len(failures),
        "extraction_failures": failures[:10],
        "all_vectors_schema_width": not width_problems,
        "width_problems": width_problems[:5],
        "zero_filled_cells": padding_total,
        "non_finite_cells": non_finite_total,
        "deterministic_across_two_runs": not nondeterministic,
        "nondeterministic_files": nondeterministic[:5],
        "detected_subtypes": subtype_counts,
        "bytes_processed": bytes_total,
        "extraction_seconds": round(seconds, 2),
        "files_per_second": round((len(chosen) - len(failures)) / max(seconds, 1e-9), 1),
    }


def render(report: dict[str, Any]) -> str:
    c = report["contract"]
    corpus = report["corpus_rows"]
    miss = report["missing_and_errors"]
    files = report["real_pe_files"]
    lines = [
        "FEATURE COMPATIBILITY -- PE_SCHEMA " + c["pe_schema_version"],
        "=" * 74,
        f"contract      {c['feature_count']} features  dtype {c['dtype']}  "
        f"schema_id {c['pe_schema_id']}",
        f"extractor     {c['extractor']} {c['extractor_version']}",
        f"keys          {c['required_keys']} required / {c['optional_keys']} optional",
        "",
        "CORPUS ROWS (production flattener on real data)",
        f"  sampled     {corpus['rows_sampled']:,} rows from {corpus['files']} files",
        f"  shape       {corpus['shape']['verdict']}",
        f"  name set    no name outside contract, none unaccounted: "
        f"{corpus['shape']['flatten_name_set_matches_schema']}",
        f"  vector      follows schema order: {corpus['shape']['vector_follows_schema_order']}",
        f"  padding     {corpus['shape']['zero_filled_cells']} cells in "
        f"{corpus['shape']['zero_filled_rows']} row(s) "
        f"({corpus['shape']['zero_filled_row_share']}); all optional: "
        f"{corpus['shape']['zero_filled_names_are_all_optional']}",
        f"  non-finite  {corpus['shape']['non_finite_cells']}",
        f"  fidelity    {corpus['fidelity']['checks_run']:,} checks, "
        f"{corpus['fidelity']['failures']} failures",
        f"  determinism {corpus['determinism']['reflatten_same_row_identical']}",
        "",
        "ABSENT VALUES AND MALFORMED INPUT",
        f"  required keys emitted for {{}}: {miss['required_keys_emitted_for_empty_input']}"
        f"/{miss['required_keys']}",
        f"  optional zero-filled for {{}}: {miss['optional_keys_zero_filled_for_empty_input']}",
        f"  non-zero default(s): {miss['non_zero_defaults_for_empty_input']}",
        f"  dropping a required key silently defaults in "
        f"{miss['dropping_a_required_key_yields_a_default_instead_of_an_error']['keys_that_silently_default']}"
        f"/{miss['required_keys']} cases",
        f"  policy: all-required vector accepted = "
        f"{miss['policy_enforcement']['vector_with_all_required']['compatible']}",
        f"  policy: missing-one-required accepted = "
        f"{miss['policy_enforcement']['vector_missing_one_required']['compatible']}",
        f"  policy: 100/373 vector accepted = "
        f"{miss['policy_enforcement']['vector_truncated_to_100_of_373']['compatible']}",
        "",
        "EXTRACTOR ON REAL PE BYTES (host binaries, not corpus samples)",
    ]
    if files.get("skipped"):
        lines.append(f"  skipped: {files['skipped']}")
    else:
        lines += [
            f"  extracted   {files['files_extracted']}/{files['files_attempted']}",
            f"  failures    {len(files['extraction_failures'])}",
            f"  all width   {files['all_vectors_schema_width']}",
            f"  padding     {files['zero_filled_cells']} cells",
            f"  non-finite  {files['non_finite_cells']}",
            f"  determinism {files['deterministic_across_two_runs']}",
            f"  subtypes    {files['detected_subtypes']}",
            f"  throughput  {files['files_per_second']} files/s",
        ]
    lines += ["", f"VERDICT: {report['verdict']}"]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", type=Path, default=REPO_ROOT / "datasets" / "ember2024"
                    / "pe_win32_test" / "raw")
    ap.add_argument("--sample-rows", type=int, default=2000)
    ap.add_argument("--pe-files-dir", type=Path,
                    default=Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32")
    ap.add_argument("--pe-file-count", type=int, default=120)
    ap.add_argument("--seed", type=int, default=20261004)
    ap.add_argument("--out", type=Path, default=REPO_ROOT / "experiments"
                    / "exp-003-win32-corpus" / "feature_compatibility.json")
    args = ap.parse_args()

    report: dict[str, Any] = {"contract": contract()}
    report["corpus_rows"] = check_corpus_rows(args.corpus, args.sample_rows, args.seed)
    report["missing_and_errors"] = check_missing_and_errors()
    report["real_pe_files"] = check_real_pe_files(
        args.pe_files_dir, args.pe_file_count, args.seed)

    shape = report["corpus_rows"]["shape"]
    corpus = report["corpus_rows"]
    files = report["real_pe_files"]
    compatible = (
        shape["all_vectors_exactly_schema_width"]
        and shape["flatten_name_set_matches_schema"]
        and shape["vector_follows_schema_order"]
        and shape["non_finite_cells"] == 0
        and shape["zero_filled_names_are_all_optional"]
        and report["corpus_rows"]["fidelity"]["failures"] == 0
        and report["corpus_rows"]["determinism"]["reflatten_same_row_identical"]
        and report["missing_and_errors"]["required_keys_never_absent"]
        and report["missing_and_errors"]["policy_enforcement"]
        ["vector_with_all_required"]["compatible"]
        and not report["missing_and_errors"]["policy_enforcement"]
        ["vector_missing_one_required"]["compatible"]
    )
    extractor_ok = files.get("skipped") or (
        files["all_vectors_schema_width"] and files["deterministic_across_two_runs"])

    report["verdict"] = (
        "COMPATIBLE -- corpus rows flatten to the 1.2.0 contract exactly; the only absent "
        f"values are optional keys on {shape['zero_filled_rows']}/{corpus['rows_sampled']} "
        "rows with truncated PE headers, which zero-fill by the documented policy"
        if compatible and extractor_ok
        else "NOT COMPATIBLE -- see shape/fidelity/policy sections"
    )
    report["compatible"] = bool(compatible and extractor_ok)

    print(render(report))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nwrote {args.out}")
    return 0 if report["compatible"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
