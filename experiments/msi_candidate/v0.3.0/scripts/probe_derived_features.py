"""Probe defensible derived/ratio features on v0.2.0 development data.

Derived only from existing extracted values (no new file reads), finite by
construction (guarded denominators), and versioned as schema v2 candidates.
Read-only; the frozen test partition is excluded.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

import numpy as np  # noqa: E402
from sklearn.metrics import roc_auc_score  # noqa: E402

V020 = REPO / "experiments" / "msi_candidate" / "v0.2.0"


def load_dev() -> tuple:
    data = np.load(V020 / "datasets" / "features_primary.npz", allow_pickle=True)
    X = data["X"].astype(np.float64)
    y = data["y"].astype(int)
    names = [str(n) for n in data["feature_names"]]
    split = {}
    for line in (V020 / "splits" / "split_manifest.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            split[row["sha256"].lower()] = row["split"]
    dev_mask = np.asarray([split.get(s) in {"train", "validation"} for s in data["sha256"]])
    return X[dev_mask], y[dev_mask], names, data["sha256"][dev_mask]


def idx(names, name):
    return names.index(name)


def safe_div(num, den):
    out = np.zeros_like(num, dtype=np.float64)
    np.divide(num, den, out=out, where=den != 0)
    return out


def derived_features(X, names):
    sc = X[:, idx(names, "msi_stream_count")]
    fr = X[:, idx(names, "msi_file_rows_read")]
    cr = X[:, idx(names, "msi_component_rows_read")]
    fsz = X[:, idx(names, "msi_file_declared_size_total_log1p")]
    car = X[:, idx(names, "msi_custom_action_rows")]
    cd = X[:, idx(names, "msi_custom_action_decoded")]
    ft = X[:, idx(names, "msi_file_table_decoded")]
    pp = X[:, idx(names, "msi_package_properties_decoded")]
    er = X[:, idx(names, "msi_extension_rows")]
    ic = X[:, idx(names, "msi_icon_rows")]
    sr = X[:, idx(names, "msi_service_install_rows")]
    sh = X[:, idx(names, "msi_shortcut_rows")]
    dr = X[:, idx(names, "msi_directory_rows")]
    ur = X[:, idx(names, "msi_upgrade_rows")]
    lr = X[:, idx(names, "msi_launch_condition_rows")]
    reg = X[:, idx(names, "msi_registry_rows")]

    return {
        "msi_stream_per_file_row": safe_div(sc, np.maximum(fr, 1.0)),
        "msi_avg_declared_file_size_log1p": safe_div(fsz, np.maximum(fr, 1.0)),
        "msi_component_per_file_row": safe_div(cr, np.maximum(fr, 1.0)),
        "msi_custom_action_per_file_row": safe_div(car, np.maximum(fr, 1.0)),
        "msi_decoded_structure_breadth": (
            ft + pp + cd + (er > 0) + (ic > 0) + (sr > 0) + (sh > 0) + (dr > 0)
            + (ur > 0) + (lr > 0) + (reg > 0)
        ),
        "msi_stream_residual_vs_files": sc - fr,
        "msi_file_residual_vs_streams": fr - sc,
    }


def main():
    X, y, names, sha = load_dev()
    print(f"development samples: {len(y)} (benign={int((y == 0).sum())}, malicious={int((y == 1).sum())})")
    print()
    base = {
        "msi_stream_count": X[:, idx(names, "msi_stream_count")],
        "msi_file_declared_size_total_log1p": X[:, idx(names, "msi_file_declared_size_total_log1p")],
        "msi_file_rows_read": X[:, idx(names, "msi_file_rows_read")],
    }
    print("BASELINE univariate AUC (dev):")
    for fname, values in base.items():
        auc = float(roc_auc_score(y, values))
        print(f"  {fname:<45} auc={auc:.4f}")
    print()
    derived = derived_features(X, names)
    print("DERIVED univariate AUC (dev):")
    results = []
    for fname, values in derived.items():
        if np.all(values == values[0]):
            auc = 0.5
        else:
            auc = float(roc_auc_score(y, values))
        results.append((auc, fname))
        direction = "higher_benign" if auc >= 0.5 else "higher_malicious"
        print(f"  {fname:<45} auc={max(auc, 1 - auc):.4f} dir={direction}")
    results.sort(reverse=True)
    print()
    print("Top derived by AUC:")
    for auc, fname in results[:8]:
        print(f"  {fname:<45} auc={max(auc, 1 - auc):.4f}")
    print()
    sc = base["msi_stream_count"]
    print("|derived vs stream_count correlation|:")
    for fname, values in derived.items():
        if np.std(values) == 0 or np.std(sc) == 0:
            corr = 0.0
        else:
            corr = float(np.corrcoef(values, sc)[0, 1])
        print(f"  {fname:<45} {abs(corr):.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
