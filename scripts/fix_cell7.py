import json

with open("D:/MalGuard/train_models.ipynb", encoding="utf-8") as f:
    nb = json.load(f)

nb["cells"][7]["source"] = [
    "import gc\n",
    "\n",
    "def count_rows(files):\n",
    "    total = 0\n",
    "    for fp in files:\n",
    "        with open(fp, encoding='utf-8') as f:\n",
    "            for _ in f:\n",
    "                total += 1\n",
    "    return total\n",
    "\n",
    "print('Phase 1: Discovering feature keys...')\n",
    "t0 = time.time()\n",
    "\n",
    "sample_file = train_files[0]\n",
    "with open(sample_file, encoding='utf-8') as f:\n",
    "    first_sample = json.loads(f.readline())\n",
    "first_flat = flatten_features(first_sample)\n",
    "feature_names = sorted(first_flat.keys())\n",
    "N_FEATURES = len(feature_names)\n",
    "print(f'  Features per sample: {N_FEATURES}')\n",
    "\n",
    "print('Counting training rows...')\n",
    "n_train = count_rows(train_files)\n",
    "print(f'  Total training samples: {n_train:,}')\n",
    "\n",
    "X_train_full = np.zeros((n_train, N_FEATURES), dtype=np.float32)\n",
    "y_train_full = np.zeros(n_train, dtype=np.int8)\n",
    "\n",
    "print('Phase 2: Loading training data (streaming)...')\n",
    "row_idx = 0\n",
    "for i, fp in enumerate(train_files):\n",
    "    ft = Path(fp).stem.split('_')[1]\n",
    "    count = 0\n",
    "    with open(fp, encoding='utf-8') as f:\n",
    "        for line in f:\n",
    "            sample = json.loads(line)\n",
    "            flat = flatten_features(sample)\n",
    "            X_train_full[row_idx] = [flat.get(k, 0.0) for k in feature_names]\n",
    "            y_train_full[row_idx] = sample.get('label', 0)\n",
    "            row_idx += 1\n",
    "            count += 1\n",
    "    gc.collect()\n",
    "    print(f'  [{i+1}/{len(train_files)}] {ft}: {count:,} (total: {row_idx:,})')\n",
    "\n",
    "print(f'\\nFeatures: {N_FEATURES}')\n",
    "print(f'X_train: {X_train_full.shape} ({X_train_full.nbytes / 1e6:.0f} MB)')\n",
    "print(f'Y distribution: {np.bincount(y_train_full.astype(int))}')\n",
    "print(f'Elapsed: {time.time()-t0:.0f}s')",
]
nb["cells"][7]["outputs"] = []
nb["cells"][7]["execution_count"] = None

with open("D:/MalGuard/train_models.ipynb", "w", encoding="utf-8") as f:
    json.dump(nb, f, indent=1)

print("Cell 7 fixed. Verifying all key cells...")

with open("D:/MalGuard/train_models.ipynb", encoding="utf-8") as f:
    nb2 = json.load(f)

checks = {
    "count_rows": False,
    "np.zeros": False,
    "XGBoost": False,
    "LGBMClassifier": False,
    "train_test_split": False,
    "gc.collect": False,
}

for cell in nb2["cells"]:
    src = "".join(cell.get("source", []))
    if "count_rows" in src and "X_train_full" in src:
        checks["count_rows"] = True
        print("  [OK] Load train cell: streaming with pre-allocate")
    if "X_test_full = np.zeros" in src:
        checks["np.zeros"] = True
        print("  [OK] Load test cell: streaming with pre-allocate")
    if "xgb.XGBClassifier" in src and "early_stopping_rounds=30" in src and "fit(" in src:
        checks["XGBoost"] = True
        print("  [OK] XGBoost: early_stopping in fit()")
    if "LGBMClassifier" in src:
        checks["LGBMClassifier"] = True
        print("  [OK] LightGBM cell present")
    if "train_test_split" in src and "gc.collect" in src:
        checks["train_test_split"] = True
        print("  [OK] Split: deletes + gc.collect")

all_ok = all(checks.values())
print(f"\nAll checks passed: {all_ok}")
