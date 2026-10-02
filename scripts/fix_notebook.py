import json

with open("D:/MalGuard/train_models.ipynb", encoding="utf-8") as f:
    nb = json.load(f)


def find_and_replace(cells, marker, new_source):
    for cell in cells:
        src = "".join(cell.get("source", []))
        if marker in src:
            cell["source"] = new_source
            cell["outputs"] = []
            cell["execution_count"] = None
            print(f"  Replaced cell with marker: {marker[:50]}")
            return True
    print(f"  WARNING: marker not found: {marker[:50]}")
    return False


# ============================================================
# 1. Replace LOAD TRAINING DATA cell (Cell 7)
# ============================================================
find_and_replace(nb["cells"], "print('Loading training data...", [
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
])

# ============================================================
# 2. Replace LOAD TEST DATA cell (Cell 8)
# ============================================================
find_and_replace(nb["cells"], "print('Loading test data...", [
    "print('Phase 2b: Loading test data (streaming)...')\n",
    "t0 = time.time()\n",
    "\n",
    "n_test = count_rows(test_files)\n",
    "print(f'  Total test samples: {n_test:,}')\n",
    "\n",
    "X_test_full = np.zeros((n_test, N_FEATURES), dtype=np.float32)\n",
    "y_test_full = np.zeros(n_test, dtype=np.int8)\n",
    "\n",
    "row_idx = 0\n",
    "for i, fp in enumerate(test_files):\n",
    "    ft = Path(fp).stem.split('_')[1]\n",
    "    count = 0\n",
    "    with open(fp, encoding='utf-8') as f:\n",
    "        for line in f:\n",
    "            sample = json.loads(line)\n",
    "            flat = flatten_features(sample)\n",
    "            X_test_full[row_idx] = [flat.get(k, 0.0) for k in feature_names]\n",
    "            y_test_full[row_idx] = sample.get('label', 0)\n",
    "            row_idx += 1\n",
    "            count += 1\n",
    "    gc.collect()\n",
    "    print(f'  [{i+1}/{len(test_files)}] {ft}: {count:,} (total: {row_idx:,})')\n",
    "\n",
    "print(f'\\nX_test: {X_test_full.shape} ({X_test_full.nbytes / 1e6:.0f} MB)')\n",
    "print(f'Y distribution: {np.bincount(y_test_full.astype(int))}')\n",
    "print(f'Elapsed: {time.time()-t0:.0f}s')",
])

# ============================================================
# 3. Fix train_test_split (Cell 9)
# ============================================================
find_and_replace(nb["cells"], "X_train, X_val, y_train, y_val = train_test_split", [
    "X_train, X_val, y_train, y_val = train_test_split(\n",
    "    X_train_full, y_train_full, test_size=0.1, random_state=42, stratify=y_train_full\n",
    ")\n",
    "del X_train_full, y_train_full\n",
    "gc.collect()\n",
    "print(f'Train: {len(X_train):,} ({X_train.nbytes/1e6:.0f} MB), '\n",
    "      f'Val: {len(X_val):,} ({X_val.nbytes/1e6:.0f} MB), '\n",
    "      f'Test: {len(X_test_full):,} ({X_test_full.nbytes/1e6:.0f} MB)')",
])

# ============================================================
# 4. Fix XGBoost (move early_stopping_rounds to fit)
# ============================================================
find_and_replace(nb["cells"], "xgb.XGBClassifier", [
    "print('Training XGBoost...')\n",
    "t0 = time.time()\n",
    "xgb_model = xgb.XGBClassifier(\n",
    "    n_estimators=300, max_depth=8, learning_rate=0.1,\n",
    "    subsample=0.8, colsample_bytree=0.8, eval_metric='auc',\n",
    "    random_state=42, n_jobs=-1, tree_method='hist',\n",
    ")\n",
    "xgb_model.fit(X_train, y_train, eval_set=[(X_val, y_val)],\n",
    "              early_stopping_rounds=30, verbose=50)\n",
    "print(f'XGBoost trained in {time.time()-t0:.0f}s')",
])

# ============================================================
# 5. Fix LightGBM (eval_set tuple format)
# ============================================================
find_and_replace(nb["cells"], "lgb.LGBMClassifier", [
    "print('Training LightGBM...')\n",
    "t0 = time.time()\n",
    "lgb_model = lgb.LGBMClassifier(\n",
    "    n_estimators=300, max_depth=8, learning_rate=0.1,\n",
    "    subsample=0.8, colsample_bytree=0.8, random_state=42,\n",
    "    n_jobs=-1, verbose=-1,\n",
    ")\n",
    "lgb_model.fit(X_train, y_train, eval_set=[(X_val, y_val)],\n",
    "              callbacks=[lgb.early_stopping(30), lgb.log_evaluation(50)])\n",
    "print(f'LightGBM trained in {time.time()-t0:.0f}s')",
])

# ============================================================
# Save
# ============================================================
with open("D:/MalGuard/train_models.ipynb", "w", encoding="utf-8") as f:
    json.dump(nb, f, indent=1)

print("\nAll cells fixed. Notebook saved.")
