import json

with open("D:/MalGuard/train_models.ipynb", encoding="utf-8") as f:
    nb = json.load(f)

for cell in nb["cells"]:
    src = "".join(cell.get("source", []))
    if "xgb.XGBClassifier" in src:
        cell["source"] = [
            "print('Training XGBoost...')\n",
            "t0 = time.time()\n",
            "xgb_model = xgb.XGBClassifier(\n",
            "    n_estimators=300, max_depth=8, learning_rate=0.1,\n",
            "    subsample=0.8, colsample_bytree=0.8, eval_metric='auc',\n",
            "    early_stopping_rounds=30, random_state=42, n_jobs=-1,\n",
            "    tree_method='hist',\n",
            ")\n",
            "xgb_model.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=50)\n",
            "print(f'XGBoost trained in {time.time()-t0:.0f}s')",
        ]
        cell["outputs"] = []
        cell["execution_count"] = None
        print("Fixed XGBoost cell in notebook")
        break

with open("D:/MalGuard/train_models.ipynb", "w", encoding="utf-8") as f:
    json.dump(nb, f, indent=1)

print("Notebook saved")
