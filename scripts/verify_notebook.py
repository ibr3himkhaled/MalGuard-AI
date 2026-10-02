import json

with open("D:/MalGuard/train_models.ipynb", encoding="utf-8") as f:
    nb = json.load(f)

for i, cell in enumerate(nb["cells"]):
    src = "".join(cell.get("source", []))
    if "X_train_full = np.zeros" in src:
        print(f"--- Cell {i} (load train) ---")
        for line in cell["source"][:8]:
            print(f"  {repr(line)}")
        print(f"  ... total lines: {len(cell['source'])}")
        break

for i, cell in enumerate(nb["cells"]):
    src = "".join(cell.get("source", []))
    if "X_test_full = np.zeros" in src:
        print(f"--- Cell {i} (load test) ---")
        for line in cell["source"][:5]:
            print(f"  {repr(line)}")
        print(f"  ... total lines: {len(cell['source'])}")
        break

for i, cell in enumerate(nb["cells"]):
    src = "".join(cell.get("source", []))
    if "xgb.XGBClassifier" in src:
        print(f"--- Cell {i} (XGBoost) ---")
        for line in cell["source"]:
            print(f"  {repr(line)}")
        break
