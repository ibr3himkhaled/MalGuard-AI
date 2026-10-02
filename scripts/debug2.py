import json

with open("D:/MalGuard/train_models.ipynb", encoding="utf-8") as f:
    nb = json.load(f)

for i, cell in enumerate(nb["cells"]):
    src = "".join(cell.get("source", []))
    if "xgb.XGBClassifier" in src:
        print(f"Cell {i}:")
        for line in cell["source"]:
            print(f"  {line}", end="")
        print()
        break
