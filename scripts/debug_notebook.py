import json

with open("D:/MalGuard/train_models.ipynb", encoding="utf-8") as f:
    nb = json.load(f)

for i, cell in enumerate(nb["cells"]):
    src = "".join(cell.get("source", []))
    if "gc.collect" in src and "REPLACED" in src:
        print(f"Cell {i} content:")
        for line in cell["source"]:
            print(f"  {repr(line)}")
