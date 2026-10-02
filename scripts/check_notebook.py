import json

with open("D:/MalGuard/train_models.ipynb", encoding="utf-8") as f:
    nb = json.load(f)

for cell in nb["cells"]:
    src = "".join(cell.get("source", []))
    if "def flatten_features" in src:
        for line in cell["source"][:5]:
            print(repr(line))
        print("...")
        print(f"Total lines: {len(cell['source'])}")
        print(f"Last line: {repr(cell['source'][-1])}")
        break
