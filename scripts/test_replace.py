import json

with open("D:/MalGuard/train_models.ipynb", encoding="utf-8") as f:
    nb = json.load(f)

marker = "print('Loading training data...')"
for i, cell in enumerate(nb["cells"]):
    src = "".join(cell.get("source", []))
    if marker in src:
        print(f"Found marker in cell {i}")
        # Replace it
        new_source = ["gc.collect()  # test\n", "print('REPLACED')\n"]
        cell["source"] = new_source
        cell["outputs"] = []
        cell["execution_count"] = None
        print(f"Replaced cell {i} source")
        break
else:
    print("Marker NOT found in any cell!")

with open("D:/MalGuard/train_models.ipynb", "w", encoding="utf-8") as f:
    json.dump(nb, f, indent=1)

# Verify
with open("D:/MalGuard/train_models.ipynb", encoding="utf-8") as f:
    nb2 = json.load(f)

for i, cell in enumerate(nb2["cells"]):
    src = "".join(cell.get("source", []))
    if "REPLACED" in src:
        print(f"Verified: cell {i} has REPLACED content: {cell['source']}")
        break
else:
    print("ERROR: REPLACED content not found after save!")
