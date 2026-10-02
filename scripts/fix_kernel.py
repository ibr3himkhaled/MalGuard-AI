import json

with open("D:/MalGuard/train_models.ipynb", encoding="utf-8") as f:
    nb = json.load(f)

nb["metadata"]["kernelspec"] = {
    "display_name": "Python 3",
    "language": "python",
    "name": "python3"
}

with open("D:/MalGuard/train_models.ipynb", "w", encoding="utf-8") as f:
    json.dump(nb, f, indent=1)

print("Fixed kernel name to python3")
