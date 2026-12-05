import requests

r = requests.get(
    "https://api.github.com/repos/MuharremAsln/Benign-Dataset/git/trees/main?recursive=1",
    timeout=30, headers={"Accept": "application/vnd.github+json"})
t = r.json()
blobs = [e for e in t["tree"] if e["type"] == "blob" and e["path"].endswith(".train")]
print("train blobs:", len(blobs), "| truncated:", t.get("truncated"))
sizes = [e["size"] for e in blobs]
print("total bytes:", sum(sizes), "=", round(sum(sizes) / 2**30, 2), "GiB")
print("first 3:", [(e["path"], e["size"]) for e in blobs[:3]])

e0 = blobs[0]
url = "https://raw.githubusercontent.com/MuharremAsln/Benign-Dataset/main/" + requests.utils.quote(e0["path"])
h = requests.head(url, timeout=30, allow_redirects=True)
print("raw head:", h.status_code, "len:", h.headers.get("content-length"), "ct:", h.headers.get("content-type"))
g = requests.get(url, timeout=60)
print("raw get:", g.status_code, "bytes:", len(g.content), "first16:", g.content[:16].hex())
print("matches api size:", len(g.content) == e0["size"])
