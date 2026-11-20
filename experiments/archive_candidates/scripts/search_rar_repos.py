import urllib.request
import json

req = urllib.request.Request(
    "https://api.github.com/search/repositories?q=rar+archive&per_page=10",
    headers={"User-Agent": "MalGuard-Research/1.0"},
)
try:
    with urllib.request.urlopen(req, timeout=15) as r:
        data = json.loads(r.read().decode())
        print("Total repos found:", data.get("total_count"))
        for item in data.get("items", [])[:5]:
            print("  ", item["full_name"], "-", item["html_url"])
except Exception as e:
    print("Failed:", e)
