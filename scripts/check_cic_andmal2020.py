import urllib.request

print("Checking CCCS-CIC-AndMal-2020 official pages...")

# Try the official UNB page first
urls = [
    "https://www.unb.ca/cic/datasets/andmal2020.html",
    "https://cicresearch.ca/CICDataset/CICAndMal2020/",
]

for url in urls:
    print(f"\n=== {url} ===")
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=30) as resp:
            content = resp.read().decode('utf-8', errors='replace')
            print(f"Status: {resp.status}, Length: {len(content)} chars")
            # Print first 2000 chars to understand what's there
            print(content[:2000])
    except Exception as e:
        print(f"Error: {e}")
