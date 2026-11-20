import urllib.request
import json

# Check KronoDroid GitHub repository
urls = [
    'https://api.github.com/repos/alejandro-welk/kronodroid',
    'https://api.github.com/repos/kronodroid/kronodroid',
    'https://api.github.com/repos/clamor-project/kronodroid',
    'https://api.github.com/repos/kronos-project/kronodroid',
]

for url in urls:
    print(f'=== {url} ===')
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode('utf-8'))
            print(f'Status: {resp.status}')
            print(f'Name: {data.get("name", "N/A")}')
            print(f'Description: {data.get("description", "N/A")}')
            print(f'Stars: {data.get("stargazers_count", 0)}')
            print(f'URL: {data.get("html_url", "N/A")}')
            print(f'Description: {data.get("description", "N/A")[:200]}')
    except Exception as e:
        print(f'Error: {e}')
