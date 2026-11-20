import urllib.request
import json
import re

# Search GitHub for kronodroid
try:
    req = urllib.request.Request('https://api.github.com/search/repositories?q=kronodroid', headers={'User-Agent': 'Mozilla/5.0'})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode('utf-8'))
        print(f'Total count: {data.get("total_count", 0)}')
        for item in data.get('items', [])[:10]:
            print(f'  {item["full_name"]} - {item.get("description", "N/A")}')
            print(f'    URL: {item.get("html_url", "N/A")}')
except Exception as e:
    print(f'GitHub search error: {e}')

print('---')

# Check Heriot-Watt Dropbox - look for .apk files
try:
    req = urllib.request.Request('https://www.dropbox.com/scl/fo/js2kra4l7yang2bd1a3a9/AEALOY1s94gqXWJ6M4ZI9S4?dl=0&rlkey=4qaj9uohg3hz5bzxhsaq5ttox', headers={'User-Agent': 'Mozilla/5.0'})
    with urllib.request.urlopen(req, timeout=30) as resp:
        content = resp.read().decode('utf-8', errors='replace')
        apk_files = re.findall(r'[A-Za-z0-9_-]+\.apk', content)
        print(f'Heriot-Watt Dropbox: Found {len(apk_files)} .apk files')
        if apk_files:
            print(f'First 10: {apk_files[:10]}')
        else:
            print('No .apk files found in Dropbox page')
except Exception as e:
    print(f'Heriot-Watt Dropbox error: {e}')
