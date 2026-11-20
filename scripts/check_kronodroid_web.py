import urllib.request

# Check KronoDroid GitHub page directly
urls = [
    'https://github.com/kronodroid/kronodroid',
    'https://github.com/alejandro-welk/kronodroid',
    'https://github.com/clamor-project/kronodroid',
]

for url in urls:
    print(f'=== {url} ===')
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=30) as resp:
            content = resp.read().decode('utf-8', errors='replace')
            print(f'Status: {resp.status}, Length: {len(content)}')
            # Look for download links or file listings
            import re
            apk_files = re.findall(r'[A-Za-z0-9_-]+\.apk', content)
            if apk_files:
                print(f'Found {len(apk_files)} .apk files: {apk_files[:10]}')
            else:
                print('No .apk files found')
            # Look for 'raw' or 'download' links
            raw_links = re.findall(r'href="([^"]*raw[^"]*)"', content)
            if raw_links:
                print(f'Raw links found: {raw_links[:5]}')
    except Exception as e:
        print(f'Error: {e}')
    print()
