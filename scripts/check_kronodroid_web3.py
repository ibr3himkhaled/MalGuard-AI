import urllib.request
import re

# Try various KronoDroid GitHub URLs
urls = [
    'https://github.com/kronodroid/kronodroid',
    'https://github.com/kronodroid-project/kronodroid',
    'https://github.com/kronodroid-research/kronodroid',
    'https://github.com/kronodroid-research/kronodroid-dataset',
    'https://github.com/kronodroid-project/kronodroid-dataset',
    'https://github.com/kronodroid-project/kronodroid-data',
    'https://github.com/kronodroid-research/kronodroid-data',
    'https://github.com/kronodroid/kronodroid-dataset',
    'https://github.com/kronodroid/kronodroid-dataset',
    'https://github.com/kronodroid-project/kronodroid-data',
]

for url in urls:
    print(f'=== {url} ===')
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=15) as resp:
            content = resp.read().decode('utf-8', errors='replace')
            print(f'Status: {resp.status}, Length: {len(content)}')
            # Look for APK files
            apk_files = re.findall(r'[A-Za-z0-9_-]+\.apk', content)
            if apk_files:
                print(f'Found {len(apk_files)} .apk files: {apk_files[:10]}')
            # Check if it's a valid repo page
            if 'repository' in content.lower() or 'repository' in content:
                print('  Repository page found')
            else:
                print('  Not a repository page or redirected')
    except Exception as e:
        print(f'Error: {e}')
    print()
