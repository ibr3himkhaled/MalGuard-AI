import urllib.request
import re

# Try KronoDroid GitHub via web search
urls = [
    'https://github.com/search?q=kronodroid&type=repositories',
    'https://github.com/search?q=kronodroid+android+malware&type=repositories',
]

for url in urls:
    print(f'=== {url} ===')
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=30) as resp:
            content = resp.read().decode('utf-8', errors='replace')
            print(f'Status: {resp.status}, Length: {len(content)}')
            # Look for repository links
            repo_links = re.findall(r'href="(/[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+)"', content)
            unique_repos = list(set(repo_links))
            if unique_repos:
                print(f'Found repos: {unique_repos[:10]}')
            else:
                print('No repo links found')
            # Check for 'kronodroid' mentions
            if 'kronodroid' in content.lower():
                print('Found "kronodroid" in page content')
            else:
                print('No "kronodroid" mention found')
    except Exception as e:
        print(f'Error: {e}')
    print()
