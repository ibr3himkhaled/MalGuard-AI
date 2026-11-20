import urllib.request
import re

# Check CICMalDroid-2020 APK page
url = 'https://cicresearch.ca/CICDataset/CICAndMal2020/browse.php?p=APKs'
print(f"Fetching: {url}")
try:
    req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
    with urllib.request.urlopen(req, timeout=30) as resp:
        content = resp.read().decode('utf-8', errors='replace')
        print(f"Status: {resp.status}, Length: {len(content)} chars")
        
        # Look for .apk links
        apk_links = re.findall(r'href="([^"]*\.apk[^"]*)"', content, re.IGNORECASE)
        print(f"\nFound {len(apk_links)} .apk links:")
        for link in apk_links[:20]:
            print(f"  {link}")
        if len(apk_links) > 20:
            print(f"  ... and {len(apk_links) - 10} more")
            
        # Look for .zip links
        zip_links = re.findall(r'href="([^"]*\.zip[^"]*)"', content, re.IGNORECASE)
        print(f"\nFound {len(zip_links)} .zip links")
        if zip_links:
            print(f"First 10: {zip_links[:10]}")
            
        # Check for directory listing
        if 'Parent Directory' in content:
            print("\nDirectory listing available")
        if 'Index of' in content:
            print("Directory index page detected")
            
except Exception as e:
    print(f"Error: {e}")
