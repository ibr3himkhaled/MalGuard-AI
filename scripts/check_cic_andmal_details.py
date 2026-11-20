import urllib.request
import re

# Check CICMalDroid-2020 official page for any direct download links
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
            # Look for .apk, .zip, .tar links
            apk_links = re.findall(r'href="([^"]*\.apk[^"]*)"', content, re.IGNORECASE)
            zip_links = re.findall(r'href="([^"]*\.zip[^"]*)"', content, re.IGNORECASE)
            tar_links = re.findall(r'href="([^"]*\.(?:tar\.gz|tar\.bz2|tar\.xz)[^"]*)"', content, re.IGNORECASE)
            all_links = apk_links + zip_links + tar_links
            print(f"Found {len(apk_links)} .apk links, {len(zip_links)} .zip links, {len(tar_links)} tar links")
            if apk_links:
                print(f"APK links: {apk_files[:10]}")
            if zip_links:
                print(f"Zip links: {zip_links[:10]}")
            if tar_links:
                print(f"Tar links: {tar_links[:10]}")
            # Check for download button or download section
            if 'download' in content.lower():
                print("Page mentions 'download'")
    except Exception as e:
        print(f"Error: {e}")
    print()
