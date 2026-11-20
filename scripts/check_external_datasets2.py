import urllib.request
import re

# Check Droidware on Mendeley - look for download info
try:
    req = urllib.request.Request('https://data.mendeley.com/datasets/x7sb4g2kkv/2', headers={'User-Agent': 'Mozilla/5.0'})
    with urllib.request.urlopen(req, timeout=30) as resp:
        content = resp.read().decode('utf-8', errors='replace')
        
        # Look for download-related patterns
        for keyword in ['download', 'download_url', 'file_url', 's3', 'zenodo', 'figshare', 'github']:
            if keyword.lower() in content.lower():
                print(f"Droidware: '{keyword}' found")
        
        # Check for any .zip, .zip, .tar, .gz links
        file_links = re.findall(r'href="([^"]*\.(?:zip|tar|gz|rar|7z))"', content)
        print('File download links:', file_links[:10] if file_links else 'None')
        
        # Check for doi links
        doi_links = re.findall(r'doi\.org/([^\s"\']+)', content)
        print('DOI links:', doi_links[:5] if doi_links else 'None')
        
except Exception as e:
    print(f'Droidware error: {e}')

print('---')

# Check AndroMD on Mendeley
try:
    req = urllib.request.Request('https://data.mendeley.com/datasets/pwyj5b3khp/1', headers={'User-Agent': 'Mozilla/5.0'})
    with urllib.request.urlopen(req, timeout=30) as resp:
        content = resp.read().decode('utf-8', errors='replace')
        print(f"\nAndroMD Mendeley page found, length: {len(content)}")
        
        file_links = re.findall(r'href="([^"]*\.(?:zip|tar|gz|rar|7z))"', content)
        print('File download links:', file_links[:10] if file_links else 'None')
        
        doi_links = re.findall(r'doi\.org/([^\s"\']+)', content)
        print('DOI links:', doi_links[:5] if doi_links else 'None')
except Exception as e:
    print(f'AndroMD error: {e}')