import urllib.request
import re

# Check Droidware on Mendeley
try:
    req = urllib.request.Request('https://data.mendeley.com/datasets/x7sb4g2kkv/2', headers={'User-Agent': 'Mozilla/5.0'})
    with urllib.request.urlopen(req, timeout=30) as resp:
        content = resp.read().decode('utf-8', errors='replace')
        print('Droidware Mendeley page found, length:', len(content))
        downloads = re.findall(r'href="([^"]*download[^"]*)"', content)
        print('Download links found:', downloads[:5] if downloads else 'None')
        if 'apk' in content.lower():
            print('APK mentioned in page')
        if 'raw' in content.lower():
            print('raw mentioned in page')
except Exception as e:
    print(f'Droidware error: {e}')

print('---')

# Check AndroMD on Mendeley
try:
    req = urllib.request.Request('https://data.mendeley.com/datasets/pwyj5b3khp/1', headers={'User-Agent': 'Mozilla/5.0'})
    with urllib.request.urlopen(req, timeout=30) as resp:
        content = resp.read().decode('utf-8', errors='replace')
        print('AndroMD Mendeley page found, length:', len(content))
        downloads = re.findall(r'href="([^"]*download[^"]*)"', content)
        print('Download links found:', downloads[:5] if downloads else 'None')
        if 'apk' in content.lower():
            print('APK mentioned in page')
except Exception as e:
    print(f'AndroMD error: {e}')