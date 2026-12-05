import re
import ssl
import urllib.request

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
h = urllib.request.urlopen(
    urllib.request.Request(
        "https://datalake.abuse.ch/malware-bazaar/daily/",
        headers={"User-Agent": "x"}),
    timeout=60, context=ctx).read().decode(errors="replace")
links = re.findall(r'href="([^"]+)"', h)
print(links[-10:])
