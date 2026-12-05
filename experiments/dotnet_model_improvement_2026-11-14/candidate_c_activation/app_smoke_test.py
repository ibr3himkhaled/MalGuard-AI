import json
import time
import urllib.request
import uuid

BASE = "http://127.0.0.1:8000"
fx = r"D:\MalGuard-ResearchData\dotnet_improvement\nuget_holdout_v2\Newtonsoft.Json_13.0.4\net20__Newtonsoft.Json.dll"
data = open(fx, "rb").read()
boundary = uuid.uuid4().hex
pre = (
    "--%s\r\n"
    'Content-Disposition: form-data; name="file"; filename="net20__Newtonsoft.Json.dll"\r\n'
    "Content-Type: application/octet-stream\r\n\r\n" % boundary
).encode()
body = pre + data + ("\r\n--%s--\r\n" % boundary).encode()
req = urllib.request.Request(
    BASE + "/api/v1/analyze/analyze",
    data=body,
    headers={"Content-Type": "multipart/form-data; boundary=" + boundary},
    method="POST",
)
resp = json.load(urllib.request.urlopen(req, timeout=120))
aid = resp.get("analysis_id")
print("queued:", aid, "| status:", resp.get("status"))
final = None
for _ in range(90):
    time.sleep(2)
    try:
        r2 = json.load(urllib.request.urlopen(BASE + "/api/v1/analyze/" + aid, timeout=30))
    except Exception as e:  # noqa: BLE001
        print("poll error:", e)
        continue
    st = r2.get("status")
    if st in ("completed", "failed", "error"):
        final = r2
        break
print("--- FINAL ---")
print(json.dumps(final, indent=1, default=str)[:4000])
