"""Download selected F-Droid APKs, verify SHA-256 against index, write manifest rows."""
import hashlib
import json
import time
import urllib.request
from pathlib import Path

OUT = Path("experiments/apk_candidate/external_validation")
sel_path = OUT / "manifests/fdroid_selected_index.json"
rows = json.load(open(sel_path))
TARGET = 250
MAX_TOTAL = 4 * 1024 ** 3
samples_dir = OUT / "samples/benign"
samples_dir.mkdir(parents=True, exist_ok=True)

manifest = []
total = 0
ok, fail = 0, 0
t_start = time.time()
for rec in rows:
    if ok >= TARGET or total + rec.get("size", 0) > MAX_TOTAL:
        break
    url = f"https://f-droid.org/repo/{rec['apkName']}"
    dest = samples_dir / rec["apkName"]
    status = "downloaded"
    ok_dl = False
    for attempt in range(2):
        try:
            urllib.request.urlretrieve(url, dest)
            ok_dl = True
            break
        except Exception as e:  # noqa: BLE001
            err = str(e)
            time.sleep(1)
    sha = None
    size = 0
    if ok_dl and dest.exists():
        h = hashlib.sha256()
        with open(dest, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        sha = h.hexdigest()
        size = dest.stat().st_size
        if rec.get("apk_sha256") and sha == rec["apk_sha256"]:
            hash_ok = True
        else:
            hash_ok = (rec.get("apk_sha256") in (None, ""))
            status = "hash_mismatch"
            if not hash_ok:
                dest.unlink()
                fail += 1
                manifest.append({**rec, "url": url, "download_status": "hash_mismatch",
                                 "computed_sha256": sha, "size": size})
                continue
        ok += 1
        total += size
    else:
        status = "download_failed"
        fail += 1
    manifest.append({**rec, "url": url, "download_status": status,
                     "computed_sha256": sha, "size": size})
    if ok % 25 == 0:
        print(f"[{ok}/{TARGET}] elapsed={time.time()-t_start:.0f}s total={total/1e6:.0f}MB")

with open(OUT / "manifests/fdroid_download_manifest.json", "w") as f:
    json.dump(manifest, f, indent=2)
print(f"DONE ok={ok} fail={fail} total={total/1e6:.0f}MB elapsed={time.time()-t_start:.0f}s")
