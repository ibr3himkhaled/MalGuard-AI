"""Parse F-Droid index-v1.jar, select recent apps, build download list."""
import json
import zipfile
from pathlib import Path

jar = Path("experiments/apk_candidate/external_validation/manifests/index-v1.jar")
OUT = Path("experiments/apk_candidate/external_validation")

with zipfile.ZipFile(jar) as z:
    names = z.namelist()
    raw = None
    for n in names:
        if n.endswith("index-v1.json"):
            raw = z.read(n)
    assert raw is not None, names
idx = json.loads(raw.decode("utf-8"))
apps = idx["packages"]
print("n package-versions:", len(apps))

latest_by_pkg = {}
cutoff_ms = 1767225600000  # 2026-01-01 UTC
for pkgn, versions in idx["packages"].items():
    best = None
    for p in versions:
        if p.get("added", 0) < cutoff_ms:
            continue
        if best is None or int(p.get("versionCode", 0)) > best["versionCode"]:
            best = p
    if best is None:
        continue
    latest_by_pkg[pkgn] = {"package": pkgn, "versionCode": best["versionCode"],
                           "versionName": best.get("versionName"), "apkName": best.get("apkName"),
                           "added_epoch_ms": best["added"],
                           "apk_sha256": best.get("hash"),
                           "hashType": best.get("hashType"),
                           "size": best.get("size"),
                           "signer": best.get("signer")}
# enrich with app metadata (name/license)
appmeta = {a.get("packageName") or a.get("id"): a for a in idx["apps"] if isinstance(a, dict)}
for pkgn, rec in latest_by_pkg.items():
    am = appmeta.get(pkgn) or {}
    rec["app_name"] = am.get("name")
    rec["license"] = am.get("license")
    rec["categories"] = am.get("categories")
    rec["has_source"] = am.get("sourceCode")
sel = list(latest_by_pkg.values())
print("candidates added >= 2026-01-01:", len(sel))
sel.sort(key=lambda x: x["added_epoch_ms"])
out = sel[:600]
with open(OUT / "manifests/fdroid_selected_index.json", "w") as f:
    json.dump(out, f, indent=2)
print("saved first 600", out[:3])
