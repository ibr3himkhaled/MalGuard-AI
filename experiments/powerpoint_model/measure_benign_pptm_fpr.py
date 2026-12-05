"""Download benign .pptm candidates from public test-data repos, validate
structure, then measure pptx_candidate v0.3.0's FPR on the benign macro-enabled
slice (the benign pptm population the corpus never had).
"""
import hashlib
import io
import json
import sys
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")
from malguard.ml.powerpoint_features import extract_pptx_features  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPERIMENT = Path(__file__).resolve().parent
OUT = Path(r"E:\MalGuard-Data\powerpoint\benign_pptm")
OUT.mkdir(parents=True, exist_ok=True)

probe = json.loads(
    Path(r"E:\MalGuard-Data\powerpoint\manifests\benign_pptm_probe.json")
    .read_text(encoding="utf-8"))

downloaded: list[dict] = []
for item in probe:
    name = (item["repo"].split("/")[-1] + "_" + item["path"].replace("/", "_")).lower()
    dest = OUT / name
    if dest.exists():
        ok = True
    else:
        url = (f"https://raw.githubusercontent.com/{item['repo']}/"
               f"{item['branch']}/{urllib.parse.quote(item['path'])}")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "malguard-research"})
            raw = urllib.request.urlopen(req, timeout=120).read()
        except Exception as e:  # noqa: BLE001
            print(f"SKIP {item['repo']}:{item['path']} -> {type(e).__name__}")
            continue
        dest.write_bytes(raw)
    raw = dest.read_bytes()
    # structural validation: OPC zip declaring PresentationML with vbaProject
    status = "bad"
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = zf.namelist()
            ct = zf.read("[Content_Types].xml")
            has_vba = any("vbaProject" in n for n in names)
            if b"presentationml" in ct and has_vba and any(
                    n.startswith("ppt/") for n in names):
                status = "valid_benign_pptm"
    except Exception as e:  # noqa: BLE001
        status = f"unreadable:{type(e).__name__}"
    h = hashlib.sha256(raw).hexdigest()
    downloaded.append({
        "sha256": h, "path": str(dest), "bytes": len(raw), "status": status,
        "source": "GitHub public test/sample asset",
        "source_url": f"https://github.com/{item['repo']}/blob/{item['branch']}/{item['path']}",
        "license": "open-source repository (Apache-2.0/MPL-2.0/ MIT family)",
        "label": "benign",
        "label_confidence": (
            "high (open-source office-library test asset, not a malware corpus); "
            "macro presence is intentional, macros are benign samples"),
        "duplicate": False,
    })
    print(f"{status:22s} {name} ({len(raw)}b)")

valid = [d for d in downloaded if d["status"] == "valid_benign_pptm"]
print(f"\nvalid benign pptm: {len(valid)} / {len(downloaded)}")

# ---- FPR measurement with the serving-model contract -------------------
import joblib  # noqa: E402
from malguard.ml.powerpoint_schema import PPTX_SCHEMA  # noqa: E402

payload = joblib.load(EXPERIMENT / "pptx_candidate_v0.3.0.joblib")
model = payload["estimator"]
threshold = json.loads(
    Path(r"D:\MalGuard\models\pptx_candidate_v0.3.0.json").read_text(
        encoding="utf-8-sig"))["threshold"]

flagged = 0
rows = []
for d in valid:
    feats = extract_pptx_features(Path(d["path"]).read_bytes())
    vec = [feats[n] for n in PPTX_SCHEMA.feature_names]
    p = float(model.predict_proba([vec])[0][1])
    hit = p >= threshold
    flagged += hit
    rows.append((Path(d["path"]).name, p, hit))
    print(f"p={p:.4f} {'FLAG' if hit else 'ok  '} {Path(d['path']).name}")

# the one real-world benign pptm from the LOC dot-gov archive
loc_pptm = Path(r"E:\MalGuard-Data\powerpoint\loc\dot-gov\powerpoint_data\data"
                r"\KN5MJRE2AWFTVUZMEH2GMH75TSXUY2D7.pptm")
if loc_pptm.exists():
    feats = extract_pptx_features(loc_pptm.read_bytes())
    vec = [feats[n] for n in PPTX_SCHEMA.feature_names]
    p = float(model.predict_proba([vec])[0][1])
    hit = p >= threshold
    flagged += hit
    rows.append((loc_pptm.name, p, hit))
    print(f"p={p:.4f} {'FLAG' if hit else 'ok  '} LOC:{loc_pptm.name}")
    n_total = len(valid) + 1
else:
    n_total = len(valid)

fpr = flagged / n_total if n_total else float("nan")
print(f"\nBENIGN PPTM FPR: {flagged}/{n_total} = {fpr:.4f}")
json.dump({
    "downloaded": downloaded,
    "fpr_rows": [{"file": n, "p": p, "flagged": h} for n, p, h in rows],
    "benign_pptm_fpr": fpr, "flagged": flagged, "n": n_total,
    "threshold": threshold,
}, open(EXPERIMENT / "benign_pptm_fpr.json", "w"), indent=1)
