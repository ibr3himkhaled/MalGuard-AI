"""Probe candidate public repos for benign .pptm sample files (no auth).

Downloads nothing yet: lists candidate pptm files, reports sizes and repo
paths. Files from test-data/sample directories of open-source office libraries
are benign by construction (not malware corpora).
"""
import json
import urllib.request

CANDIDATES = [
    "apache/poi",
    "nissl-lab/npoi",
    "dotnet/Open-XML-SDK",
    "plutext/docx4j",
    "libreoffice/core",
    "aspose-slides/Aspose.Slides-for-Java",
    "aspose-slides/Aspose.Slides-for-Python-via-NET",
    "SyncfusionExamples",
    "OfficeDev/Open-XML-SDK",
    "tobya/DocTo",
    "closedxml/ClosedXML",
]

found = []
for repo in CANDIDATES:
    for branch in ("HEAD", "master", "main"):
        url = f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1"
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "malguard-research",
                "Accept": "application/vnd.github+json",
            })
            data = json.loads(urllib.request.urlopen(req, timeout=60).read())
        except Exception as e:  # noqa: BLE001
            print(f"{repo} ({branch}): {type(e).__name__} {e}")
            continue
        if data.get("truncated"):
            print(f"{repo} ({branch}): tree truncated")
        pptm = [t for t in data.get("tree", [])
                if t["path"].lower().endswith(".pptm") and t["type"] == "blob"]
        if pptm or data.get("tree"):
            print(f"{repo} ({branch}): {len(pptm)} pptm in {len(data.get('tree', []))} entries")
            for t in pptm:
                print(f"   {repo}@{branch}:{t['path']} ({t.get('size')}b)")
                found.append({"repo": repo, "branch": branch, "path": t["path"],
                              "size": t.get("size")})
            break
json.dump(found, open(r"E:\MalGuard-Data\powerpoint\manifests\benign_pptm_probe.json", "w"),
          indent=1)
print("TOTAL pptm candidates:", len(found))
