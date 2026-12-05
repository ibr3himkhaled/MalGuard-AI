import json
import re
import zipfile
from pathlib import Path

rows = [json.loads(l) for l in open(
    r"E:\MalGuard-Data\powerpoint\manifests\mod2sad_ppt_downloads.jsonl",
    encoding="utf-8") if "rejected" in l]
p = Path(rows[0]["stored_as"])
zf = zipfile.ZipFile(p)
print("parts:", zf.namelist()[:12])
ct = zf.read("[Content_Types].xml").decode("utf-8", "replace")
print("content types:", re.findall(r'ContentType="([^"]+)"', ct)[:14])
print("Override count:", ct.count("<Override"))
