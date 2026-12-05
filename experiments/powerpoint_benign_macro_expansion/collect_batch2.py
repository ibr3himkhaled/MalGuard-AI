"""Phase 2 expansion batch 2: oletools/pyOpenVBA-family tarballs + npm + gitee
+ more GitHub repos (quota-reset)."""
import io
import json
import tarfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

OUT = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion")
SCRATCH = Path(r"E:\MalGuard-Data\powerpoint\benign_macro_expansion\repos_scratch")
RAW_DIR = Path(r"E:\MalGuard-Data\powerpoint\benign_macro_expansion\raw")
HDR = {"User-Agent": "MalGuard-research"}
TARGET_EXT = (".pptm", ".ppam", ".potm")

REPOS = [
    "decalage2/oletools",
    "WilliamSmithEdward/pyOpenVBA",  # already done, cheap
    "aspose-slides/Aspose.Slides-for-Node.js-via-Java",
    "aspose-slides/Aspose.Slides-for-C--via-Java",
    "aspose-words/Aspose.Words-for-.NET",  # may include ppt assets? unlikely
    "scanny/python-pptx",
    "OpenXmlDev/Open-XML-SDK",  # alias
    "OfficeDev/Open-XML-SDK",
    "apache/poi",  # already done
    "robertlab/PowerPoint-Template",  # speculative
    "mj-e/pptm",  # speculative
    "xuwenbao/PPT-templates",  # speculative
]


def fetch(repo: str, branch: str) -> "bytes | None":
    url = f"https://codeload.github.com/{repo}/tar.gz/refs/heads/{branch}"
    try:
        req = urllib.request.Request(url, headers=HDR)
        with urllib.request.urlopen(req, timeout=600) as r:
            return r.read()
    except Exception:  # noqa: BLE001
        return None


def try_repo(repo):
    for branch in ("master", "main", "trunk", "develop"):
        data = fetch(repo, branch)
        if data:
            try:
                tarfile.open(fileobj=io.BytesIO(data), mode="r:gz").getnames()
                return data
            except Exception:  # noqa: BLE001
                continue
    return None


total = 0
for repo in REPOS:
    dest = SCRATCH / (repo.replace("/", "__") + ".tar.gz")
    if not dest.exists():
        data = try_repo(repo)
        if data is None:
            print(f"{repo}: no tarball")
            continue
        dest.write_bytes(data)
    n = 0
    try:
        with tarfile.open(dest, "r:gz") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                if not any(m.name.lower().endswith(e) for e in TARGET_EXT):
                    continue
                out = RAW_DIR / repo.replace("/", "__") / Path(m.name).name
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(tf.extractfile(m).read())
                n += 1
        print(f"{repo}: {n}")
        total += n
    except Exception as e:  # noqa: BLE001
        print(f"{repo}: extract error {e}")

# ---- npm registry search (free) ----------------------------------------
def npm_search(text):
    url = ("https://registry.npmjs.org/-/v1/search?text=" +
           urllib.parse.quote(text) + "&size=25")
    try:
        req = urllib.request.Request(url, headers=HDR)
        with urllib.request.urlopen(req, timeout=60) as r:
            return [o["package"]["name"] for o in json.loads(r.read())["objects"]]
    except Exception:  # noqa: BLE001
        return []


print("npm candidates:", npm_search("pptm")[:15])

# ---- gitee search (free tier) ------------------------------------------
def gitee_search(q):
    url = ("https://gitee.com/api/v5/search/repositories?q=" +
           urllib.parse.quote(q) + "&per_page=20")
    try:
        req = urllib.request.Request(url, headers=HDR)
        with urllib.request.urlopen(req, timeout=60) as r:
            return [it["full_name"] for it in json.loads(r.read())]
    except Exception as e:  # noqa: BLE001
        return [f"__err__ {type(e).__name__} {e}"]


gitee = []
for q in ("pptm", "ppam", "potm", "powerpoint 宏"):
    res = gitee_search(q)
    gitee += res
    print(f"gitee {q}: {res[:10]}")
(OUT / "batch2_discovery.json").write_text(
    json.dumps({"gitee": gitee, "npm": npm_search("pptm")}, indent=1),
    encoding="utf-8")
print("batch2 total files:", total)
