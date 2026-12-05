"""Phase 2 collection: benign macro-enabled PowerPoint via repo tarballs +
raw file URLs (no API quota involved).

Downloads each candidate repo as a tarball from codeload, extracts locally to
a scratch dir, and copies out every *.pptm/*.ppam/*.potm member with full
provenance. Structural validation + VBA detection happens in the manifest
builder. Nothing is executed.
"""
import io
import json
import tarfile
import urllib.request
import zipfile
from pathlib import Path

OUT = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion")
SCRATCH = Path(r"E:\MalGuard-Data\powerpoint\benign_macro_expansion\repos_scratch")
RAW_DIR = Path(r"E:\MalGuard-Data\powerpoint\benign_macro_expansion\raw")
SCRATCH.mkdir(parents=True, exist_ok=True)
RAW_DIR.mkdir(parents=True, exist_ok=True)
HDR = {"User-Agent": "MalGuard-research"}

# repos known or suspected to contain macro-family PowerPoint files
REPOS = [
    "apache/poi",
    "tonyqus/npoi",
    "dotnet/Open-XML-SDK",
    "plutext/docx4j",
    "aspose-slides/Aspose.Slides-for-Java",
    "aspose-slides/Aspose.Slides-for-Python-via-.NET",
    "aspose-slides/Aspose.Slides-for-.NET",
    "AdamWilsonLab/progress_indicators",
    "Hao-jieDai/RUC-PowerPoint-Template-Embedded-Macros",
    "WilliamSmithEdward/pyOpenVBA",
    "chelh/VBASync",
    "sandraros/PPT-Macro-Recorder",
    "seahorse-is-bored/PowerPoint_Anki_Macro-Addon",
    "kaueams/vba_pptm_xlsx_infoextraction",
    "veggie-bryan/CopyPastaMacro",
    "RC-Garcia/ReshuffleSlides-VBA",
    "RC-Garcia/SlideReshuffle",
    "miroslav-reiter/Microsoft_PowerPoint_VBA",
    "sinansonmez/PowerpointUsefulAddin",
    "leliukhin/ppt-macros",
    "asummerau/PPT_vba_macros",
    "yuying-fan/PowerpointMacros",
    "David-Brewin/PowerpointToPDF",
    "NattyNarwhal/PptMusic",
    "nishanc/powerpoint-slide-timeline",
    "josdea/macros",
    "sponrad/ppt-images",
    "antonylewis/powerpoint",
    "oscarrenalias/powerpoint-timeline-tool",
    "scythianwizard/ppt-font-change-macro",
    "mkirchner/pptufte",
    "naokidotdev/ProgressBar-PowerPoint",
    "uzhas-sovka/PowerPoint",
    "madyel/pptmedia",
    "Mr-Q526/PPTMaker-skill",
    "CreeperMPG/OrPPTMaster",
    "ppsoc/PetrusOS",
    "vtjoeh/webex-desk-slide-presenter",
]

TARGET_EXT = (".pptm", ".ppam", ".potm")


def fetch_tarball(repo: str, branch: str = "master") -> "bytes | None":
    url = f"https://codeload.github.com/{repo}/tar.gz/refs/heads/{branch}"
    try:
        req = urllib.request.Request(url, headers=HDR)
        with urllib.request.urlopen(req, timeout=600) as r:
            return r.read()
    except Exception:  # noqa: BLE001
        return None


def try_main_branch(repo: str):
    for branch in ("master", "main", "trunk", "develop"):
        data = fetch_tarball_branch(repo, branch)
        if data is None:
            continue
        try:
            tarfile.open(fileobj=io.BytesIO(data), mode="r:gz").getnames()
            return data, branch
        except Exception:  # noqa: BLE001
            continue
    return None, None


def fetch_tarball_branch(repo: str, branch: str) -> "bytes | None":
    return fetch_tarball(repo, branch)


collected = []
for repo in REPOS:
    dest = SCRATCH / (repo.replace("/", "__") + ".tar.gz")
    if not dest.exists():
        data, branch = try_main_branch(repo)
        if data is None:
            print(f"{repo}: FAILED (no tarball)")
            continue
        dest.write_bytes(data)
    try:
        with tarfile.open(dest, "r:gz") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                low = m.name.lower()
                if not any(low.endswith(e) for e in TARGET_EXT):
                    continue
                out = RAW_DIR / f"{repo.replace('/', '__')}" / Path(m.name).name
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(tf.extractfile(m).read())
                collected.append({
                    "repo": repo, "member": m.name,
                    "path": str(out),
                })
        print(f"{repo}: ok -> {sum(1 for c in collected if c['repo'] == repo)} files")
    except Exception as e:  # noqa: BLE001
        print(f"{repo}: extract error {type(e).__name__} {e}")

(OUT / "tarball_collection.json").write_text(
    json.dumps(collected, indent=1), encoding="utf-8")
print("total collected:", len(collected))
