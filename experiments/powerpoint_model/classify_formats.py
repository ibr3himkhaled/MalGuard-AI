"""Classify stored samples into PowerPoint branches by real structure.

OLE/CFB files: PowerPoint when directory streams include 'PowerPoint Document'
or 'Current User'; word/excel classified separately (kept for reporting).
OOXML zips: presentationml when [Content_Types].xml or ppt/ parts say so.
Updates manifest records in place (branch + format fields).
"""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import olefile

DATA = Path(r"E:\MalGuard-Data\powerpoint")


def classify_ole(path: Path) -> str:
    try:
        with olefile.OleFileIO(path) as ole:
            names = ["/".join(n).lower() for n in ole.listdir()]
    except Exception:
        return "bad_ole"
    joined = " ".join(names)
    if "worddocument" in joined or "encryptedpackage" in joined or "dataspaces" in joined:
        return "doc"
    if "powerpoint document" in joined or "current user" in joined:
        return "ppt"
    if "workbook" in joined:
        return "xls"
    return "mb_ambiguous"


def classify_zip(path: Path) -> str:
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            if "[Content_Types].xml" not in names:
                return "other_zip"
            ct = zf.read("[Content_Types].xml")
            if b"presentationml" in ct or any(n.startswith("ppt/") for n in names):
                return "pptx"
            if b"wordprocessingml" in ct or any(n.startswith("word/") for n in names):
                return "docx"
            if b"spreadsheetml" in ct or any(n.startswith("xl/") for n in names):
                return "xlsx"
            return "other_zip"
    except Exception:
        return "bad_zip"


def classify(path: Path, container: str) -> str:
    if container == "ole":
        return classify_ole(path)
    if container == "zip":
        return classify_zip(path)
    return "unknown"


def process(manifest_name: str, path_of) -> None:
    man = DATA / "manifests" / manifest_name
    if not man.exists():
        print(manifest_name, "missing")
        return
    lines = man.read_text(encoding="utf-8").splitlines()
    out, counts = [], {}
    for line in lines:
        if not line.strip():
            continue
        r = json.loads(line)
        container = r.get("actual_format") or (
            "ole" if "path" in r else ("zip" if "hf_path" in r else "?"))
        if r.get("label") == "benign" and "hf_path" in r:
            r["branch"] = "pptx"  # zenodo harvest stores validated pptx only
        else:
            p = path_of(r)
            r["branch"] = classify(p, container) if p and p.exists() else "file_missing"
            # ambiguous OLE (macro-only ppt containers etc.): MB's declared
            # file_type decides ppt-family vs other office
            if r["branch"] == "mb_ambiguous":
                ft = (r.get("mb_file_type") or "").lower()
                r["branch"] = ("ppt" if ft in ("ppt", "pps", "ppa", "ppam", "pot")
                               else f"mb_ambiguous_{ft or 'unknown'}")
        counts[r["branch"]] = counts.get(r["branch"], 0) + 1
        out.append(json.dumps(r))
    man.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(manifest_name, "->", counts)


def mb_path(r):
    ext = ".ppt.ole" if r.get("actual_format") == "ole" else ".pptx.zip"
    return DATA / "malicious" / f"{r['downloaded_sha256'][:32]}{ext}"


def dike_path(r):
    name = f"{r['sha256']}.ole" if r.get("actual_format") != "zip" else f"{r['sha256']}.olezip"
    return DATA / "dike" / name


def daily_path(r):
    return DATA / "mb_daily" / f"{r['sha256']}.{r.get('format')}"


if __name__ == "__main__":
    process("mb_malicious.jsonl", mb_path)
    process("dike_manifest.jsonl", dike_path)
    process("mb_daily_manifest.jsonl", daily_path)
    process("zenodo_manifest.jsonl", lambda r: DATA / "benign" / f"zenodo_{r['sha256'][:32]}.pptx")
