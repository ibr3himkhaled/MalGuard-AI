"""Phase 4 audit: unified Office dataset inventory.

Walks every local office dataset (NapierOne raw zips, Contagio mixed corpus,
Dike OLE, MalwareBazaar OOXML, PowerPoint corpus), structurally classifies each
file/member, hashes it, and matches hashes against the MOD2SAD A-1 lists.

Output: E:\\MalGuard-Data\\powerpoint\\manifests\\office_dataset_inventory.jsonl
(no binaries leave the data volume; zips are streamed in-memory, nothing is
extracted to disk, nothing is executed).
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
from classify_formats import classify_ole  # noqa: E402

DATASETS = Path(r"D:\MalGuard\datasets")
CORPUS = Path(r"E:\MalGuard-Data\powerpoint")
OUT = CORPUS / "manifests" / "office_dataset_inventory.jsonl"
MOD2SAD = CORPUS / "manifests" / "mod2sad"


def load_mod2sad() -> tuple[set[str], set[str]]:
    mal, ben = set(), set()
    for p in MOD2SAD.glob("*.txt"):
        if p.name == "requirements.txt":
            continue
        hashes = {l.strip().lower() for l in p.read_text(
            encoding="utf-8").splitlines() if l.strip()}
        if "benign" in p.name.lower():
            ben |= hashes
        else:
            mal |= hashes
    return mal, ben


def classify_zip_member(name: str, ct: bytes) -> str:
    lower = name.lower()
    has_vba = "vbaproject" in lower
    if b"presentationml" in ct or "ppt/" in lower:
        return "pptm" if has_vba else "ppam" if b"addin" in ct else "pptx"
    if b"wordprocessingml" in ct or "word/" in lower:
        return "docm" if has_vba else "docx"
    if b"spreadsheetml" in ct or "xl/" in lower:
        return "xlsm" if has_vba else "xlsx"
    if b"[content_types].xml" in lower:
        return "ooxml_unknown"
    return "other"


def classify_ole_extended(p: Path, raw: bytes) -> str:
    if not raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "not_ole"
    try:
        res = classify_ole(p)
    except Exception:  # noqa: BLE001
        return "bad_ole"
    if res == "mb_ambiguous":
        # no MB metadata here; record ambiguous, resolved downstream by name
        return "ole_ambiguous"
    return res


def add_row(rows, seen, sha, fmt, label, label_conf, source, path, size,
            ext, used_in_training=False, mod2sad_status=""):
    if sha in seen:
        for r in rows:
            if r["sha256"] == sha:
                r["duplicate_multiplicity"] = r.get("duplicate_multiplicity", 1) + 1
        return
    seen.add(sha)
    rows.append({
        "sha256": sha,
        "detected_format": fmt,
        "original_extension": ext,
        "label": label,
        "label_confidence": label_conf,
        "source": source,
        "path": str(path),
        "bytes": size,
        "used_in_powerpoint_training": used_in_training,
        "mod2sad_match": mod2sad_status,
        "duplicate_multiplicity": 1,
    })


def hash_mod2sad(sha: str, mal: set[str], ben: set[str]) -> str:
    s = sha.lower()
    if s in mal:
        return "MOD2SAD_malicious"
    if s in ben:
        return "MOD2SAD_benign"
    return ""


def main() -> None:
    mal_hashes, ben_hashes = load_mod2sad()
    print(f"MOD2SAD loaded: malicious={len(mal_hashes)} benign={len(ben_hashes)}")
    rows: list[dict] = []
    seen: set[str] = set()

    # 1. PowerPoint corpus (already in training manifests)
    for line in (CORPUS / "manifests" / "consolidated_corpus.jsonl").read_text(
            encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        p = Path(r["path"])
        if not p.exists():
            continue
        raw = p.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        if raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            fmt = classify_ole_extended(p, raw)
        elif raw.startswith(b"PK\x03\x04"):
            fmt = "pptx_family"
        else:
            fmt = "other"
        add_row(rows, seen, sha, fmt, r["label"],
                r.get("label_confidence", "high"), f"powerpoint:{r['source']}",
                p, len(raw), p.suffix, used_in_training=True,
                mod2sad_status=hash_mod2sad(sha, mal_hashes, ben_hashes))

    # 2. MalwareBazaar OOXML (malicious, manifests on disk)
    mb_dir = DATASETS / "malwarebazaar_ooxml" / "samples"
    if mb_dir.exists():
        for p in mb_dir.iterdir():
            if not p.is_file():
                continue
            raw = p.read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            if raw.startswith(b"PK\x03\x04"):
                try:
                    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                        names = zf.namelist()
                        ct = zf.read("[Content_Types].xml")
                        fmt = "ooxml_unknown"
                        if any("vbaproject" in n.lower() for n in names):
                            for n in names:
                                if n.endswith("[Content_Types].xml"):
                                    continue
                        if b"presentationml" in ct:
                            fmt = "pptm" if any(
                                "vbaproject" in n.lower() for n in names) else "pptx"
                        elif b"wordprocessingml" in ct:
                            fmt = "docm" if any(
                                "vbaproject" in n.lower() for n in names) else "docx"
                        elif b"spreadsheetml" in ct:
                            fmt = "xlsm" if any(
                                "vbaproject" in n.lower() for n in names) else "xlsx"
                except Exception:  # noqa: BLE001
                    fmt = "bad_zip"
            else:
                fmt = "other"
            add_row(rows, seen, sha, fmt, "malicious",
                    "high (confirmed-malware platform)",
                    "malwarebazaar_ooxml (prior mission dataset)", p, len(raw),
                    p.suffix, mod2sad_status=hash_mod2sad(sha, mal_hashes, ben_hashes))

    # 3. Dike OLE (labeled by dike manifests)
    dike_manifest = DATASETS / "dike_ole" / "manifest.jsonl"
    if dike_manifest.exists():
        for line in dike_manifest.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            p = Path(r.get("path") or "")
            if not p.exists():
                cand = DATASETS / "dike_ole" / f"{r.get('sha256', '')[:32]}.ole"
                p = cand if cand.exists() else None
            if p is None:
                continue
            raw = p.read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            fmt = classify_ole_extended(p, raw)
            add_row(rows, seen, sha, fmt, r.get("label", "unknown"),
                    str(r.get("label_confidence", "medium")),
                    "dike_ole (prior mission dataset)", p, len(raw), p.suffix,
                    mod2sad_status=hash_mod2sad(sha, mal_hashes, ben_hashes))
    else:
        for p in (DATASETS / "dike_ole").glob("*.ole"):
            raw = p.read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            fmt = classify_ole_extended(p, raw)
            add_row(rows, seen, sha, fmt, "unknown", "unlabeled",
                    "dike_ole (no manifest found)", p, len(raw), p.suffix,
                    mod2sad_status=hash_mod2sad(sha, mal_hashes, ben_hashes))

    # 4. Contagio mixed corpus (single zip, streamed in-memory)
    cont_zip = DATASETS / "contagio_documents" / "raw" / \
        "contagio_16800_clean_11960_malicious.zip"
    if cont_zip.exists():
        prov = DATASETS / "contagio_documents" / "raw" / "archive_probe.json"
        prov_data = json.loads(prov.read_text(encoding="utf-8")) if prov.exists() else {}
        print("streaming contagio zip...")
        n_c, n_m = 0, 0
        with zipfile.ZipFile(cont_zip) as zf:
            for info in zf.infolist():
                name = (info.filename or "").replace("\\", "/")
                if name.endswith("/"):
                    continue
                # label by top folder name (contagio's own clean/malicious split)
                top = name.split("/", 1)[0].lower()
                if "clean" in top:
                    label, conf = "benign", "medium (contagio clean folder)"
                elif "malicious" in top:
                    label, conf = "malicious", "medium (contagio malicious folder)"
                else:
                    label, conf = "uncertain", "folder-name ambiguous; excluded"
                raw = zf.read(info)
                sha = hashlib.sha256(raw).hexdigest()
                ext = Path(name).suffix
                if raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
                    fmt = "ole_ambiguous"
                elif raw.startswith(b"PK\x03\x04"):
                    try:
                        with zipfile.ZipFile(io.BytesIO(raw)) as z2:
                            ct = z2.read("[Content_Types].xml")
                            fmt = classify_zip_member("\n".join(z2.namelist()), ct)
                    except Exception:  # noqa: BLE001
                        fmt = "bad_zip"
                else:
                    fmt = "other"
                status = hash_mod2sad(sha, mal_hashes, ben_hashes)
                if label == "benign":
                    n_c += 1
                elif label == "malicious":
                    n_m += 1
                add_row(rows, seen, sha, fmt, label, conf,
                        f"contagio_documents ({name.rsplit('/', 1)[0]})", None,
                        len(raw), ext, mod2sad_status=status)
        print(f"contagio: clean={n_c} malicious={n_m}")
        if prov_data:
            print("contagio provenance keys:", list(prov_data)[:6])

    # 5. NapierOne raw zips (benign archive datasets, streamed in-memory)
    for nz in sorted((DATASETS / "napierone_documents" / "raw").glob("*.zip")):
        kind = nz.stem.split("-")[0].lower()
        print(f"streaming napierone {nz.name} ...")
        n = 0
        try:
            with zipfile.ZipFile(nz) as zf:
                for info in zf.infolist():
                    name = (info.filename or "").replace("\\", "/")
                    if name.endswith("/") or not name.lower().endswith(
                            (".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
                             ".odp", ".odg", ".odt", ".ods")):
                        continue
                    raw = zf.read(info)
                    sha = hashlib.sha256(raw).hexdigest()
                    ext = Path(name).suffix
                    if raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
                        fmt = "ole_ambiguous" if kind == "ppt" else "ole_other"
                    elif raw.startswith(b"PK\x03\x04"):
                        try:
                            with zipfile.ZipFile(io.BytesIO(raw)) as z2:
                                ct = z2.read("[Content_Types].xml")
                                fmt = classify_zip_member("\n".join(z2.namelist()), ct)
                        except Exception:  # noqa: BLE001
                            fmt = "bad_zip"
                    else:
                        fmt = "other"
                    add_row(rows, seen, sha, fmt, "benign",
                            "high (NapierOne synthetic benign archive)",
                            f"NapierOne ({nz.name})", None, len(raw), ext,
                            mod2sad_status=hash_mod2sad(sha, mal_hashes, ben_hashes))
                    n += 1
        except Exception as e:  # noqa: BLE001
            print(f"  napierone {nz.name} failed: {type(e).__name__} {e}")
        print(f"  napierone {nz.name}: {n} members")

    with open(OUT, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")

    from collections import Counter
    tally = Counter((r["source"].split(" ")[0], r["label"], r["detected_format"])
                    for r in rows)
    matches = [r for r in rows if r["mod2sad_match"]]
    print(f"\nrows: {len(rows)}")
    print("MOD2SAD hash matches:", len(matches))
    for r in matches[:20]:
        print("  ", r["mod2sad_match"], r["detected_format"], r["source"],
              r["sha256"][:16])
    print("\ntop counts:")
    for k, v in sorted(tally.items(), key=lambda x: -x[1])[:25]:
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
