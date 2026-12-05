"""Consolidate every collected PowerPoint manifest into one training corpus.

Reads all manifests under E:\\MalGuard-Data\\powerpoint\\manifests, resolves
each sample's file path, classifies it into the two format branches, and
emits a single deduplicated corpus table (JSONL) with:

  branch ("ppt" | "pptx"), label ("benign" | "malicious"), sha256, bytes,
  source, source_url, license, label_source, label_confidence, file path.

Non-PowerPoint branches (doc/docx/xls/...) are kept in the report but excluded
from the corpus. Dedupe is by content sha256; label-conflicting hashes are
excluded entirely.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

DATA = Path(r"E:\MalGuard-Data\powerpoint")
OUT = DATA / "manifests" / "consolidated_corpus.jsonl"
REPORT = DATA / "manifests" / "consolidated_report.json"

PPT_FILE_TYPES = {"ppt", "pps", "ppa", "ppam", "pot"}


def mb_path(r):
    ext = ".ppt.ole" if r.get("actual_format") == "ole" else ".pptx.zip"
    return DATA / "malicious" / f"{r['downloaded_sha256'][:32]}{ext}"


def dike_path(r):
    name = f"{r['sha256']}.ole" if r.get("actual_format") != "zip" else f"{r['sha256']}.olezip"
    return DATA / "dike" / name


def daily_path(r):
    return DATA / "mb_daily" / f"{r['sha256']}.{r.get('format')}"


def loc_path(r):
    return DATA / "loc" / "dot-gov" / "powerpoint_data" / r["loc_path"]


def zenodo_path(r):
    return DATA / "benign" / f"zenodo_{r['sha256'][:32]}.pptx"


def mod2sad_path(r):
    return Path(r["stored_as"]) if Path(r.get("stored_as") or "").exists() else None


def load(name, path_of, source, license_, label_source_fn, confidence):
    man = DATA / "manifests" / name
    if not man.exists():
        print("missing:", name)
        return []
    out = []
    for line in man.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        p = path_of(r)
        if p is None or not p.exists():
            continue
        branch = r.get("branch")
        if branch is None:
            continue
        if branch not in ("ppt", "pptx", "ppt_ole"):
            continue
        branch = "ppt" if branch == "ppt_ole" else branch
        label = r.get("label") or "malicious"
        out.append({
            "branch": branch,
            "label": label,
            "sha256": r["sha256"],
            "bytes": r.get("bytes"),
            "source": source,
            "source_url": r.get("source_url") or r.get("url") or "",
            "license": license_,
            "label_source": label_source_fn(r),
            "label_confidence": r.get("label_confidence") or confidence,
            "original_name": r.get("file_name") or r.get("original_name")
            or r.get("loc_path") or r.get("hf_path") or r.get("member") or "",
            "path": str(p),
        })
    return out


def main() -> None:
    samples = []
    samples += load(
        "mb_malicious.jsonl", mb_path, "MalwareBazaar",
        "abuse.ch fair use (malware corpus, research)",
        lambda r: "MalwareBazaar confirmed-malware platform record",
        "high",
    )
    samples += load(
        "mb_daily_manifest.jsonl", daily_path, "MalwareBazaar daily batch",
        "abuse.ch fair use (malware corpus, research)",
        lambda r: "MalwareBazaar daily export (confirmed-malware platform)",
        "high",
    )
    samples += load(
        "dike_manifest.jsonl", dike_path, "DikeDataset",
        "MIT (dataset repository)",
        lambda r: f"DikeDataset files/{'malware' if r.get('label') == 'malicious' else 'benign'}/"
                  f" directory + labels CSV malice confidence "
                  f"{r.get('label_confidence')}",
        "high (directory label) + Dike malice confidence",
    )
    samples += load(
        "loc_manifest.jsonl", loc_path,
        "LC Labs dot-gov PowerPoint dataset",
        "public domain / no known restrictions (Library of Congress)",
        lambda r: "Library of Congress .gov web archive (public-sector content)",
        "high",
    )
    samples += load(
        "zenodo_manifest.jsonl", zenodo_path,
        "HF Forceless/Zenodo10K",
        "CC BY 4.0",
        lambda r: "Zenodo open-access scholarly presentations archive",
        "high",
    )
    # MOD2SAD recovered samples: inject branch from structural_format
    man_mod = DATA / "manifests" / "mod2sad_ppt_downloads.jsonl"
    if man_mod.exists():
        for line in man_mod.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            if r.get("download_status") != "stored_verified":
                continue
            p = Path(r["stored_as"])
            if not p.exists():
                continue
            fmt = r.get("structural_format")
            if fmt == "ole_ppt_candidate":
                branch = "ppt"
            elif fmt in ("pptm", "pptx"):
                branch = "pptx"
            else:
                continue
            samples.append({
                "branch": branch,
                "label": "malicious",
                "sha256": r["sha256"],
                "bytes": r.get("bytes"),
                "source": "MOD2SAD A-1 (recovered via MalwareBazaar)",
                "source_url": r.get("source_url", ""),
                "license": "abuse.ch fair use (malware corpus, research); "
                           "MOD2SAD hash lists MIT",
                "label_source": "MOD2SAD A-1 malicious hash list + MalwareBazaar "
                                "confirmed-malware platform record",
                "label_confidence": "high",
                "original_name": r.get("name") or "",
                "path": str(p),
            })

    # benign macro-enabled pptm public test assets (branch pptx, benign)
    bp_path = DATA / "manifests" / "benign_pptm_manifest.jsonl"
    if bp_path.exists():
        for line in bp_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            p = Path(r["path"])
            if not p.exists():
                continue
            samples.append({
                "branch": "pptx",
                "label": "benign",
                "sha256": r["sha256"],
                "bytes": r.get("bytes") or p.stat().st_size,
                "source": "Public office-library test assets (benign pptm)",
                "source_url": r.get("source_url", ""),
                "license": "open-source library test assets (POI/NPOI, docx4j, "
                           "Aspose, Open-XML-SDK)",
                "label_source": "Public benign test asset from an open-source "
                                "office library's own test suite",
                "label_confidence": "high",
                "original_name": r.get("name") or p.name,
                "path": str(p),
            })

    # independent benign macro expansion - training split only (holdout is
    # kept OUT of the corpus; see benign_macro_holdout_manifest.jsonl)
    bm_path = DATA / "manifests" / "benign_macro_training_manifest.jsonl"
    if bm_path.exists():
        for line in bm_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            p = Path(r["path"])
            if not p.exists():
                continue
            samples.append({
                "branch": "pptx",
                "label": "benign",
                "sha256": r["sha256"],
                "bytes": r.get("bytes") or p.stat().st_size,
                "source": "Independent benign macro expansion (training split)",
                "source_url": r.get("source_group", ""),
                "license": "open-source repository content",
                "label_source": "Public VBA/office-library repository assets",
                "label_confidence": "high",
                "original_name": r.get("name") or p.name,
                "path": str(p),
            })

    # dedupe by sha256; conflicting labels excluded
    by_hash: dict[str, list[dict]] = {}
    for s in samples:
        by_hash.setdefault(s["sha256"], []).append(s)
    kept, conflicts = [], 0
    for h, group in by_hash.items():
        labels = {g["label"] for g in group}
        if len(labels) > 1:
            conflicts += 1
            continue
        # prefer keeping all branch variants separately (same hash in both
        # branches is possible only if formats disagree, which dedupe forbids)
        kept.append(group[0])
    duplicates_removed = len(samples) - len(kept) - conflicts

    with open(OUT, "w", encoding="utf-8") as fh:
        for s in sorted(kept, key=lambda x: (x["branch"], x["label"], x["sha256"])):
            fh.write(json.dumps(s) + "\n")

    tally = Counter((s["branch"], s["label"]) for s in kept)
    by_source = Counter((s["branch"], s["label"], s["source"]) for s in kept)
    report = {
        "rows_before_dedup": len(samples),
        "rows_after_dedup": len(kept),
        "duplicates_removed": duplicates_removed,
        "label_conflicts_excluded": conflicts,
        "tally_branch_label": {f"{b}/{l}": n for (b, l), n in sorted(tally.items())},
        "tally_branch_label_source": {
            f"{b}/{l}/{s}": n for (b, l, s), n in sorted(by_source.items())
        },
    }
    REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
