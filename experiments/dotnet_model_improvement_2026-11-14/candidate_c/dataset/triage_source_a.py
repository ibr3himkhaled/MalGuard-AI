"""Candidate C Source A triage: classify each downloaded .train file.

Classifies by PE characteristics only (static parsing; nothing executed):
  managed_exe / managed_dll / native_exe / native_dll / not_pe / error
Managed = CLR data directory (index 14) non-empty. DLL = PECharacteristic
DLL flag (0x2000). Also records machine, size, and CLR runtime version.
Writes dataset/source_a_triage.jsonl.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pefile

RESEARCH = Path("D:/MalGuard-ResearchData/dotnet_candidate_c/source_a_muharrem")
CC = Path("D:/MalGuard/experiments/dotnet_model_improvement_2026-11-14/candidate_c")


def classify(path: Path) -> dict:
    rec = {"file": path.name, "size": path.stat().st_size}
    try:
        pe = pefile.PE(str(path), fast_load=True)
        machine = pe.FILE_HEADER.Machine
        is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        clr = bool(dd.VirtualAddress) and bool(dd.Size)
        rec["machine"] = machine
        rec["clr"] = clr
        if clr:
            try:
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_CLR"]])
                clr_dir = getattr(pe, "DIRECTORY_ENTRY_CLR", None)
                if clr_dir is not None and clr_dir.struct is not None:
                    rec["runtime"] = f"{clr_dir.struct.MajorRuntimeVersion}.{clr_dir.struct.MinorRuntimeVersion}"
            except Exception:
                pass
        if clr and is_dll:
            rec["class"] = "managed_dll"
        elif clr:
            rec["class"] = "managed_exe"
        elif is_dll:
            rec["class"] = "native_dll"
        else:
            rec["class"] = "native_exe"
    except pefile.PEFormatError as e:
        rec["class"] = "not_pe"
        rec["error"] = str(e)[:80]
    except Exception as e:
        rec["class"] = "error"
        rec["error"] = f"{type(e).__name__}: {e}"[:80]
    return rec


def main():
    files = sorted(RESEARCH.glob("*.train"))
    print("files:", len(files))
    from collections import Counter
    counts = Counter()
    with open(CC / "dataset" / "source_a_triage.jsonl", "w", encoding="utf-8") as out:
        for i, p in enumerate(files):
            rec = classify(p)
            counts[rec["class"]] += 1
            out.write(json.dumps(rec) + "\n")
            if (i + 1) % 1000 == 0:
                print(f"  {i+1}/{len(files)}")
    print(json.dumps(dict(counts)))
    json.dump(dict(counts), open(CC / "dataset" / "source_a_triage_summary.json", "w"), indent=1)


if __name__ == "__main__":
    main()
