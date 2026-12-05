"""Candidate B: benign external-holdout acquisition from nuget.org.

Pulls the latest stable versions of popular .NET packages from the official
NuGet flat-container API and extracts managed assemblies (lib/**/*.dll, plus
ref/ variants excluded to avoid the same assembly twice).

Provenance: api.nuget.org official feed, package id + version recorded per
file. SHA-256 dedup within the holdout, against the Candidate A corpus, and
against the 966,261-hash EMBER exclusion list. Static validation (CLR data
directory) only; nothing executed. Output stays outside Git.
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

import requests

RESEARCH = Path("D:/MalGuard-ResearchData/dotnet_improvement")
OUT = RESEARCH / "nuget_holdout"
BASE = Path("D:/MalGuard/experiments/dotnet_model_improvement_2026-11-14")

PACKAGES = [
    "Newtonsoft.Json", "NLog", "Serilog", "Dapper", "RestSharp", "AutoMapper",
    "Castle.Core", "log4net", "HtmlAgilityPack", "CsvHelper", "MediatR",
    "StackExchange.Redis", "NodaTime", "SharpZipLib", "EntityFramework",
    "FluentValidation", "Nancy", "Owin", "protobuf-net", "BouncyCastle.Cryptography",
    "Humanizer", "Refit", "MongoDB.Driver", "RabbitMQ.Client", "Grpc.Core",
    "Firebase.Database", "Telegram.Bot", "Discord.Net", "WebSocketSharp",
    "NSwag", "Octokit", "LiveCharts", "Syncfusion.SfChart.WPF",
]

HIST = set(np.load(BASE / "dataset" / "ember_e412_distinct_hashes.npy").tolist()) if False else None


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def main() -> None:
    import numpy as np

    hist = set(np.load(BASE / "dataset" / "ember_e412_distinct_hashes.npy").tolist())
    corpus = set()
    for line in open(BASE / "dataset" / "dataset_manifest.jsonl", encoding="utf-8"):
        corpus.add(json.loads(line)["sha256"])

    OUT.mkdir(parents=True, exist_ok=True)
    manifest = []
    seen = set()
    dups = hist_hits = nonpe = 0
    for pkg in PACKAGES:
        try:
            r = requests.get(f"https://api.nuget.org/v3-flatcontainer/{pkg.lower()}/index.json", timeout=30)
            r.raise_for_status()
            versions = [v for v in r.json()["versions"] if "-" not in v]
            ver = versions[-1]
            url = f"https://api.nuget.org/v3-flatcontainer/{pkg.lower()}/{ver}/{pkg.lower()}.{ver}.nupkg"
            r2 = requests.get(url, timeout=60)
            r2.raise_for_status()
            with zipfile.ZipFile(io.BytesIO(r2.content)) as z:
                for name in z.namelist():
                    ln = name.lower()
                    if not (ln.startswith("lib/") and ln.endswith(".dll")) or "/ref/" in ln or "/netnative" in ln:
                        continue
                    data = z.read(name)
                    d = sha(data)
                    rec = {"package": pkg, "version": ver, "entry": name, "sha256": d, "size": len(data)}
                    if d in seen:
                        dups += 1
                        continue
                    seen.add(d)
                    if d in hist:
                        hist_hits += 1
                        rec["excluded"] = "historical_ember"
                        manifest.append(rec)
                        continue
                    if d in corpus:
                        hist_hits += 1
                        rec["excluded"] = "candidate_corpus"
                        manifest.append(rec)
                        continue
                    # static .NET validation via CLR directory
                    import pefile
                    ok_clr = False
                    try:
                        pe = pefile.PE(data=data, fast_load=True)
                        dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
                        ok_clr = bool(dd.VirtualAddress) and bool(dd.Size)
                    except Exception:
                        pass
                    if not ok_clr:
                        nonpe += 1
                        rec["excluded"] = "no_clr"
                        manifest.append(rec)
                        continue
                    out = OUT / f"{pkg}_{ver}" / Path(name).name
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(data)
                    manifest.append({**rec, "saved": str(out)})
            print(f"[{pkg}] {ver} done")
        except Exception as e:
            print(f"[{pkg}] FAILED: {type(e).__name__}: {e}"[:120])

    kept = [m for m in manifest if m.get("saved")]
    (BASE / "candidate_b" / "external_holdout" / "nuget_holdout_manifest.json").parent.mkdir(exist_ok=True)
    (BASE / "candidate_b" / "external_holdout" / "nuget_holdout_manifest.json").write_text(
        json.dumps({"source": "api.nuget.org official flat-container feed",
                    "packages_requested": len(PACKAGES), "files": manifest}, indent=1), encoding="utf-8")
    print("kept (CLR-validated, deduped):", len(kept), "| dups:", dups, "| excluded hist/corpus:", hist_hits, "| no-CLR:", nonpe)


if __name__ == "__main__":
    main()
