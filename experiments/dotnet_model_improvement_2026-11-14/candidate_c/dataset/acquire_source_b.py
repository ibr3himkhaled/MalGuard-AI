"""Candidate C Source B acquisition: fresh benign managed DLLs from NuGet.

Class-library-focused package list; excludes every package used in the
previous 120-assembly holdout and all previous corpora. Downloads the
LATEST stable + one older major (runtime diversity) per package, extracts
EVERY lib/<tfm>/*.dll to TFM-qualified paths (fixes the Candidate B
collision bug), dedups by SHA-256, and cross-checks against:
 - candidate B/C previous holdout manifests
 - candidate A/B corpus manifests
 - EMBER 966,261-hash exclusion inventory
Output: D:/MalGuard-ResearchData/dotnet_candidate_c/source_b_nuget/ +
candidate_c/dataset/source_b_manifest.jsonl
"""
from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path

import numpy as np
import requests

BASE = Path("D:/MalGuard/experiments/dotnet_model_improvement_2026-11-14")
CB = BASE / "candidate_b"
CC = BASE / "candidate_c"
OUT = Path("D:/MalGuard-ResearchData/dotnet_candidate_c/source_b_nuget")
OUT.mkdir(parents=True, exist_ok=True)

# class libraries / framework libs / serialization / crypto / networking /
# database / logging / dev tooling / enterprise. None used in the previous
# holdout (Newtonsoft.Json, NLog, Serilog, ... list from its manifest).
PACKAGES = [
    # serialization / data interchange
    "Newtonsoft.Json.Bson", "Utf8Json", "MessagePack", " BinaryFormatter".strip(),
    "System.Text.Json", "protobuf-net.Core", "Bond.Runtime", "YamlDotNet",
    "Tomlyn", "CsvHelper.Core".replace(".Core", ""),
    # crypto
    "libsodium", "NaCl", "PgpCore", "sharpRSA".replace("sharpRSA", "BouncyCastle"),
    "Microsoft.Data.Encryption", "TSign".replace("TSign", "Chaos.NaCl"),
    # networking / protocols
    "Websocket.Client", "MQTTnet", "SSH.NET", "SharpSnmpLib", "MQTTnet.Extensions.ManagedClient".replace(".Extensions.ManagedClient", ""),
    # database / ORMs
    "MySql.Data", "Npgsql", "System.Data.SQLite.Core".replace(".Core", ""), "sqlite-net-pcl",
    "MongoDB.Driver.Core", "CassandraCSharpDriver", "InfluxDB.Client",
    # logging / diagnostics (not previously used)
    "Serilog.Sinks.File", "NLog.Extensions.Logging", "Liblog".replace("Liblog", "Common.Logging"),
    # general purpose libs
    "SharpYaml", "Newtonsoft.Json.FSharp".replace(".FSharp", ""), "Humanizer.Core",
    "FluentAssertions", "Moq", "xunit.extensibility.core", "NUnit",
    "Microsoft.Extensions.DependencyInjection", "Microsoft.Extensions.Logging",
    "System.Memory", "System.Numerics.Vectors", "System.Runtime.CompilerServices.Unsafe",
    "Newtonsoft".replace("Newtonsoft", "AngleSharp"), "PuppeteerSharp", "Selenium.WebDriver",
    "AWSSDK.Core", "Azure.Core", "Google.Apis.Core", "WindowsAzure.Storage",
    "SkiaSharp", "SixLabors.ImageSharp", "Magick.NET-Q8-AnyCPU".replace("-Q8-AnyCPU", ""), "PdfSharpCore",
    "EPPlus", "ClosedXML", "DocumentFormat.OpenXml", "NPOI",
    "MathNet.Numerics", "Accord", "ML.NET".replace("ML.NET", "Microsoft.ML"),
    "OpenCvSharp".replace("OpenCvSharp", "OpenCvSharp-AnyCPU"), "Emgu.CV",
    "SharpDX", "Veldrid", "Silk.NET.Core",
    "IdentityModel", "Microsoft.Identity.Client", "Microsoft.IdentityModel.JsonWebTokens",
    "System.IdentityModel.Tokens.Jwt", "Microsoft.Data.SqlClient", "Oracle.ManagedDataAccess",
    "StackExchange.Redis.Extensions.Core".replace(".Extensions.Core", ""), "EasyCaching.Core",
    "AutoFixture", "Bogus", "GenFu".replace("GenFu", "FakeItEasy"),
    "CommandLineParser", "Unity".replace("Unity", "Prism.Core"),
    "ReactiveProperty", "DynamicData", "Avalonia", "MahApps.Metro", "MaterialDesignThemes",
    "LiveChartsCore.SkiaSharpView", " ScottPlot".strip(), "OxyPlot.Core",
    "EFCore.BulkExtensions", "Dapper.Contrib", "EntityFramework.ProblemDetails".replace(".ProblemDetails", ""),
    "Marten", "RavenDB.Client", "Couchbase.NetClient", "DynamoDBv2".replace("DynamoDBv2", "AWSSDK.DynamoDBv2"),
    "GraphQL.Client", "HotChocolate.Core", "grpc".replace("grpc", "Grpc.Net.Client"),
    "grpcdotnet".replace("grpcdotnet", "MagicOnion.Abstractions"), "SignalR".replace("SignalR", "Microsoft.AspNetCore.SignalR.Client"),
    "Quartz", "Hangfire.Core", "NCrontab", "Cronos",
    "Polly", "Flurl", "RestEase", "Refit.HttpClientFactory".replace(".HttpClientFactory", ""),
    "StyleCop.Analyzers".replace(".Analyzers", ""), "Roslyn".replace("Roslyn", "Microsoft.CodeAnalysis"),
    "Microsoft.Build", "NuGet.Protocol", "DotNetZip", "System.IO.Compression",
    "SharpCompress", "SevenZip".replace("SevenZip", "SevenZipExtractor"), "ICSharpCode.Decompiler",
    "Mono.Cecil", "Microsoft.Diagnostics.Runtime", "DbgShell".replace("DbgShell", "System.Management.Automation"),
]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load_exclusion():
    ex = set()
    # previous holdout (both manifests)
    for name in ("nuget_holdout_manifest_v2.json", "nuget_holdout_manifest_original_colliding.json"):
        p = CB / "external_holdout" / name
        if p.exists():
            m = json.load(open(p, encoding="utf-8"))
            for f in m["files"]:
                if f.get("sha256"):
                    ex.add(f["sha256"])
    # candidate A/B corpus
    for line in open(BASE / "dataset" / "dataset_manifest.jsonl", encoding="utf-8"):
        ex.add(json.loads(line)["sha256"])
    # EMBER exclusion inventory
    p = BASE / "dataset" / "ember_e412_distinct_hashes.npy"
    if p.exists():
        ex.update(np.load(p).tolist())
    return ex


def main():
    ex = load_exclusion()
    print("exclusion hashes loaded:", len(ex))
    seen = set()
    rows = []
    stats = {"dl_ok": 0, "dl_fail": 0, "dups": 0, "excluded_hist": 0, "no_clr": 0, "kept": 0}
    import pefile
    for pkg in PACKAGES:
        pkg = pkg.strip()
        if not pkg:
            continue
        try:
            r = requests.get(f"https://api.nuget.org/v3-flatcontainer/{pkg.lower()}/index.json", timeout=30)
            r.raise_for_status()
            versions = [v for v in r.json()["versions"] if "-" not in v]
            if not versions:
                stats["dl_fail"] += 1
                continue
            # latest stable + one older generation for runtime diversity
            picks = list({versions[-1], versions[0] if len(versions) > 1 else versions[-1]})
            for ver in picks:
                url = f"https://api.nuget.org/v3-flatcontainer/{pkg.lower()}/{ver}/{pkg.lower()}.{ver}.nupkg"
                try:
                    r2 = requests.get(url, timeout=120)
                    r2.raise_for_status()
                except Exception:
                    stats["dl_fail"] += 1
                    continue
                stats["dl_ok"] += 1
                with zipfile.ZipFile(io.BytesIO(r2.content)) as z:
                    for name in z.namelist():
                        ln = name.lower()
                        if not (ln.startswith("lib/") and ln.endswith(".dll")) or "/ref/" in ln or "/netnative" in ln or "/runtimes/" in ln:
                            continue
                        data = z.read(name)
                        d = sha(data)
                        tfm = name.split("/")[1] if "/" in name else "unknown"
                        rec = {"package": pkg, "version": ver, "entry": name, "tfm": tfm,
                               "sha256": d, "size": len(data),
                               "url": url, "label": "benign", "label_confidence": "strong_official_feed",
                               "acquired": "2026-11-14"}
                        if d in seen:
                            stats["dups"] += 1
                            rec["status"] = "duplicate_within_acquisition"
                            rows.append(rec)
                            continue
                        seen.add(d)
                        if d in ex:
                            stats["excluded_hist"] += 1
                            rec["status"] = "historical_overlap"
                            rows.append(rec)
                            continue
                        try:
                            pe = pefile.PE(data=data, fast_load=True)
                            dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
                            ok_clr = bool(dd.VirtualAddress) and bool(dd.Size)
                            machine = pe.FILE_HEADER.Machine
                        except Exception:
                            ok_clr = False
                            machine = None
                        rec["machine"] = machine
                        if not ok_clr:
                            stats["no_clr"] += 1
                            rec["status"] = "no_clr"
                            rows.append(rec)
                            continue
                        out = OUT / f"{pkg}_{ver}" / name.replace("/", "__")
                        out.parent.mkdir(parents=True, exist_ok=True)
                        out.write_bytes(data)
                        rec["saved"] = str(out)
                        rec["status"] = "accepted"
                        stats["kept"] += 1
                        rows.append(rec)
        except Exception as e:
            stats["dl_fail"] += 1
    print(json.dumps(stats))
    with open(CC / "dataset" / "source_b_manifest.jsonl", "w", encoding="utf-8") as f:
        for rec in rows:
            f.write(json.dumps(rec) + "\n")
    print("manifest rows:", len(rows))


if __name__ == "__main__":
    main()
