"""Inspect ZIP central directories of the two 1Mobile archives (no extraction)."""
import zipfile, os, collections, json, re, hashlib

ARCHIVES = {
    "malware": r"C:\Users\Ibrahim\Downloads\Compressed\malware_apks_1mobile.zip",
    "benign":  r"C:\Users\Ibrahim\Downloads\Compressed\normal_apks_1mobile.zip",
}
out = {}
for label, path in ARCHIVES.items():
    inv = {"path": path, "size_bytes": os.path.getsize(path)}
    ext = {".apk": 0}
    apk_entries, other_entries = [], []
    dup_names, bad_paths, traversal = [], [], []
    uncomp_total, comp_total = 0, 0
    enc_entries = 0
    sha_names = 0
    sha_re = re.compile(r"^[a-fA-F0-9]{64}(\.apk)?$")
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        inv["n_entries"] = len(infos)
        seen = collections.Counter()
        for zi in infos:
            name = zi.filename
            uncomp_total += zi.file_size
            comp_total += zi.compress_size
            if zi.flag_bits & 0x1:
                enc_entries += 1
            if (".." in name or name.startswith("/") or "\\" in name or ":" in name):
                bad_paths.append(name)
            if name.lower().endswith(".apk"):
                ext[".apk"] += 1
                apk_entries.append((name, zi.file_size))
                if sha_re.match(os.path.basename(name)):
                    sha_names += 1
            else:
                other_entries.append((name, zi.file_size))
            seen[name] += 1
        dups = {n: c for n, c in seen.items() if c > 1}
    # cross-archive/basename duplicate APK names
    base_counter = collections.Counter(os.path.basename(n).lower() for n, _ in apk_entries)
    dup_bases = {k: v for k, v in base_counter.items() if v > 1}
    apk_sizes = [s for _, s in apk_entries]
    inv.update({
        "n_apk": len(apk_entries),
        "n_other": len(other_entries),
        "other_files_sample": [n for n, _ in other_entries][:20],
        "uncompressed_total": uncomp_total,
        "compressed_total": comp_total,
        "n_dupe_full_names": len(dups),
        "n_dupe_apk_basenames": len(dup_bases),
        "n_sha256_named": sha_names,
        "n_encrypted": enc_entries,
        "n_bad_paths": len(bad_paths),
        "bad_paths_sample": bad_paths[:10],
        "largest_apk": max(apk_sizes) if apk_sizes else 0,
        "smallest_apk": min(apk_sizes) if apk_sizes else 0,
        "zip_err": None,
    })
    out[label] = inv
    apk_entries.sort(key=lambda t: t[0])

os.makedirs("data/external/android/1mobile/manifests", exist_ok=True)
with open("data/external/android/1mobile/manifests/archive_centraldir_inventory.json", "w") as f:
    json.dump(out, f, indent=2)

for label, inv in out.items():
    print(f"=== {label} ===")
    for k, v in inv.items():
        if k in ("other_files_sample", "bad_paths_sample"):
            continue
        if isinstance(v, int) and v > 1e6:
            print(f"  {k}: {v:,} ({v/1e6:.1f} MB)")
        else:
            print(f"  {k}: {v}")
    print()
