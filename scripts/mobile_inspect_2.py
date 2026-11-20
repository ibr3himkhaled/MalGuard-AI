"""List entry name patterns in both archives."""
import zipfile, os, collections, re

for label, path in [("malware", r"C:\Users\Ibrahim\Downloads\Compressed\malware_apks_1mobile.zip"),
                    ("benign", r"C:\Users\Ibrahim\Downloads\Compressed\normal_apks_1mobile.zip")]:
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
    exts = collections.Counter()
    dirs = collections.Counter()
    dirs_regex = collections.Counter()
    samples = []
    for zi in infos:
        name = zi.filename
        root, ext = os.path.splitext(name)
        exts[ext.lower()] += 1
        # first path component
        first = name.split("/")[0] if "/" in name else "(root)"
        dirs[first] += 1
        # filename pattern near the basename
        dirs_regex[re.sub(r"[0-9a-fA-F]{6,}", "<HEX>", os.path.basename(name))] += 1
        if len(samples) < 25:
            samples.append((name, zi.file_size))
    print(f"=== {label}: {len(infos)} entries ===")
    print("extensions:", dict(exts.most_common(15)))
    print("top first-components:", dirs.most_common(10))
    print("sample basenames (hex-masked):", dirs_regex.most_common(8))
    print("first 15 entries raw:")
    for n, s in samples[:15]:
        print(f"   {n}  ({s:,} bytes)")
    print()
