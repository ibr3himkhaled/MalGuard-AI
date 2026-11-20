"""Characterize two sample CSVs (1 malware, 1 benign): rows, syscall column stats."""
import zipfile, csv, io, collections, json

SAMPLES = [
    ("malware", r"C:\Users\Ibrahim\Downloads\Compressed\malware_apks_1mobile.zip",
     "malware_apks_1mobile/967f30880fd0f84cd38f61c6f36e38caeb7d56091015c8bf266a4b8c1ef848ee.csv"),
    ("benign", r"C:\Users\Ibrahim\Downloads\Compressed\normal_apks_1mobile.zip",
     "normal_apks_1mobile/004c35e9a1da786c8ee1dd90159cc87276a9918a7382701f5d58cbefb64d9eb1.csv"),
]
res = {}
for label, path, member in SAMPLES:
    with zipfile.ZipFile(path) as z:
        stream = io.TextIOWrapper(z.open(member), encoding="utf-8", errors="replace")
        reader = csv.DictReader(stream)
        header = reader.fieldnames
        n_rows = 0
        event_names = collections.Counter()
        syscalls = collections.Counter()
        for row in reader:
            n_rows += 1
            event_names[row.get("eventName", "")] += 1
            syscalls[row.get("syscall", "")] += 1
    res[label] = {
        "member": member, "header": header, "n_data_rows": n_rows,
        "n_unique_event_names": len(event_names),
        "top_event_names": event_names.most_common(5),
        "n_unique_syscalls": len(syscalls),
        "top_syscalls": [(k, c) for k, c in syscalls.most_common(10)],
    }
    print(f"=== {label}: {n_rows} rows ===")
    print(" top events:", event_names.most_common(3))
    print(" top syscalls:", syscalls.most_common(10))

with open("data/external/android/1mobile/manifests/trace_sample_stats.json", "w") as f:
    json.dump(res, f, indent=2)
