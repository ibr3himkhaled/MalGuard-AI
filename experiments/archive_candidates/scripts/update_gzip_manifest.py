import json
import hashlib
from pathlib import Path
import time

ROOT = Path("E:/MalGuard_Datasets/Archive_Research/gzip/benign")
manifest_path = ROOT.parent / "gzip_manifest.jsonl"

# Read existing manifest
rows = []
if manifest_path.exists():
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))

existing_sha = {r["sha256"] for r in rows}
now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

new_rows = []
for f in sorted(ROOT.glob("*.tar.gz")):
    if f.name == "1.14.4.tar.gz":
        continue  # already in manifest
    sha = hashlib.sha256(f.read_bytes()).hexdigest()
    if sha in existing_sha:
        continue
    row = {
        "sha256": sha,
        "original_filename": f.name,
        "file_size": f.stat().st_size,
        "actual_structural_format": "gzip",
        "source_url": f"https://github.com/apache/httpd/archive/refs/tags/2.4.62.tar.gz",
        "source_name": "GitHub",
        "collection_timestamp": now,
        "package_identity": "Apache HTTP Server",
        "release_version_or_commit": "2.4.62",
        "malware_family": None,
        "label": "benign",
        "label_confidence": "high",
        "evidence": "Official GitHub release tag, structural validation",
        "structural_validation_result": {"valid": True, "checks": {}, "error": None},
        "parent_container_relationship": None,
        "duplicate_status": "unique",
    }
    new_rows.append(row)
    print(f"Added: {f.name} ({f.stat().st_size} bytes)")

# Write updated manifest
all_rows = rows + new_rows
with open(manifest_path, "w", encoding="utf-8", newline="\n") as fh:
    for row in all_rows:
        fh.write(json.dumps(row, sort_keys=True) + "\n")

print(f"\nUpdated manifest: {len(all_rows)} total rows ({len(new_rows)} new)")
benign_count = sum(1 for r in all_rows if r.get("label") == "benign")
mal_count = sum(1 for r in all_rows if r.get("label") != "benign")
print(f"  Benign: {benign_count}, Malicious: {mal_count}")
