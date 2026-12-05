"""Validate MSI files using MalGuard's existing MSI structural analyzer."""
import os
import sys
import hashlib
import json
from pathlib import Path

# Add repo to path
REPO = Path("D:/MalGuard")
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malguard.analyzers.msi.package import inspect_msi_file

def safe_print(s):
    sys.stdout.buffer.write(str(s).encode('utf-8', errors='replace') + b'\n')
    sys.stdout.buffer.flush()

def validate_msi_file(file_path):
    """Validate an MSI file using MalGuard's structural analyzer."""
    try:
        summary = inspect_msi_file(Path(file_path))
        return {
            "inventory_readable": summary.inventory_readable,
            "confirmed": summary.confirmed,
            "summary_information_stream": summary.summary_information_stream,
            "system_stream_names": summary.system_stream_names,
            "recognized_tables": summary.recognized_tables,
            "mangled_string_pool_present": summary.mangled_string_pool_present,
            "mangled_table_streams_present": summary.mangled_table_streams_present,
            "stream_count": summary.stream_count,
            "file_size": summary.file_size,
            "window_truncated": summary.window_truncated,
            "structural_warnings": summary.structural_warnings,
        }
    except Exception as e:
        return {
            "error": str(e),
            "inventory_readable": False,
            "confirmed": False,
        }

def sha256_file(file_path):
    h = hashlib.sha256()
    with open(file_path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 16), b''):
            h.update(chunk)
    return h.hexdigest()

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Validate MSI files with MalGuard analyzer")
    parser.add_argument("files", nargs="+", help="MSI file paths to validate")
    args = parser.parse_args()
    
    for fpath in args.files:
        p = Path(fpath)
        if not p.exists():
            safe_print(f"NOT FOUND: {fpath}")
            continue
        
        sha = sha256_file(p)
        result = validate_msi_file(p)
        
        safe_print(f"\nFile: {p.name}")
        safe_print(f"  Size: {p.stat().st_size} bytes")
        safe_print(f"  SHA-256: {sha}")
        safe_print(f"  Confirmed MSI: {result.get('confirmed')}")
        safe_print(f"  Inventory readable: {result.get('inventory_readable')}")
        safe_print(f"  Recognized tables: {result.get('recognized_tables')}")
        safe_print(f"  Warnings: {result.get('structural_warnings')}")
        if result.get('error'):
            safe_print(f"  ERROR: {result['error']}")
