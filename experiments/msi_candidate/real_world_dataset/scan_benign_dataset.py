"""Scan Benign-Dataset .train files for MSI/CFB candidates."""
import os
import sys
import hashlib
import struct
from pathlib import Path

def safe_print(s):
    sys.stdout.buffer.write(str(s).encode('utf-8', errors='replace') + b'\n')
    sys.stdout.buffer.flush()

def is_cfb(data):
    """Check if data starts with CFB/OLE signature."""
    return data[:8] == b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"

def is_msi_structure(data):
    """Check if CFB data has MSI-like structures (has _Tables, _StringPool, etc.)."""
    # This is a quick check - we'd use the full MalGuard analyzer for validation
    return b"_Tables" in data[:10000] or b"_StringPool" in data[:10000]

BENIGN_DIR = Path("D:/MalGuard_Datasets/Benign-Dataset-Repo/Exetuble Files")

msi_candidates = []
cfb_count = 0
total = 0

for f in sorted(BENIGN_DIR.glob("*.train")):
    total += 1
    data = f.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    
    if is_cfb(data):
        cfb_count += 1
        if is_msi_structure(data):
            msi_candidates.append({
                "name": f.name,
                "sha256": sha256,
                "size": len(data),
                "path": str(f),
            })
            safe_print(f"  MSI CANDIDATE: {f.name} ({len(data)} bytes) sha={sha256[:16]}...")
        else:
            safe_print(f"  CFB (not MSI): {f.name} ({len(data)} bytes)")

safe_print(f"\nTotal files scanned: {total}")
safe_print(f"CFB files: {cfb_count}")
safe_print(f"MSI candidates: {len(msi_candidates)}")
