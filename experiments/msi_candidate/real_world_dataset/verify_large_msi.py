"""Bounded, streaming CFB directory verification for large MSI candidates.

``inspect_msi_file`` reads one contiguous 50 MiB window.  That is the right
production contract, but a large installer can place FAT sectors past the
window while keeping its directory near the front of the file.  The shared
walker then returns ``cfb_directory_unreadable`` even though the directory is
fully readable.

This dataset-only verifier answers the narrower question: *does the CFB
directory of this file carry a genuine MSI database inventory?*  It seeks
directly to:

* the 512-byte CFB header;
* the DIFAT entries and (only when needed) DIFAT sectors;
* the FAT sectors needed to follow the directory chain;
* the directory sectors themselves.

It never reads stream bodies, embedded cabinets, or payload bytes, and it
never extracts or executes anything.  The production analyzer and its window
are untouched.  Use it only as supplementary structural evidence; the
confirmed count is still reported separately from ``inspect_msi_file`` results.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malguard.ml.msi_streams import msi_identity_from_names  # noqa: E402

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
FREE_SECT = 0xFFFFFFFF
END_OF_CHAIN = 0xFFFFFFFE
MAXREGSECT = 0xFFFFFFFA
HEADER_SIZE = 512
MAX_DIRECTORY_SECTORS = 4096
MAX_DIFAT_SECTORS = 4096
MAX_RECORDED_NAMES = 4096


class StreamingCfbError(Exception):
    """The file cannot be walked as a bounded CFB container."""


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


@dataclass
class StreamingCfbReader:
    """Read only CFB metadata sectors through bounded seeks."""

    path: Path
    header: bytes = b""
    file_size: int = 0
    sector_size: int = 0
    fat_sector_ids: list[int] = field(default_factory=list)
    fat_cache: dict[int, bytes] = field(default_factory=dict)
    bytes_read: int = 0
    directory_chain: list[int] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.file_size = self.path.stat().st_size
        if self.file_size < HEADER_SIZE:
            raise StreamingCfbError("file_shorter_than_cfb_header")
        self.header = self._read_at(0, HEADER_SIZE)
        if not self.header.startswith(OLE_MAGIC):
            raise StreamingCfbError("cfb_signature_missing")
        if _u16(self.header, 28) != 0xFFFE:
            raise StreamingCfbError("cfb_byte_order_invalid")
        major = _u16(self.header, 26)
        shift = _u16(self.header, 30)
        if major not in (3, 4):
            raise StreamingCfbError(f"cfb_major_version_unsupported:{major}")
        if not (9 <= shift <= 16):
            raise StreamingCfbError(f"cfb_sector_shift_invalid:{shift}")
        self.sector_size = 1 << shift
        if major == 3 and self.sector_size != 512:
            raise StreamingCfbError("cfb_v3_sector_size_invalid")
        if major == 4 and self.sector_size != 4096:
            raise StreamingCfbError("cfb_v4_sector_size_invalid")
        if self.sector_size + self.sector_size > self.file_size:
            raise StreamingCfbError("file_too_small_for_cfb_sector")
        self._load_difat()

    def _read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > self.file_size:
            raise StreamingCfbError(
                f"bounded_read_outside_file:{offset}+{size}>{self.file_size}"
            )
        with open(self.path, "rb") as handle:
            handle.seek(offset)
            data = handle.read(size)
        if len(data) != size:
            raise StreamingCfbError(f"short_read:{offset}+{size}")
        self.bytes_read += len(data)
        return data

    def _sector_offset(self, sector_id: int) -> int:
        if sector_id > MAXREGSECT:
            raise StreamingCfbError(f"sector_id_reserved:{sector_id:#x}")
        offset = (sector_id + 1) * self.sector_size
        if offset + self.sector_size > self.file_size:
            raise StreamingCfbError(
                f"sector_outside_file:{sector_id}:{offset}+{self.sector_size}"
            )
        return offset

    def _read_sector(self, sector_id: int) -> bytes:
        return self._read_at(self._sector_offset(sector_id), self.sector_size)

    def _load_difat(self) -> None:
        fat_count = _u32(self.header, 44)
        if fat_count <= 0 or fat_count > 1_000_000:
            raise StreamingCfbError(f"cfb_fat_sector_count_invalid:{fat_count}")
        per_sector = self.sector_size // 4
        ids = [
            _u32(self.header, 76 + 4 * index)
            for index in range(min(109, per_sector - 1))
        ]
        ids = [sector_id for sector_id in ids if sector_id <= MAXREGSECT]
        ids = ids[:fat_count]
        next_difat = _u32(self.header, 68)
        difat_seen: set[int] = set()
        while len(ids) < fat_count:
            if next_difat in (FREE_SECT, END_OF_CHAIN):
                break
            if next_difat in difat_seen:
                raise StreamingCfbError("cfb_difat_cycle")
            if len(difat_seen) >= MAX_DIFAT_SECTORS:
                raise StreamingCfbError("cfb_difat_sector_cap")
            difat_seen.add(next_difat)
            sector = self._read_sector(next_difat)
            for index in range(per_sector - 1):
                sector_id = _u32(sector, 4 * index)
                if sector_id <= MAXREGSECT:
                    ids.append(sector_id)
                    if len(ids) >= fat_count:
                        break
            next_difat = _u32(sector, 4 * (per_sector - 1))
        if len(ids) != fat_count:
            raise StreamingCfbError(
                f"cfb_fat_sector_list_incomplete:{len(ids)}/{fat_count}"
            )
        self.fat_sector_ids = ids

    def _fat_sector(self, index: int) -> bytes:
        if index < 0 or index >= len(self.fat_sector_ids):
            raise StreamingCfbError(f"cfb_fat_index_out_of_range:{index}")
        if index not in self.fat_cache:
            self.fat_cache[index] = self._read_sector(self.fat_sector_ids[index])
        return self.fat_cache[index]

    def fat_entry(self, sector_id: int) -> int:
        per_sector = self.sector_size // 4
        index, slot = divmod(sector_id, per_sector)
        return _u32(self._fat_sector(index), 4 * slot)

    def read_directory(self) -> tuple[list[str], list[str], bool]:
        directory_start = _u32(self.header, 48)
        if directory_start in (FREE_SECT, END_OF_CHAIN):
            raise StreamingCfbError("cfb_directory_start_missing")
        streams: list[str] = []
        storages: list[str] = []
        saw_root = False
        seen: set[int] = set()
        sector_id = directory_start
        while sector_id not in (FREE_SECT, END_OF_CHAIN):
            if sector_id in seen:
                raise StreamingCfbError("cfb_directory_cycle")
            if len(seen) >= MAX_DIRECTORY_SECTORS:
                raise StreamingCfbError("cfb_directory_sector_cap")
            seen.add(sector_id)
            self.directory_chain.append(sector_id)
            sector = self._read_sector(sector_id)
            for entry in range(self.sector_size // 128):
                base = entry * 128
                name_len = _u16(sector, base + 64)
                object_type = sector[base + 66]
                if object_type == 5:
                    saw_root = True
                if object_type not in (1, 2):
                    continue
                if not (2 <= name_len <= 64) or name_len % 2:
                    continue
                try:
                    name = sector[base : base + name_len - 2].decode(
                        "utf-16-le"
                    ).lower()
                except UnicodeDecodeError:
                    continue
                if object_type == 2:
                    streams.append(name)
                else:
                    storages.append(name)
            sector_id = self.fat_entry(sector_id)
        if not saw_root:
            raise StreamingCfbError("cfb_root_entry_missing")
        return streams, storages, saw_root


def verify_large_msi(path: Path | str) -> dict[str, object]:
    """Return structural evidence for one file without reading stream bodies."""
    path = Path(path)
    result: dict[str, object] = {
        "file_name": path.name,
        "local_path": str(path),
        "file_size_bytes": path.stat().st_size if path.exists() else None,
        "method": "streaming_cfb_directory_v1",
        "inventory_readable": False,
        "confirmed": False,
        "window_truncated": None,
        "structural_warnings": [],
        "verified_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        reader = StreamingCfbReader(path)
        streams, storages, saw_root = reader.read_directory()
        identity = msi_identity_from_names(streams, storages)
        result.update(
            {
                "inventory_readable": True,
                "confirmed": bool(identity.confirmed),
                "saw_root": saw_root,
                "summary_information_stream": identity.summary_information_stream,
                "system_stream_names": identity.system_stream_names,
                "recognized_tables": identity.recognized_tables,
                "mangled_string_pool_present": identity.mangled_string_pool_present,
                "mangled_table_streams_present": identity.mangled_table_streams_present,
                "stream_count": identity.stream_count,
                "storage_count": identity.storage_count,
                "duplicate_stream_names": identity.duplicate_stream_names,
                "stream_names": streams[:MAX_RECORDED_NAMES],
                "storage_names": storages[:MAX_RECORDED_NAMES],
                "sector_size": reader.sector_size,
                "directory_chain": reader.directory_chain,
                "directory_sector_count": len(reader.directory_chain),
                "fat_sectors_read": len(reader.fat_cache),
                "metadata_bytes_read": reader.bytes_read,
                "full_file_streamed_directory": True,
            }
        )
        if not identity.confirmed:
            result["structural_warnings"] = [
                "cfb_directory_has_no_msi_database_identity"
            ]
    except (OSError, StreamingCfbError) as exc:
        result["structural_warnings"] = [f"streaming_walk_failed:{exc}"]
    return result


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_print(message: str) -> None:
    sys.stdout.buffer.write(
        str(message).encode("utf-8", errors="replace") + b"\n"
    )
    sys.stdout.buffer.flush()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Bounded streaming CFB directory verification for large MSI files"
    )
    parser.add_argument("files", nargs="+", help="MSI files to verify")
    parser.add_argument("--out", help="JSONL output path")
    args = parser.parse_args()

    records = []
    for raw in args.files:
        path = Path(raw)
        safe_print(f"Verifying {path.name} ({path.stat().st_size} bytes)")
        record = verify_large_msi(path)
        record["sha256"] = sha256_file(path)
        records.append(record)
        safe_print(
            f"  confirmed={record['confirmed']} "
            f"readable={record['inventory_readable']} "
            f"streams={record.get('stream_count')} "
            f"tables={record.get('recognized_tables')} "
            f"metadata_bytes={record.get('metadata_bytes_read')} "
            f"warnings={record['structural_warnings']}"
        )

    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as handle:
            for record in records:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        safe_print(f"Wrote {out}")
    return 0 if all(record["confirmed"] for record in records) else 1


if __name__ == "__main__":
    raise SystemExit(main())
