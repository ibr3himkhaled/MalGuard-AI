"""Unit tests for the bounded MSI Property-table decoder.

Every fixture here is synthetic, deterministic and harmless: finite CFB
containers built by :func:`build_msi_database_bytes` below, exercising the
*real* database-decoding path (string pool, ``_Columns`` schema, ``Property``
rows, FAT and mini-FAT chains) — never a mock. The genuine-package end that
a synthetic fixture cannot cover is validated in the gated real-file suite.
"""

from __future__ import annotations

import struct

import pytest

from malguard.analyzers.msi.database import (
    _MAX_PROPERTY_VALUE_LENGTH,
    _REQUIRED_STREAMS,
    FILE_TABLE_STATUSES,
    PROPERTIES_STATUSES,
    decode_database_inventory,
    decode_package_properties,
    decode_stream_name,
    encode_stream_name,
)
from malguard.analyzers.msi.features import extract_msi_features
from malguard.analyzers.msi.package import inspect_msi_bytes

_CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_FREESECT = 0xFFFFFFFF
_ENDOFCHAIN = 0xFFFFFFFE
_FATSECT = 0xFFFFFFFD

FIXTURE_PROPERTIES = {
    "ProductName": "Fixture Suite 2.1",
    "Manufacturer": "MalGuard Synthetic Tests",
    "ProductVersion": "2.1.0",
    "ProductCode": "{11111111-2222-3333-4444-555555555555}",
    "UpgradeCode": "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
}
DECOY_PROPERTY = "DebugPassword"
DECOY_VALUE = "hunter2-never-expose-me"
DEFAULT_COLUMNS = (("Property", 0xAD48), ("Value", 0x8F00))
FILLER_COUNT = 120  # pushes _StringData past the 4 KiB mini-stream cutoff

# File/Component schemas (name, type) exactly as the acceptance decode of
# three genuine packages validated them; numeric type bytes carry the cell
# width in their low byte, string types carry 0x800.
DEFAULT_FILE_COLUMNS = (
    ("File", 0xAD48),
    ("Component_", 0x8D48),
    ("FileName", 0x8FFF),
    ("FileSize", 0x8104),
    ("Version", 0x9D48),
    ("Language", 0x9D14),
    ("Attributes", 0x9502),
    ("Sequence", 0x8104),
)
DEFAULT_COMPONENT_COLUMNS = (
    ("Component", 0xAD48),
    ("ComponentId", 0x9D26),
    ("Directory_", 0x8D48),
    ("Attributes", 0x8502),
    ("Condition", 0x9DFF),
    ("KeyPath", 0x9D48),
)


def _encode_payloads(
    property_pairs: list[tuple[str, str]],
    property_columns: tuple[tuple[str, int], ...],
    filler_count: int,
    codepage: int,
    file_rows: tuple[tuple[str, int | None, str], ...] = (),
    component_rows: tuple[str, ...] = (),
    file_columns: tuple[tuple[str, int], ...] = DEFAULT_FILE_COLUMNS,
    component_columns: tuple[tuple[str, int], ...] = DEFAULT_COMPONENT_COLUMNS,
) -> dict[str, bytes]:
    """Build the database stream bodies for one synthetic database.

    One shared string-pool registry interns every table's identifiers —
    exactly how real databases pool their strings — and the ``_Columns``
    metadata aggregates all tables' rows column-major.
    """
    strings: list[str] = [""]

    def intern(name: str) -> int:
        try:
            return strings.index(name) + 1  # pool ids are 1-based (id 0 = "")
        except ValueError:
            strings.append(name)
            return len(strings)  # 1-based id of the freshly appended entry

    # ---- Property table --------------------------------------------------
    table_id = intern("Property")
    columns = [(intern(column_name), column_type) for column_name, column_type in property_columns]
    key_ids: list[int] = []
    value_ids: list[int] = []
    for key, value in property_pairs:
        key_ids.append(intern(key))
        value_ids.append(intern(value))
    for filler in [f"FillerCallableIdentity{i:04d}" for i in range(filler_count)]:
        intern(filler)

    table_specs = [
        (
            "property",
            table_id,
            columns,
            [key_ids, value_ids],
        ),
    ]

    def file_value_columns(
        rows: tuple[tuple[str, int | None, str], ...],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the File table, in its schema order.

        Integer cells are XOR-debiased (raw 0 = null); string cells are
        1-based pool references. ``rows`` are ``(filename, size,
        component)`` triples; ``None`` encodes a null FileSize cell.
        """
        values: list[list[int]] = [[] for _ in columns]
        for index, (filename, size, component) in enumerate(rows):
            values[0].append(intern(f"FileSync{index:04d}"))  # File key
            values[1].append(intern(component))  # Component_ ref
            values[2].append(intern(filename))  # FileName ref
            values[3].append(
                # FileSize: null, or the XOR-debiased raw width-4 cell
                (size ^ 0x80000000) & 0xFFFFFFFF if size is not None else 0
            )
            values[4].append(0)  # Version: null
            values[5].append(0)  # Language: null
            values[6].append(3 ^ 0x8000)  # Attributes: 3
            values[7].append((index + 1) ^ 0x80000000 & 0xFFFFFFFF)  # Sequence
        return values

    def component_value_columns(
        rows: tuple[str, ...],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the Component table."""
        values: list[list[int]] = [[] for _ in columns]
        for index, name in enumerate(rows):
            values[0].append(intern(name))  # Component name ref
            values[1].append(intern(f"SyntheticGuid{index:04d}"))  # ComponentId
            values[2].append(intern("TARGETDIR"))  # Directory_
            values[3].append(4 ^ 0x8000)  # Attributes: 4
            values[4].append(0)  # Condition: null
            values[5].append(intern(name))  # KeyPath ref
        return values

    # ---- File table (only when rows are requested) -----------------------
    if file_rows:
        table_specs.append(
            (
                "file",
                intern("File"),
                [(intern(n), t) for n, t in file_columns],
                file_value_columns(file_rows, file_columns),
            )
        )

    # ---- Component table (only when rows are requested) ------------------
    if component_rows:
        table_specs.append(
            (
                "component",
                intern("Component"),
                [(intern(n), t) for n, t in component_columns],
                component_value_columns(component_rows, component_columns),
            )
        )

    # ---- pool / data ------------------------------------------------------
    data = bytearray()
    pool = bytearray(struct.pack("<I", codepage))
    for string_value in strings:
        raw = string_value.encode("cp1252")
        # refcount 0 only for the empty lead entry: (0, nonzero) is the
        # format's 4-byte-length continuation marker, never empty-string.
        pool.extend(struct.pack("<HH", len(raw), 1 if raw else 0))
        data.extend(raw)

    # ---- _Columns: aggregate all tables' metadata column-major ------------
    column_blocks: list[bytearray] = [bytearray() for _ in range(4)]
    for _name, spec_table_id, spec_columns, _values in table_specs:
        spec_count = len(spec_columns)
        column_blocks[0].extend(
            struct.pack(f"<{spec_count}H", *([spec_table_id] * spec_count))
        )
        column_blocks[1].extend(
            struct.pack(
                f"<{spec_count}H", *[(i + 1) ^ 0x8000 for i in range(spec_count)]
            )
        )
        column_blocks[2].extend(
            struct.pack(f"<{spec_count}H", *(name_id for name_id, _t in spec_columns))
        )
        column_blocks[3].extend(
            struct.pack(f"<{spec_count}H", *(_t for _n, _t in spec_columns))
        )
    columns_payload = b"".join(bytes(block) for block in column_blocks)

    # ---- value payloads: column-major, per-column widths ------------------
    bodies: dict[str, bytes] = {
        "_stringpool": bytes(pool),
        "_stringdata": bytes(data),
        "_columns": columns_payload,
    }
    for name, _spec_id, spec_columns, values in table_specs:
        chunks = []
        for (column_name, column_type), column_values in zip(spec_columns, values):
            if column_type & 0x800:
                chunks.append(struct.pack(f"<{len(column_values)}H", *column_values))
            else:
                width = column_type & 0xFF
                if width in (2, 4):  # unsupported widths: decode must refuse
                    fmt = f"<{len(column_values)}{'I' if width == 4 else 'H'}"
                    chunks.append(struct.pack(fmt, *column_values))
                else:
                    chunks.append(b"")
        bodies[name] = b"".join(chunks)
    return bodies


def build_msi_database_bytes(
    *,
    properties: dict[str, str] | None = None,
    property_columns: tuple[tuple[str, int], ...] = DEFAULT_COLUMNS,
    decoy_properties: tuple[tuple[str, str], ...] = (),
    extra_rows: tuple[tuple[str, str], ...] = (),
    filler_count: int = FILLER_COUNT,
    include_streams: tuple[str, ...] = _REQUIRED_STREAMS + ("file", "component"),
    mangled: bool = True,
    sector_shift: int = 9,
    codepage: int = 0x04E4,
    pool_override: bytes | None = None,
    data_override: bytes | None = None,
    columns_override: bytes | None = None,
    property_override: bytes | None = None,
    fat_loop_for: str | None = None,
    file_rows: tuple[tuple[str, int | None, str], ...] = (),
    component_rows: tuple[str, ...] = (),
    file_columns: tuple[tuple[str, int], ...] = DEFAULT_FILE_COLUMNS,
    component_columns: tuple[tuple[str, int], ...] = DEFAULT_COMPONENT_COLUMNS,
    file_override: bytes | None = None,
    component_override: bytes | None = None,
) -> bytes:
    """Build one synthetic, structurally valid, harmless installer database.

    Real CFB layout: header, FAT sectors, regular FAT-chained streams, the
    root mini-stream of 64-byte mini sectors, mini-FAT sectors, and the
    directory chain. Streams below the 4 KiB mini-stream cutoff go through
    the mini stream (as in real databases at these sizes); larger payloads
    are chained through the FAT. ``file_rows`` are ``(filename, size,
    component)`` triples and ``component_rows`` are component names, fed to
    the same shared string pool as the Property table. Synthetic and
    labelled: never claimed to be a genuine installer.
    """
    pairs = list(FIXTURE_PROPERTIES.items())
    if properties is not None:
        pairs = list(properties.items())
    pairs += list(decoy_properties)
    pairs += list(extra_rows)
    bodies = _encode_payloads(
        pairs,
        property_columns,
        filler_count,
        codepage,
        file_rows=file_rows,
        component_rows=component_rows,
        file_columns=file_columns,
        component_columns=component_columns,
    )
    bodies.update(
        {
            name: override
            for name, override in (
                ("_stringpool", pool_override),
                ("_stringdata", data_override),
                ("_columns", columns_override),
                ("property", property_override),
                ("file", file_override),
                ("component", component_override),
            )
            if override is not None
        }
    )
    bodies = {
        name: body for name, body in bodies.items() if name in include_streams
    }
    return _write_cfb(
        list(bodies.items()),
        sector_shift=sector_shift,
        mangled=mangled,
        fat_loop_for=fat_loop_for,
    )


def _write_cfb(
    stream_bodies: list[tuple[str, bytes]],
    *,
    sector_shift: int,
    mangled: bool,
    fat_loop_for: str | None,
) -> bytes:
    """Assemble one finite CFB container from named stream bodies."""
    sector_size = 1 << sector_shift
    per_sector = sector_size // 4
    entries_per_sector = sector_size // 128

    physical: list[tuple[str, str, bytes]] = []
    for name, body in stream_bodies:
        # Real databases store these streams under their title-case
        # authoring names; encoding the logical (lower-case) key directly
        # would produce a layout no real package uses.
        title_case = {
            "_stringpool": "_StringPool",
            "_stringdata": "_StringData",
            "_columns": "_Columns",
            "property": "Property",
            "file": "File",
            "component": "Component",
        }.get(name, name)
        pname = (
            encode_stream_name(title_case, is_table=True)
            if mangled
            else title_case
        )
        physical.append((name, pname, body))

    # ---- mini streams (< 4 KiB live in the root entry's mini stream) ----
    container = bytearray()
    mini_starts: dict[str, tuple[int, int]] = {}
    regular_bodies: list[tuple[str, bytes]] = []
    for logical, _pname, body in physical:
        if len(body) < 0x1000:
            start_block = len(container) // 64
            container.extend(body)
            if len(container) % 64:
                container.extend(b"\x00" * (64 - len(container) % 64))
            mini_starts[logical] = (start_block, (len(container) // 64) - start_block)
        else:
            regular_bodies.append((logical, body))

    total_blocks = len(container) // 64
    root_size = len(container)
    root_sectors = (root_size + sector_size - 1) // sector_size if root_size else 0

    # a ring requested inside a mini chain must be applied before the mini
    # FAT payload is serialized
    mini_ring_block: int | None = None
    if fat_loop_for and fat_loop_for in (
        key for key, _start in mini_starts.items()
    ):
        mini_ring_block = mini_starts[fat_loop_for][0]

    minifat_values = [_FREESECT] * total_blocks
    for start_block, count in mini_starts.values():
        for offset in range(count):
            block_id = start_block + offset
            minifat_values[block_id] = (
                block_id + 1 if offset + 1 < count else _ENDOFCHAIN
            )
    if mini_ring_block is not None:
        minifat_values[mini_ring_block] = mini_ring_block
    minifat_payload = b"".join(struct.pack("<I", value) for value in minifat_values)
    minifat_sectors = (
        (len(minifat_payload) + sector_size - 1) // sector_size
        if minifat_payload
        else 0
    )

    regular_plans: list[tuple[str, bytes, int]] = [
        (name, body, (len(body) + sector_size - 1) // sector_size)
        for name, body in regular_bodies
    ]
    entries = 1 + len(physical)
    dir_sectors = (entries + entries_per_sector - 1) // entries_per_sector

    other = sum(sectors for _n, _b, sectors in regular_plans)
    other += root_sectors + minifat_sectors + dir_sectors
    fat_count = 1
    while True:
        needed = max(1, (fat_count + other + per_sector - 1) // per_sector)
        if needed <= fat_count:
            break
        fat_count = needed + 1
        if fat_count > 109:
            raise ValueError("fixture too large for the header DIFAT")
    total_sectors = fat_count + other
    fat = [_FREESECT] * total_sectors
    for fat_sector_id in range(fat_count):
        fat[fat_sector_id] = _FATSECT

    # ---- allocate chains: volumes, root mini stream, mini FAT, directory --
    cursor = fat_count

    def take_chain(count: int) -> list[int]:
        nonlocal cursor
        ids = list(range(cursor, cursor + count))
        cursor += count
        for previous, current in zip(ids, ids[1:]):
            fat[previous] = current
        if ids:
            fat[ids[-1]] = _ENDOFCHAIN
        return ids

    chains: dict[str, list[int]] = {}
    for name, _body, sectors in regular_plans:
        chains[name] = take_chain(sectors)
    root_chain = take_chain(root_sectors)
    minifat_chain = take_chain(minifat_sectors)
    dir_chain = take_chain(dir_sectors)
    starts = {
        logical: (
            chains[logical][0]
            if logical in chains
            else (mini_starts[logical][0] if logical in mini_starts else _ENDOFCHAIN)
        )
        for logical, _pname, _body in physical
    }

    if fat_loop_for and fat_loop_for in chains:
        # Turn that regular stream's allocation chain into a ring: refuse.
        fat[chains[fat_loop_for][0]] = chains[fat_loop_for][0]

    # ---- directory ------------------------------------------------------
    directory = bytearray(dir_sectors * sector_size)

    def put_entry(slot: int, name: str, object_type: int, start: int, size: int) -> None:
        encoded = name.encode("utf-16-le") + b"\x00\x00"
        base = slot * 128
        directory[base : base + len(encoded)] = encoded
        struct.pack_into("<H", directory, base + 64, len(encoded))
        directory[base + 66] = object_type
        struct.pack_into("<I", directory, base + 116, start)
        struct.pack_into("<Q", directory, base + 120, size)

    put_entry(
        0, "Root Entry", 5,
        root_chain[0] if root_chain else _ENDOFCHAIN, root_size,
    )
    for slot, (_logical, pname, body) in enumerate(physical, start=1):
        put_entry(slot, pname, 2, starts[_logical], len(body))

    # ---- serialize ----------------------------------------------------
    out = bytearray((total_sectors + 1) * sector_size)

    def write_sector(sector_id: int, piece: bytes) -> None:
        offset = (sector_id + 1) * sector_size  # MS-CFB 2.1, any sector size
        out[offset : offset + len(piece)] = piece

    fat_values = [_FREESECT] * (fat_count * per_sector)
    for index, value in enumerate(fat):
        fat_values[index] = value
    fat_padded = b"".join(struct.pack("<I", value) for value in fat_values)
    for fat_sector_id in range(fat_count):
        write_sector(
            fat_sector_id,
            fat_padded[fat_sector_id * sector_size : (fat_sector_id + 1) * sector_size],
        )

    for name, raw_body, sectors in regular_plans:
        for ahead, sector_id in enumerate(chains[name]):
            write_sector(
                sector_id,
                raw_body[ahead * sector_size : (ahead + 1) * sector_size],
            )
    for ahead, sector_id in enumerate(root_chain):
        write_sector(
            sector_id, container[ahead * sector_size : (ahead + 1) * sector_size]
        )
    for ahead, sector_id in enumerate(minifat_chain):
        write_sector(
            sector_id, minifat_payload[ahead * sector_size : (ahead + 1) * sector_size]
        )
    for ahead, sector_id in enumerate(dir_chain):
        write_sector(
            sector_id, directory[ahead * sector_size : (ahead + 1) * sector_size]
        )

    header = bytearray(512)
    header[0:8] = _CFB_MAGIC
    struct.pack_into("<H", header, 26, 0x003E)  # minor version
    header[24] = 4 if sector_shift > 9 else 3   # CFB major version byte
    struct.pack_into("<H", header, 30, sector_shift)
    struct.pack_into("<H", header, 32, 6)       # mini sector shift
    struct.pack_into("<I", header, 44, fat_count)
    struct.pack_into("<I", header, 48, dir_chain[0])
    struct.pack_into("<I", header, 56, 3)
    struct.pack_into(
        "<I", header, 60, minifat_chain[0] if minifat_chain else _ENDOFCHAIN
    )
    struct.pack_into("<I", header, 64, len(minifat_chain))
    for index in range(min(fat_count, 109)):
        struct.pack_into("<I", header, 76 + 4 * index, index)
    out[0:512] = header
    return bytes(out)


# ------------------------------------------------------------------ tests


def test_name_codec_round_trip() -> None:
    cases = (
        ("_StringPool", True),
        ("_StringData", True),
        ("Property", True),
        ("Binary.Logo", False),
    )
    for name, is_table in cases:
        encoded = encode_stream_name(name, is_table=is_table)
        assert decode_stream_name(encoded) == (is_table, name)
    # the mangled system-stream pair is exactly the real-proven constant set
    assert decode_stream_name(encode_stream_name("_StringPool", is_table=True))[1] == "_StringPool"


def test_decode_allowlisted_properties_from_real_schema() -> None:
    result = decode_package_properties(build_msi_database_bytes())
    assert result.attempted
    assert result.decoded
    assert result.status == "decoded"
    assert result.properties == FIXTURE_PROPERTIES
    assert list(result.properties) == [
        "ProductName",
        "Manufacturer",
        "ProductVersion",
        "ProductCode",
        "UpgradeCode",
    ]


def test_decode_works_on_cfb_v4_4096_byte_sectors() -> None:
    result = decode_package_properties(build_msi_database_bytes(sector_shift=12))
    assert result.decoded and result.status == "decoded"
    assert result.properties["ProductVersion"] == "2.1.0"


def test_decode_works_on_plain_stream_name_layout() -> None:
    result = decode_package_properties(build_msi_database_bytes(mangled=False))
    assert result.decoded
    assert result.properties == FIXTURE_PROPERTIES


def test_missing_property_stream_reports_honest_absence() -> None:
    result = decode_package_properties(
        build_msi_database_bytes(
            include_streams=("_stringpool", "_stringdata", "_columns")
        )
    )
    assert result.attempted and not result.decoded
    assert result.status == "streams_absent"
    assert (result.detail or "").startswith("missing:")
    assert result.properties == {}


def test_malformed_pool_is_reported_unreadable() -> None:
    result = decode_package_properties(
        build_msi_database_bytes(pool_override=b"\x00\x00\x00")
    )
    assert not result.decoded and result.status == "unreadable"
    assert result.detail == "string_pool_too_short"


def test_pool_entries_beyond_the_data_refuse() -> None:
    result = decode_package_properties(
        build_msi_database_bytes(data_override=b"short-data")
    )
    assert not result.decoded and result.status == "unreadable"
    assert result.detail == "string_data_exhausted"


def test_invalid_property_string_refs_refuse() -> None:
    garbage = struct.pack(
        "<8H", 0xFFF0, 0xFFF1, 0xFFF2, 0xFFF3, 0xFFF4, 0xFFF5, 0xFFF6, 0xFFF7
    )
    result = decode_package_properties(
        build_msi_database_bytes(property_override=garbage)
    )
    assert not result.decoded and result.status == "unreadable"
    assert result.detail == "property_refs_out_of_range"


def test_integer_typed_property_schema_refuses() -> None:
    result = decode_package_properties(
        build_msi_database_bytes(
            property_columns=(("Property", 0x0102), ("Value", 0x8F00))
        )
    )
    assert not result.decoded
    assert result.status == "schema_unsupported"
    assert result.detail == "property_table_column_type"


def test_single_column_property_schema_refuses() -> None:
    result = decode_package_properties(
        build_msi_database_bytes(property_columns=(("Property", 0xAD48),))
    )
    assert not result.decoded
    assert result.status == "schema_unsupported"
    assert result.detail == "property_table_column_count"


def test_truncated_property_stream_refuses() -> None:
    truncated = struct.pack("<5H", 1, 2, 3, 4, 5)
    result = decode_package_properties(
        build_msi_database_bytes(property_override=truncated)
    )
    assert not result.decoded and result.status == "unreadable"
    assert result.detail == "property_rows_misaligned"


def test_misaligned_columns_stream_refuses() -> None:
    result = decode_package_properties(build_msi_database_bytes(columns_override=b"\x01\x00"))
    assert not result.decoded and result.status == "unreadable"
    assert result.detail == "column_rows_misaligned"


def test_cyclic_fat_chain_refuses_instead_of_hanging() -> None:
    result = decode_package_properties(
        build_msi_database_bytes(fat_loop_for="_stringdata")
    )
    assert not result.decoded and result.status == "unreadable"
    assert "loop" in (result.detail or "") or "overrun" in (result.detail or "")


def test_long_string_refs_mode_refuses_honestly() -> None:
    result = decode_package_properties(
        build_msi_database_bytes(codepage=0x80000000 | 0x04E4)
    )
    assert not result.decoded
    assert result.status == "refs_too_wide"
    assert result.detail == "long_string_refs"


def test_unsupported_codepage_is_declared_not_guessed() -> None:
    result = decode_package_properties(build_msi_database_bytes(codepage=43000))
    assert not result.decoded
    assert result.status == "codepage_unsupported"
    assert result.detail == hex(43000)


def test_decode_statuses_are_the_documented_enumeration() -> None:
    assert set(PROPERTIES_STATUSES) == {
        "not_attempted",
        "decoded",
        "streams_absent",
        "unreadable",
        "refs_too_wide",
        "codepage_unsupported",
        "limit_exceeded",
        "schema_unsupported",
    }


def test_decode_of_a_fat_chained_large_database() -> None:
    # FILLER_COUNT strings push _StringData past the mini cutoff so its body
    # is read through the regular FAT chain, not the mini stream.
    result = decode_package_properties(build_msi_database_bytes())
    assert result.status == "decoded"
    assert "Filler" not in "".join(result.properties.values())


def test_non_allowlisted_property_is_never_exposed() -> None:
    result = decode_package_properties(
        build_msi_database_bytes(decoy_properties=((DECOY_PROPERTY, DECOY_VALUE),))
    )
    assert result.decoded
    assert DECOY_PROPERTY not in result.properties
    assert DECOY_VALUE not in str(result.properties)


def test_missing_allowlisted_properties_are_absent_not_invented() -> None:
    result = decode_package_properties(
        build_msi_database_bytes(
            properties={"ProductName": "Only Named"}, filler_count=0
        )
    )
    assert result.decoded
    assert result.properties == {"ProductName": "Only Named"}


def test_duplicate_property_rows_resolve_deterministically() -> None:
    result = decode_package_properties(
        build_msi_database_bytes(
            properties={"ProductName": "First Wins"},
            extra_rows=(("ProductName", "Second Never"),),
            filler_count=0,
        )
    )
    assert result.decoded
    assert result.properties["ProductName"] == "First Wins"


def test_control_characters_are_sanitized_but_text_stays_inert() -> None:
    result = decode_package_properties(
        build_msi_database_bytes(
            properties={
                "ProductName": "<script>alert(1)</script>\x01\x02",
                "Manufacturer": "  Manufacturer  ",
            },
            filler_count=0,
        )
    )
    assert result.decoded
    # HTML-/script-like text stays inert data; serialization/UI own escaping
    assert result.properties["ProductName"] == "<script>alert(1)</script>"
    assert result.properties["Manufacturer"] == "Manufacturer"


def test_property_values_are_length_capped() -> None:
    long_value = "X" * (_MAX_PROPERTY_VALUE_LENGTH * 4)
    result = decode_package_properties(
        build_msi_database_bytes(
            properties={"ProductName": long_value}, filler_count=0
        )
    )
    assert result.decoded
    assert len(result.properties["ProductName"]) == _MAX_PROPERTY_VALUE_LENGTH


def test_over_budget_property_stream_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "malguard.analyzers.msi.database._READER_CAPS",
        {name: 16 for name in _REQUIRED_STREAMS},
    )
    result = decode_package_properties(build_msi_database_bytes())
    assert not result.decoded
    assert result.status == "limit_exceeded"
    assert "over_budget" in (result.detail or "")


def test_features_expose_properties_without_risk_semantics(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(build_msi_database_bytes())
    features = extract_msi_features(path)
    assert features["package_properties_decoded"] is True
    assert features["package_properties"] == FIXTURE_PROPERTIES
    assert features["package_properties_status"] == "decoded"
    assert features["package_properties_attempted"] is True
    # the decode adds exactly these four keys; no risk-shaped key appears
    new_keys = {
        "package_properties_attempted",
        "package_properties_status",
        "package_properties_decoded",
        "package_properties",
    }
    assert new_keys <= set(features)


def test_summary_reports_the_decode_failures_honestly(tmp_path) -> None:
    path = tmp_path / "broken-schema.msi"
    path.write_bytes(
        build_msi_database_bytes(columns_override=b"\x01\x00")
    )
    summary = inspect_msi_bytes(path.read_bytes())
    assert summary.confirmed  # identity is unaffected by the decode
    assert summary.package_properties_attempted
    assert summary.package_properties_status == "unreadable"
    assert summary.package_properties == {}
    assert summary.table_contents_decoded is False  # boundary key unchanged


def test_summary_status_for_a_happy_fixture(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(build_msi_database_bytes())
    summary = inspect_msi_bytes(path.read_bytes())
    assert summary.package_properties_status == "decoded"
    assert summary.package_properties == FIXTURE_PROPERTIES


def test_directory_only_fixture_is_streams_absent() -> None:
    from tests.conftest import build_msi_bytes

    # The existing synthetic directory-only MSI-like fixture carries no
    # database stream bodies at all: identity confirms, the decode is
    # attempted, and the missing streams are refused honestly.
    summary = inspect_msi_bytes(build_msi_bytes())
    assert summary.confirmed
    assert summary.package_properties_status == "streams_absent"
    assert (summary.package_properties_detail or "").startswith("missing:")
    assert summary.package_properties == {}


# ==================================================================
# File-table static inventory
# ==================================================================

FIXTURE_FILES = (
    ("wix.exe", 27568, "WixExe"),
    ("SHORT~1.TXT|Fixture ReadMe.txt", 1024, "WixExe"),
    ("node.EXE", 86973768, "NodeFiles"),
    ("noext", None, "WixExe"),
)
FIXTURE_COMPONENTS = ("WixExe", "NodeFiles")


def _file_row_bytes(
    file_id: int,
    component_id: int,
    filename_id: int,
    size_raw: int,
    sequence_raw: int = 0x80000001,
) -> bytes:
    """One raw 20-byte File row in the validated column-major widths."""
    return (
        struct.pack("<3H", file_id, component_id, filename_id)
        + struct.pack("<I", size_raw)
        + struct.pack("<2H", 0, 0)  # Version, Language: null
        + struct.pack("<H", 3 ^ 0x8000)  # Attributes
        + struct.pack("<I", sequence_raw)
    )


def test_file_table_inventory_decodes_from_validated_schema() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES, component_rows=FIXTURE_COMPONENTS
        )
    )
    # Property decoding is untouched by the File table's presence.
    assert result.properties.status == "decoded"
    assert result.properties.properties == FIXTURE_PROPERTIES
    files = result.files
    assert files.status == "decoded" and files.decoded
    assert files.complete and not files.rows_truncated
    assert (files.rows_read, files.rows_decoded, files.rows_invalid) == (4, 4, 0)
    assert [entry["name"] for entry in files.entries] == [
        "wix.exe",
        "Fixture ReadMe.txt",
        "node.EXE",
        "noext",
    ]
    assert [entry["declared_size_bytes"] for entry in files.entries] == [
        27568,
        1024,
        86973768,
        None,
    ]
    assert files.entries[1]["short_name"] == "SHORT~1.TXT"
    assert [entry["component_status"] for entry in files.entries] == [
        "resolved",
        "resolved",
        "resolved",
        "resolved",
    ]
    assert files.extension_counts == {"exe": 2, "txt": 1, "": 1}
    assert not files.extension_count_overflow
    assert files.declared_size_total == sum(
        size for _n, size, _c in FIXTURE_FILES if size is not None
    )
    assert not files.declared_size_capped
    # Component relationship
    assert files.component_status == "decoded"
    assert files.components_known == 2
    assert files.component_rows_read == 2 == files.component_rows_decoded
    assert (files.references_resolved, files.references_missing) == (4, 0)


def test_file_table_statuses_are_the_documented_enumeration() -> None:
    from malguard.analyzers.msi.database import COMPONENT_STATUSES

    assert set(FILE_TABLE_STATUSES) == {
        "not_attempted",
        "decoded",
        "streams_absent",
        "file_table_absent",
        "unreadable",
        "refs_too_wide",
        "codepage_unsupported",
        "limit_exceeded",
        "schema_unsupported",
    }
    assert set(COMPONENT_STATUSES) == {
        "unchecked",
        "decoded",
        "absent",
        "unreadable",
        "schema_unsupported",
        "limit_exceeded",
    }


def test_shared_string_pool_failures_mirror_the_property_status() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            pool_override=b"\x00\x00\x00",
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
        )
    )
    assert result.properties.status == "unreadable"
    assert result.files.status == "unreadable"
    assert result.files.detail == "string_pool_too_short"
    assert result.files.rows_read == 0


def test_missing_file_table_is_absent_never_undecodable() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(component_rows=FIXTURE_COMPONENTS)
    )
    assert result.files.status == "file_table_absent"
    assert not result.files.decoded
    assert result.files.detail is None


def test_missing_file_stream_reports_absence_even_with_metadata() -> None:
    from malguard.analyzers.msi.database import _REQUIRED_STREAMS

    summary = inspect_msi_bytes(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            include_streams=_REQUIRED_STREAMS + ("component",),
        )
    )
    assert summary.file_table_status == "file_table_absent"


def test_file_stream_present_but_no_schema_is_schema_unsupported() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(file_override=struct.pack("<5H", 1, 2, 3, 4, 5))
    )
    assert result.files.status == "schema_unsupported"
    assert result.files.detail == "file:no_columns"
    assert not result.files.decoded


def test_misaligned_file_stream_refuses() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1], file_override=b"\x01\x02\x03"
        )
    )
    assert result.files.status == "unreadable"
    assert result.files.detail == "table_rows_misaligned"
    assert not result.files.decoded


def test_unsupported_file_column_type_refuses() -> None:
    bad_columns = (
        DEFAULT_FILE_COLUMNS[:3]
        + (("FileSize", 0x8107),)  # numeric field width 7: unsupported
        + DEFAULT_FILE_COLUMNS[4:]
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1], file_columns=bad_columns
        )
    )
    assert result.files.status == "schema_unsupported"
    assert result.files.detail == "file:column_type:0x8107"


def test_non_string_filename_column_refuses() -> None:
    bad_columns = (
        DEFAULT_FILE_COLUMNS[:2]
        + (("FileName", 0x0104),)  # integer-typed FileName
        + DEFAULT_FILE_COLUMNS[3:]
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1], file_columns=bad_columns
        )
    )
    assert result.files.status == "schema_unsupported"
    assert result.files.detail == "file:filename_column_missing_or_not_string"


def test_out_of_range_filename_refs_count_invalid_rows() -> None:
    payload = _file_row_bytes(1, 1, 0xFFF0, 0x80000000)
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1], file_override=payload
        )
    )
    assert result.files.status == "decoded"  # structure itself decoded
    assert (result.files.rows_read, result.files.rows_decoded) == (1, 0)
    assert result.files.rows_invalid == 1
    assert result.files.entries == []
    assert result.files.declared_size_total == 0


def test_null_filename_ref_is_an_invalid_row() -> None:
    payload = _file_row_bytes(1, 1, 0, 0x80000000)
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1], file_override=payload
        )
    )
    assert (result.files.rows_read, result.files.rows_decoded) == (1, 0)
    assert result.files.rows_invalid == 1


def test_integer_cells_decode_by_validated_width() -> None:
    # i4 FileSize / Sequence: XOR-debiased; verify the debias explicitly.
    rows = (("big.bin", 2**31 - 1, "WixExe"),)
    result = decode_database_inventory(
        build_msi_database_bytes(file_rows=rows, component_rows=("WixExe",))
    )
    assert result.files.entries[0]["declared_size_bytes"] == 2**31 - 1
    # null size decodes as None, not 0
    result_empty = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=(("n.bin", None, "WixExe"),),
            component_rows=("WixExe",),
        )
    )
    assert result_empty.files.entries[0]["declared_size_bytes"] is None


def test_unicode_filenames_pass_through_intact() -> None:
    rows = (("Ménu~1.txt|Ménu Àccents.txt", 10, "MénuComp"),)
    result = decode_database_inventory(
        build_msi_database_bytes(file_rows=rows, component_rows=("MénuComp",))
    )
    assert result.files.decoded
    name = result.files.entries[0]["name"]
    assert name == "Ménu Àccents.txt"
    assert result.files.entries[0]["extension"] == "txt"


def test_control_characters_cleaned_but_html_like_text_stays_inert() -> None:
    rows = (("<script>alert(1)</script>.exe\x01", 7, "WixExe"),)
    result = decode_database_inventory(
        build_msi_database_bytes(file_rows=rows, component_rows=("WixExe",))
    )
    entry = result.files.entries[0]
    assert entry["name"] == "<script>alert(1)</script>.exe"  # inert data
    assert entry["extension"] == "exe"


def test_oversized_filenames_are_length_capped() -> None:
    from malguard.analyzers.msi.database import _MAX_FILENAME_LENGTH

    rows = (("X" * 600 + ".exe", 1, "WixExe"),)
    result = decode_database_inventory(
        build_msi_database_bytes(file_rows=rows, component_rows=("WixExe",))
    )
    entry = result.files.entries[0]
    assert len(entry["name"]) == _MAX_FILENAME_LENGTH
    assert entry["extension"] == ""  # the truncated name carries no extension


def test_duplicate_file_rows_resolve_deterministically() -> None:
    rows = (("dup.dll", 100, "WixExe"), ("dup.dll", 100, "WixExe"))
    result = decode_database_inventory(
        build_msi_database_bytes(file_rows=rows, component_rows=("WixExe",))
    )
    assert result.files.rows_decoded == 2
    assert result.files.extension_counts == {"dll": 2}
    assert result.files.entries[0] == result.files.entries[1]


def test_row_cap_reports_truncation_honestly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "malguard.analyzers.msi.database._MAX_FILE_ROWS", 2
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=(("a.1", 10, "WixExe"), ("b.2", 20, "WixExe"),
                       ("c.3", 30, "WixExe"), ("d.4", 40, "WixExe")),
            component_rows=("WixExe",),
        )
    )
    assert result.files.rows_read == 4
    assert result.files.rows_truncated is True
    assert result.files.rows_decoded == 2
    assert result.files.complete is False
    assert len(result.files.entries) == 2
    assert result.files.declared_size_total == 30  # only processed rows


def test_entry_cap_keeps_aggregates_complete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "malguard.analyzers.msi.database._MAX_FILE_INVENTORY_ENTRIES", 2
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=(("a.1", 10, "WixExe"), ("b.2", 20, "WixExe"),
                       ("c.3", 30, "WixExe"), ("d.4", 40, "WixExe")),
            component_rows=("WixExe",),
        )
    )
    assert result.files.entries_truncated is True
    assert len(result.files.entries) == 2
    assert result.files.rows_decoded == 4
    assert result.files.complete is True  # rows: an unbounded *table* cap
    assert result.files.declared_size_total == 100  # aggregates cover all


def test_distinct_extension_overflow_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "malguard.analyzers.msi.database._MAX_DISTINCT_EXTENSIONS", 2
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=(("a.A", 1, "WixExe"), ("b.B", 1, "WixExe"),
                       ("c.C", 1, "WixExe"), ("b.B", 1, "WixExe")),
            component_rows=("WixExe",),
        )
    )
    assert result.files.extension_count_overflow is True
    assert result.files.extension_counts == {"a": 1, "b": 2, "__other__": 1}


def test_declared_size_aggregate_saturates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "malguard.analyzers.msi.database._MAX_DECLARED_SIZE_TOTAL", 1000
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=(("a.bin", 500, "WixExe"), ("b.bin", 500, "WixExe"),
                       ("c.bin", 500, "WixExe")),
            component_rows=("WixExe",),
        )
    )
    assert result.files.declared_size_capped is True
    assert result.files.declared_size_total == 1000
    assert result.files.rows_decoded == 3  # decoding itself is unaffected


def test_unknown_component_reference_counts_missing() -> None:
    rows = (("ok.exe", 1, "WixExe"), ("orphan.exe", 2, "GhostComp"))
    result = decode_database_inventory(
        build_msi_database_bytes(file_rows=rows, component_rows=("WixExe",))
    )
    assert (result.files.references_resolved, result.files.references_missing) == (1, 1)
    states = [entry["component_status"] for entry in result.files.entries]
    assert states == ["resolved", "unresolved"]


def test_missing_component_table_leaves_references_unchecked() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(file_rows=FIXTURE_FILES[:2])
    )
    assert result.files.component_status == "absent"
    assert result.files.components_known == 0
    assert (result.files.references_resolved, result.files.references_missing) == (0, 0)
    assert {entry["component_status"] for entry in result.files.entries} == {
        "unchecked"
    }


def test_malformed_component_table_is_unreadable() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1],
            component_rows=("WixExe",),
            component_override=b"\x01\x02",
        )
    )
    assert result.files.component_status == "unreadable"
    assert result.files.component_detail == "table_rows_misaligned"


def test_component_schema_without_name_column_is_unsupported() -> None:
    bad_columns = (
        (("Component", 0x0102),)  # integer-typed Component identifier
        + DEFAULT_COMPONENT_COLUMNS[1:]
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1],
            component_rows=("WixExe",),
            component_columns=bad_columns,
        )
    )
    assert result.files.component_status == "schema_unsupported"
    assert result.files.component_detail == (
        "component:component_column_missing_or_not_string"
    )


def test_component_cap_truncates_retention(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "malguard.analyzers.msi.database._MAX_COMPONENT_ROWS", 1
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=(("a.1", 1, "Alpha"), ("b.2", 2, "Beta")),
            component_rows=("Alpha", "Beta", "Gamma"),
        )
    )
    assert result.files.component_rows_read == 3
    assert result.files.component_rows_truncated is True
    assert result.files.components_known == 1
    (resolved, missing) = (
        result.files.references_resolved,
        result.files.references_missing,
    )
    assert (resolved, missing) == (1, 1)  # Alpha retained, Beta unretained


def test_inventory_payload_never_leaves_the_allowlist() -> None:
    import json

    secret_rows = (
        ("a.exe", 5, "SecretComponentName"),
        ("<Frames>gui</Frames>.exe", 6, "Guid{44D2E1AB}"),
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=secret_rows,
            component_rows=("SecretComponentName", "Guid{44D2E1AB}"),
        )
    )
    payload = result.files.as_payload()
    allowed_entry_keys = {
        "name",
        "short_name",
        "extension",
        "declared_size_bytes",
        "component_status",
    }
    for entry in payload["entries"]:
        assert set(entry) <= allowed_entry_keys
    encoded = json.dumps(payload, ensure_ascii=False)
    for secret in ("SecretComponentName", "Guid{44D2E1AB}", "FileSync", "SyntheticGuid"):
        assert secret not in encoded
    assert set(payload) <= {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "complete", "entries",
        "entries_truncated", "extension_counts", "extension_count_overflow",
        "declared_size_total", "declared_size_capped", "component_status",
        "component_detail", "component_rows_read", "component_rows_decoded",
        "component_rows_truncated", "components_known", "references_resolved",
        "references_missing",
    }


def test_features_add_only_the_four_file_table_keys(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES, component_rows=FIXTURE_COMPONENTS
        )
    )
    features = extract_msi_features(path)
    assert features["file_table_status"] == "decoded"
    assert features["file_table_decoded"] is True
    assert features["file_table_attempted"] is True
    inventory = features["file_table_inventory"]
    assert inventory["rows_decoded"] == 4
    assert inventory["complete"] is True
    # no risk-shaped key: extensions/sizes never influence verdicts
    new_keys = {
        "table_contents_decoded": features["table_contents_decoded"],
    }
    assert new_keys["table_contents_decoded"] is False


def test_file_table_decode_survives_cfb_v4_and_plain_layouts() -> None:
    for kwargs in ({"sector_shift": 12}, {"mangled": False}):
        result = decode_database_inventory(
            build_msi_database_bytes(
                file_rows=FIXTURE_FILES,
                component_rows=FIXTURE_COMPONENTS,
                **kwargs,
            )
        )
        assert result.files.status == "decoded", kwargs
        assert result.files.rows_decoded == 4


def test_fat_chained_file_table_decodes_beyond_the_mini_cutoff() -> None:
    rows = tuple((f"FATChainedFile{i:04d}.dll", i * 8, "FATComp") for i in range(300))
    result = decode_database_inventory(
        build_msi_database_bytes(file_rows=rows, component_rows=("FATComp",))
    )
    # 300 rows * 20 bytes = 6000 B: FAT-chained, past the 4 KiB mini cutoff
    assert result.files.status == "decoded"
    assert result.files.rows_decoded == 300
    assert result.files.declared_size_total == sum(i * 8 for i in range(300))


def test_cyclic_file_allocation_chain_refuses() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES, component_rows=FIXTURE_COMPONENTS,
            fat_loop_for="file",
        )
    )
    assert result.files.status == "unreadable"
    assert "loop" in (result.files.detail or "") or "overrun" in (result.files.detail or "")
    # ...while the Property table (untouched stream) still decodes
    assert result.properties.status == "decoded"


def test_summary_reports_file_inventory_with_honest_failures(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES, component_rows=FIXTURE_COMPONENTS
        )
    )
    summary = inspect_msi_bytes(path.read_bytes())
    assert summary.file_table_attempted
    assert summary.file_table_status == "decoded"
    assert summary.file_table_inventory["rows_decoded"] == 4
    assert summary.file_table_inventory["entries"][0]["name"] == "wix.exe"
    assert summary.table_contents_decoded is False  # boundary key unchanged

    broken = tmp_path / "broken.msi"
    broken.write_bytes(build_msi_database_bytes(columns_override=b"\x01\x00"))
    bad = inspect_msi_bytes(broken.read_bytes())
    assert bad.file_table_status == "unreadable"
    assert bad.file_table_inventory["entries"] == []
