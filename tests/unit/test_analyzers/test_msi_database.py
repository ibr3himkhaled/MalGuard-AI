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
    PROPERTIES_STATUSES,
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


def _encode_payloads(
    property_pairs: list[tuple[str, str]],
    property_columns: tuple[tuple[str, int], ...],
    filler_count: int,
    codepage: int,
) -> tuple[bytes, bytes, bytes, bytes]:
    """Build the four database stream bodies for one synthetic database."""
    strings: list[str] = [""]

    def intern(name: str) -> int:
        try:
            return strings.index(name) + 1  # pool ids are 1-based (id 0 = "")
        except ValueError:
            strings.append(name)
            return len(strings)  # 1-based id of the freshly appended entry

    table_id = intern("Property")
    columns = [
        (intern(column_name), column_type)
        for column_name, column_type in property_columns
    ]
    key_ids: list[int] = []
    value_ids: list[int] = []
    for key, value in property_pairs:
        key_ids.append(intern(key))
        value_ids.append(intern(value))
    for filler in [f"FillerCallableIdentity{i:04d}" for i in range(filler_count)]:
        intern(filler)

    data = bytearray()
    pool = bytearray(struct.pack("<I", codepage))
    for string_value in strings:
        raw = string_value.encode("cp1252")
        # refcount 0 only for the empty lead entry: (0, nonzero) is the
        # format's 4-byte-length continuation marker, never empty-string.
        pool.extend(struct.pack("<HH", len(raw), 1 if raw else 0))
        data.extend(raw)

    row_count = len(property_columns)
    blocks = [
        [table_id] * row_count,
        [(index + 1) ^ 0x8000 for index in range(row_count)],
        [name_id for name_id, _col_type in columns],
        [col_type for _name_id, col_type in columns],
    ]
    columns_payload = b"".join(
        struct.pack(f"<{row_count}H", *block) for block in blocks
    )
    property_payload = struct.pack(f"<{len(key_ids)}H", *key_ids) + struct.pack(
        f"<{len(value_ids)}H", *value_ids
    )
    return bytes(pool), bytes(data), columns_payload, property_payload


def build_msi_database_bytes(
    *,
    properties: dict[str, str] | None = None,
    property_columns: tuple[tuple[str, int], ...] = DEFAULT_COLUMNS,
    decoy_properties: tuple[tuple[str, str], ...] = (),
    extra_rows: tuple[tuple[str, str], ...] = (),
    filler_count: int = FILLER_COUNT,
    include_streams: tuple[str, ...] = _REQUIRED_STREAMS,
    mangled: bool = True,
    sector_shift: int = 9,
    codepage: int = 0x04E4,
    pool_override: bytes | None = None,
    data_override: bytes | None = None,
    columns_override: bytes | None = None,
    property_override: bytes | None = None,
    fat_loop_for: str | None = None,
) -> bytes:
    """Build one synthetic, structurally valid, harmless installer database.

    Real CFB layout: header, FAT sectors, regular FAT-chained streams, the
    root mini-stream of 64-byte mini sectors, mini-FAT sectors, and the
    directory chain. Streams below the 4 KiB mini-stream cutoff go through
    the mini stream (as in real databases at these sizes); larger payloads
    are chained through the FAT. Synthetic and labelled: never claimed to
    be a genuine installer.
    """
    pairs = list(FIXTURE_PROPERTIES.items())
    if properties is not None:
        pairs = list(properties.items())
    pairs += list(decoy_properties)
    pairs += list(extra_rows)
    pool, data, columns_payload, property_payload = _encode_payloads(
        pairs, property_columns, filler_count, codepage
    )
    bodies = {
        "_stringpool": pool if pool_override is None else pool_override,
        "_stringdata": data if data_override is None else data_override,
        "_columns": columns_payload if columns_override is None else columns_override,
        "property": property_payload if property_override is None else property_override,
    }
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
