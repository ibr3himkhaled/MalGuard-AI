"""Regression tests for the optional-header block of the raw thrember record.

The extractor reimplements the record the Win32 model was trained on. pefile
exposes the optional-header fields under their PascalCase specification names
while the contract uses thrember's lowercase keys. Looking the contract names up
on the pefile object returned ``getattr(..., 0)`` for every scalar, so a real
binary was scored with linker version 0, SizeOfImage 0 and entry point 0 -- a
header no PE can have, and not the vector the model was fitted on.
"""

from __future__ import annotations

from types import SimpleNamespace

from malguard.analyzers.pe.raw_record import (
    _OPTIONAL_HEADER_ATTRS,
    _header,
)
from malguard.ml.pe_features import OPTIONAL_HEADER_SCALARS, flatten_pe_features

#: Values the model was trained to see, keyed by pefile attribute name.
OPTIONAL_VALUES: dict[str, int] = {
    "SizeOfCode": 0xABC00,
    "SizeOfInitializedData": 0x2DE00,
    "SizeOfUninitializedData": 0,
    "SizeOfStackReserve": 0x100000,
    "SizeOfStackCommit": 0x4000,
    "SizeOfHeapReserve": 0x100000,
    "SizeOfHeapCommit": 0x1000,
    "AddressOfEntryPoint": 0xACFE0,
    "BaseOfCode": 0x1000,
    "NumberOfRvaAndSizes": 0x10,
    "MajorLinkerVersion": 2,
    "MinorLinkerVersion": 25,
    "MajorOperatingSystemVersion": 6,
    "MinorOperatingSystemVersion": 1,
    "MajorSubsystemVersion": 6,
    "MinorSubsystemVersion": 1,
    "MajorImageVersion": 0,
    "MinorImageVersion": 0,
}


def _stub_pe() -> SimpleNamespace:
    optional = SimpleNamespace(
        Magic=0x10B,
        Subsystem=2,
        ImageBase=0x400000,
        SectionAlignment=0x1000,
        FileAlignment=0x200,
        SizeOfImage=0xEA000,
        SizeOfHeaders=0x400,
        CheckSum=0xF8B96D,
        DllCharacteristics=0,
        **OPTIONAL_VALUES,
    )
    return SimpleNamespace(
        DOS_HEADER=SimpleNamespace(),
        FILE_HEADER=SimpleNamespace(
            Machine=0x14C,
            NumberOfSections=11,
            TimeDateStamp=1_746_283_536,
            PointerToSymbolTable=0,
            NumberOfSymbols=0,
            SizeOfOptionalHeader=224,
            Characteristics=0,
        ),
        OPTIONAL_HEADER=optional,
    )


def test_scalar_map_covers_the_contract_names() -> None:
    assert set(_OPTIONAL_HEADER_ATTRS) == set(OPTIONAL_HEADER_SCALARS)


def test_header_reports_real_optional_values() -> None:
    optional = _header(_stub_pe())["optional"]

    for field, attr in _OPTIONAL_HEADER_ATTRS.items():
        assert hasattr(_stub_pe().OPTIONAL_HEADER, attr), attr
        assert optional[field] == OPTIONAL_VALUES[attr], field

    # thrember's key names: the flattener reads ``sizeof_*``, not ``size_of_*``.
    assert optional["sizeof_image"] == 0xEA000
    assert optional["sizeof_headers"] == 0x400
    assert "size_of_image" not in optional

    flat = flatten_pe_features({"header": {"optional": optional}})
    assert flat["size_of_image"] == 0xEA000
    assert flat["size_of_headers"] == 0x400
    assert flat["pe_major_linker_version"] == 2
    assert flat["pe_sizeof_initialized_data"] == 0x2DE00
    assert flat["pe_address_of_entrypoint"] == 0xACFE0
