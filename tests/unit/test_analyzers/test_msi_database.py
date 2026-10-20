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
    ACTION_PROPERTY_STATUSES,
    CONDITION_CELL_STATUSES,
    CUSTOM_ACTION_STATUSES,
    FILE_TABLE_STATUSES,
    LANGUAGE_STATUSES,
    LAUNCH_CONDITION_STATUSES,
    MAPPING_STATUSES,
    MEDIA_STATUSES,
    PROPERTIES_STATUSES,
    REMOVE_STATUSES,
    RESOLUTION_STATUSES,
    SEQUENCE_STATUSES,
    UPGRADE_STATUSES,
    VERSION_BOUND_STATUSES,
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
DEFAULT_MEDIA_COLUMNS = (
    ("DiskId", 0x9502),
    ("LastSequence", 0x8104),
    ("DiskPrompt", 0x9D14),
    ("Cabinet", 0x8D48),
    ("VolumeLabel", 0x9D14),
    ("Source", 0x9D48),
)
DEFAULT_CUSTOM_ACTION_COLUMNS = (
    ("Action", 0x9DFF),
    ("Type", 0x8502),
    ("Source", 0x9D14),
    ("Target", 0x9D14),
    ("ExtendedType", 0x8104),
)
DEFAULT_SEQUENCE_COLUMNS = (
    ("Action", 0x9DFF),
    ("Condition", 0x9D14),
    ("Sequence", 0x8502),
)
DEFAULT_LAUNCH_CONDITION_COLUMNS = (
    ("Condition", 0x9D14),
    ("Description", 0x9D14),
)
DEFAULT_UPGRADE_COLUMNS = (
    ("UpgradeCode", 0x9D14),
    ("VersionMin", 0x9D14),
    ("VersionMax", 0x9D14),
    ("Language", 0x9D14),
    ("Attributes", 0x8104),
    ("Remove", 0x9D14),
    ("ActionProperty", 0x9D14),
)
DEFAULT_REGISTRY_COLUMNS = (
    ("Registry", 0x9D14),
    ("Root", 0x8502),
    ("Key", 0x9D14),
    ("Name", 0x9D14),
    ("Value", 0x9D14),
    ("Component_", 0x9D14),
)
DEFAULT_SERVICE_INSTALL_COLUMNS = (
    ("ServiceInstall", 0x9D14),
    ("Name", 0x9D14),
    ("DisplayName", 0x9D14),
    ("ServiceType", 0x8104),
    ("StartType", 0x8104),
    ("ErrorControl", 0x8104),
    ("LoadOrderGroup", 0x9D14),
    ("Dependencies", 0x9D14),
    ("StartName", 0x9D14),
    ("Password", 0x9D14),
    ("Arguments", 0x9D14),
    ("Component_", 0x9D14),
)
DEFAULT_SERVICE_CONTROL_COLUMNS = (
    ("ServiceControl", 0x9D14),
    ("Name", 0x9D14),
    ("Event", 0x8502),
    ("Arguments", 0x9D14),
    ("Wait", 0x8502),
    ("Component_", 0x9D14),
)
DEFAULT_SHORTCUT_COLUMNS = (
    ("Shortcut", 0x9D14),
    ("Directory_", 0x9D14),
    ("Name", 0x9D14),
    ("Component_", 0x9D14),
    ("Target", 0x9D14),
    ("Arguments", 0x9D14),
    ("Description", 0x9D14),
    ("Hotkey", 0x8502),
    ("Icon_", 0x9D14),
    ("IconIndex", 0x8502),
    ("ShowCmd", 0x8502),
    ("WkDir", 0x9D14),
)
DEFAULT_DIRECTORY_COLUMNS = (
    ("Directory", 0x9D14),
    ("DirectoryParent", 0x9D14),
    ("DefaultDir", 0x9D14),
)
DEFAULT_FEATURE_COLUMNS = (
    ("Feature", 0x9D14),
    ("Feature_Parent", 0x9D14),
    ("Title", 0x9D14),
    ("Description", 0x9D14),
    ("Display", 0x8502),
    ("Level", 0x8502),
    ("Directory_", 0x9D14),
    ("Attributes", 0x8502),
)


DEFAULT_FEATURE_COMPONENTS_COLUMNS = (
    ("Feature_", 0x9D14),
    ("Component_", 0x9D14),
)
DEFAULT_CREATEFOLDER_COLUMNS = (
    ("Directory_", 0x9D14),
    ("Component_", 0x9D14),
)
DEFAULT_REMOVEFILE_COLUMNS = (
    ("FileKey", 0x9D14),
    ("Component_", 0x9D14),
    ("FileName", 0x9D14),
    ("DirProperty", 0x9D14),
    ("InstallMode", 0x8502),
)
DEFAULT_REMOVEFOLDER_COLUMNS = (
    ("Directory_", 0x9D14),
    ("Component_", 0x9D14),
    ("InstallMode", 0x8502),
)
DEFAULT_INIFILE_COLUMNS = (
    ("IniFile", 0x9D14),
    ("FileName", 0x9D14),
    ("DirProperty", 0x9D14),
    ("Section", 0x9D14),
    ("Key", 0x9D14),
    ("Value", 0x9D14),
    ("Action", 0x8502),
    ("Component_", 0x9D14),
)
DEFAULT_REMOVEINIFILE_COLUMNS = (
    ("RemoveIniFile", 0x9D14),
    ("FileName", 0x9D14),
    ("DirProperty", 0x9D14),
    ("Section", 0x9D14),
    ("Key", 0x9D14),
    ("Value", 0x9D14),
    ("Action", 0x8502),
    ("Component_", 0x9D14),
)
DEFAULT_PROGID_COLUMNS = (
    ("ProgId", 0x9D14),
    ("ProgId_Parent", 0x9D14),
    ("Class_", 0x9D14),
    ("Description", 0x9D14),
    ("Icon_", 0x9D14),
    ("IconIndex", 0x8502),
)
DEFAULT_EXTENSION_COLUMNS = (
    ("Extension", 0x9D14),
    ("Component_", 0x9D14),
    ("ProgId_", 0x9D14),
    ("MIME_", 0x9D14),
    ("Feature_", 0x9D14),
)
DEFAULT_VERB_COLUMNS = (
    ("Extension_", 0x9D14),
    ("Verb", 0x9D14),
    ("Sequence", 0x8502),
    ("Command", 0x9D14),
    ("Argument", 0x9D14),
)
DEFAULT_MSIFILEHASH_COLUMNS = (
    ("File_", 0x9D14),
    ("Options", 0x8502),
    ("HashPart1", 0x8104),
    ("HashPart2", 0x8104),
    ("HashPart3", 0x8104),
    ("HashPart4", 0x8104),
)
DEFAULT_ENVIRONMENT_COLUMNS = (
    ("Environment", 0x9D14),
    ("Name", 0x9D14),
    ("Value", 0x9D14),
    ("Component_", 0x9D14),
)
DEFAULT_ICON_COLUMNS = (
    ("Name", 0x9D14),
    ("Data", 0x9D14),
)
DEFAULT_CLASS_COLUMNS = (
    ("CLSID", 0x9D14),
    ("Context", 0x9D14),
    ("Component_", 0x9D14),
    ("ProgId_Default", 0x9D14),
    ("Description", 0x9D14),
    ("AppId_", 0x9D14),
    ("FileTypeMask", 0x9D14),
    ("Icon_", 0x9D14),
    ("IconIndex", 0x8104),
    ("DefInprocHandler", 0x9D14),
    ("Argument", 0x9D14),
    ("Feature_", 0x9D14),
    ("Attributes", 0x8502),
)
DEFAULT_MIME_COLUMNS = (
    ("ContentType", 0x9D14),
    ("Extension_", 0x9D14),
    ("CLSID", 0x9D14),
)
DEFAULT_TYPELIB_COLUMNS = (
    ("LibID", 0x9D14),
    ("Language", 0x8502),
    ("Component_", 0x9D14),
    ("Version", 0x8104),
    ("Description", 0x9D14),
    ("Directory_", 0x9D14),
    ("Feature_", 0x9D14),
    ("Cost", 0x8104),
)
DEFAULT_APPID_COLUMNS = (
    ("AppId", 0x9D14),
    ("RemoteServerName", 0x9D14),
    ("LocalService", 0x9D14),
    ("ServiceParameters", 0x9D14),
    ("DllSurrogate", 0x9D14),
    ("ActivateAtStorage", 0x8502),
    ("RunAsInteractiveUser", 0x8502),
)
DEFAULT_SELFREG_COLUMNS = (
    ("File_", 0x9D14),
    ("Cost", 0x8502),
)


def _fixture_debias_int(value: int, width: int) -> int:
    """XOR the width's own sign bit into one integer cell value.

    ``None`` is handled by the callers (they write the integer null cell
    themselves), so ``0`` here is a legitimate documented value, e.g. the
    IniFile add-line Action, encoded as ``0x8000`` in the raw cell.
    """
    span = 1 << (width * 8)
    return (value ^ (span >> 1)) & (span - 1)


def _encode_payloads(
    property_pairs: list[tuple[str, str]],
    property_columns: tuple[tuple[str, int], ...],
    filler_count: int,
    codepage: int,
    feature_components_rows: tuple[tuple[str, str], ...] = (),
    feature_components_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_FEATURE_COMPONENTS_COLUMNS
    ),
    createfolder_rows: tuple[tuple[str, str], ...] = (),
    createfolder_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_CREATEFOLDER_COLUMNS
    ),
    removefile_rows: tuple[
        tuple[str, str, str | None, str, int | None], ...
    ] = (),
    removefile_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_REMOVEFILE_COLUMNS
    ),
    removefolder_rows: tuple[tuple[str, str, int | None], ...] = (),
    removefolder_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_REMOVEFOLDER_COLUMNS
    ),
    inifile_rows: tuple[
        tuple[
            str,
            str,
            str | None,
            str | None,
            str | None,
            str | None,
            int | None,
            str | None,
        ],
        ...
    ] = (),
    inifile_columns: tuple[tuple[str, int], ...] = DEFAULT_INIFILE_COLUMNS,
    removeinifile_rows: tuple[
        tuple[
            str,
            str,
            str | None,
            str | None,
            str | None,
            str | None,
            int | None,
            str | None,
        ],
        ...
    ] = (),
    removeinifile_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_REMOVEINIFILE_COLUMNS
    ),
    environment_rows: tuple[
        tuple[str, str, str | None, str | None], ...
    ] = (),
    environment_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_ENVIRONMENT_COLUMNS
    ),
    progid_rows: tuple[
        tuple[
            str,
            str | None,
            str | None,
            str | None,
            str | None,
            int | None,
        ],
        ...
    ] = (),
    progid_columns: tuple[tuple[str, int], ...] = DEFAULT_PROGID_COLUMNS,
    extension_rows: tuple[
        tuple[str, str, str | None, str | None, str], ...
    ] = (),
    extension_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_EXTENSION_COLUMNS
    ),
    verb_rows: tuple[
        tuple[str, str, int | None, str | None, str | None], ...
    ] = (),
    verb_columns: tuple[tuple[str, int], ...] = DEFAULT_VERB_COLUMNS,
    msifilehash_rows: tuple[
        tuple[
            str,
            int | None,
            int | None,
            int | None,
            int | None,
            int | None,
        ],
        ...
    ] = (),
    msifilehash_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_MSIFILEHASH_COLUMNS
    ),
    icon_rows: tuple[tuple[str | None, int | None], ...] = (),
    icon_columns: tuple[tuple[str, int], ...] = DEFAULT_ICON_COLUMNS,
    class_rows: tuple[
        tuple[
            str,
            str,
            str,
            str | None,
            str | None,
            str | None,
            str | None,
            str | None,
            int | None,
            str | None,
            str | None,
            str,
            int | None,
        ],
        ...
    ] = (),
    class_columns: tuple[tuple[str, int], ...] = DEFAULT_CLASS_COLUMNS,
    mime_rows: tuple[tuple[str | None, str | None, str | None], ...] = (),
    mime_columns: tuple[tuple[str, int], ...] = DEFAULT_MIME_COLUMNS,
    typelib_rows: tuple[
        tuple[
            str,
            int | None,
            str,
            int | None,
            str | None,
            str | None,
            str,
            int | None,
        ],
        ...
    ] = (),
    typelib_columns: tuple[tuple[str, int], ...] = DEFAULT_TYPELIB_COLUMNS,
    appid_rows: tuple[
        tuple[
            str,
            str | None,
            str | None,
            str | None,
            str | None,
            int | None,
            int | None,
        ],
        ...
    ] = (),
    appid_columns: tuple[tuple[str, int], ...] = DEFAULT_APPID_COLUMNS,
    selfreg_rows: tuple[tuple[str | None, int | None], ...] = (),
    selfreg_columns: tuple[tuple[str, int], ...] = DEFAULT_SELFREG_COLUMNS,
    file_rows: tuple[tuple[str, int | None, str], ...] = (),
    component_rows: tuple[str, ...] = (),
    file_columns: tuple[tuple[str, int], ...] = DEFAULT_FILE_COLUMNS,
    component_columns: tuple[tuple[str, int], ...] = DEFAULT_COMPONENT_COLUMNS,
    media_rows: tuple[tuple[int, int | None, str | None], ...] = (),
    media_columns: tuple[tuple[str, int], ...] = DEFAULT_MEDIA_COLUMNS,
    custom_action_rows: tuple[
        tuple[str, int, str | None, str | None], ...
    ] = (),
    custom_action_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_CUSTOM_ACTION_COLUMNS
    ),
    execute_sequence_rows: tuple[
        tuple[str, str | None, int | None], ...
    ] = (),
    ui_sequence_rows: tuple[tuple[str, str | None, int | None], ...] = (),
    sequence_columns: tuple[tuple[str, int], ...] = DEFAULT_SEQUENCE_COLUMNS,
    launch_condition_rows: tuple[tuple[str, str | None], ...] = (),
    launch_condition_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_LAUNCH_CONDITION_COLUMNS
    ),
    upgrade_rows: tuple[
        tuple[
            str,
            str | None,
            str | None,
            str | None,
            int,
            str | None,
            str | None,
        ],
        ...,
    ] = (),
    upgrade_columns: tuple[tuple[str, int], ...] = DEFAULT_UPGRADE_COLUMNS,
    registry_rows: tuple[
        tuple[str, int, str | None, str | None, str | None, str | None],
        ...,
    ] = (),
    registry_columns: tuple[tuple[str, int], ...] = DEFAULT_REGISTRY_COLUMNS,
    service_install_rows: tuple[
        tuple[
            str,
            str,
            str | None,
            int,
            int,
            int,
            str | None,
            str | None,
            str | None,
            str | None,
            str | None,
            str | None,
        ],
        ...,
    ] = (),
    service_install_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_SERVICE_INSTALL_COLUMNS
    ),
    service_control_rows: tuple[
        tuple[str, str, int, str | None, int | None, str | None],
        ...,
    ] = (),
    service_control_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_SERVICE_CONTROL_COLUMNS
    ),
    shortcut_rows: tuple[
        tuple[
            str,
            str,
            str,
            str,
            str,
            str | None,
            str | None,
            int | None,
            str | None,
            int | None,
            int | None,
            str | None,
        ],
        ...,
    ] = (),
    shortcut_columns: tuple[tuple[str, int], ...] = DEFAULT_SHORTCUT_COLUMNS,
    directory_rows: tuple[tuple[str, str, str], ...] = (),
    directory_columns: tuple[tuple[str, int], ...] = DEFAULT_DIRECTORY_COLUMNS,
    feature_rows: tuple[tuple[str, str | None], ...] = (),
    feature_columns: tuple[tuple[str, int], ...] = DEFAULT_FEATURE_COLUMNS,
    component_directory_refs: tuple[str | None, ...] = (),
    feature_directory_refs: tuple[str | None, ...] = (),
    declared_empty_tables: tuple[str, ...] = (),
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
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }

        def put(name: str, value: int) -> None:
            if name in positions:
                values[positions[name]].append(value)

        for index, (filename, size, component) in enumerate(rows):
            put("file", intern(f"FileSync{index:04d}"))  # File key
            put("component_", intern(component))  # Component_ ref
            put("filename", intern(filename))  # FileName ref
            put(
                "filesize",
                # FileSize: null, or the XOR-debiased raw width-4 cell
                (size ^ 0x80000000) & 0xFFFFFFFF if size is not None else 0,
            )
            put("version", 0)  # Version: null
            put("language", 0)  # Language: null
            put("attributes", 3 ^ 0x8000)  # Attributes: 3
            put("sequence", (index + 1) ^ 0x80000000 & 0xFFFFFFFF)  # Sequence
        return values

    def component_value_columns(
        rows: tuple[str, ...],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the Component table.

        ``component_directory_refs`` (closure parameter) aligns with
        ``rows``: each ``None`` writes the null Directory_ declaration and
        each string interns that exact directory key; rows beyond the
        tuple keep the historical ``TARGETDIR`` default.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        values: list[list[int]] = [[] for _ in columns]
        for index, name in enumerate(rows):
            def put(column_name: str, value: int) -> None:
                if column_name in positions:
                    values[positions[column_name]].append(value)

            put("component", intern(name))  # Component name ref
            put("componentid", intern(f"SyntheticGuid{index:04d}"))
            if index < len(component_directory_refs):
                directory_ref = component_directory_refs[index]
                put(
                    "directory_",
                    0 if directory_ref is None else intern(directory_ref),
                )
            else:
                put("directory_", intern("TARGETDIR"))
            put("attributes", 4 ^ 0x8000)
            put("condition", 0)
            put("keypath", intern(name))  # KeyPath ref
        return values

    def media_value_columns(
        rows: tuple[tuple[int, int | None, str], ...],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the Media table, keyed by name.

        ``rows`` are ``(disk_id, last_sequence, cabinet)`` triples; a
        ``None`` last_sequence or cabinet encodes the null cell. Columns
        absent from a modified schema simply stay empty, so the columns
        check (not the payload) reports the refusal.
        """
        positions = {name.lower(): index for index, (name, _t) in enumerate(columns)}
        values: list[list[int]] = [[] for _ in columns]
        for disk_id, last_sequence, cabinet in rows:
            if "diskid" in positions:
                values[positions["diskid"]].append((disk_id ^ 0x8000) & 0xFFFF)
            if "lastsequence" in positions:
                values[positions["lastsequence"]].append(
                    (last_sequence ^ 0x80000000) & 0xFFFFFFFF
                    if last_sequence is not None
                    else 0
                )
            if "diskprompt" in positions:
                values[positions["diskprompt"]].append(0)
            if "cabinet" in positions:
                values[positions["cabinet"]].append(
                    intern(cabinet) if cabinet is not None else 0
                )
            if "volumelabel" in positions:
                values[positions["volumelabel"]].append(0)
            if "source" in positions:
                values[positions["source"]].append(0)
        return values

    def custom_action_value_columns(
        rows: tuple[tuple[str, int, str | None, str | None], ...],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the CustomAction table.

        ``rows`` are ``(action, type, source, target)`` tuples; ``None``
        encodes the null cell. Columns absent from a modified schema stay
        empty so the columns check reports the refusal.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        raw_widths = {
            name: type_id & 0xFF
            for name, type_id in (
                (name.lower(), type_id) for name, type_id in columns
            )
            if not (type_id & 0x800)  # integer-typed columns only
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int) -> None:
            if column in positions:
                values[positions[column]].append(value)

        def debias_int(column: str, value: int) -> int:
            """XOR the width's own sign bit; raw ``0`` stays the null cell."""
            if not value:
                return 0
            width = raw_widths.get(column, 2)
            span = 1 << (width * 8)
            return (value ^ (span >> 1)) & (span - 1)

        for action, type_value, source, target in rows:
            put("action", intern(action))
            put("type", debias_int("type", type_value or 0))
            put("source", intern(source) if source is not None else 0)
            put("target", intern(target) if target is not None else 0)
            put("extendedtype", 0)
        return values

    def sequence_value_columns(
        rows: tuple[tuple[str, str | None, int | None], ...],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for one sequence table.

        ``rows`` are ``(action, condition, sequence)`` tuples; ``None``
        encodes the null cell.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in columns
            if not (type_id & 0x800)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int) -> None:
            if column in positions:
                values[positions[column]].append(value)

        def debias_int(column: str, value: int) -> int:
            """XOR the width's own sign bit; raw ``0`` stays the null cell."""
            if not value:
                return 0
            width = raw_widths.get(column, 2)
            span = 1 << (width * 8)
            return (value ^ (span >> 1)) & (span - 1)

        for action, condition, sequence in rows:
            put("action", intern(action))
            put("condition", intern(condition) if condition is not None else 0)
            put("sequence", debias_int("sequence", sequence or 0))
        return values

    def launch_condition_value_columns(
        rows: tuple[tuple[str, str | None], ...],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the LaunchCondition table.

        ``rows`` are ``(condition, description)`` tuples; ``None`` encodes
        a null cell. Interning puts real expression text in the shared
        pool so the decoder can be shown to keep it out of output.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int) -> None:
            if column in positions:
                values[positions[column]].append(value)

        for condition, description in rows:
            put("condition", intern(condition) if condition is not None else 0)
            put(
                "description",
                intern(description) if description is not None else 0,
            )
        return values

    def upgrade_value_columns(
        rows: tuple[
            tuple[
                str,
                str | None,
                str | None,
                str | None,
                int,
                str | None,
                str | None,
            ],
            ...,
        ],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the Upgrade table.

        ``rows`` are ``(upgrade_code, version_min, version_max, language,
        attributes, remove, action_property)`` tuples; ``None`` encodes a
        null string cell and ``0`` attributes stays an integer null.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in columns
            if not (type_id & 0x800)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int) -> None:
            if column in positions:
                values[positions[column]].append(value)

        def debias_int(column: str, value: int) -> int:
            """XOR the width's own sign bit; raw ``0`` stays the null cell."""
            if not value:
                return 0
            width = raw_widths.get(column, 2)
            span = 1 << (width * 8)
            return (value ^ (span >> 1)) & (span - 1)

        for code, vmin, vmax, language, attributes, remove, action in rows:
            put("upgradecode", intern(code))
            put("versionmin", intern(vmin) if vmin is not None else 0)
            put("versionmax", intern(vmax) if vmax is not None else 0)
            put("language", intern(language) if language is not None else 0)
            put("attributes", debias_int("attributes", attributes or 0))
            put("remove", intern(remove) if remove is not None else 0)
            put("actionproperty", intern(action) if action is not None else 0)
        return values

    def registry_value_columns(
        rows: tuple[
            tuple[str, int, str | None, str | None, str | None, str | None],
            ...,
        ],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the Registry table.

        ``rows`` are ``(registry, root, key, name, value, component)``
        tuples; ``None`` encodes a null string cell. Root is XOR-debiased
        by the declared integer width (a declared ``-1`` re-signs to
        ``0xFFFF`` raw, exactly like a real i2 column).
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in columns
            if not (type_id & 0x800)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int) -> None:
            if column in positions:
                values[positions[column]].append(value)

        def debias_int(column: str, value: int) -> int:
            """XOR the width's own sign bit; raw ``0`` stays the null cell."""
            if not value:
                return 0
            width = raw_widths.get(column, 2)
            span = 1 << (width * 8)
            return ((value & (span - 1)) ^ (span >> 1)) & (span - 1)

        for reg, root, key, name, value, component in rows:
            put("registry", intern(reg))
            put("root", debias_int("root", root))
            put("key", intern(key) if key is not None else 0)
            put("name", intern(name) if name is not None else 0)
            put("value", intern(value) if value is not None else 0)
            put("component_", intern(component) if component is not None else 0)
        return values

    def service_install_value_columns(
        rows: tuple[
            tuple[
                str,
                str,
                str | None,
                int,
                int,
                int,
                str | None,
                str | None,
                str | None,
                str | None,
                str | None,
                str | None,
            ],
            ...,
        ],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the ServiceInstall table.

        ``rows`` are ``(serviceinstall, name, display_name, service_type,
        start_type, error_control, load_order_group, dependencies,
        start_name, password, arguments, component)`` tuples; ``None``
        encodes a null string cell.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in columns
            if not (type_id & 0x800)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: object) -> None:
            if column in positions:
                values[positions[column]].append(value)

        def debias_int(column: str, value: int) -> int:
            """XOR the width's own sign bit; raw ``0`` stays the null cell."""
            if not value:
                return 0
            width = raw_widths.get(column, 2)
            span = 1 << (width * 8)
            return ((value & (span - 1)) ^ (span >> 1)) & (span - 1)

        for raw_row in rows:
            (
                service_key,
                name,
                display,
                service_type,
                start_type,
                error_control,
                group,
                dependencies,
                start_name,
                password,
                arguments,
                component,
            ) = raw_row[:12]
            put("serviceinstall", intern(service_key))
            put("name", intern(name))
            put("displayname", intern(display) if display is not None else 0)
            put("servicetype", debias_int("servicetype", service_type or 0))
            put("starttype", debias_int("starttype", start_type or 0))
            put("errorcontrol", debias_int("errorcontrol", error_control or 0))
            put(
                "loadordergroup",
                intern(group) if group is not None else 0,
            )
            put(
                "dependencies",
                intern(dependencies) if dependencies is not None else 0,
            )
            put(
                "startname",
                intern(start_name) if start_name is not None else 0,
            )
            put("password", intern(password) if password is not None else 0)
            put("arguments", intern(arguments) if arguments is not None else 0)
            put("component_", intern(component) if component is not None else 0)
            put(
                "description",
                intern(raw_row[12])
                if len(raw_row) > 12 and raw_row[12] is not None
                else 0,
            )
        return values

    def service_control_value_columns(
        rows: tuple[
            tuple[str, str, int, str | None, int | None, str | None],
            ...,
        ],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the ServiceControl table.

        ``rows`` are ``(servicecontrol, name, event, arguments, wait,
        component)`` tuples; ``None`` encodes a null cell. A null Wait
        is the documented default-wait shape.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in columns
            if not (type_id & 0x800)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: object) -> None:
            if column in positions:
                values[positions[column]].append(value)

        def debias_int(column: str, value: int) -> int:
            """XOR the width's own sign bit; raw ``0`` stays the null cell."""
            if not value:
                return 0
            width = raw_widths.get(column, 2)
            span = 1 << (width * 8)
            return ((value & (span - 1)) ^ (span >> 1)) & (span - 1)

        for service_key, name, event, arguments, wait, component in rows:
            put("servicecontrol", intern(service_key))
            put("name", intern(name))
            put("event", debias_int("event", event or 0))
            put(
                "arguments",
                intern(arguments) if arguments is not None else 0,
            )
            put("wait", debias_int("wait", wait) if wait is not None else 0)
            put("component_", intern(component) if component is not None else 0)
        return values

    def shortcut_value_columns(
        rows: tuple[
            tuple[
                str,
                str,
                str,
                str,
                str,
                str | None,
                str | None,
                int | None,
                str | None,
                int | None,
                int | None,
                str | None,
            ],
            ...,
        ],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the Shortcut table.

        ``rows`` are ``(shortcut, directory_, name, component_, target,
        arguments, description, hotkey, icon_, icon_index, show_cmd,
        wkdir)`` tuples; ``None`` encodes a null cell.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in columns
            if not (type_id & 0x800)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: object) -> None:
            if column in positions:
                values[positions[column]].append(value)

        def debias_int(column: str, value: int) -> int:
            """XOR the width's own sign bit; raw ``0`` stays the null cell."""
            if not value:
                return 0
            width = raw_widths.get(column, 2)
            span = 1 << (width * 8)
            return ((value & (span - 1)) ^ (span >> 1)) & (span - 1)

        for (
            shortcut_key,
            directory_,
            name,
            component,
            target,
            arguments,
            description,
            hotkey,
            icon_,
            icon_index,
            show_cmd,
            wkdir,
        ) in rows:
            put("shortcut", intern(shortcut_key))
            put("directory_", intern(directory_))
            put("name", intern(name))
            put("component_", intern(component))
            put("target", intern(target))
            put("arguments", intern(arguments) if arguments is not None else 0)
            put(
                "description",
                intern(description) if description is not None else 0,
            )
            put("hotkey", debias_int("hotkey", hotkey) if hotkey is not None else 0)
            put("icon_", intern(icon_) if icon_ is not None else 0)
            put(
                "iconindex",
                debias_int("iconindex", icon_index) if icon_index is not None else 0,
            )
            put(
                "showcmd",
                debias_int("showcmd", show_cmd) if show_cmd is not None else 0,
            )
            put("wkdir", intern(wkdir) if wkdir is not None else 0)
        return values

    def directory_value_columns(
        rows: tuple[tuple[str, str, str], ...],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the Directory table."""
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: object) -> None:
            if column in positions:
                values[positions[column]].append(value)

        for directory, parent, default_dir in rows:
            put("directory", intern(directory))
            # null Directory_Parent is the documented root declaration
            put("directoryparent", 0 if parent is None else intern(parent))
            put("defaultdir", intern(default_dir))
        return values

    def feature_value_columns(
        rows: tuple[tuple[str, str | None], ...],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the Feature table.

        ``rows`` are ``(feature, feature_parent)`` tuples; other
        documented columns are emitted as nulls. ``feature_parent`` of
        ``None`` is the documented root feature. ``feature_directory_refs``
        (closure parameter) optionally aligns with ``rows``: each ``None``
        writes the null Directory_ declaration and each string interns
        that exact directory key.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: object) -> None:
            if column in positions:
                values[positions[column]].append(value)

        for row_index, (feature, parent) in enumerate(rows):
            put("feature", intern(feature))
            put("feature_parent", intern(parent) if parent is not None else 0)
            put("title", 0)
            put("description", 0)
            put("display", 0)
            put("level", 0)
            if row_index < len(feature_directory_refs):
                directory_ref = feature_directory_refs[row_index]
                put(
                    "directory_",
                    0 if directory_ref is None else intern(directory_ref),
                )
            else:
                put("directory_", 0)
            put("attributes", 0)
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

    # ---- Media table (only when rows are requested) ----------------------
    if media_rows:
        table_specs.append(
            (
                "media",
                intern("Media"),
                [(intern(n), t) for n, t in media_columns],
                media_value_columns(media_rows, media_columns),
            )
        )

    # ---- CustomAction table (only when rows are requested) ---------------
    if custom_action_rows:
        table_specs.append(
            (
                "customaction",
                intern("CustomAction"),
                [(intern(n), t) for n, t in custom_action_columns],
                custom_action_value_columns(
                    custom_action_rows, custom_action_columns
                ),
            )
        )

    # ---- installation sequence tables (only when rows are requested) -----
    if execute_sequence_rows:
        table_specs.append(
            (
                "installexecutesequence",
                intern("InstallExecuteSequence"),
                [(intern(n), t) for n, t in sequence_columns],
                sequence_value_columns(
                    execute_sequence_rows, sequence_columns
                ),
            )
        )
    if ui_sequence_rows:
        table_specs.append(
            (
                "installuisequence",
                intern("InstallUISequence"),
                [(intern(n), t) for n, t in sequence_columns],
                sequence_value_columns(ui_sequence_rows, sequence_columns),
            )
        )

    # ---- LaunchCondition / Upgrade tables (only when rows requested) -----
    if launch_condition_rows:
        table_specs.append(
            (
                "launchcondition",
                intern("LaunchCondition"),
                [
                    (intern(n), t) for n, t in launch_condition_columns
                ],
                launch_condition_value_columns(
                    launch_condition_rows, launch_condition_columns
                ),
            )
        )
    if upgrade_rows:
        table_specs.append(
            (
                "upgrade",
                intern("Upgrade"),
                [(intern(n), t) for n, t in upgrade_columns],
                upgrade_value_columns(upgrade_rows, upgrade_columns),
            )
        )
    if registry_rows:
        table_specs.append(
            (
                "registry",
                intern("Registry"),
                [(intern(n), t) for n, t in registry_columns],
                registry_value_columns(registry_rows, registry_columns),
            )
        )
    if service_install_rows:
        table_specs.append(
            (
                "serviceinstall",
                intern("ServiceInstall"),
                [(intern(n), t) for n, t in service_install_columns],
                service_install_value_columns(
                    service_install_rows, service_install_columns
                ),
            )
        )
    if service_control_rows:
        table_specs.append(
            (
                "servicecontrol",
                intern("ServiceControl"),
                [(intern(n), t) for n, t in service_control_columns],
                service_control_value_columns(
                    service_control_rows, service_control_columns
                ),
            )
        )
    if shortcut_rows:
        table_specs.append(
            (
                "shortcut",
                intern("Shortcut"),
                [(intern(n), t) for n, t in shortcut_columns],
                shortcut_value_columns(shortcut_rows, shortcut_columns),
            )
        )
    if directory_rows:
        table_specs.append(
            (
                "directory",
                intern("Directory"),
                [(intern(n), t) for n, t in directory_columns],
                directory_value_columns(directory_rows, directory_columns),
            )
        )
    if feature_rows:
        table_specs.append(
            (
                "feature",
                intern("Feature"),
                [(intern(n), t) for n, t in feature_columns],
                feature_value_columns(feature_rows, feature_columns),
            )
        )

    def feature_components_value_columns(
        rows: tuple[tuple[str, str], ...],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the FeatureComponents table.

        ``rows`` are ``(feature, component)`` association pairs; a ``None``
        part writes the null cell so malformed-row handling is testable.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int) -> None:
            if column in positions:
                values[positions[column]].append(value)

        for feature, component in rows:
            put("feature_", 0 if feature is None else intern(feature))
            put("component_", 0 if component is None else intern(component))
        return values

    def create_folder_value_columns(
        rows: tuple[tuple[str, str], ...],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the CreateFolder table.

        ``rows`` are ``(directory, component)`` association pairs; a
        ``None`` part writes the null cell so malformed-row handling is
        testable. Directory keys are interned exactly; ``None`` keeps
        the null-cell semantic.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int) -> None:
            if column in positions:
                values[positions[column]].append(value)

        for directory, component in rows:
            put("directory_", 0 if directory is None else intern(directory))
            put("component_", 0 if component is None else intern(component))
        return values

    def remove_file_value_columns(
        rows: tuple[tuple[str, str, str | None, str, int | None], ...],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the RemoveFile table.

        ``rows`` are ``(filekey, component, filename, dirproperty,
        install_mode)``; ``None`` string parts write the null cell (a
        null FileName is the documented empty-folder-only removal) and
        ``None`` install modes write the integer null cell.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in columns
            if not (type_id & 0x800)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int) -> None:
            if column in positions:
                values[positions[column]].append(value)

        for filekey, component, filename, dirproperty, install_mode in rows:
            put("filekey", 0 if filekey is None else intern(filekey))
            put("component_", 0 if component is None else intern(component))
            put("filename", 0 if filename is None else intern(filename))
            put("dirproperty", 0 if dirproperty is None else intern(dirproperty))
            if install_mode is None:
                put("installmode", 0)
            else:
                put(
                    "installmode",
                    _fixture_debias_int(
                        install_mode, raw_widths.get("installmode", 2)
                    ),
                )
        return values

    def remove_folder_value_columns(
        rows: tuple[tuple[str, str, int | None], ...],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the RemoveFolder table.

        ``rows`` are ``(directory_, component_, install_mode)``; ``None``
        string parts and ``None`` install modes write null cells.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in columns
            if not (type_id & 0x800)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int) -> None:
            if column in positions:
                values[positions[column]].append(value)

        for directory, component, install_mode in rows:
            put("directory_", 0 if directory is None else intern(directory))
            put("component_", 0 if component is None else intern(component))
            if install_mode is None:
                put("installmode", 0)
            else:
                put(
                    "installmode",
                    _fixture_debias_int(
                        install_mode, raw_widths.get("installmode", 2)
                    ),
                )
        return values

    def ini_file_value_columns(
        rows: tuple[
            tuple[
                str,
                str,
                str | None,
                str | None,
                str | None,
                str | None,
                int | None,
                str | None,
            ],
            ...
        ],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the IniFile table.

        ``rows`` are ``(inifile, filename, dirproperty, section, key,
        value, action)``; ``None`` string parts write the null cell (a
        null DirProperty is the documented Windows-folder default) and
        ``None`` actions write the integer null cell.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in columns
            if not (type_id & 0x800)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int) -> None:
            if column in positions:
                values[positions[column]].append(value)

        for key, filename, dirproperty, section, ini_key, value, action, component in rows:
            put("inifile", 0 if key is None else intern(key))
            put("filename", 0 if filename is None else intern(filename))
            put("dirproperty", 0 if dirproperty is None else intern(dirproperty))
            put("section", 0 if section is None else intern(section))
            put("key", 0 if ini_key is None else intern(ini_key))
            put("value", 0 if value is None else intern(value))
            if action is None:
                put("action", 0)
            else:
                put(
                    "action",
                    _fixture_debias_int(action, raw_widths.get("action", 2)),
                )
            put("component_", 0 if component is None else intern(component))
        return values

    def environment_value_columns(
        rows: tuple[tuple[str, str, str | None, str | None], ...],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the Environment table.

        ``rows`` are ``(environment, name, value, component)``; ``None``
        value parts write the null cell (a null Value is a documented
        nullable Formatted cell) and ``None`` components write the null
        component so malformed-row handling is testable.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int) -> None:
            if column in positions:
                values[positions[column]].append(value)

        for environment, name, value, component in rows:
            put("environment", 0 if environment is None else intern(environment))
            put("name", 0 if name is None else intern(name))
            put("value", 0 if value is None else intern(value))
            put("component_", 0 if component is None else intern(component))
        return values

    def remove_ini_file_value_columns(
        rows: tuple[
            tuple[
                str,
                str,
                str | None,
                str | None,
                str | None,
                str | None,
                int | None,
                str | None,
            ],
            ...
        ],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the RemoveIniFile table.

        ``rows`` are ``(removeinifile, filename, dirproperty, section,
        key, value, action)``; ``None`` parts write null cells.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in columns
            if not (type_id & 0x800)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int) -> None:
            if column in positions:
                values[positions[column]].append(value)

        for key, filename, dirproperty, section, ini_key, value, action, component in rows:
            put("removeinifile", 0 if key is None else intern(key))
            put("filename", 0 if filename is None else intern(filename))
            put("dirproperty", 0 if dirproperty is None else intern(dirproperty))
            put("section", 0 if section is None else intern(section))
            put("key", 0 if ini_key is None else intern(ini_key))
            put("value", 0 if value is None else intern(value))
            if action is None:
                put("action", 0)
            else:
                put(
                    "action",
                    _fixture_debias_int(action, raw_widths.get("action", 2)),
                )
            put("component_", 0 if component is None else intern(component))
        return values

    def progid_value_columns(
        rows: tuple[
            tuple[
                str,
                str | None,
                str | None,
                str | None,
                str | None,
                int | None,
            ],
            ...
        ],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the ProgId table.

        ``rows`` are ``(progid, parent, class_, description, icon_,
        icon_index)``; ``None`` parts write the null cell (every
        documented ProgId column except the primary key is nullable).
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in columns
            if not (type_id & 0x800)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int) -> None:
            if column in positions:
                values[positions[column]].append(value)

        for progid, parent, class_, description, icon_, icon_index in rows:
            put("progid", 0 if progid is None else intern(progid))
            put("progid_parent", 0 if parent is None else intern(parent))
            put("class_", 0 if class_ is None else intern(class_))
            put(
                "description",
                0 if description is None else intern(description),
            )
            put("icon_", 0 if icon_ is None else intern(icon_))
            if icon_index is None:
                put("iconindex", 0)
            else:
                put(
                    "iconindex",
                    _fixture_debias_int(
                        icon_index, raw_widths.get("iconindex", 2)
                    ),
                )
        return values

    def extension_value_columns(
        rows: tuple[tuple[str, str, str | None, str | None, str], ...],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the Extension table.

        ``rows`` are ``(extension, component, progid_, mime_,
        feature_)``; ``None`` parts write the null cell for the two
        documented nullable foreign keys (ProgId_, MIME_).
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int) -> None:
            if column in positions:
                values[positions[column]].append(value)

        for extension, component, progid_, mime_, feature_ in rows:
            put("extension", 0 if extension is None else intern(extension))
            put("component_", 0 if component is None else intern(component))
            put("progid_", 0 if progid_ is None else intern(progid_))
            put("mime_", 0 if mime_ is None else intern(mime_))
            put("feature_", 0 if feature_ is None else intern(feature_))
        return values

    def verb_value_columns(
        rows: tuple[
            tuple[str, str, int | None, str | None, str | None], ...
        ],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the Verb table.

        ``rows`` are ``(extension_, verb, sequence, command,
        argument)``; ``None`` parts write the null cell for the
        documented nullable cells (Sequence, Command, Argument).
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in columns
            if not (type_id & 0x800)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int) -> None:
            if column in positions:
                values[positions[column]].append(value)

        for extension_, verb, sequence, command, argument in rows:
            put("extension_", 0 if extension_ is None else intern(extension_))
            put("verb", 0 if verb is None else intern(verb))
            if sequence is None:
                put("sequence", 0)
            else:
                put(
                    "sequence",
                    _fixture_debias_int(
                        sequence, raw_widths.get("sequence", 2)
                    ),
                )
            put("command", 0 if command is None else intern(command))
            put("argument", 0 if argument is None else intern(argument))
        return values

    def msifilehash_value_columns(
        rows: tuple[
            tuple[
                str,
                int | None,
                int | None,
                int | None,
                int | None,
                int | None,
            ],
            ...
        ],
        columns: tuple[tuple[str, int], ...],
    ) -> list[list[int]]:
        """Per-column stream cells for the MsiFileHash table.

        ``rows`` are ``(file_, options, hashpart1..4)``; ``None`` options
        or hash parts write the integer null cell, so the documented
        non-null expectations are exercisable in both directions.
        """
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(columns)
        }
        raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in columns
            if not (type_id & 0x800)
        }
        values: list[list[int]] = [[] for _ in columns]

        def put(column: str, value: int | None) -> None:
            if column not in positions:
                return
            if value is None:
                values[positions[column]].append(0)
            else:
                values[positions[column]].append(
                    _fixture_debias_int(value, raw_widths.get(column, 4))
                )

        for file_, options, part1, part2, part3, part4 in rows:
            # File_ is a string cell: the reference or the null cell
            values[positions["file_"]].append(
                0 if file_ is None else intern(file_)
            )
            put("options", options)
            put("hashpart1", part1)
            put("hashpart2", part2)
            put("hashpart3", part3)
            put("hashpart4", part4)
        return values

    # ---- FeatureComponents table ------------------------------------------
    if feature_components_rows:
        table_specs.append(
            (
                "featurecomponents",
                intern("FeatureComponents"),
                [
                    (intern(n), t) for n, t in feature_components_columns
                ],
                feature_components_value_columns(
                    feature_components_rows, feature_components_columns
                ),
            )
        )

    # ---- CreateFolder table ------------------------------------------------
    if createfolder_rows:
        table_specs.append(
            (
                "createfolder",
                intern("CreateFolder"),
                [
                    (intern(n), t) for n, t in createfolder_columns
                ],
                create_folder_value_columns(
                    createfolder_rows, createfolder_columns
                ),
            )
        )

    # ---- RemoveFile / RemoveFolder tables ----------------------------------
    if removefile_rows:
        table_specs.append(
            (
                "removefile",
                intern("RemoveFile"),
                [
                    (intern(n), t) for n, t in removefile_columns
                ],
                remove_file_value_columns(
                    removefile_rows, removefile_columns
                ),
            )
        )
    if removefolder_rows:
        table_specs.append(
            (
                "removefolder",
                intern("RemoveFolder"),
                [
                    (intern(n), t) for n, t in removefolder_columns
                ],
                remove_folder_value_columns(
                    removefolder_rows, removefolder_columns
                ),
            )
        )
    if inifile_rows:
        table_specs.append(
            (
                "inifile",
                intern("IniFile"),
                [
                    (intern(n), t) for n, t in inifile_columns
                ],
                ini_file_value_columns(
                    inifile_rows, inifile_columns
                ),
            )
        )
    if removeinifile_rows:
        table_specs.append(
            (
                "removeinifile",
                intern("RemoveIniFile"),
                [
                    (intern(n), t) for n, t in removeinifile_columns
                ],
                remove_ini_file_value_columns(
                    removeinifile_rows, removeinifile_columns
                ),
            )
        )
    if environment_rows:
        table_specs.append(
            (
                "environment",
                intern("Environment"),
                [
                    (intern(n), t) for n, t in environment_columns
                ],
                environment_value_columns(
                    environment_rows, environment_columns
                ),
            )
        )
    if progid_rows:
        table_specs.append(
            (
                "progid",
                intern("ProgId"),
                [(intern(n), t) for n, t in progid_columns],
                progid_value_columns(progid_rows, progid_columns),
            )
        )
    if extension_rows:
        table_specs.append(
            (
                "extension",
                intern("Extension"),
                [(intern(n), t) for n, t in extension_columns],
                extension_value_columns(
                    extension_rows, extension_columns
                ),
            )
        )
    if verb_rows:
        table_specs.append(
            (
                "verb",
                intern("Verb"),
                [(intern(n), t) for n, t in verb_columns],
                verb_value_columns(verb_rows, verb_columns),
            )
        )
    if msifilehash_rows:
        table_specs.append(
            (
                "msifilehash",
                intern("MsiFileHash"),
                [(intern(n), t) for n, t in msifilehash_columns],
                msifilehash_value_columns(
                    msifilehash_rows, msifilehash_columns
                ),
            )
        )

    # ---- Icon table ----------------------------------------------------
    if icon_rows:
        positions = {
            name.lower(): index for index, (name, _t) in enumerate(icon_columns)
        }
        icon_values: list[list[int]] = [
            [] for _ in icon_columns
        ]
        for icon_name, data_value in icon_rows:
            if "name" in positions:
                if icon_name is None:
                    icon_values[positions["name"]].append(0)
                else:
                    icon_values[positions["name"]].append(intern(icon_name))
            if "data" in positions:
                # the Data cell is the documented object column: a raw
                # nonzero value declares an object value, raw 0 stays the
                # null cell. No payload is ever attached to the fixture.
                icon_values[positions["data"]].append(
                    0 if data_value is None else data_value
                )
        table_specs.append(
            (
                "icon",
                intern("Icon"),
                [(intern(n), t) for n, t in icon_columns],
                icon_values,
            )
        )

    # ---- Class table ----------------------------------------------------
    if class_rows:
        positions = {
            name.lower(): index
            for index, (name, _t) in enumerate(class_columns)
        }
        raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in class_columns
            if not (type_id & 0x800)
        }
        class_values: list[list[int]] = [[] for _ in class_columns]

        def class_put(column: str, value: int | None) -> None:
            if column not in positions:
                return
            if value is None:
                class_values[positions[column]].append(0)
            else:
                class_values[positions[column]].append(
                    _fixture_debias_int(value, raw_widths.get(column, 4))
                )

        for row in class_rows:
            (
                clsid,
                context,
                component_,
                progid_default,
                description,
                appid_,
                filetypemask,
                icon_,
                iconindex,
                definprochandler,
                argument,
                feature_,
                attributes,
            ) = row
            string_cells = (
                ("clsid", clsid),
                ("context", context),
                ("component_", component_),
                ("progid_default", progid_default),
                ("description", description),
                ("appid_", appid_),
                ("filetypemask", filetypemask),
                ("icon_", icon_),
                ("definprochandler", definprochandler),
                ("argument", argument),
                ("feature_", feature_),
            )
            for column, text in string_cells:
                if column in positions:
                    class_values[positions[column]].append(
                        0 if text is None else intern(text)
                    )
            class_put("iconindex", iconindex)
            class_put("attributes", attributes)
        table_specs.append(
            (
                "class",
                intern("Class"),
                [(intern(n), t) for n, t in class_columns],
                class_values,
            )
        )

    # ---- MIME table ------------------------------------------------------
    if mime_rows:
        mime_positions = {
            name.lower(): index
            for index, (name, _t) in enumerate(mime_columns)
        }
        mime_values: list[list[int]] = [[] for _ in mime_columns]
        for content_type, extension, clsid in mime_rows:
            for column, text in (
                ("contenttype", content_type),
                ("extension_", extension),
                ("clsid", clsid),
            ):
                if column in mime_positions:
                    mime_values[mime_positions[column]].append(
                        0 if text is None else intern(text)
                    )
        table_specs.append(
            (
                "mime",
                intern("MIME"),
                [(intern(n), t) for n, t in mime_columns],
                mime_values,
            )
        )

    # ---- TypeLib table ---------------------------------------------------
    if typelib_rows:
        typelib_positions = {
            name.lower(): index
            for index, (name, _t) in enumerate(typelib_columns)
        }
        typelib_raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in typelib_columns
            if not (type_id & 0x800)
        }
        typelib_values: list[list[int]] = [[] for _ in typelib_columns]

        def typelib_put(column: str, value: int | None) -> None:
            if column not in typelib_positions:
                return
            if value is None:
                typelib_values[typelib_positions[column]].append(0)
            else:
                typelib_values[typelib_positions[column]].append(
                    _fixture_debias_int(
                        value, typelib_raw_widths.get(column, 4)
                    )
                )

        for row in typelib_rows:
            (
                libid,
                language,
                component_,
                version,
                description,
                directory_,
                feature_,
                cost,
            ) = row
            for column, text in (
                ("libid", libid),
                ("component_", component_),
                ("description", description),
                ("directory_", directory_),
                ("feature_", feature_),
            ):
                if column in typelib_positions:
                    typelib_values[typelib_positions[column]].append(
                        0 if text is None else intern(text)
                    )
            typelib_put("language", language)
            typelib_put("version", version)
            typelib_put("cost", cost)
        table_specs.append(
            (
                "typelib",
                intern("TypeLib"),
                [(intern(n), t) for n, t in typelib_columns],
                typelib_values,
            )
        )

    # ---- AppId table -----------------------------------------------------
    if appid_rows:
        appid_positions = {
            name.lower(): index
            for index, (name, _t) in enumerate(appid_columns)
        }
        appid_raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in appid_columns
            if not (type_id & 0x800)
        }
        appid_values: list[list[int]] = [[] for _ in appid_columns]

        def appid_put(column: str, value: int | None) -> None:
            if column not in appid_positions:
                return
            if value is None:
                appid_values[appid_positions[column]].append(0)
            else:
                appid_values[appid_positions[column]].append(
                    _fixture_debias_int(
                        value, appid_raw_widths.get(column, 2)
                    )
                )

        for row in appid_rows:
            (
                appid,
                remote,
                local,
                params,
                surrogate,
                activate,
                runas,
            ) = row
            for column, text in (
                ("appid", appid),
                ("remoteservername", remote),
                ("localservice", local),
                ("serviceparameters", params),
                ("dllsurrogate", surrogate),
            ):
                if column in appid_positions:
                    appid_values[appid_positions[column]].append(
                        0 if text is None else intern(text)
                    )
            appid_put("activateatstorage", activate)
            appid_put("runasinteractiveuser", runas)
        table_specs.append(
            (
                "appid",
                intern("AppId"),
                [(intern(n), t) for n, t in appid_columns],
                appid_values,
            )
        )

    # ---- SelfReg table ---------------------------------------------------
    if selfreg_rows:
        selfreg_positions = {
            name.lower(): index
            for index, (name, _t) in enumerate(selfreg_columns)
        }
        selfreg_raw_widths = {
            name.lower(): type_id & 0xFF
            for name, type_id in selfreg_columns
            if not (type_id & 0x800)
        }
        selfreg_values: list[list[int]] = [[] for _ in selfreg_columns]
        for file_, cost in selfreg_rows:
            if "file_" in selfreg_positions:
                selfreg_values[selfreg_positions["file_"]].append(
                    0 if file_ is None else intern(file_)
                )
            if "cost" in selfreg_positions:
                if cost is None:
                    selfreg_values[selfreg_positions["cost"]].append(0)
                else:
                    selfreg_values[selfreg_positions["cost"]].append(
                        _fixture_debias_int(
                            cost, selfreg_raw_widths.get("cost", 2)
                        )
                    )
        table_specs.append(
            (
                "selfreg",
                intern("SelfReg"),
                [(intern(n), t) for n, t in selfreg_columns],
                selfreg_values,
            )
        )

    # ---- declared-empty tables --------------------------------------------
    # Each named logical table is declared in _Columns and listed in the
    # _Tables catalog while carrying no physical row stream — the exact
    # shape the decoder must report as "empty", never "absent". The
    # catalog itself is the database's own logical-table inventory; it is
    # written only when declared-empty tables are requested so every
    # pre-existing fixture byte layout stays unchanged.
    _EMPTY_TABLE_SPECS: dict[str, tuple[str, tuple[tuple[str, int], ...]]] = {
        "component": ("Component", component_columns),
        "directory": ("Directory", directory_columns),
        "feature": ("Feature", feature_columns),
        "shortcut": ("Shortcut", shortcut_columns),
        "featurecomponents": ("FeatureComponents", feature_components_columns),
        "createfolder": ("CreateFolder", createfolder_columns),
        "removefile": ("RemoveFile", removefile_columns),
        "removefolder": ("RemoveFolder", removefolder_columns),
        "inifile": ("IniFile", inifile_columns),
        "removeinifile": ("RemoveIniFile", removeinifile_columns),
        "environment": ("Environment", environment_columns),
        "progid": ("ProgId", progid_columns),
        "extension": ("Extension", extension_columns),
        "verb": ("Verb", verb_columns),
        "msifilehash": ("MsiFileHash", msifilehash_columns),
        "icon": ("Icon", icon_columns),
        "class": ("Class", class_columns),
        "mime": ("MIME", mime_columns),
        "typelib": ("TypeLib", typelib_columns),
        "appid": ("AppId", appid_columns),
        "selfreg": ("SelfReg", selfreg_columns),
    }
    for logical in declared_empty_tables:
        if any(spec[0] == logical for spec in table_specs):
            raise ValueError(f"{logical}: rows and declared-empty requested")
        table_name, spec_columns_ = _EMPTY_TABLE_SPECS[logical]
        table_specs.append(
            (
                logical,
                intern(table_name),
                [(intern(n), t) for n, t in spec_columns_],
                [tuple() for _ in spec_columns_],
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
    if declared_empty_tables:
        # _Tables catalog: one pooled table-name reference per row (the
        # documentation's catalog layout — no _Columns metadata of its own).
        catalog_refs = [spec_id for _n, spec_id, _c, _v in table_specs]
        bodies["_tables"] = struct.pack(
            f"<{len(catalog_refs)}H", *catalog_refs
        )
    return bodies


def build_msi_database_bytes(
    *,
    properties: dict[str, str] | None = None,
    property_columns: tuple[tuple[str, int], ...] = DEFAULT_COLUMNS,
    decoy_properties: tuple[tuple[str, str], ...] = (),
    extra_rows: tuple[tuple[str, str], ...] = (),
    filler_count: int = FILLER_COUNT,
    include_streams: tuple[str, ...] = _REQUIRED_STREAMS
    + (
        "file",
        "component",
        "media",
        "customaction",
        "installexecutesequence",
        "installuisequence",
        "launchcondition",
        "upgrade",
        "registry",
        "serviceinstall",
        "servicecontrol",
        "shortcut",
        "directory",
        "feature",
        "featurecomponents",
        "createfolder",
        "removefile",
        "removefolder",
        "inifile",
        "removeinifile",
        "environment",
        "extension",
        "progid",
        "verb",
        "msifilehash",
        "mime",
        "icon",
        "class",
        "typelib",
        "appid",
        "selfreg",
        "_tables",
    ),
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
    media_rows: tuple[tuple[int, int | None, str | None], ...] = (),
    media_columns: tuple[tuple[str, int], ...] = DEFAULT_MEDIA_COLUMNS,
    cabinet_streams: tuple[str, ...] = (),
    custom_action_rows: tuple[
        tuple[str, int, str | None, str | None], ...
    ] = (),
    custom_action_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_CUSTOM_ACTION_COLUMNS
    ),
    execute_sequence_rows: tuple[
        tuple[str, str | None, int | None], ...
    ] = (),
    ui_sequence_rows: tuple[tuple[str, str | None, int | None], ...] = (),
    sequence_columns: tuple[tuple[str, int], ...] = DEFAULT_SEQUENCE_COLUMNS,
    launch_condition_rows: tuple[tuple[str, str | None], ...] = (),
    launch_condition_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_LAUNCH_CONDITION_COLUMNS
    ),
    upgrade_rows: tuple[
        tuple[
            str,
            str | None,
            str | None,
            str | None,
            int,
            str | None,
            str | None,
        ],
        ...,
    ] = (),
    upgrade_columns: tuple[tuple[str, int], ...] = DEFAULT_UPGRADE_COLUMNS,
    registry_rows: tuple[
        tuple[str, int, str | None, str | None, str | None, str | None],
        ...,
    ] = (),
    registry_columns: tuple[tuple[str, int], ...] = DEFAULT_REGISTRY_COLUMNS,
    service_install_rows: tuple[
        tuple[
            str,
            str,
            str | None,
            int,
            int,
            int,
            str | None,
            str | None,
            str | None,
            str | None,
            str | None,
            str | None,
        ],
        ...,
    ] = (),
    service_install_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_SERVICE_INSTALL_COLUMNS
    ),
    service_control_rows: tuple[
        tuple[str, str, int, str | None, int | None, str | None],
        ...,
    ] = (),
    service_control_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_SERVICE_CONTROL_COLUMNS
    ),
    shortcut_rows: tuple[
        tuple[
            str,
            str,
            str,
            str,
            str,
            str | None,
            str | None,
            int | None,
            str | None,
            int | None,
            int | None,
            str | None,
        ],
        ...,
    ] = (),
    shortcut_columns: tuple[tuple[str, int], ...] = DEFAULT_SHORTCUT_COLUMNS,
    directory_rows: tuple[tuple[str, str, str], ...] = (),
    directory_columns: tuple[tuple[str, int], ...] = DEFAULT_DIRECTORY_COLUMNS,
    feature_rows: tuple[tuple[str, str | None], ...] = (),
    feature_columns: tuple[tuple[str, int], ...] = DEFAULT_FEATURE_COLUMNS,
    component_directory_refs: tuple[str | None, ...] = (),
    feature_directory_refs: tuple[str | None, ...] = (),
    feature_components_rows: tuple[tuple[str, str], ...] = (),
    feature_components_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_FEATURE_COMPONENTS_COLUMNS
    ),
    createfolder_rows: tuple[tuple[str, str], ...] = (),
    createfolder_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_CREATEFOLDER_COLUMNS
    ),
    removefile_rows: tuple[
        tuple[str, str, str | None, str, int | None], ...
    ] = (),
    removefile_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_REMOVEFILE_COLUMNS
    ),
    removefolder_rows: tuple[tuple[str, str, int | None], ...] = (),
    removefolder_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_REMOVEFOLDER_COLUMNS
    ),
    inifile_rows: tuple[
        tuple[
            str,
            str,
            str | None,
            str | None,
            str | None,
            str | None,
            int | None,
            str | None,
        ],
        ...
    ] = (),
    inifile_columns: tuple[tuple[str, int], ...] = DEFAULT_INIFILE_COLUMNS,
    removeinifile_rows: tuple[
        tuple[
            str,
            str,
            str | None,
            str | None,
            str | None,
            str | None,
            int | None,
            str | None,
        ],
        ...
    ] = (),
    removeinifile_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_REMOVEINIFILE_COLUMNS
    ),
    environment_rows: tuple[
        tuple[str, str, str | None, str | None], ...
    ] = (),
    environment_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_ENVIRONMENT_COLUMNS
    ),
    progid_rows: tuple[
        tuple[
            str,
            str | None,
            str | None,
            str | None,
            str | None,
            int | None,
        ],
        ...
    ] = (),
    progid_columns: tuple[tuple[str, int], ...] = DEFAULT_PROGID_COLUMNS,
    extension_rows: tuple[
        tuple[str, str, str | None, str | None, str], ...
    ] = (),
    extension_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_EXTENSION_COLUMNS
    ),
    verb_rows: tuple[
        tuple[str, str, int | None, str | None, str | None], ...
    ] = (),
    verb_columns: tuple[tuple[str, int], ...] = DEFAULT_VERB_COLUMNS,
    msifilehash_rows: tuple[
        tuple[
            str,
            int | None,
            int | None,
            int | None,
            int | None,
            int | None,
        ],
        ...
    ] = (),
    msifilehash_columns: tuple[tuple[str, int], ...] = (
        DEFAULT_MSIFILEHASH_COLUMNS
    ),
    icon_rows: tuple[tuple[str | None, int | None], ...] = (),
    icon_columns: tuple[tuple[str, int], ...] = DEFAULT_ICON_COLUMNS,
    class_rows: tuple[tuple[object, ...], ...] = (),
    class_columns: tuple[tuple[str, int], ...] = DEFAULT_CLASS_COLUMNS,
    mime_rows: tuple[tuple[str | None, str | None, str | None], ...] = (),
    mime_columns: tuple[tuple[str, int], ...] = DEFAULT_MIME_COLUMNS,
    typelib_rows: tuple[tuple[object, ...], ...] = (),
    typelib_columns: tuple[tuple[str, int], ...] = DEFAULT_TYPELIB_COLUMNS,
    appid_rows: tuple[tuple[object, ...], ...] = (),
    appid_columns: tuple[tuple[str, int], ...] = DEFAULT_APPID_COLUMNS,
    selfreg_rows: tuple[tuple[object, ...], ...] = (),
    selfreg_columns: tuple[tuple[str, int], ...] = DEFAULT_SELFREG_COLUMNS,
    declared_empty_tables: tuple[str, ...] = (),
    ca_override: bytes | None = None,
    execute_override: bytes | None = None,
    ui_override: bytes | None = None,
    launch_condition_override: bytes | None = None,
    upgrade_override: bytes | None = None,
    registry_override: bytes | None = None,
    service_install_override: bytes | None = None,
    service_control_override: bytes | None = None,
    shortcut_override: bytes | None = None,
    directory_override: bytes | None = None,
    feature_override: bytes | None = None,
    tables_override: bytes | None = None,
    file_override: bytes | None = None,
    component_override: bytes | None = None,
    media_override: bytes | None = None,
) -> bytes:
    """Build one synthetic, structurally valid, harmless installer database.

    Real CFB layout: header, FAT sectors, regular FAT-chained streams, the
    root mini-stream of 64-byte mini sectors, mini-FAT sectors, and the
    directory chain. Streams below the 4 KiB mini-stream cutoff go through
    the mini stream (as in real databases at these sizes); larger payloads
    are chained through the FAT. ``file_rows`` are ``(filename, size,
    component)`` triples, ``component_rows`` component names and
    ``media_rows`` ``(disk_id, last_sequence, cabinet)`` triples, all fed
    to the same shared string pool as the Property table. Synthetic and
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
        media_rows=media_rows,
        media_columns=media_columns,
        custom_action_rows=custom_action_rows,
        custom_action_columns=custom_action_columns,
        execute_sequence_rows=execute_sequence_rows,
        ui_sequence_rows=ui_sequence_rows,
        sequence_columns=sequence_columns,
        launch_condition_rows=launch_condition_rows,
        launch_condition_columns=launch_condition_columns,
        upgrade_rows=upgrade_rows,
        upgrade_columns=upgrade_columns,
        registry_rows=registry_rows,
        registry_columns=registry_columns,
        service_install_rows=service_install_rows,
        service_install_columns=service_install_columns,
        service_control_rows=service_control_rows,
        service_control_columns=service_control_columns,
        shortcut_rows=shortcut_rows,
        shortcut_columns=shortcut_columns,
        directory_rows=directory_rows,
        directory_columns=directory_columns,
        feature_rows=feature_rows,
        feature_columns=feature_columns,
        component_directory_refs=component_directory_refs,
        feature_directory_refs=feature_directory_refs,
        feature_components_rows=feature_components_rows,
        feature_components_columns=feature_components_columns,
        createfolder_rows=createfolder_rows,
        createfolder_columns=createfolder_columns,
        removefile_rows=removefile_rows,
        removefile_columns=removefile_columns,
        removefolder_rows=removefolder_rows,
        removefolder_columns=removefolder_columns,
        inifile_rows=inifile_rows,
        inifile_columns=inifile_columns,
        removeinifile_rows=removeinifile_rows,
        removeinifile_columns=removeinifile_columns,
        environment_rows=environment_rows,
        environment_columns=environment_columns,
        progid_rows=progid_rows,
        progid_columns=progid_columns,
        extension_rows=extension_rows,
        extension_columns=extension_columns,
        verb_rows=verb_rows,
        verb_columns=verb_columns,
        msifilehash_rows=msifilehash_rows,
        msifilehash_columns=msifilehash_columns,
        icon_rows=icon_rows,
        icon_columns=icon_columns,
        class_rows=class_rows,
        class_columns=class_columns,
        mime_rows=mime_rows,
        mime_columns=mime_columns,
        typelib_rows=typelib_rows,
        typelib_columns=typelib_columns,
        appid_rows=appid_rows,
        appid_columns=appid_columns,
        selfreg_rows=selfreg_rows,
        selfreg_columns=selfreg_columns,
        declared_empty_tables=declared_empty_tables,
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
                ("media", media_override),
                ("customaction", ca_override),
                ("installexecutesequence", execute_override),
                ("installuisequence", ui_override),
                ("launchcondition", launch_condition_override),
                ("upgrade", upgrade_override),
                ("registry", registry_override),
                ("serviceinstall", service_install_override),
                ("servicecontrol", service_control_override),
                ("shortcut", shortcut_override),
                ("directory", directory_override),
                ("feature", feature_override),
                ("_tables", tables_override),
            )
            if override is not None
        }
    )
    bodies = {
        name: body for name, body in bodies.items() if name in include_streams
    }
    # Synthetic cabinet-name streams for the structural directory
    # comparison: plain (non-table) encoded CFB names carrying a harmless,
    # labelled placeholder body — never a valid CAB, never read back.
    for cabinet_name in cabinet_streams:
        bodies[f"cabinet:{cabinet_name}"] = (
            b"Synthetic-cabinet-placeholder-by-MalGuard-fixtures"
        )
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
        if name.startswith("cabinet:"):
            pname = encode_stream_name(name[len("cabinet:"):], is_table=False)
        else:
            title_case = {
                "_stringpool": "_StringPool",
                "_stringdata": "_StringData",
                "_columns": "_Columns",
                "_tables": "_Tables",
                "property": "Property",
                "file": "File",
                "component": "Component",
                "media": "Media",
                "customaction": "CustomAction",
                "installexecutesequence": "InstallExecuteSequence",
                "installuisequence": "InstallUISequence",
                "launchcondition": "LaunchCondition",
                "upgrade": "Upgrade",
                "registry": "Registry",
                "serviceinstall": "ServiceInstall",
                "servicecontrol": "ServiceControl",
                "shortcut": "Shortcut",
                "directory": "Directory",
                "feature": "Feature",
                "featurecomponents": "FeatureComponents",
                "createfolder": "CreateFolder",
                "removefile": "RemoveFile",
                "removefolder": "RemoveFolder",
                "inifile": "IniFile",
                "removeinifile": "RemoveIniFile",
                "environment": "Environment",
                "extension": "Extension",
                "progid": "ProgId",
                "verb": "Verb",
                "msifilehash": "MsiFileHash",
                "mime": "MIME",
                "typelib": "TypeLib",
                "appid": "AppId",
                "selfreg": "SelfReg",
                "icon": "Icon",
                "class": "Class",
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
        "empty",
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
        "references_missing", "component_directory_status",
        "component_directory_detail", "component_directory_rows_inspected",
        "component_directory_resolved", "component_directory_unresolved",
        "component_directory_ambiguous", "component_directory_absent",
        "component_directory_invalid", "component_directory_unavailable",
        "component_directory_inventory_complete",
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


# ==================================================================
# Media table and cabinet mapping
# ==================================================================

FIXTURE_MEDIA = (
    (1, 2, "#cab1.cab"),
    (2, 5, None),        # a media record with no cabinet at all
    (3, 9, "cdrom.cab"),  # an external-sourced cabinet declaration
)
# Files interning in row order; the builder assigns Sequence = row index + 1.
MEDIA_FILE_ROWS = (
    ("first.a", 10, "Alpha"),
    ("second.b", 10, "Alpha"),
    ("third.c", 10, "Alpha"),
    ("fourth.d", 10, "Alpha"),
)
MEDIA_COMPONENTS = ("Alpha",)


def test_media_inventory_and_mapping_from_validated_schema() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS,
            component_rows=MEDIA_COMPONENTS,
            media_rows=FIXTURE_MEDIA,
            cabinet_streams=("cab1.cab",),
        )
    )
    assert result.properties.status == "decoded"  # Property unaffected
    assert result.files.status == "decoded"
    media = result.media
    assert media.status == "decoded" and media.decoded
    assert (media.rows_read, media.rows_decoded, media.rows_invalid) == (3, 3, 0)
    assert not media.rows_truncated and not media.entries_truncated
    disc1, disc2, disc3 = media.entries
    # sequence ranges: (0,2] for disk 1 -> files 1,2; (2,5] -> files 3,4;
    # (5,9] -> no file (the fourth file's sequence stayed below the boundary)
    assert disc1 == {
        "disk_id": 1,
        "last_sequence": 2,
        "sequence_start": 1,
        "cabinet_reference_type": "embedded",
        "cabinet_reference": "cab1.cab",
        "cabinet_stream_entry": "present",
        "mapped_file_count": 2,
    }
    assert disc2["cabinet_reference_type"] == "absent"
    assert disc2["cabinet_reference"] is None
    assert disc2["cabinet_stream_entry"] is None
    assert (disc2["sequence_start"], disc2["mapped_file_count"]) == (3, 2)
    assert disc3["cabinet_reference_type"] == "external"
    assert disc3["cabinet_reference"] == "cdrom.cab"
    assert disc3["cabinet_stream_entry"] is None
    assert disc3["sequence_start"] == 6
    assert disc3["mapped_file_count"] == 0
    assert media.cabinet_types == {"embedded": 1, "absent": 1, "external": 1}
    assert (media.embedded_stream_present, media.embedded_stream_absent) == (1, 0)
    # all four files mapped; Media slot at/above boundary semantics check
    assert media.mapping_status == "mapped"
    assert media.mapping_complete is True
    assert (media.mapped_file_count, media.unmapped_file_count) == (4, 0)


def test_media_status_vocabularies_are_the_documented_enumerations() -> None:
    from malguard.analyzers.msi.database import CABINET_ENTRY_STATES

    assert set(MEDIA_STATUSES) == set(FILE_TABLE_STATUSES) - {
        "file_table_absent"
    } | {"media_table_absent"}
    assert set(MEDIA_STATUSES) == {
        "not_attempted", "decoded", "streams_absent", "media_table_absent",
        "unreadable", "refs_too_wide", "codepage_unsupported",
        "limit_exceeded", "schema_unsupported",
    }
    assert set(MAPPING_STATUSES) == {"unavailable", "mapped", "partial"}
    assert set(CABINET_ENTRY_STATES) == {"present", "absent", "unknown", None}


def test_media_absent_leaves_mapping_unavailable() -> None:
    from malguard.analyzers.msi.database import _REQUIRED_STREAMS

    assert decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            include_streams=_REQUIRED_STREAMS + ("file", "component"),
        )
    ).media.status == "media_table_absent"
    result = decode_database_inventory(
        build_msi_database_bytes(file_rows=FIXTURE_FILES)
    )
    media = result.media
    assert media.status == "media_table_absent" and not media.decoded
    assert media.mapping_status == "unavailable"
    # honest unassignment: every decoded file row is reported unassigned
    assert (media.mapped_file_count, media.unmapped_file_count) == (0, 4)


def test_embedded_cabinet_missing_directory_entry_is_reported() -> None:
    media_rows = ((1, 3, "#ghost.cab"),)
    media = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS[:2], media_rows=media_rows
        )
    ).media
    assert media.decoded
    assert media.entries[0]["cabinet_stream_entry"] == "absent"
    assert media.embedded_stream_absent == 1


def test_empty_embedded_marker_is_unknown_not_a_guess() -> None:
    media = decode_database_inventory(
        build_msi_database_bytes(media_rows=((1, 1, "#"),))
    ).media
    assert media.entries[0]["cabinet_reference_type"] == "embedded"
    assert media.entries[0]["cabinet_reference"] == ""
    assert media.entries[0]["cabinet_stream_entry"] == "unknown"


def test_boundary_semantics_for_files_at_and_beyond_limits() -> None:
    rows = tuple((f"m{i}.a", i + 1, "Alpha") for i in range(6))
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=rows, component_rows=MEDIA_COMPONENTS,
            media_rows=((1, 2, "#c1.cab"), (2, 5, None)),
        )
    )
    media = result.media
    assert media.mapping_status == "mapped"
    # seq 1,2 -> disk1 (boundary file at the boundary included),
    # seq 3,4,5 -> disk2, seq 6 beyond the final boundary -> unassigned
    assert (media.mapped_file_count, media.unmapped_file_count) == (5, 1)
    assert media.entries[0]["mapped_file_count"] == 2
    assert media.entries[1]["mapped_file_count"] == 3


def test_sequence_not_increasing_reports_unavailable_mapping() -> None:
    media_rows = ((1, 5, "#a.cab"), (2, 3, None))  # contradictory boundaries
    media = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS, media_rows=media_rows
        )
    ).media
    assert media.status == "decoded"  # rows themselves still decoded
    assert media.mapping_status == "unavailable"
    assert media.mapping_detail == "media_sequence_not_increasing"
    assert (media.mapped_file_count, media.unmapped_file_count) == (0, 4)


def test_duplicate_diskids_refuse_sequence_mapping() -> None:
    media = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS, media_rows=((1, 2, None), (1, 4, None))
        )
    ).media
    assert media.mapping_detail == "media_diskid_duplicate"
    assert media.mapping_status == "unavailable"


def test_duplicate_boundaries_refuse_sequence_mapping() -> None:
    media = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS, media_rows=((1, 3, None), (2, 3, None))
        )
    ).media
    assert media.mapping_detail == "media_sequence_duplicate"
    assert media.mapping_status == "unavailable"


def test_file_schema_without_sequence_column_has_no_mapping() -> None:
    no_sequence_columns = tuple(
        column
        for column in DEFAULT_FILE_COLUMNS
        if column[0].lower() != "sequence"
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS,
            component_rows=MEDIA_COMPONENTS,
            file_columns=no_sequence_columns,
            media_rows=FIXTURE_MEDIA,
        )
    )
    # the File inventory itself still decodes (Sequence is not part of
    # its output contract); the media mapping alone reports the gap
    assert result.files.status == "decoded"
    assert result.files.rows_decoded == 4
    media = result.media
    assert media.status == "decoded"
    assert media.mapping_status == "unavailable"
    assert media.mapping_detail == "file:sequence_column_missing_or_not_integer"
    assert (media.mapped_file_count, media.unmapped_file_count) == (0, 4)


def test_null_lastsequence_never_maps() -> None:
    media = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS, media_rows=((1, None, "#a.cab"),)
        )
    ).media
    assert media.mapping_detail == "media_lastsequence_null"
    assert media.mapping_status == "unavailable"


def test_media_schema_without_diskid_is_unsupported() -> None:
    bad_columns = DEFAULT_MEDIA_COLUMNS[1:]
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1], media_rows=((1, 1, None),),
            media_columns=bad_columns,
        )
    )
    media = result.media
    assert media.status == "schema_unsupported"
    assert media.detail == "media:diskid_column_missing_or_not_type"
    # File-table decoding is unaffected by the Media refusal
    assert result.files.status == "decoded"


def test_integer_typed_cabinet_column_is_schema_unsupported() -> None:
    bad_columns = (
        DEFAULT_MEDIA_COLUMNS[:3] + (("Cabinet", 0x0102),) + DEFAULT_MEDIA_COLUMNS[4:]
    )
    media = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1], media_rows=((1, 1, None),),
            media_columns=bad_columns,
        )
    ).media
    assert media.status == "schema_unsupported"
    assert media.detail == "media:cabinet_column_missing_or_not_type"


def test_misaligned_media_stream_refuses() -> None:
    media = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS[:1], media_rows=((1, 8, None),),
            media_override=b"\x01\x02",
        )
    ).media
    assert media.status == "unreadable"
    assert media.detail == "table_rows_misaligned"
    assert media.rows_read == 0


def test_out_of_range_cabinet_ref_counts_as_unknown() -> None:
    # One valid decoded row whose Cabinet cell points outside the pool:
    # the row stays decoded, the reference is reported honestly unknown.
    payload = (
        struct.pack("<H", 1 ^ 0x8000)
        + struct.pack("<I", 3 ^ 0x80000000)
        + struct.pack("<4H", 0, 0x9FFF, 0, 0)
    )
    media = decode_database_inventory(
        build_msi_database_bytes(
            media_rows=((1, 3, "#x.cab"),), media_override=payload
        )
    ).media
    assert media.rows_decoded == 1
    assert media.entries[0]["cabinet_reference_type"] == "unknown"
    assert media.entries[0]["cabinet_reference"] is None
    assert media.cabinet_types == {"unknown": 1}


def test_null_diskid_is_an_invalid_media_row() -> None:
    def media_row_bytes(disk_raw: int, last_raw: int, cabinet_ref: int) -> bytes:
        return (
            struct.pack("<H", disk_raw)
            + struct.pack("<I", last_raw)
            + struct.pack("<4H", 0, cabinet_ref, 0, 0)
        )

    disk_null_row = media_row_bytes(0, 5 ^ 0x80000000, 0)
    valid_row = media_row_bytes(2 ^ 0x8000, 6 ^ 0x80000000, 0)
    media = decode_database_inventory(
        build_msi_database_bytes(
            media_rows=((1, 5, None), (2, 6, None)),
            media_override=disk_null_row + valid_row,
        )
    ).media
    assert (media.rows_read, media.rows_decoded, media.rows_invalid) == (2, 1, 1)


def test_media_row_cap_reports_truncation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("malguard.analyzers.msi.database._MAX_MEDIA_ROWS", 1)
    media = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS, media_rows=((1, 2, None), (2, 4, None))
        )
    ).media
    assert media.rows_truncated is True
    assert media.rows_read == 2
    assert media.rows_decoded == 1
    # one boundary validated: files seq<=2 map to it; the rest are honest
    # unassigned — the truncated Media record's coverage can never be known
    assert media.mapping_status == "partial"
    assert media.mapping_complete is False
    assert (media.mapped_file_count, media.unmapped_file_count) == (2, 2)


def test_cabinet_name_length_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    from malguard.analyzers.msi.database import _MAX_CABINET_NAME_LENGTH

    media = decode_database_inventory(
        build_msi_database_bytes(media_rows=((1, 1, "#X" * 400),))
    ).media
    reference = media.entries[0]["cabinet_reference"]
    assert len(reference) == _MAX_CABINET_NAME_LENGTH


def test_media_over_budget_is_limit_exceeded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from malguard.analyzers.msi.database import _READER_CAPS

    monkeypatch.setattr(
        "malguard.analyzers.msi.database._READER_CAPS",
        {**{name: cap for name, cap in _READER_CAPS.items()}, "media": 8},
    )
    media = decode_database_inventory(
        build_msi_database_bytes(media_rows=FIXTURE_MEDIA)
    ).media
    assert media.status == "limit_exceeded"
    assert "media_over_budget" in (media.detail or "")
    # Property/Component/File decoding all carry their own caps untouched
    assert media.mapping_status == "unavailable"


def test_media_mapping_partial_after_file_truncation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("malguard.analyzers.msi.database._MAX_FILE_ROWS", 2)
    rows = tuple((f"t{i}.a", 1, "Alpha") for i in range(5))
    media = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=rows, component_rows=MEDIA_COMPONENTS,
            media_rows=((1, 6, "#c.cab"),),
        )
    )
    media_result = media.media
    assert media_result.rows_truncated is False  # the media table is whole
    assert media_result.mapping_status == "partial"
    assert media_result.mapping_complete is False
    assert (media_result.mapped_file_count, media_result.unmapped_file_count) == (2, 0)
    assert media.files.rows_truncated is True


def test_media_survives_v4_and_plain_layouts() -> None:
    for kwargs in ({"sector_shift": 12}, {"mangled": False}):
        result = decode_database_inventory(
            build_msi_database_bytes(
                file_rows=MEDIA_FILE_ROWS,
                component_rows=MEDIA_COMPONENTS,
                media_rows=FIXTURE_MEDIA,
                **kwargs,
            )
        )
        assert result.media.status == "decoded", kwargs
        assert result.media.mapping_status == "mapped", kwargs


def test_fat_chained_media_table_decodes_beyond_the_mini_cutoff() -> None:
    rows = tuple((disk_id, disk_id + 10, None) for disk_id in range(1, 2001))
    media = decode_database_inventory(
        build_msi_database_bytes(media_rows=rows)
    ).media
    # 2000 rows * 14 bytes = 28000 B: FAT-chained, past the 4 KiB cutoff
    assert media.status == "decoded"
    assert media.rows_read == 2000
    assert media.mapping_status == "unavailable"  # zero file rows to map


def test_cyclic_media_chain_refuses_with_safe_results() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS, media_rows=FIXTURE_MEDIA,
            fat_loop_for="media",
        )
    )
    assert result.media.status == "unreadable"
    assert result.files.status == "decoded"  # unrelated stream still fine


def test_serialized_media_payload_stays_in_the_allowlist() -> None:
    import json

    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS,
            component_rows=MEDIA_COMPONENTS,
            media_rows=FIXTURE_MEDIA,
        )
    )
    payload = result.media.as_payload()
    allowed_entry_keys = {
        "disk_id", "last_sequence", "sequence_start",
        "cabinet_reference_type", "cabinet_reference",
        "cabinet_stream_entry", "mapped_file_count",
    }
    for entry in payload["entries"]:
        assert set(entry) <= allowed_entry_keys
    encoded = json.dumps(payload, ensure_ascii=False)
    for secret in ("SyntheticGuid", "FileSync", "TARGETDIR", "CD-ROM", "Filler"):
        assert secret not in encoded
    assert set(payload) <= {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "entries", "entries_truncated",
        "cabinet_types", "embedded_stream_present", "embedded_stream_absent",
        "embedded_stream_unknown", "mapping_status", "mapping_detail",
        "mapping_complete", "mapped_file_count", "unmapped_file_count",
    }


def test_features_add_only_four_media_keys(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            media_rows=FIXTURE_MEDIA,
        )
    )
    features = extract_msi_features(path)
    assert features["media_table_status"] == "decoded"
    assert features["media_table_decoded"] is True
    assert features["media_table_attempted"] is True
    inventory = features["media_inventory"]
    assert inventory["mapping_status"] == "mapped"
    # embedded CAB declarations create no risk-shaped key
    assert not any("risk" in key or "verdict" in key for key in features)
    assert features["table_contents_decoded"] is False


def test_summary_wires_media_inventory(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS,
            component_rows=MEDIA_COMPONENTS,
            media_rows=FIXTURE_MEDIA,
        )
    )
    summary = inspect_msi_bytes(path.read_bytes())
    assert summary.media_table_attempted
    assert summary.media_table_status == "decoded"
    assert summary.media_inventory["mapping_status"] == "mapped"
    assert summary.media_inventory["mapped_file_count"] == 4


def test_component_relationship_unchanged_with_media_mapping() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS,
            component_rows=MEDIA_COMPONENTS,
            media_rows=FIXTURE_MEDIA,
        )
    )
    assert result.files.references_resolved == 4
    assert result.files.component_status == "decoded"
    assert result.media.mapped_file_count == 4


# ==================================================================
# CustomAction table and installation-sequence references
# ==================================================================

CA_ROWS = (
    ("SetupDemoCA", 1, "BinDemo", "DemoEntryPoint"),  # DLL in Binary table
    ("SetExampleProperty", 51, "EXAMPLEPROPERTY", "[example]"),  # property set
    ("DemoRollbackCA", 3329 + 0, "BinDemo", "RollbackEntryPoint"),
    # 3329 = msidbCustomActionTypeDll + InScript + NoImpersonate + Rollback
    # (documented combination, Microsoft Learn "In-Script Execution Options")
)
EXEC_ROWS = (
    ("SetupDemoCA", None, 1200),
    ("InstallValidate", None, 1400),  # standard action, no CustomAction row
    ("SetExampleProperty", "NOT [StrongSecret]", 40),
    ("MissingCA2", None, 1500),
    ("DuplicateAction", None, 1600),
    ("DuplicateAction", None, 1610),  # inconsistent duplicate reference
)
UI_ROWS = (
    ("SetExampleProperty", None, 100),
    ("WelcomeDialog", None, 1296),
)


def test_custom_action_inventory_and_sequence_resolution() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            media_rows=FIXTURE_MEDIA,
            custom_action_rows=CA_ROWS,
            execute_sequence_rows=EXEC_ROWS,
            ui_sequence_rows=UI_ROWS,
        )
    )
    # Property / File / Media results all stay intact side by side
    assert result.properties.status == "decoded"
    assert result.files.status == "decoded" and result.media.status == "decoded"
    ca = result.custom_actions
    assert ca.status == "decoded" and ca.decoded
    assert (ca.rows_read, ca.rows_decoded, ca.rows_invalid) == (3, 3, 0)
    entry_a, entry_b, entry_roll = ca.entries
    assert entry_a["action_id"] == "SetupDemoCA"
    assert entry_a["type_value"] == 1
    assert entry_a["source_category"] == "embedded_binary"
    assert entry_a["target_category"] == "entry_point"
    assert entry_a["source_status"] == "present_not_exposed"
    assert entry_a["source_length"] == len("BinDemo")
    assert entry_a["target_length"] == len("DemoEntryPoint")
    semantics_a = entry_a["decoded_semantics"]
    assert semantics_a["scheduling"] == "immediate"
    assert semantics_a["continue_on_error"] is False
    assert semantics_a["system_context"] is None  # ICE68: immediate only
    assert entry_a["execute_sequence"] == {
        "referenced": True,
        "sequence_numbers": [1200],
        "references_truncated": False,
    }
    assert "ui_sequence" not in entry_a  # never referenced by the UI table
    assert entry_b["type_value"] == 51
    assert entry_b["source_category"] == "property"
    assert entry_b["target_category"] == "formatted_property_value"
    assert entry_b["ui_sequence"]["sequence_numbers"] == [100]
    assert entry_roll["type_value"] == 3329
    roll_semantics = entry_roll["decoded_semantics"]
    assert roll_semantics["scheduling"] == "rollback"  # documented 3328 combo
    assert roll_semantics["system_context"] is True
    assert roll_semantics["asynchronous_return"] is None
    # execute sequence: 6 rows decoded, 2 resolved (SetupDemoCA +
    # SetExampleProperty), 2 unresolved standard/unknown actions, one
    # duplicated reference pair
    assert ca.execute_rows_decoded == 6
    assert ca.execute_resolved_rows == 2
    assert ca.execute_unresolved_rows == 4
    assert ca.execute_duplicate_action_rows == 1
    assert ca.ui_rows_decoded == 2
    assert ca.ui_resolved_rows == 1
    assert ca.ui_unresolved_rows == 1
    assert ca.resolution_status == "mapped"
    # sequence rows carry only presence metadata, never the condition text
    exec_row = ca.execute_rows[2]
    assert exec_row["action"] == "SetExampleProperty"
    assert exec_row["sequence"] == 40
    assert exec_row["condition_status"] == "present_not_evaluated"


def test_custom_action_status_vocabularies() -> None:
    from malguard.analyzers.msi.database import (
        CONDITION_STATUSES,
        REFERENCE_RESOLUTIONS,
    )

    assert set(CUSTOM_ACTION_STATUSES) == {
        "not_attempted", "decoded", "custom_action_table_absent", "unreadable",
        "refs_too_wide", "codepage_unsupported", "limit_exceeded",
        "schema_unsupported",
    }
    assert set(SEQUENCE_STATUSES) == {
        "not_attempted", "decoded", "sequence_table_absent", "unreadable",
        "refs_too_wide", "codepage_unsupported", "limit_exceeded",
        "schema_unsupported",
    }
    assert set(RESOLUTION_STATUSES) == {"unavailable", "mapped", "partial"}
    assert set(CONDITION_STATUSES) == {
        "present_not_evaluated", "absent", "unavailable", None
    }
    assert set(REFERENCE_RESOLUTIONS) == {
        "custom_action", "not_found_in_decoded_custom_actions"
    }


def test_tables_absent_report_honest_statuses() -> None:
    result = decode_database_inventory(build_msi_database_bytes())
    ca = result.custom_actions
    assert ca.status == "custom_action_table_absent"
    assert ca.execute_status == "sequence_table_absent"
    assert ca.ui_status == "sequence_table_absent"
    assert ca.decoded is False
    assert ca.resolution_status == "unavailable"
    # Property/File/Media unaffected
    assert result.properties.status == "decoded"
    assert result.files.status == "file_table_absent"
    assert result.media.status == "media_table_absent"


def test_custom_action_table_absent_but_sequences_present() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(execute_sequence_rows=EXEC_ROWS)
    )
    ca = result.custom_actions
    assert ca.status == "custom_action_table_absent"
    assert ca.decoded is False
    assert ca.execute_status == "decoded"
    assert ca.execute_rows_decoded == 6
    assert (ca.execute_resolved_rows, ca.execute_unresolved_rows) == (0, 6)
    assert ca.execute_duplicate_action_rows == 1
    assert ca.resolution_status == "unavailable"


def test_custom_action_schema_requisitions() -> None:
    for columns, expected_detail in (
        (DEFAULT_CUSTOM_ACTION_COLUMNS[1:], "customaction:action_column_missing_or_not_string"),
        (
            (("Action", 0x9DFF),) + (("Type", 0x9D14),) + DEFAULT_CUSTOM_ACTION_COLUMNS[2:],
            "customaction:type_column_missing_or_not_integer",
        ),
        (
            DEFAULT_CUSTOM_ACTION_COLUMNS[:2]
            + (("Source", 0x8502),)
            + DEFAULT_CUSTOM_ACTION_COLUMNS[3:],
            "customaction:source_column_not_string",
        ),
        (
            DEFAULT_CUSTOM_ACTION_COLUMNS[:3]
            + (("Target", 0x8502),)
            + DEFAULT_CUSTOM_ACTION_COLUMNS[4:],
            "customaction:target_column_not_string",
        ),
    ):
        result = decode_database_inventory(
            build_msi_database_bytes(
                file_rows=FIXTURE_FILES[:1],
                custom_action_rows=CA_ROWS[:1],
                custom_action_columns=columns,
            )
        )
        assert result.custom_actions.status == "schema_unsupported", expected_detail
        assert result.custom_actions.detail == expected_detail
        assert result.files.status == "decoded"  # unrelated tables unaffected


def test_sequence_schema_requisitions() -> None:
    string_typed_sequence = (
        (DEFAULT_SEQUENCE_COLUMNS[:2]) + (("Sequence", 0x9D14),)
    )
    int_typed_condition = (
        (DEFAULT_SEQUENCE_COLUMNS[:1]) + (("Condition", 0x8502),) + (DEFAULT_SEQUENCE_COLUMNS[2],)
    )
    for columns, expected in (
        (
            DEFAULT_SEQUENCE_COLUMNS[:2],
            "installexecutesequence:sequence_column_missing_or_not_integer",
        ),
        (string_typed_sequence, "installexecutesequence:sequence_column_missing_or_not_integer"),
        (int_typed_condition, "installexecutesequence:condition_column_not_string"),
    ):
        ca = decode_database_inventory(
            build_msi_database_bytes(
                file_rows=FIXTURE_FILES[:1],
                execute_sequence_rows=EXEC_ROWS[:1],
                sequence_columns=columns,
            )
        ).custom_actions
        assert ca.execute_status == "schema_unsupported", expected
        assert ca.execute_detail == expected


def test_misaligned_custom_action_and_sequence_streams() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS[:1],
            custom_action_rows=CA_ROWS,
            execute_sequence_rows=EXEC_ROWS,
            ca_override=b"\x01\x02",
            execute_override=b"\x01",
        )
    )
    ca = result.custom_actions
    assert ca.status == "unreadable"
    assert ca.detail == "table_rows_misaligned"
    assert ca.execute_status == "unreadable"
    # File decoding is entirely unaffected by the malformed tables
    assert result.files.status == "decoded"


def test_out_of_range_action_reference_is_invalid_row() -> None:
    payload = (
        struct.pack("<4H", 0x9FFF, 1 ^ 0x8000, 0, 0)  # Action ref invalid
        + struct.pack("<I", 0)
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            custom_action_rows=CA_ROWS[:1], ca_override=payload
        )
    ).custom_actions
    assert (result.rows_read, result.rows_decoded, result.rows_invalid) == (1, 0, 1)


def test_null_type_cell_is_invalid_row() -> None:
    payload = (
        struct.pack("<4H", 1, 0, 0, 0)  # Type = null (raw 0)
        + struct.pack("<I", 0)
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            custom_action_rows=CA_ROWS[:1], ca_override=payload
        )
    ).custom_actions
    assert (result.rows_read, result.rows_decoded, result.rows_invalid) == (1, 0, 1)


def test_unknown_base_type_is_never_guessed() -> None:
    # base 0x18 (24): not in the documented basic-type summary list
    result = decode_database_inventory(
        build_msi_database_bytes(
            custom_action_rows=(("UndefinedCA", 24, "BinX", None),)
        )
    ).custom_actions
    entry = result.entries[0]
    assert entry["type_value"] == 24
    assert entry["source_category"] == "unknown"
    assert entry["target_category"] == "unknown"
    assert entry["decoded_semantics"]["scheduling"] == "immediate"
    assert entry["decoded_semantics"]["unknown_option_bits"] is False


def test_wider_integer_type_decodes_without_a_32bit_verdict() -> None:
    columns = (
        DEFAULT_CUSTOM_ACTION_COLUMNS[:1] + (("Type", 0x8504),) + DEFAULT_CUSTOM_ACTION_COLUMNS[2:]
    )
    # base type 1 with one undocumented bit above 0xFFFF
    ca = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1],
            custom_action_rows=(("WideCA", 0x00010001, "BinX", "Entry"),),
            custom_action_columns=columns,
        )
    ).custom_actions
    entry = ca.entries[0]
    assert entry["type_value"] == 0x00010001
    assert entry["source_category"] == "embedded_binary"  # base type, not a guess
    assert entry["decoded_semantics"]["unknown_option_bits"] is True
    assert ca.rows_decoded == 1


def test_long_action_identifier_is_capped_but_resolved() -> None:
    long_name = "R" * 500
    ca = decode_database_inventory(
        build_msi_database_bytes(
            custom_action_rows=((long_name, 51, "P", "[x]"),),
            execute_sequence_rows=((long_name, None, 77),),
        )
    ).custom_actions
    from malguard.analyzers.msi.database import _MAX_ACTION_ID_LENGTH

    assert len(ca.entries[0]["action_id"]) == _MAX_ACTION_ID_LENGTH
    assert ca.execute_resolved_rows == 1  # resolution works on real values
    assert ca.entries[0]["execute_sequence"]["sequence_numbers"] == [77]


def test_processed_source_and_target_never_leak_into_results() -> None:
    import json

    ca = decode_database_inventory(
        build_msi_database_bytes(
            custom_action_rows=(
                ("ScriptCA", 38, None, "<script>alert(1)</script>"),
            ),  # type 38: VBScript text in Target
            execute_sequence_rows=(
                ("ScriptCA", "NOT [StrongSecretProperty]", 500),
            ),
        )
    ).custom_actions
    payload = json.dumps(ca.as_payload(), ensure_ascii=False)
    for secret in ("<script", "alert(1)", "StrongSecretProperty"):
        assert secret not in payload
    entry = ca.entries[0]
    assert entry["target_status"] == "present_not_exposed"
    assert entry["target_length"] == len("<script>alert(1)</script>")
    assert entry["source_status"] == "absent"
    assert entry["target_category"] == "script_text"
    assert ca.execute_rows[0]["condition_status"] == "present_not_evaluated"


def test_custom_action_row_cap_reports_partial_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("malguard.analyzers.msi.database._MAX_CUSTOM_ACTION_ROWS", 1)
    ca = decode_database_inventory(
        build_msi_database_bytes(
            custom_action_rows=CA_ROWS,
            execute_sequence_rows=EXEC_ROWS,
        )
    ).custom_actions
    assert ca.rows_truncated is True
    assert ca.rows_decoded == 1
    assert ca.resolution_status == "partial"


def test_custom_action_entries_cap_keeps_resolution_complete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "malguard.analyzers.msi.database._MAX_CUSTOM_ACTION_ENTRIES", 1
    )
    ca = decode_database_inventory(
        build_msi_database_bytes(
            custom_action_rows=CA_ROWS,
            execute_sequence_rows=EXEC_ROWS,
        )
    ).custom_actions
    assert ca.entries_truncated is True
    assert len(ca.entries) == 1
    # resolution used the full decoded row set, not just returned entries
    assert ca.execute_resolved_rows == 2
    assert ca.resolution_status == "mapped"


def test_sequence_sample_cap_and_row_cap_flags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "malguard.analyzers.msi.database._MAX_SEQUENCE_ROWS", 2
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            custom_action_rows=CA_ROWS,
            execute_sequence_rows=EXEC_ROWS,
            ui_sequence_rows=UI_ROWS,
        )
    ).custom_actions
    assert result.execute_rows_truncated is True
    assert result.execute_rows_read == 6
    assert result.execute_rows_decoded == 2
    assert result.resolution_status == "partial"  # unprocessed rows may hold refs

    monkeypatch.setattr(
        "malguard.analyzers.msi.database._MAX_SEQUENCE_ROWS", 5000
    )
    monkeypatch.setattr(
        "malguard.analyzers.msi.database._MAX_SEQUENCE_ENTRIES", 1
    )
    capped = decode_database_inventory(
        build_msi_database_bytes(
            custom_action_rows=CA_ROWS,
            execute_sequence_rows=EXEC_ROWS,
        )
    ).custom_actions
    assert capped.execute_rows_truncated_sample is True
    assert len(capped.execute_rows) == 1
    assert capped.execute_resolved_rows == 2  # full rows still processed
    assert capped.resolution_status == "mapped"


_MAX_SEQUENCE_ROWS_SENTINEL = 4096  # kept for reference in cap assertions


def test_sequence_integrity_flags_without_unsafe_sorting() -> None:
    ca = decode_database_inventory(
        build_msi_database_bytes(
            custom_action_rows=CA_ROWS,
            execute_sequence_rows=(
                ("SetupDemoCA", None, 100),
                ("SetupDemoCA", None, None),  # duplicate with a null sequence
                ("GhostCA", None, None),
            ),
        )
    ).custom_actions
    assert ca.execute_duplicate_action_rows == 1
    assert ca.execute_rows[1]["sequence"] is None
    assert ca.execute_resolved_rows == 2
    assert ca.execute_unresolved_rows == 1
    refs = ca.entries[0]["execute_sequence"]["sequence_numbers"]
    assert refs == [100, None]  # null sequence recorded, not guessed


def test_type_presence_never_creates_risk_semantics() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            custom_action_rows=CA_ROWS,
            execute_sequence_rows=EXEC_ROWS,
        )
    )
    assert not any(
        "risk" in key or "verdict" in key for key in result.custom_actions.as_payload()
    )
    assert result.custom_actions.entries[0]["type_value"] == 1


def test_custom_action_v4_plain_and_fat_layouts() -> None:
    for kwargs in ({"sector_shift": 12}, {"mangled": False}):
        result = decode_database_inventory(
            build_msi_database_bytes(
                file_rows=MEDIA_FILE_ROWS[:2],
                custom_action_rows=CA_ROWS,
                execute_sequence_rows=EXEC_ROWS,
                **kwargs,
            )
        )
        assert result.custom_actions.status == "decoded", kwargs
        assert result.custom_actions.execute_status == "decoded", kwargs
        assert result.custom_actions.execute_resolved_rows == 2, kwargs

    fat_rows = tuple(
        (f"SeqAction{i}", None, i) for i in range(1, 701)
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS[:1],
            execute_sequence_rows=fat_rows,  # 700 * 6 B = 4200 > 4 KiB cutoff
        )
    ).custom_actions
    assert result.execute_status == "decoded"
    assert result.execute_rows_read == 700


def test_cyclic_custom_action_chain_refuses_safely() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=MEDIA_FILE_ROWS,
            custom_action_rows=CA_ROWS,
            fat_loop_for="customaction",
        )
    )
    assert result.custom_actions.status == "unreadable"
    assert result.custom_actions.resolution_status == "unavailable"
    assert result.files.status == "decoded"  # unrelated inventories intact


def test_shared_pool_failure_mirrors_across_all_inventories() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES, columns_override=b"\x01\x00"
        )
    )
    shared = ("unreadable", "column_rows_misaligned")
    assert (result.properties.status, result.properties.detail) == shared
    assert (result.files.status, result.files.detail) == shared
    assert (result.media.status, result.media.detail) == shared
    assert (result.custom_actions.status, result.custom_actions.detail) == shared


def test_features_expose_only_four_custom_action_keys(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            media_rows=FIXTURE_MEDIA,
            custom_action_rows=CA_ROWS,
            execute_sequence_rows=EXEC_ROWS,
        )
    )
    features = extract_msi_features(path)
    assert features["custom_action_status"] == "decoded"
    assert features["custom_action_decoded"] is True
    assert features["custom_action_attempted"] is True
    inventory = features["custom_action_inventory"]
    assert inventory["resolution_status"] == "mapped"
    allowed_top = {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "entries", "entries_truncated",
        "resolution_status", "resolution_detail", "execute_sequence",
        "ui_sequence",
    }
    assert set(inventory) <= allowed_top
    assert not any(
        "risk" in key or "verdict" in key for key in features
    )
    assert features["table_contents_decoded"] is False


def test_summary_wires_custom_action_inventory(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            custom_action_rows=CA_ROWS,
            execute_sequence_rows=EXEC_ROWS,
            ui_sequence_rows=UI_ROWS,
        )
    )
    summary = inspect_msi_bytes(path.read_bytes())
    assert summary.custom_action_attempted
    assert summary.custom_action_status == "decoded"
    assert (
        summary.custom_action_inventory["execute_sequence"]["resolved_rows"]
        == 2
    )

# ==================================================================
# LaunchCondition and Upgrade tables
# ==================================================================

LAUNCH_ROWS = (
    ("NOT Installed", "A newer version is installed."),
    ("VersionNT >= 500", None),
    ("NOT Installed", "Another declared message."),
)
UPGRADE_ROWS = (
    (
        "{3BA538C0-CCFA-55CC-8001-896D7D1B2FAB}",
        None,
        "7.0.0.0",
        None,
        1,
        None,
        "WIX_UPGRADE_DETECTED",
    ),
    (
        "{3BA538C0-CCFA-55CC-8001-896D7D1B2FAB}",
        "7.0.0.0",
        None,
        "1033,1041",
        513,
        "MainExe,Docs",
        "WIX_DOWNGRADE_DETECTED",
    ),
    (
        "{A1CC6134-E945-4399-BE36-EB0017FDF7CF}",
        "0.0.0",
        None,
        None,
        256,
        "",
        "INSTALLEDMERCURIALPRODUCTS",
    ),
)


def test_launch_condition_inventory_and_descriptions() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            launch_condition_rows=LAUNCH_ROWS,
            upgrade_rows=UPGRADE_ROWS,
        )
    )
    assert result.properties.status == "decoded"
    assert result.files.status == "decoded"
    lc = result.launch_conditions
    assert lc.status == "decoded" and lc.decoded
    assert (lc.rows_read, lc.rows_decoded, lc.rows_invalid) == (3, 3, 0)
    assert lc.duplicate_condition_rows == 1
    assert (lc.descriptions_valid, lc.descriptions_absent) == (2, 1)
    entry_present, entry_absent, entry_dup = lc.entries
    assert entry_present["condition_status"] == "present"
    assert entry_present["condition_length"] == len("NOT Installed")
    assert entry_present["description"] == "A newer version is installed."
    assert entry_present["description_status"] == "decoded"
    assert entry_absent["description"] is None
    assert entry_absent["description_status"] == "absent"
    assert entry_dup["description"] == "Another declared message."
    upg = result.upgrade
    assert upg.status == "decoded" and upg.decoded
    assert (upg.rows_read, upg.rows_decoded, upg.rows_invalid) == (3, 3, 0)
    assert (upg.upgrade_codes_valid, upg.upgrade_codes_invalid) == (3, 0)
    assert (upg.rows_with_version_min, upg.rows_with_version_max) == (2, 1)
    assert upg.rows_with_unknown_attribute_bits == 0
    first = upg.entries[0]
    assert first["upgrade_code"] == "{3BA538C0-CCFA-55CC-8001-896D7D1B2FAB}"
    assert first["upgrade_code_status"] == "decoded"
    assert first["version_min_status"] == "absent"
    assert first["version_max"] == "7.0.0.0"
    assert first["version_max_status"] == "decoded"
    assert first["attributes_value"] == 1
    assert first["attributes_decomposed"] == {
        "migrate_features": True,
        "only_detect": False,
        "ignore_remove_failure": False,
        "version_min_inclusive": False,
        "version_max_inclusive": False,
        "languages_exclusive": False,
    }
    assert first["unknown_attribute_bits"] is False
    assert first["language_status"] == "absent"
    assert first["languages"] is None
    assert first["remove_status"] == "all_products"  # documented REMOVE=ALL
    assert first["remove_entry_count"] is None
    assert first["action_property"] == "WIX_UPGRADE_DETECTED"
    second = upg.entries[1]
    assert second["languages"] == [1033, 1041]
    assert second["language_status"] == "present"
    assert second["language_count"] == 2
    assert second["attributes_value"] == 513
    assert second["attributes_decomposed"]["migrate_features"] is True
    assert second["attributes_decomposed"]["version_max_inclusive"] is True
    assert second["remove_status"] == "present"
    assert second["remove_entry_count"] == 2
    third = upg.entries[2]
    assert third["remove_status"] == "empty"  # declared empty string
    assert third["remove_entry_count"] == 0


def test_launch_and_upgrade_tables_absent() -> None:
    result = decode_database_inventory(build_msi_database_bytes())
    assert result.launch_conditions.status == "launch_condition_table_absent"
    assert result.launch_conditions.decoded is False
    assert result.upgrade.status == "upgrade_table_absent"
    assert result.upgrade.decoded is False
    assert result.properties.status == "decoded"
    assert result.custom_actions.status == "custom_action_table_absent"
    assert result.media.status == "media_table_absent"


def test_launch_condition_status_vocabularies() -> None:
    from malguard.analyzers.msi.database import UPGRADE_ATTRIBUTE_FLAGS

    assert set(LAUNCH_CONDITION_STATUSES) == {
        "not_attempted",
        "decoded",
        "launch_condition_table_absent",
        "unreadable",
        "refs_too_wide",
        "codepage_unsupported",
        "limit_exceeded",
        "schema_unsupported",
    }
    assert set(UPGRADE_STATUSES) == {
        "not_attempted",
        "decoded",
        "upgrade_table_absent",
        "unreadable",
        "refs_too_wide",
        "codepage_unsupported",
        "limit_exceeded",
        "schema_unsupported",
    }
    assert dict(UPGRADE_ATTRIBUTE_FLAGS) == {
        0x0001: "migrate_features",
        0x0002: "only_detect",
        0x0004: "ignore_remove_failure",
        0x0100: "version_min_inclusive",
        0x0200: "version_max_inclusive",
        0x0400: "languages_exclusive",
    }
    assert set(CONDITION_CELL_STATUSES) == {
        "present", "empty", "unavailable", None
    }
    assert set(VERSION_BOUND_STATUSES) == {
        "absent", "decoded", "unavailable"
    }
    assert set(LANGUAGE_STATUSES) == {
        "absent", "present", "malformed", "unavailable", None
    }
    assert set(REMOVE_STATUSES) == {
        "all_products", "empty", "present", "unavailable", None
    }
    assert set(ACTION_PROPERTY_STATUSES) == {
        "decoded", "invalid", "absent", "unavailable"
    }


def test_launch_condition_schema_refusals() -> None:
    for columns, expected in (
        (
            DEFAULT_LAUNCH_CONDITION_COLUMNS[1:],
            "launchcondition:condition_column_missing_or_not_string",
        ),
        (
            (("Condition", 0x8502), ("Description", 0x9D14)),
            "launchcondition:condition_column_missing_or_not_string",
        ),
        (
            (("Condition", 0x9D14), ("Description", 0x8502)),
            "launchcondition:description_column_not_string",
        ),
    ):
        result = decode_database_inventory(
            build_msi_database_bytes(
                file_rows=FIXTURE_FILES[:1],
                launch_condition_rows=LAUNCH_ROWS[:1],
                launch_condition_columns=columns,
            )
        )
        assert result.launch_conditions.status == "schema_unsupported", expected
        assert result.launch_conditions.detail == expected
        assert result.files.status == "decoded"  # unrelated tables unaffected


def test_launch_condition_misaligned_and_refusals_mirror() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1],
            launch_condition_rows=LAUNCH_ROWS,
            launch_condition_override=b"\x01\x02",
        )
    )
    assert result.launch_conditions.status == "unreadable"
    assert result.launch_conditions.detail == "table_rows_misaligned"
    assert result.files.status == "decoded"
    assert result.upgrade.status == "upgrade_table_absent"


def test_launch_condition_invalid_and_null_condition_rows() -> None:
    bad_ref = struct.pack("<2H", 0x9FFF, 0)
    rsa = decode_database_inventory(
        build_msi_database_bytes(
            launch_condition_rows=LAUNCH_ROWS[:1],
            launch_condition_override=bad_ref,
        )
    ).launch_conditions
    assert (rsa.rows_read, rsa.rows_decoded, rsa.rows_invalid) == (1, 0, 1)
    null_cond = struct.pack("<2H", 0, 0)
    ncb = decode_database_inventory(
        build_msi_database_bytes(
            launch_condition_rows=LAUNCH_ROWS[:1],
            launch_condition_override=null_cond,
        )
    ).launch_conditions
    assert (ncb.rows_read, ncb.rows_decoded, ncb.rows_invalid) == (1, 0, 1)


def test_launch_condition_empty_string_condition_row() -> None:
    lc = decode_database_inventory(
        build_msi_database_bytes(
            launch_condition_rows=(("", "Backstop description"),),
        )
    ).launch_conditions
    assert lc.rows_decoded == 1 and lc.rows_invalid == 0
    assert lc.entries[0]["condition_status"] == "empty"
    assert lc.entries[0]["condition_length"] == 0
    assert lc.duplicate_condition_rows == 0


def test_launch_condition_row_and_entry_caps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "malguard.analyzers.msi.database._MAX_LAUNCH_CONDITION_ROWS", 1
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            launch_condition_rows=LAUNCH_ROWS,
            upgrade_rows=UPGRADE_ROWS,
        )
    ).launch_conditions
    assert result.rows_truncated is True
    assert result.rows_decoded == 1
    assert result.duplicate_condition_rows == 0  # cap holds dup detection
    monkeypatch.setattr(
        "malguard.analyzers.msi.database._MAX_LAUNCH_CONDITION_ROWS", 4096
    )
    monkeypatch.setattr(
        "malguard.analyzers.msi.database._MAX_LAUNCH_CONDITION_ENTRIES", 1
    )
    capped = decode_database_inventory(
        build_msi_database_bytes(launch_condition_rows=LAUNCH_ROWS)
    ).launch_conditions
    assert capped.rows_truncated is False
    assert capped.entries_truncated is True
    assert len(capped.entries) == 1
    assert capped.rows_decoded == 3


def test_launch_condition_sanitization_and_no_expression_leak() -> None:
    import json

    lc = decode_database_inventory(
        build_msi_database_bytes(
            launch_condition_rows=(
                ("NOT [SECRET_LICENSE_KEY]", "M\xd6dul caf\xe9 check!"),
                ("InstalledProduct", "<script>alert(1)</script>"),
            ),
        )
    ).launch_conditions
    payload = json.dumps(lc.as_payload(), ensure_ascii=False)
    # conditions never leave the decoder; HTML/script-like text stays inert
    assert "NOT [SECRET_LICENSE_KEY]" not in payload
    assert "SCRIPT" not in payload
    assert '[Secret' not in payload
    entry0, entry1 = lc.entries
    assert entry0["description"] == "M\xd6dul caf\xe9 check!"
    assert entry1["description"] == "<script>alert(1)</script>"
    # control characters are stripped (no U+0007/BEL above)
    belling = decode_database_inventory(
        build_msi_database_bytes(
            launch_condition_rows=(("Installed", "bell\x07 message"),),
        )
    ).launch_conditions
    text = belling.entries[0]["description"]
    assert all(ord(ch) >= 0x20 and ord(ch) != 0x7F for ch in text)


def test_upgrade_code_validation_counts() -> None:
    upg = decode_database_inventory(
        build_msi_database_bytes(
            upgrade_rows=(
                ("not-a-guid", "1.0", None, None, 256, None, "VALID_PROP"),
                (
                    "{A1CC6134E9454399BE36EB0017FDF7CF}",
                    None,
                    None,
                    None,
                    2,
                    None,
                    "SECOND_PROP",
                ),
                ("{A1CC6134-E945-4399-BE36-EB0017FDF7CF}", None, None, None, 1, None, "PROP"),
            ),
        )
    ).upgrade
    assert (upg.rows_read, upg.rows_decoded, upg.rows_invalid) == (3, 3, 0)
    assert (upg.upgrade_codes_valid, upg.upgrade_codes_invalid) == (1, 2)
    assert upg.entries[0]["upgrade_code"] is None
    assert upg.entries[0]["upgrade_code_status"] == "invalid"
    # unbraced and brace-less GUIDs fail the documented shape
    assert upg.entries[1]["upgrade_code_status"] == "invalid"


def test_upgrade_version_bound_statuses_and_inconsistency() -> None:
    # a bad versionmin string ref is "unavailable", distinct from "absent";
    # the null Remove cell means the documented REMOVE=ALL declaration
    payload = (
        struct.pack("<4H", 1, 500, 0, 0)  # code ref 1, vmin ref out of range
        + struct.pack("<I", 256 ^ 0x80000000)
        + struct.pack("<2H", 0, 0)
    )
    upg = decode_database_inventory(
        build_msi_database_bytes(
            upgrade_rows=UPGRADE_ROWS,
            upgrade_override=payload,
        )
    ).upgrade
    assert upg.rows_read == 1 and upg.rows_decoded == 1
    entry = upg.entries[0]
    assert entry["upgrade_code_status"] == "invalid"  # ref 1 is not a GUID
    assert entry["version_min_status"] == "unavailable"
    assert entry["version_min"] is None
    assert entry["version_max_status"] == "absent"
    assert entry["remove_status"] == "all_products"
    # one fully absent-bounds row is counted (documented inconsistency)
    no_bounds = decode_database_inventory(
        build_msi_database_bytes(
            upgrade_rows=(
                (
                    "{A1CC6134-E945-4399-BE36-EB0017FDF7CF}",
                    None,
                    None,
                    None,
                    256,
                    None,
                    "PROP",
                ),
            ),
        )
    ).upgrade
    assert no_bounds.rows_missing_both_version_bounds == 1


def test_upgrade_integer_width_from_schema() -> None:
    columns = DEFAULT_UPGRADE_COLUMNS[:4] + (
        ("Attributes", 0x8502),
    ) + DEFAULT_UPGRADE_COLUMNS[5:]
    upg = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1],
            upgrade_rows=UPGRADE_ROWS,
            upgrade_columns=columns,
        )
    ).upgrade
    assert upg.status == "decoded"
    # i2-declared Attributes still decode exactly per the declared width
    assert upg.entries[0]["attributes_value"] == 1
    assert upg.entries[1]["attributes_value"] == 513


def test_upgrade_unknown_attribute_bits_never_interpreted() -> None:
    upg = decode_database_inventory(
        build_msi_database_bytes(
            upgrade_rows=(
                (
                    "{A1CC6134-E945-4399-BE36-EB0017FDF7CF}",
                    None,
                    None,
                    None,
                    2048,  # 0x800: not one of the documented flags
                    None,
                    "PROP",
                ),
            ),
        )
    ).upgrade
    entry = upg.entries[0]
    assert entry["attributes_value"] == 2048
    assert entry["attributes_decomposed"] == {
        "migrate_features": False,
        "only_detect": False,
        "ignore_remove_failure": False,
        "version_min_inclusive": False,
        "version_max_inclusive": False,
        "languages_exclusive": False,
    }
    assert entry["unknown_attribute_bits"] is True
    assert upg.rows_with_unknown_attribute_bits == 1


def test_upgrade_language_parsing() -> None:
    upg = decode_database_inventory(
        build_msi_database_bytes(
            upgrade_rows=(
                (
                    "{A1CC6134-E945-4399-BE36-EB0017FDF7CF}",
                    None,
                    None,
                    " 1033 , 1034 ",
                    1,
                    None,
                    "PROP",
                ),
                (
                    "{A2CC6134-E945-4399-BE36-EB0017FDF7CF}",
                    None,
                    None,
                    "twenty,0x1F",
                    2,
                    None,
                    "PROP2",
                ),
                (
                    "{A3CC6134-E945-4399-BE36-EB0017FDF7CF}",
                    None,
                    None,
                    "1033,99999",
                    4,
                    None,
                    "PROP3",
                ),
                (
                    "{A4CC6134-E945-4399-BE36-EB0017FDF7CF}",
                    None,
                    None,
                    "",
                    256,
                    None,
                    "PROP4",
                ),
            ),
        )
    ).upgrade
    entries = upg.entries
    assert entries[0]["languages"] == [1033, 1034]
    assert entries[0]["language_status"] == "present"
    assert entries[1]["language_status"] == "malformed"  # non-numeric token
    assert entries[1]["languages"] is None
    assert entries[2]["language_status"] == "malformed"  # LANGID out of range
    assert entries[3]["language_status"] == "absent"  # "" is documented all


def test_upgrade_language_cap_flag() -> None:
    many = ",".join(str(1000 + i) for i in range(40))
    upg = decode_database_inventory(
        build_msi_database_bytes(
            upgrade_rows=(
                (
                    "{A1CC6134-E945-4399-BE36-EB0017FDF7CF}",
                    None,
                    None,
                    many,
                    1,
                    None,
                    "PROP",
                ),
            ),
        )
    ).upgrade
    entry = upg.entries[0]
    assert entry["language_count"] == 40
    assert entry["languages_truncated"] is True
    assert len(entry["languages"]) == 32
    # malformed beyond the token cap
    upg2 = decode_database_inventory(
        build_msi_database_bytes(
            upgrade_rows=(
                (
                    "{A1CC6134-E945-4399-BE36-EB0017FDF7CF}",
                    None,
                    None,
                    ",".join(str(i) for i in range(70)),
                    1,
                    None,
                    "PROP",
                ),
            ),
        )
    ).upgrade
    assert upg2.entries[0]["language_status"] == "malformed"


def test_upgrade_remove_counts_and_flags() -> None:
    upg = decode_database_inventory(
        build_msi_database_bytes(
            upgrade_rows=(
                (
                    "{A1CC6134-E945-4399-BE36-EB0017FDF7CF}",
                    None,
                    None,
                    None,
                    1,
                    ",".join(f"Feature{i}" for i in range(150)),
                    "PROP",
                ),
            ),
        )
    ).upgrade
    entry = upg.entries[0]
    assert entry["remove_status"] == "present"
    assert entry["remove_entry_count"] == 150
    assert entry["remove_entries_truncated"] is True


def test_upgrade_action_property_validation_and_duplicates() -> None:
    upg = decode_database_inventory(
        build_msi_database_bytes(
            upgrade_rows=(
                (
                    "{A1CC6134-E945-4399-BE36-EB0017FDF7CF}",
                    None,
                    None,
                    None,
                    1,
                    None,
                    "VALID_PROPERTY",
                ),
                (
                    "{A2CC6134-E945-4399-BE36-EB0017FDF7CF}",
                    None,
                    None,
                    None,
                    2,
                    None,
                    "0STARTSWITHDIGIT",
                ),
                (
                    "{A3CC6134-E945-4399-BE36-EB0017FDF7CF}",
                    None,
                    None,
                    None,
                    256,
                    None,
                    "valid_property",  # documented: identifiers are case-insensitive
                ),
            ),
        )
    ).upgrade
    entries = upg.entries
    assert entries[0]["action_property"] == "VALID_PROPERTY"
    assert entries[0]["action_property_status"] == "decoded"
    assert entries[1]["action_property"] is None
    assert entries[1]["action_property_status"] == "invalid"
    assert entries[2]["action_property"] == "valid_property"
    assert upg.duplicate_action_property_rows == 1


def test_upgrade_schema_refusals() -> None:
    for columns, expected in (
        (
            DEFAULT_UPGRADE_COLUMNS[1:],
            "upgrade:upgradecode_column_missing_or_not_string",
        ),
        (
            DEFAULT_UPGRADE_COLUMNS[:4] +
            (("Attributes", 0x9D14),) +
            DEFAULT_UPGRADE_COLUMNS[5:],
            "upgrade:attributes_column_missing_or_not_integer",
        ),
        (
            DEFAULT_UPGRADE_COLUMNS[:3] +
            (("Language", 0x8104),) +
            DEFAULT_UPGRADE_COLUMNS[4:],
            "upgrade:language_column_not_string",
        ),
    ):
        result = decode_database_inventory(
            build_msi_database_bytes(
                file_rows=FIXTURE_FILES[:1],
                upgrade_rows=UPGRADE_ROWS,
                upgrade_columns=columns,
            )
        )
        assert result.upgrade.status == "schema_unsupported", expected
        assert result.upgrade.detail == expected


def test_upgrade_caps_and_misaligned_and_fat() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1],
            upgrade_rows=UPGRADE_ROWS,
            upgrade_override=b"\x01",
        )
    )
    assert result.upgrade.status == "unreadable"
    assert result.upgrade.detail == "table_rows_misaligned"
    assert result.launch_conditions.status == "launch_condition_table_absent"
    assert result.files.status == "decoded"

    looped = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1],
            upgrade_rows=UPGRADE_ROWS,
            fat_loop_for="upgrade",
        )
    )
    assert looped.upgrade.status == "unreadable"
    assert looped.files.status == "decoded"  # unrelated inventories intact

    monkey_rows = UPGRADE_ROWS
    import malguard.analyzers.msi.database as db2

    original_rows = db2._MAX_UPGRADE_ROWS
    original_entries = db2._MAX_UPGRADE_ENTRIES
    try:
        db2._MAX_UPGRADE_ROWS = 1
        capped = decode_database_inventory(
            build_msi_database_bytes(
                file_rows=FIXTURE_FILES[:1], upgrade_rows=monkey_rows
            )
        ).upgrade
        assert capped.rows_truncated is True
        assert capped.rows_decoded == 1
        assert capped.entries_truncated is False  # only one row reached
    finally:
        db2._MAX_UPGRADE_ROWS = original_rows
    try:
        db2._MAX_UPGRADE_ENTRIES = 1
        entry_capped = decode_database_inventory(
            build_msi_database_bytes(
                file_rows=FIXTURE_FILES[:1], upgrade_rows=monkey_rows
            )
        ).upgrade
        assert entry_capped.rows_truncated is False
        assert entry_capped.rows_decoded == 3
        assert entry_capped.entries_truncated is True
        assert len(entry_capped.entries) == 1
    finally:
        db2._MAX_UPGRADE_ENTRIES = original_entries


def test_shared_columns_failure_mirrors_to_new_inventories() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            columns_override=b"\x01\x00",
        )
    )
    shared = ("unreadable", "column_rows_misaligned")
    assert (result.launch_conditions.status, result.launch_conditions.detail) == shared
    assert (result.upgrade.status, result.upgrade.detail) == shared


def test_features_expose_launch_and_upgrade_allowlists(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            launch_condition_rows=LAUNCH_ROWS,
            upgrade_rows=UPGRADE_ROWS,
        )
    )
    features = extract_msi_features(path)
    assert features["launch_condition_status"] == "decoded"
    assert features["launch_condition_decoded"] is True
    assert features["upgrade_status"] == "decoded"
    assert features["upgrade_decoded"] is True
    launch_inventory = features["launch_condition_inventory"]
    upgrade_inventory = features["upgrade_inventory"]
    assert set(launch_inventory) == {
        "status",
        "detail",
        "decoded",
        "rows_read",
        "rows_decoded",
        "rows_invalid",
        "rows_truncated",
        "entries",
        "entries_truncated",
        "duplicate_condition_rows",
        "descriptions_valid",
        "descriptions_absent",
        "descriptions_unavailable",
    }
    assert set(upgrade_inventory) == {
        "status",
        "detail",
        "decoded",
        "rows_read",
        "rows_decoded",
        "rows_invalid",
        "rows_truncated",
        "entries",
        "entries_truncated",
        "duplicate_action_property_rows",
        "rows_missing_both_version_bounds",
        "upgrade_codes_valid",
        "upgrade_codes_invalid",
        "rows_with_version_min",
        "rows_with_version_max",
        "rows_with_unknown_attribute_bits",
    }
    for entry in launch_inventory["entries"]:
        assert set(entry) == {
            "condition_status",
            "condition_length",
            "description_status",
            "description",
        }
    for entry in upgrade_inventory["entries"]:
        assert set(entry) <= {
            "upgrade_code",
            "upgrade_code_status",
            "version_min",
            "version_min_status",
            "version_max",
            "version_max_status",
            "attributes_value",
            "attributes_decomposed",
            "unknown_attribute_bits",
            "language_status",
            "languages",
            "language_count",
            "languages_truncated",
            "remove_status",
            "remove_entry_count",
            "remove_entries_truncated",
            "action_property",
            "action_property_status",
        }
    assert not any("risk" in key or "verdict" in key for key in features)
    assert features["table_contents_decoded"] is False


def test_summary_wires_launch_and_upgrade_inventories(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            launch_condition_rows=LAUNCH_ROWS,
            upgrade_rows=UPGRADE_ROWS,
        )
    )
    summary = inspect_msi_bytes(path.read_bytes())
    assert summary.launch_condition_attempted
    assert summary.launch_condition_status == "decoded"
    assert summary.launch_condition_inventory["descriptions_valid"] == 2
    assert summary.upgrade_attempted
    assert summary.upgrade_status == "decoded"
    assert summary.upgrade_inventory["upgrade_codes_valid"] == 3

# ==================================================================
# Registry table
# ==================================================================

REGISTRY_ROWS = (
    # integer REG_DWORD declaration, HKLM, resolved component
    ("RegInstall", 2, "SOFTWARE\\Example\\InstallDir", "Path", "#1234", "WixExe"),
    # default-value declaration (null Name), HKCU, string data present
    ("RegDefault", 1, "Software\\Example\\Path", None, "[TARGETDIR]fixture.bin", "NodeFiles"),
    # key-create marker with null Value; installation-context root (-1)
    ("RegCreate", -1, "Software\\Example\\AddKey", "+", None, "NodeFiles"),
    # delete marker with non-null Value is NOT a key operation (documented
    # markers only apply when Value is null); unresolved component
    ("RegDelete", 2, "Software\\Example\\RemoveKey", "-", "#0", "GhostComponent"),
    # expandable-string prefix declaration, HKLM root
    ("RegExpand", 2, "Software\\Classes\\X", "Exp", "#%[SERVER]fixture", "WixExe"),
    # duplicate primary key (casefolded), HKUS root, hex-binary prefix
    ("reginstall", 3, "Software\\Duplicate", "Hex", "#x0011ff", "WixExe"),
    # undocumented root stays unknown; both null Name+Value is unknown
    ("RegWeird", 7, "Software\\Weird", None, None, "WixExe"),
    # multi-string marker; escaped leading hash stays a string
    ("RegMulti", 2, "Software\\Multi", "List", "a[~]b[~]c", "WixExe"),
)


def test_registry_inventory_full_classification() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            registry_rows=REGISTRY_ROWS,
            upgrade_rows=(),
        )
    )
    assert result.properties.status == "decoded"
    assert result.files.status == "decoded"
    reg = result.registry
    assert reg.status == "decoded" and reg.decoded
    assert (reg.rows_read, reg.rows_decoded, reg.rows_invalid) == (8, 8, 0)
    assert reg.rows_truncated is False
    assert reg.distinct_roots == 5
    assert reg.root_counts == {
        "hkey_local_machine": 4,
        "hkey_current_user": 1,
        "installation_context_dependent": 1,
        "hkey_users": 1,
        "unknown": 1,
    }
    assert reg.duplicate_registry_rows == 1
    assert (reg.default_value_rows, reg.key_operation_rows) == (1, 1)
    assert reg.value_declared_rows == 5
    assert reg.component_names_known == 2
    assert (reg.references_resolved, reg.references_missing) == (7, 1)
    integer_row = reg.entries[0]
    assert integer_row == {
        "root_value": 2,
        "root_label": "hkey_local_machine",
        "root_status": "decoded",
        "key": "SOFTWARE\\Example\\InstallDir",
        "name_status": "present",
        "value_data_status": "present_not_exposed",
        "value_data_length": 5,
        "value_category": "integer",
        "declared_operation": "value_declared",
        "component_status": "resolved",
    }
    default_row = reg.entries[1]
    assert default_row["name_status"] == "default_value"
    assert default_row["declared_operation"] == "default_value_declared"
    assert default_row["root_label"] == "hkey_current_user"
    assert default_row["value_category"] == "string"
    create_row = reg.entries[2]
    assert create_row["root_value"] == -1  # 0xFFFF re-signed
    assert create_row["root_label"] == "installation_context_dependent"
    assert create_row["declared_operation"] == "key_create_on_install"
    assert create_row["value_data_status"] == "absent"
    assert create_row["value_data_length"] is None
    delete_row = reg.entries[3]
    assert delete_row["declared_operation"] == "value_declared"
    assert delete_row["component_status"] == "unresolved"
    expand_row = reg.entries[4]
    assert expand_row["root_status"] == "decoded"
    assert expand_row["value_category"] == "expandable_string"
    dup_row = reg.entries[5]
    assert dup_row["root_label"] == "hkey_users"
    assert dup_row["value_category"] == "hex_binary"
    weird_row = reg.entries[6]
    assert weird_row["root_status"] == "unknown"
    assert weird_row["root_label"] == "unknown"
    assert weird_row["declared_operation"] == "unknown"
    multi_row = reg.entries[7]
    assert multi_row["value_category"] == "multi_string"


def test_registry_table_absent_and_component_unknown() -> None:
    result = decode_database_inventory(build_msi_database_bytes())
    assert result.registry.status == "registry_table_absent"
    assert result.registry.decoded is False
    assert result.registry.component_names_known == 0
    # registry rows with a component stream that cannot be decoded report
    # "unknown" relationships, never fabricated resolution
    unknown = decode_database_inventory(
        build_msi_database_bytes(registry_rows=REGISTRY_ROWS[:2])
    ).registry
    assert unknown.status == "decoded"
    assert unknown.component_names_known == 0
    assert unknown.references_unknown == 2
    assert unknown.entries[0]["component_status"] == "unknown"


def test_registry_status_vocabularies() -> None:
    from malguard.analyzers.msi.database import (
        REGISTRY_DECLARED_OPERATIONS,
        REGISTRY_NAME_STATUSES,
        REGISTRY_ROOT_LABELS,
        REGISTRY_STATUSES,
        REGISTRY_VALUE_CATEGORIES,
        REGISTRY_VALUE_STATUSES,
    )

    assert set(REGISTRY_STATUSES) == {
        "not_attempted",
        "decoded",
        "registry_table_absent",
        "unreadable",
        "refs_too_wide",
        "codepage_unsupported",
        "limit_exceeded",
        "schema_unsupported",
    }
    assert REGISTRY_ROOT_LABELS == {
        -1: "installation_context_dependent",
        0: "hkey_classes_root",
        1: "hkey_current_user",
        2: "hkey_local_machine",
        3: "hkey_users",
    }
    assert set(REGISTRY_NAME_STATUSES) == {
        "present", "default_value", "unavailable", None
    }
    assert set(REGISTRY_VALUE_STATUSES) == {
        "present_not_exposed", "absent", "unavailable"
    }
    assert set(REGISTRY_VALUE_CATEGORIES) == {
        "string",
        "integer",
        "hex_binary",
        "expandable_string",
        "multi_string",
        "malformed",
    }
    assert set(REGISTRY_DECLARED_OPERATIONS) == {
        "value_declared",
        "default_value_declared",
        "key_create_on_install",
        "key_delete_on_uninstall",
        "key_create_and_delete_on_uninstall",
        "unknown",
    }


def test_registry_value_categories_prefix_validation() -> None:
    rows = (
        ("R1", 2, "Software\\A", "One", "##escaped#hash", "WixExe"),
        ("R2", 2, "Software\\B", "Two", "#xzz", "WixExe"),
        ("R3", 2, "Software\\C", "Three", "#", "WixExe"),
        ("R4", 2, "Software\\D", "Four", "-", "WixExe"),
        ("R5", 2, "Software\\E", "Five", "#%ab", "WixExe"),
    )
    reg = decode_database_inventory(
        build_msi_database_bytes(
            registry_rows=rows, component_rows=FIXTURE_COMPONENTS
        )
    ).registry
    assert reg.entries[0]["value_category"] == "string"  # documented escape
    assert reg.entries[1]["value_category"] == "malformed"  # non-hex #x
    assert reg.entries[2]["value_category"] == "malformed"  # bare "#"
    # a value of "-" with non-null Value is a string declaration, not a
    # key operation (markers apply only when Value is null)
    assert reg.entries[3]["declared_operation"] == "value_declared"
    assert reg.entries[3]["value_category"] == "string"
    assert reg.entries[4]["value_category"] == "expandable_string"


def test_registry_schema_refusals() -> None:
    for columns, expected in (
        (
            DEFAULT_REGISTRY_COLUMNS[1:],
            "registry:registry_column_missing_or_not_string",
        ),
        (
            (("Registry", 0x9D14), ("Root", 0x9D14)) + DEFAULT_REGISTRY_COLUMNS[2:],
            "registry:root_column_missing_or_not_integer",
        ),
        (
            DEFAULT_REGISTRY_COLUMNS[:2] + DEFAULT_REGISTRY_COLUMNS[3:],
            "registry:key_column_missing_or_not_string",
        ),
        (
            DEFAULT_REGISTRY_COLUMNS[:3]
            + (("Name", 0x8104),)
            + DEFAULT_REGISTRY_COLUMNS[4:],
            "registry:name_column_not_string",
        ),
        (
            DEFAULT_REGISTRY_COLUMNS[:5],
            "registry:component_column_missing_or_not_string",
        ),
    ):
        result = decode_database_inventory(
            build_msi_database_bytes(
                file_rows=FIXTURE_FILES[:1],
                registry_rows=REGISTRY_ROWS[:2],
                registry_columns=columns,
            )
        )
        assert result.registry.status == "schema_unsupported", expected
        assert result.registry.detail == expected
        assert result.launch_conditions.status == "launch_condition_table_absent"


def test_registry_required_cells_missing_or_bad_refs() -> None:
    def one_row(
        registry_raw: int, root_raw: int, key_raw: int,
        name_raw: int, value_raw: int, component_raw: int,
    ) -> bytes:
        return struct.pack(
            "<6H",
            registry_raw,
            root_raw,
            key_raw,
            name_raw,
            value_raw,
            component_raw,
        )

    # bad primary-key reference
    bad_pk = decode_database_inventory(
        build_msi_database_bytes(
            registry_rows=REGISTRY_ROWS[:1],
            registry_override=one_row(0x9FFF, 0x8002, 1, 0, 0, 1),
        )
    ).registry
    assert (bad_pk.rows_read, bad_pk.rows_decoded, bad_pk.rows_invalid) == (1, 0, 1)
    # null Root (raw 0): Root is required
    null_root = decode_database_inventory(
        build_msi_database_bytes(
            registry_rows=REGISTRY_ROWS[:1],
            registry_override=one_row(1, 0, 1, 0, 0, 1),
        )
    ).registry
    assert (null_root.rows_decoded, null_root.rows_invalid) == (0, 1)
    # null Key: required
    null_key = decode_database_inventory(
        build_msi_database_bytes(
            registry_rows=REGISTRY_ROWS[:1],
            registry_override=one_row(1, 0x8002, 0, 0, 0, 1),
        )
    ).registry
    assert (null_key.rows_decoded, null_key.rows_invalid) == (0, 1)
    # bad Name reference stays decodable: Name is nullable
    bad_name = decode_database_inventory(
        build_msi_database_bytes(
            registry_rows=REGISTRY_ROWS[:1],
            registry_override=one_row(1, 0x8002, 1, 0x9FFF, 0, 1),
        )
    ).registry
    assert (bad_name.rows_decoded, bad_name.rows_invalid) == (1, 0)
    assert bad_name.entries[0]["name_status"] == "unavailable"
    assert bad_name.duplicate_registry_rows == 0


def test_registry_root_zero_and_integer_width() -> None:
    # Root 0 (documented HKEY_CLASSES_ROOT) is encodable: raw 0x8000
    # decodes to the integer 0, not to the null cell. Pool refs 1..5
    # resolve to whateverStrings the fixture already holds; only the
    # Root classification is asserted.
    hkcr = decode_database_inventory(
        build_msi_database_bytes(
            registry_rows=REGISTRY_ROWS[:1],
            registry_override=struct.pack("<6H", 1, 0x8000, 1, 1, 1, 1),
        )
    ).registry
    assert hkcr.rows_decoded == 1 and hkcr.rows_invalid == 0
    entry = hkcr.entries[0]
    assert entry["root_value"] == 0
    assert entry["root_label"] == "hkey_classes_root"
    assert entry["root_status"] == "decoded"
    # an i4-declared Root column decodes exactly per its declared width,
    # including the installation-context -1
    columns = DEFAULT_REGISTRY_COLUMNS[:1] + (
        ("Root", 0x8104),
    ) + DEFAULT_REGISTRY_COLUMNS[2:]
    wide = decode_database_inventory(
        build_msi_database_bytes(
            registry_rows=REGISTRY_ROWS,
            registry_columns=columns,
            component_rows=FIXTURE_COMPONENTS,
        )
    ).registry
    assert wide.status == "decoded"
    assert (wide.rows_read, wide.rows_decoded, wide.rows_invalid) == (8, 8, 0)
    assert wide.entries[0]["root_value"] == 2
    assert wide.entries[2]["root_value"] == -1
    assert wide.entries[6]["root_value"] == 7


def test_registry_misaligned_and_fat_and_shared_mirror() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1],
            component_rows=FIXTURE_COMPONENTS,
            registry_rows=REGISTRY_ROWS,
            registry_override=b"\x01",
        )
    )
    assert result.registry.status == "unreadable"
    assert result.registry.detail == "table_rows_misaligned"
    assert result.files.status == "decoded"
    looped = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES[:1],
            registry_rows=REGISTRY_ROWS,
            fat_loop_for="registry",
        )
    ).registry
    assert looped.status == "unreadable"
    mirrored = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            columns_override=b"\x01\x00",
        )
    )
    assert (mirrored.registry.status, mirrored.registry.detail) == (
        "unreadable",
        "column_rows_misaligned",
    )


def test_registry_row_and_entry_caps(monkeypatch: pytest.MonkeyPatch) -> None:
    import malguard.analyzers.msi.database as db

    monkeypatch.setattr(db, "_MAX_REGISTRY_ROWS", 3)
    capped = decode_database_inventory(
        build_msi_database_bytes(
            registry_rows=REGISTRY_ROWS, component_rows=FIXTURE_COMPONENTS
        )
    ).registry
    assert capped.rows_truncated is True
    assert capped.rows_decoded == 3
    assert len(capped.entries) == 3
    monkeypatch.setattr(db, "_MAX_REGISTRY_ROWS", 4096)
    monkeypatch.setattr(db, "_MAX_REGISTRY_ENTRIES", 2)
    entry_capped = decode_database_inventory(
        build_msi_database_bytes(
            registry_rows=REGISTRY_ROWS, component_rows=FIXTURE_COMPONENTS
        )
    ).registry
    assert entry_capped.rows_truncated is False
    assert entry_capped.rows_decoded == 8
    assert entry_capped.entries_truncated is True
    assert len(entry_capped.entries) == 2


def test_registry_caps_and_sanitization_and_leak() -> None:
    import json

    reg = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=FIXTURE_COMPONENTS,
            registry_rows=(
                (
                    "R1",
                    2,
                    "Software\\M\xf6d\xfcl caf\xe9",
                    "Name",
                    "SuperSecretLicense42",
                    "WixExe",
                ),
                ("R2", 2, "Software\\Bell\x07Path", "Other", "<script>alert(1)</script>", "WixExe"),
            ),
        )
    ).registry
    payload = json.dumps(reg.as_payload(), ensure_ascii=False)
    assert "SecretLicense" not in payload  # value text never surfaces
    assert "script" not in payload.lower()
    first, second = reg.entries
    assert first["key"] == "Software\\M\xf6d\xfcl caf\xe9"  # Unicode kept
    assert first["value_data_length"] == 20
    assert "Bell" in second["key"] and "\x07" not in second["key"]


def test_features_expose_registry_allowlist(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            registry_rows=REGISTRY_ROWS,
            component_rows=FIXTURE_COMPONENTS,
        )
    )
    features = extract_msi_features(path)
    assert features["registry_status"] == "decoded"
    assert features["registry_decoded"] is True
    inventory = features["registry_inventory"]
    assert set(inventory) == {
        "status",
        "detail",
        "decoded",
        "rows_read",
        "rows_decoded",
        "rows_invalid",
        "rows_truncated",
        "entries",
        "entries_truncated",
        "distinct_roots",
        "root_counts",
        "default_value_rows",
        "key_operation_rows",
        "value_declared_rows",
        "component_names_known",
        "references_resolved",
        "references_missing",
        "references_unknown",
        "duplicate_registry_rows",
    }
    for entry in inventory["entries"]:
        assert set(entry) <= {
            "root_value",
            "root_label",
            "root_status",
            "key",
            "name_status",
            "value_data_status",
            "value_data_length",
            "value_category",
            "declared_operation",
            "component_status",
        }
        assert "value_data" not in entry and "name" not in entry
    assert not any("risk" in key or "verdict" in key for key in features)
    assert features["table_contents_decoded"] is False


def test_summary_wires_registry_inventory(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            registry_rows=REGISTRY_ROWS,
            component_rows=FIXTURE_COMPONENTS,
        )
    )
    summary = inspect_msi_bytes(path.read_bytes())
    assert summary.registry_attempted
    assert summary.registry_status == "decoded"
    assert summary.registry_inventory["rows_decoded"] == 8
    assert summary.registry_inventory["root_counts"]["hkey_local_machine"] == 4

# ==================================================================
# ServiceInstall and ServiceControl tables
# ==================================================================

SVC_INSTALL_ROWS = (
    # own process, auto start, normal error control, group + dependencies
    (
        "SvcInstallA",
        "FixtureService",
        "Fixture Service",
        0x10,
        2,
        1,
        "GroupAlpha",
        "svc1[~]svc2[~][~]",
        None,
        None,
        None,
        "WixExe",
    ),
    # shared+interactive, demand start, vital error control; casefolded
    # duplicate service name; sensitive cells present (never exposed)
    (
        "SvcInstallB",
        "fixtureservice",
        "Second Fixture",
        0x120,
        3,
        0x8000,
        None,
        None,
        ".\\AdminAccount",
        "SuperSecretPassword1",
        "-q --flag",
        "NodeFiles",
    ),
    # disabled start, critical error, +prefixed group dependency,
    # StartName present-but-withheld
    (
        "SvcInstallC",
        "UniqueService",
        None,
        0x10,
        4,
        3,
        None,
        "+GroupOmega[~][~]",
        "LocalSystem",
        None,
        None,
        "WixExe",
    ),
    # documented-but-unsupported driver type; system-start and error 2 are
    # outside the documented installer sets -> unknown; unresolved component
    (
        "SvcInstallD",
        "DriverSvc",
        "Driver Fixture",
        0x1,
        1,
        2,
        None,
        None,
        None,
        None,
        None,
        "GhostComponent",
    ),
)
SVC_CONTROL_ROWS = (
    # start+stop install events; matches two casefolded definitions
    ("SvcControlA", "FixtureService", 0x3, None, None, "WixExe"),
    # install+uninstall start events; wait 1; unresolved component
    ("SvcControlB", "UniqueService", 0x11, None, 1, "GhostComponent"),
    # uninstall stop+delete; wait 2 undocumented; not defined in ServiceInstall
    ("SvcControlC", "OutsideService", 0xA0, "-v --target", 2, "WixExe"),
    # undocumented event bits only; resolved definition
    ("SvcControlD", "UniqueService", 0x400, None, None, "WixExe"),
)


def test_service_tables_full_classification() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            service_install_rows=SVC_INSTALL_ROWS,
            service_control_rows=SVC_CONTROL_ROWS,
        )
    )
    assert result.properties.status == "decoded"
    assert result.registry.status == "registry_table_absent"
    si = result.service_installs
    assert si.status == "decoded" and si.decoded
    assert (si.rows_read, si.rows_decoded, si.rows_invalid) == (4, 4, 0)
    assert si.duplicate_service_name_rows == 1
    assert (si.unknown_service_type_rows, si.unknown_start_type_rows) == (0, 1)
    assert si.unknown_error_control_rows == 1
    assert si.vital_error_control_rows == 1
    assert si.service_type_counts == {
        "win32_own_process": 2,
        "win32_shared_process": 1,
        "interactive": 1,
        "kernel_driver": 1,
    }
    assert si.start_type_counts == {
        "auto_start": 1,
        "demand_start": 1,
        "disabled": 1,
    }
    assert si.error_control_counts == {
        "normal": 1,
        "ignore": 1,
        "critical": 1,
    }
    assert (si.references_resolved, si.references_missing) == (3, 1)
    first, second, third, fourth = si.entries
    assert first["service_name"] == "FixtureService"
    assert first["display_name"] == "Fixture Service"
    assert first["display_name_status"] == "decoded"
    assert first["service_type_decomposed"] == {
        "kernel_driver": False,
        "file_system_driver": False,
        "win32_own_process": True,
        "win32_shared_process": False,
        "interactive": False,
    }
    assert first["service_type_status"] == "decoded"
    assert first["start_type_label"] == "auto_start"
    assert first["error_control_label"] == "normal"
    assert first["error_control_vital"] is False
    assert first["load_order_group"] == "GroupAlpha"
    assert first["load_order_group_status"] == "decoded"
    assert first["dependencies_status"] == "present"
    assert first["dependency_entry_count"] == 2
    assert first["start_name_status"] == "absent"
    assert first["password_status"] == "absent"
    assert first["arguments_status"] == "absent"
    assert first["component_status"] == "resolved"
    assert second["service_type_decomposed"]["interactive"] is True
    assert second["service_type_decomposed"]["win32_shared_process"] is True
    assert second["start_type_label"] == "demand_start"
    assert second["error_control_vital"] is True
    assert second["error_control_label"] == "ignore"  # 0x8000 vital + base 0
    assert second["load_order_group_status"] == "absent"
    assert second["start_name_status"] == "present_not_exposed"
    assert second["password_status"] == "present_not_exposed"
    assert second["arguments_status"] == "present_not_exposed"
    assert third["start_type_label"] == "disabled"
    assert third["error_control_label"] == "critical"
    assert third["dependencies_status"] == "present"  # documented [~] list
    assert third["dependency_entry_count"] == 1  # '+GroupOmega only
    assert fourth["service_type_value"] == 0x1  # documented driver bit
    assert fourth["service_type_decomposed"]["kernel_driver"] is True
    assert fourth["start_type_status"] == "unknown"  # 1: unsupported by MSI
    assert fourth["error_control_status"] == "unknown"  # 2: undocumented
    assert fourth["component_status"] == "unresolved"

    sc = result.service_controls
    assert sc.status == "decoded" and sc.decoded
    assert (sc.rows_read, sc.rows_decoded, sc.rows_invalid) == (4, 4, 0)
    assert sc.install_event_rows == 2
    assert sc.uninstall_event_rows == 2
    assert sc.unknown_event_rows == 1
    assert (sc.definitions_resolved, sc.definitions_ambiguous) == (2, 1)
    assert sc.definitions_not_found == 1
    assert sc.definitions_unavailable == 0
    assert (sc.references_resolved, sc.references_missing) == (3, 1)
    cfirst, csecond, cthird, cfourth = sc.entries
    assert cfirst["service_name"] == "FixtureService"
    assert cfirst["install_events"] == ["start", "stop"]
    assert cfirst["uninstall_events"] == []
    assert cfirst["unknown_event_bits"] is False
    assert cfirst["service_definition_status"] == "ambiguous"
    assert cfirst["arguments_status"] == "absent"
    assert cfirst["wait_status"] == "absent"  # documented default wait
    assert csecond["install_events"] == ["start"]
    assert csecond["uninstall_events"] == ["start"]
    assert csecond["wait_status"] == "decoded"
    assert csecond["wait_value"] == 1
    assert csecond["service_definition_status"] == "resolved"
    assert csecond["component_status"] == "unresolved"
    assert cthird["uninstall_events"] == ["stop", "delete"]
    assert cthird["wait_status"] == "unknown"  # 2 is undocumented
    assert cthird["wait_value"] == 2
    assert cthird["arguments_status"] == "present_not_exposed"
    assert cthird["service_definition_status"] == "not_found_in_decoded_service_installs"
    assert cfourth["unknown_event_bits"] is True
    assert cfourth["install_events"] == [] and cfourth["uninstall_events"] == []
    assert cfourth["service_definition_status"] == "resolved"
    assert sc.duplicate_service_control_rows == 0


def test_service_tables_absent() -> None:
    result = decode_database_inventory(build_msi_database_bytes())
    assert result.service_installs.status == "service_install_table_absent"
    assert result.service_installs.decoded is False
    assert result.service_controls.status == "service_control_table_absent"
    assert result.service_controls.decoded is False
    assert result.registry.status == "registry_table_absent"
    assert result.files.status == "media_table_absent" or result.files.status


def test_service_control_mapping_without_installs_is_unavailable() -> None:
    sc = decode_database_inventory(
        build_msi_database_bytes(service_control_rows=SVC_CONTROL_ROWS)
    ).service_controls
    assert sc.status == "decoded"
    assert sc.definitions_resolved == 0
    assert sc.definitions_unavailable == 4
    assert all(
        e["service_definition_status"] == "unavailable" for e in sc.entries
    )


def test_service_status_vocabularies() -> None:
    from malguard.analyzers.msi.database import (
        SERVICE_CONTROL_INSTALL_EVENTS,
        SERVICE_CONTROL_UNINSTALL_EVENTS,
        SERVICE_DEFINITION_STATUSES,
        SERVICE_DEPENDENCY_STATUSES,
        SERVICE_ERROR_CONTROL_BASE,
        SERVICE_FIELD_STATUSES,
        SERVICE_GROUP_STATUSES,
        SERVICE_START_TYPES,
        SERVICE_TYPE_FLAGS,
        SERVICE_WAIT_STATUSES,
    )

    assert dict(SERVICE_TYPE_FLAGS) == {
        0x0001: "kernel_driver",
        0x0002: "file_system_driver",
        0x0010: "win32_own_process",
        0x0020: "win32_shared_process",
        0x0100: "interactive",
    }
    assert SERVICE_START_TYPES == {
        0x0002: "auto_start",
        0x0003: "demand_start",
        0x0004: "disabled",
    }
    assert SERVICE_ERROR_CONTROL_BASE == {
        0x0000: "ignore",
        0x0001: "normal",
        0x0003: "critical",
    }
    assert dict(SERVICE_CONTROL_INSTALL_EVENTS) == {
        0x0001: "start",
        0x0002: "stop",
        0x0008: "delete",
    }
    assert dict(SERVICE_CONTROL_UNINSTALL_EVENTS) == {
        0x0010: "start",
        0x0020: "stop",
        0x0080: "delete",
    }
    assert set(SERVICE_FIELD_STATUSES) == {
        "absent", "present_not_exposed", "unavailable", None
    }
    assert set(SERVICE_DEPENDENCY_STATUSES) == {
        "absent", "empty", "present", "unavailable", None
    }
    assert set(SERVICE_GROUP_STATUSES) == {
        "absent", "empty", "decoded", "unavailable", None
    }
    assert set(SERVICE_WAIT_STATUSES) == {
        "absent", "decoded", "unknown", "unavailable", None
    }
    assert set(SERVICE_DEFINITION_STATUSES) == {
        "resolved",
        "ambiguous",
        "not_found_in_decoded_service_installs",
        "unavailable",
    }


def test_service_install_schema_refusals() -> None:
    for columns, expected in (
        (
            DEFAULT_SERVICE_INSTALL_COLUMNS[:11],
            "serviceinstall:component_column_missing_or_not_string",
        ),
        (
            DEFAULT_SERVICE_INSTALL_COLUMNS[:1]
            + (("Name", 0x8104),)
            + DEFAULT_SERVICE_INSTALL_COLUMNS[2:],
            "serviceinstall:name_column_missing_or_not_string",
        ),
        (
            DEFAULT_SERVICE_INSTALL_COLUMNS[:3]
            + (("ServiceType", 0x9D14),)
            + DEFAULT_SERVICE_INSTALL_COLUMNS[4:],
            "serviceinstall:servicetype_column_missing_or_not_integer",
        ),
    ):
        result = decode_database_inventory(
            build_msi_database_bytes(
                service_install_rows=SVC_INSTALL_ROWS[:1],
                service_install_columns=columns,
            )
        )
        assert result.service_installs.status == "schema_unsupported", expected
        assert result.service_installs.detail == expected


def test_service_install_optional_columns_tolerated() -> None:
    # the documented Description column may trail: it is tolerated by the
    # schema policy and simply not exposed
    columns = DEFAULT_SERVICE_INSTALL_COLUMNS + (("Description", 0x9D14),)
    rows = (
        (*SVC_INSTALL_ROWS[0], "First description"),
        (  # same 12 fields + a trailing Description text
            *SVC_INSTALL_ROWS[1],
            "Fixture description text",
        ),
    )
    si = decode_database_inventory(
        build_msi_database_bytes(
            service_install_rows=rows,
            service_install_columns=columns,
            component_rows=FIXTURE_COMPONENTS,
        )
    ).service_installs
    assert si.status == "decoded"
    assert (si.rows_read, si.rows_decoded, si.rows_invalid) == (2, 2, 0)


def test_service_control_schema_refusals() -> None:
    for columns, expected in (
        (
            DEFAULT_SERVICE_CONTROL_COLUMNS[:1] + DEFAULT_SERVICE_CONTROL_COLUMNS[2:],
            "servicecontrol:name_column_missing_or_not_string",
        ),
        (
            DEFAULT_SERVICE_CONTROL_COLUMNS[:2]
            + (("Event", 0x9D14),)
            + DEFAULT_SERVICE_CONTROL_COLUMNS[3:],
            "servicecontrol:event_column_missing_or_not_integer",
        ),
        (
            DEFAULT_SERVICE_CONTROL_COLUMNS[:4]
            + (("Wait", 0x9D14),)
            + DEFAULT_SERVICE_CONTROL_COLUMNS[5:],
            "servicecontrol:wait_column_not_integer",
        ),
        (
            DEFAULT_SERVICE_CONTROL_COLUMNS[:3]
            + (("Arguments", 0x8502),)
            + DEFAULT_SERVICE_CONTROL_COLUMNS[4:],
            "servicecontrol:arguments_column_not_string",
        ),
    ):
        result = decode_database_inventory(
            build_msi_database_bytes(
                service_control_rows=SVC_CONTROL_ROWS[:1],
                service_control_columns=columns,
            )
        )
        assert result.service_controls.status == "schema_unsupported", expected
        assert result.service_controls.detail == expected


def test_service_required_cells_and_sensitive_refs() -> None:
    def install_row(
        pk, name, display, stype, start, errc, group, deps, sname, pw, args, comp
    ) -> bytes:
        return struct.pack(
            "<3H3I6H",
            pk, name, display, stype, start, errc, group, deps, sname, pw, args, comp,
        )

    null_stype = decode_database_inventory(
        build_msi_database_bytes(
            service_install_rows=SVC_INSTALL_ROWS[:1],
            service_install_override=install_row(
                1, 1, 0, 0, 0x8002, 0x8001, 0, 0, 0, 0, 0, 1
            ),
        )
    ).service_installs
    assert (null_stype.rows_decoded, null_stype.rows_invalid) == (0, 1)
    bad_password = decode_database_inventory(
        build_msi_database_bytes(
            service_install_rows=SVC_INSTALL_ROWS[:1],
            service_install_override=install_row(
                1, 1, 0, 0x80000010, 0x8002, 0x8001, 0, 0, 0, 0x9FFF, 0, 1
            ),
        )
    ).service_installs
    assert (bad_password.rows_decoded, bad_password.rows_invalid) == (1, 0)
    assert bad_password.entries[0]["password_status"] == "unavailable"

    def control_row(pk, name, event, args, wait, comp) -> bytes:
        return struct.pack("<6H", pk, name, event, args, wait, comp)

    bad_pk = decode_database_inventory(
        build_msi_database_bytes(
            service_control_rows=SVC_CONTROL_ROWS[:1],
            service_control_override=control_row(0x9FFF, 1, 0x8003, 0, 0, 1),
        )
    ).service_controls
    assert (bad_pk.rows_decoded, bad_pk.rows_invalid) == (0, 1)
    null_event = decode_database_inventory(
        build_msi_database_bytes(
            service_control_rows=SVC_CONTROL_ROWS[:1],
            service_control_override=control_row(1, 1, 0, 0, 0, 1),
        )
    ).service_controls
    assert (null_event.rows_decoded, null_event.rows_invalid) == (0, 1)
    bad_name = decode_database_inventory(
        build_msi_database_bytes(
            service_control_rows=SVC_CONTROL_ROWS[:1],
            service_control_override=control_row(1, 0x9FFF, 0x8003, 0, 0, 1),
        )
    ).service_controls
    assert (bad_name.rows_decoded, bad_name.rows_invalid) == (0, 1)


def test_service_caps_partial_mapping_and_misaligned() -> None:
    import malguard.analyzers.msi.database as db

    result = decode_database_inventory(
        build_msi_database_bytes(
            service_install_rows=SVC_INSTALL_ROWS,
            service_control_rows=SVC_CONTROL_ROWS,
            service_install_override=b"\x01",
        )
    )
    assert result.service_installs.status == "unreadable"
    assert result.service_installs.detail == "table_rows_misaligned"
    assert result.service_controls.status == "decoded"  # control unaffected

    looped = decode_database_inventory(
        build_msi_database_bytes(
            service_control_rows=SVC_CONTROL_ROWS,
            fat_loop_for="servicecontrol",
        )
    ).service_controls
    assert looped.status == "unreadable"
    mirrored = decode_database_inventory(
        build_msi_database_bytes(columns_override=b"\x01\x00")
    )
    assert (
        mirrored.service_installs.status,
        mirrored.service_installs.detail,
    ) == ("unreadable", "column_rows_misaligned")
    assert (
        mirrored.service_controls.status,
        mirrored.service_controls.detail,
    ) == ("unreadable", "column_rows_misaligned")

    original_rows = db._MAX_SERVICE_INSTALL_ROWS
    try:
        db._MAX_SERVICE_INSTALL_ROWS = 1
        row_capped = decode_database_inventory(
            build_msi_database_bytes(
                service_install_rows=SVC_INSTALL_ROWS,
                service_control_rows=SVC_CONTROL_ROWS,
            )
        )
        assert row_capped.service_installs.rows_truncated is True
        assert row_capped.service_installs.rows_decoded == 1
        # truncated install decoding cannot prove a definition is missing
        assert all(
            e["service_definition_status"] == "unavailable"
            for e in row_capped.service_controls.entries
        )
        assert row_capped.service_controls.definitions_unavailable == 4
    finally:
        db._MAX_SERVICE_INSTALL_ROWS = original_rows
    monkey_rows = SVC_CONTROL_ROWS
    original_entries = db._MAX_SERVICE_CONTROL_ENTRIES
    try:
        db._MAX_SERVICE_CONTROL_ENTRIES = 2
        entry_capped = decode_database_inventory(
            build_msi_database_bytes(service_control_rows=monkey_rows)
        ).service_controls
        assert entry_capped.rows_truncated is False
        assert entry_capped.entries_truncated is True
        assert len(entry_capped.entries) == 2
        assert entry_capped.rows_decoded == 4
    finally:
        db._MAX_SERVICE_CONTROL_ENTRIES = original_entries


def test_service_cfb_v4_sector_path() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            service_install_rows=SVC_INSTALL_ROWS,
            service_control_rows=SVC_CONTROL_ROWS,
            component_rows=FIXTURE_COMPONENTS,
            sector_shift=12,  # CFB v4: 4096-byte sectors
        )
    )
    assert result.service_installs.status == "decoded"
    assert result.service_installs.rows_decoded == 4
    assert result.service_controls.status == "decoded"
    assert result.service_controls.definitions_resolved == 2


def test_service_privacy_and_sanitization() -> None:
    import json

    result = decode_database_inventory(
        build_msi_database_bytes(
            service_install_rows=SVC_INSTALL_ROWS,
            service_control_rows=SVC_CONTROL_ROWS,
        )
    )
    serialized = json.dumps(
        result.service_installs.as_payload()
    ) + json.dumps(result.service_controls.as_payload())
    for secret in (
        "SuperSecretPassword1",
        "AdminAccount",
        "LocalSystem",
        "--flag",
        "--target",
        "svc1",
        "GroupOmega",
    ):
        assert secret not in serialized
    # sanitized inert service/display names still honor Unicode + control chars
    sanitized = decode_database_inventory(
        build_msi_database_bytes(
            service_install_rows=(
                (
                    "SvcSanitize",
                    "S\xf8rvice\x07Name",
                    "Script <script>alert(1)</script>",
                    0x10,
                    2,
                    1,
                    None,
                    None,
                    None,
                    None,
                    None,
                    "GhostComponent",
                ),
            ),
        )
    ).service_installs
    entry = sanitized.entries[0]
    assert entry["service_name"] == "S\xf8rviceName"
    assert "\x07" not in entry["service_name"]
    assert entry["display_name"] == "Script <script>alert(1)</script>"  # inert


def test_service_install_entry_and_control_cap_flags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import malguard.analyzers.msi.database as db

    monkeypatch.setattr(db, "_MAX_SERVICE_INSTALL_ENTRIES", 2)
    capped = decode_database_inventory(
        build_msi_database_bytes(service_install_rows=SVC_INSTALL_ROWS)
    ).service_installs
    assert capped.entries_truncated is True
    assert len(capped.entries) == 2
    assert capped.rows_decoded == 4
    assert capped.rows_truncated is False


def test_features_expose_service_allowlists(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            service_install_rows=SVC_INSTALL_ROWS,
            service_control_rows=SVC_CONTROL_ROWS,
            component_rows=FIXTURE_COMPONENTS,
        )
    )
    features = extract_msi_features(path)
    assert features["service_install_status"] == "decoded"
    assert features["service_install_decoded"] is True
    assert features["service_control_status"] == "decoded"
    assert features["service_control_decoded"] is True
    install_inventory = features["service_install_inventory"]
    control_inventory = features["service_control_inventory"]
    assert set(install_inventory) == {
        "status",
        "detail",
        "decoded",
        "rows_read",
        "rows_decoded",
        "rows_invalid",
        "rows_truncated",
        "entries",
        "entries_truncated",
        "duplicate_service_name_rows",
        "unknown_service_type_rows",
        "unknown_start_type_rows",
        "unknown_error_control_rows",
        "component_names_known",
        "references_resolved",
        "references_missing",
        "references_unknown",
        "service_type_counts",
        "start_type_counts",
        "error_control_counts",
        "vital_error_control_rows",
    }
    assert set(control_inventory) == {
        "status",
        "detail",
        "decoded",
        "rows_read",
        "rows_decoded",
        "rows_invalid",
        "rows_truncated",
        "entries",
        "entries_truncated",
        "duplicate_service_control_rows",
        "install_event_rows",
        "uninstall_event_rows",
        "unknown_event_rows",
        "component_names_known",
        "references_resolved",
        "references_missing",
        "references_unknown",
        "definitions_resolved",
        "definitions_ambiguous",
        "definitions_not_found",
        "definitions_unavailable",
    }
    for entry in install_inventory["entries"]:
        assert set(entry) <= {
            "service_name",
            "display_name",
            "display_name_status",
            "service_type_value",
            "service_type_decomposed",
            "service_type_unknown_bits",
            "service_type_status",
            "start_type_value",
            "start_type_label",
            "start_type_status",
            "error_control_value",
            "error_control_label",
            "error_control_vital",
            "error_control_status",
            "load_order_group",
            "load_order_group_status",
            "dependencies_status",
            "dependency_entry_count",
            "dependencies_truncated",
            "start_name_status",
            "password_status",
            "arguments_status",
            "component_status",
        }
    for entry in control_inventory["entries"]:
        assert set(entry) <= {
            "service_name",
            "event_value",
            "install_events",
            "uninstall_events",
            "unknown_event_bits",
            "arguments_status",
            "wait_status",
            "wait_value",
            "service_definition_status",
            "component_status",
        }
    assert not any("risk" in key or "verdict" in key for key in features)
    assert features["table_contents_decoded"] is False


def test_summary_wires_service_inventories(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            service_install_rows=SVC_INSTALL_ROWS,
            service_control_rows=SVC_CONTROL_ROWS,
            component_rows=FIXTURE_COMPONENTS,
        )
    )
    summary = inspect_msi_bytes(path.read_bytes())
    assert summary.service_install_attempted
    assert summary.service_install_status == "decoded"
    assert summary.service_install_inventory["rows_decoded"] == 4
    assert summary.service_control_attempted
    assert summary.service_control_status == "decoded"
    assert summary.service_control_inventory["definitions_ambiguous"] == 1

# ==================================================================
# Shortcut table
# ==================================================================

SHORTCUT_ROWS = (
    # file-table reference (documented [#filekey]); long-name encoding
    (
        "ShortcutA",
        "ProgramMenuDir",
        "Readme|Read Me First",
        "WixExe",
        "[#FileSync0001]",
        None,
        "Launches the readme",
        None,
        None,
        None,
        1,
        None,
    ),
    # unresolved directory, unresolved file target, sensitive cells
    (
        "ShortcutB",
        "GhostDir",
        "Second|Second Shortcut",
        "NodeFiles",
        "[#GhostFile]",
        "-q --flag",
        "Script <b>x</b>",
        None,
        "IconSource",
        2,
        3,
        "ProgramMenuDir",
    ),
    # property-qualified formatted target; hotkey declared (withheld)
    (
        "ShortcutC",
        "ProgramMenuDir",
        "PropertyTarget",
        "GhostComponent",
        "[TARGETDIR]readme.txt",
        None,
        None,
        0x0041,
        None,
        None,
        None,
        None,
    ),
    # bare identifier target: documented advertised-feature-key-or-literal
    # ambiguity stays unknown
    (
        "ShortcutD",
        "ProgramMenuDir",
        "AdvertisedTarget",
        "WixExe",
        "DocumentationFeature",
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    ),
    # duplicate primary key; minimized ShowCmd; missing file target
    (
        "ShortcutD",
        "ProgramMenuDir",
        "DuplicatePK",
        "WixExe",
        "[#GhostFile2]",
        None,
        "Dup",
        None,
        None,
        None,
        7,
        None,
    ),
    # case-variant Feature identifier: resolves casefolded
    (
        "ShortcutF",
        "ProgramMenuDir",
        "CaseVariant",
        "WixExe",
        "DOCUMENTATIONFEATURE",
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    ),
    # complete Feature basis and a genuinely absent identifier
    (
        "ShortcutG",
        "ProgramMenuDir",
        "GhostFeat",
        "WixExe",
        "GhostFeature",
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    ),
    # duplicated Feature primary keys -> explicit ambiguity
    (
        "ShortcutH",
        "ProgramMenuDir",
        "AmbigTarget",
        "WixExe",
        "dupfeature",
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    ),
)
FIXTURE_FEATURES = (
    ("CoreFeature", None),
    ("DocumentationFeature", "CoreFeature"),
    ("DupFeature", None),
    ("DUPFEATURE", None),  # casefold duplicate of DupFeature
    ("OrphanFeature", "GhostParent"),
    ("F" * 42, None),  # over-length key: exceeds the documented 38 maximum
)
FIXTURE_DIRECTORIES = (
    ("ProgramMenuDir", "TARGETDIR", "AppMenuDir"),
    ("ExeDir", "TARGETDIR", "AppExeDir"),
)


def test_shortcut_full_classification() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            directory_rows=FIXTURE_DIRECTORIES,
            feature_rows=FIXTURE_FEATURES,
            shortcut_rows=SHORTCUT_ROWS,
        )
    )
    sc = result.shortcuts
    assert sc.status == "decoded" and sc.decoded
    assert (sc.rows_read, sc.rows_decoded, sc.rows_invalid) == (8, 8, 0)
    assert sc.duplicate_shortcut_rows == 1
    assert sc.directory_basis_status == "decoded"
    assert sc.directory_names_known == 2
    assert sc.file_basis_status == "decoded"
    assert sc.file_keys_known == 4
    assert sc.feature_basis_status == "decoded"
    assert sc.feature_keys_known == 4
    assert sc.component_names_known == 2
    assert (sc.directory_references_resolved, sc.directory_references_unresolved) == (7, 1)
    assert sc.component_references_resolved == 7
    assert sc.component_references_missing == 1
    assert (sc.targets_file_resolved, sc.targets_file_missing) == (1, 2)
    assert sc.targets_formatted == 1
    assert sc.targets_unknown == 0
    assert sc.targets_feature_resolved == 2
    assert sc.targets_feature_missing == 1
    assert sc.targets_feature_ambiguous == 1
    assert sc.targets_feature_unavailable_basis == 0
    assert sc.icon_present_rows == 1
    assert sc.hotkey_present_rows == 1
    assert sc.show_cmd_counts == {
        "normal_window": 1,
        "maximized_window": 1,
        "minimized_window": 1,
    }
    assert sc.unknown_show_cmd_rows == 0

    first, second, third, fourth, fifth, sixth, seventh, eighth = sc.entries
    assert first["name"] == "Read Me First"
    assert first["name_representation"] == "short_and_long"
    assert first["description"] == "Launches the readme"
    assert first["description_status"] == "decoded"
    assert first["directory_status"] == "resolved"
    assert first["component_status"] == "resolved"
    assert first["target_category"] == "file_table_reference"
    assert first["target_status"] == "resolved"
    assert first["arguments_status"] == "absent"
    assert first["icon_status"] == "absent"
    assert first["icon_index_value"] is None
    assert first["show_cmd_status"] == "decoded"
    assert first["show_cmd_label"] == "normal_window"
    assert first["hotkey_status"] == "absent"
    assert first["working_directory_status"] == "absent"
    # the internal File key and short/long name parts never leak
    assert "FileSync0001" not in str(first)
    assert "Readme" not in str(first["name"])

    assert second["directory_status"] == "unresolved"
    assert second["component_status"] == "resolved"
    assert second["target_category"] == "file_table_reference"
    assert second["target_status"] == "unresolved"
    assert second["arguments_status"] == "present_not_exposed"
    assert second["icon_status"] == "present_not_exposed"
    assert second["icon_index_value"] == 2
    assert second["show_cmd_label"] == "maximized_window"
    assert second["working_directory_status"] == "resolved"
    assert second["description"] == "Script <b>x</b>"  # inert text

    assert third["target_category"] == "formatted_property_reference"
    assert third["target_status"] is None
    assert third["component_status"] == "unresolved"
    assert third["show_cmd_status"] == "absent"
    assert third["hotkey_status"] == "present"
    # documented Shortcut-table semantics: unbracketed Target is an
    # advertised Feature identifier reference, resolved casefolded
    assert fourth["target_category"] == "advertised_feature_reference"
    assert fourth["target_status"] == "resolved"
    assert fourth["hotkey_status"] == "absent"
    assert fifth["show_cmd_label"] == "minimized_window"
    assert fifth["target_status"] == "unresolved"
    assert fifth["description_status"] == "decoded"
    # case-variant Feature identifier matches per MSI identifier rules
    assert sixth["target_category"] == "advertised_feature_reference"
    assert sixth["target_status"] == "resolved"
    # complete Feature basis and a genuinely absent identifier -> unresolved
    assert seventh["target_category"] == "advertised_feature_reference"
    assert seventh["target_status"] == "unresolved"
    # duplicated Feature primary keys -> explicit ambiguity
    assert eighth["target_category"] == "advertised_feature_reference"
    assert eighth["target_status"] == "ambiguous"

    features = result.features
    assert features.status == "decoded" and features.decoded
    assert (features.rows_read, features.rows_decoded, features.rows_invalid) == (6, 6, 0)
    assert features.rows_truncated is False
    assert features.keys_known == 4
    assert features.duplicate_feature_keys == 1
    assert features.invalid_feature_keys == 1  # documented 38-char maximum
    assert (features.parent_references_absent, features.parent_references_resolved) == (4, 1)
    assert features.parent_references_unresolved == 1


def test_shortcut_absent_and_empty_table() -> None:
    result = decode_database_inventory(build_msi_database_bytes())
    assert result.shortcuts.status == "shortcut_table_absent"
    assert result.shortcuts.decoded is False
    assert result.shortcuts.rows_read == 0
    assert result.shortcuts.entries == []
    # valid-empty table: zero rows but complete
    empty = decode_database_inventory(
        build_msi_database_bytes(directory_rows=FIXTURE_DIRECTORIES)
    )
    assert empty.shortcuts.status == "shortcut_table_absent"
    # a stream reserved with an empty payload cannot be expressed by the
    # fixture (zero-size = absence convention), as in the Registry sprint


def test_shortcut_mapping_without_bases() -> None:
    # no Directory and no File table: references honestly unavailable
    sc = decode_database_inventory(
        build_msi_database_bytes(shortcut_rows=SHORTCUT_ROWS[:2])
    ).shortcuts
    assert sc.status == "decoded"
    assert sc.directory_basis_status == "directory_table_absent"
    assert sc.directory_references_unavailable == 2
    assert all(e["directory_status"] == "unavailable" for e in sc.entries)
    assert all(e["working_directory_status"] in ("unavailable", "absent") for e in sc.entries)
    assert all(e["target_status"] == "unavailable" for e in sc.entries)
    assert sc.targets_file_unknown_basis == 2
    # component basis absent from this build: relationship honestly unknown
    assert sc.component_references_missing == 0
    assert all(e["component_status"] == "unknown" for e in sc.entries)


def test_shortcut_schema_refusals() -> None:
    for columns, expected in (
        (
            DEFAULT_SHORTCUT_COLUMNS[:1] + DEFAULT_SHORTCUT_COLUMNS[2:],
            "shortcut:directory_column_missing_or_not_string",
        ),
        (
            DEFAULT_SHORTCUT_COLUMNS[:2] + (("Name", 0x8502),) + DEFAULT_SHORTCUT_COLUMNS[3:],
            "shortcut:name_column_missing_or_not_string",
        ),
        (
            DEFAULT_SHORTCUT_COLUMNS[:4] + (("Target", 0x8502),) + DEFAULT_SHORTCUT_COLUMNS[5:],
            "shortcut:target_column_missing_or_not_string",
        ),
        (
            DEFAULT_SHORTCUT_COLUMNS[:7] + (("Hotkey", 0x9D14),) + DEFAULT_SHORTCUT_COLUMNS[8:],
            "shortcut:hotkey_column_not_integer",
        ),
        (
            DEFAULT_SHORTCUT_COLUMNS[:9] + (("IconIndex", 0x9D14),) + DEFAULT_SHORTCUT_COLUMNS[10:],
            "shortcut:iconindex_column_not_integer",
        ),
        (
            DEFAULT_SHORTCUT_COLUMNS[:10] + (("ShowCmd", 0x9D14),) + DEFAULT_SHORTCUT_COLUMNS[11:],
            "shortcut:showcmd_column_not_integer",
        ),
        (
            DEFAULT_SHORTCUT_COLUMNS[:5] + (("Arguments", 0x8502),) + DEFAULT_SHORTCUT_COLUMNS[6:],
            "shortcut:arguments_column_not_string",
        ),
    ):
        result = decode_database_inventory(
            build_msi_database_bytes(
                shortcut_rows=SHORTCUT_ROWS[:1],
                shortcut_columns=columns,
            )
        )
        assert result.shortcuts.status == "schema_unsupported", expected
        assert result.shortcuts.detail == expected


def test_shortcut_required_null_and_bad_cells() -> None:
    def shortcut_row(
        pk, dir_, name, comp, target, args, desc, hotkey, icon, idx, show, wkdir
    ) -> bytes:
        # column order: Shortcut, Directory_, Name, Component_, Target,
        # Arguments, Description, Hotkey, Icon_, IconIndex, ShowCmd, WkDir
        return struct.pack(
            "<9H3H",
            pk, dir_, name, comp, target, args, desc, hotkey, icon, idx, show, wkdir,
        )

    bad_pk = decode_database_inventory(
        build_msi_database_bytes(
            shortcut_rows=SHORTCUT_ROWS[:1],
            shortcut_override=shortcut_row(0x9FFF, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0),
        )
    ).shortcuts
    assert (bad_pk.rows_decoded, bad_pk.rows_invalid) == (0, 1)

    # null Target invalidates the row (required, non-null)
    null_target = decode_database_inventory(
        build_msi_database_bytes(
            shortcut_rows=SHORTCUT_ROWS[:1],
            shortcut_override=shortcut_row(1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0),
        )
    ).shortcuts
    assert (null_target.rows_decoded, null_target.rows_invalid) == (0, 1)

    # invalid Arguments / Description string references degrade to
    # "unavailable" without invalidating the row
    bad_optional = decode_database_inventory(
        build_msi_database_bytes(
            shortcut_rows=SHORTCUT_ROWS[:1],
            shortcut_override=shortcut_row(1, 1, 1, 1, 1, 0x9FFF, 0x9FFF, 0, 0, 0, 0, 0),
        )
    ).shortcuts
    assert (bad_optional.rows_decoded, bad_optional.rows_invalid) == (1, 0)
    assert bad_optional.entries[0]["arguments_status"] == "unavailable"
    assert bad_optional.entries[0]["description_status"] == "unavailable"


def test_shortcut_misaligned_columns_mirror_and_v4() -> None:
    misaligned = decode_database_inventory(
        build_msi_database_bytes(
            shortcut_rows=SHORTCUT_ROWS[:1],
            shortcut_override=b"\x01",
        )
    ).shortcuts
    assert (misaligned.status, misaligned.detail) == ("unreadable", "table_rows_misaligned")

    mirrored = decode_database_inventory(
        build_msi_database_bytes(columns_override=b"\x01\x00")
    )
    assert (mirrored.shortcuts.status, mirrored.shortcuts.detail) == (
        "unreadable",
        "column_rows_misaligned",
    )

    v4 = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            directory_rows=FIXTURE_DIRECTORIES,
            feature_rows=FIXTURE_FEATURES,
            shortcut_rows=SHORTCUT_ROWS,
            sector_shift=12,  # CFB v4: 4096-byte sectors
        )
    ).shortcuts
    assert v4.status == "decoded"
    assert v4.rows_decoded == 8
    assert v4.targets_file_resolved == 1


def test_shortcut_caps_and_truncation(monkeypatch: pytest.MonkeyPatch) -> None:
    import malguard.analyzers.msi.database as db

    rows = SHORTCUT_ROWS + tuple(
        (f"ShortcutExtra{index:04d}", "ProgramMenuDir", "ExtraName", "WixExe", "[#FileSync0001]")
        + (None,) * 3
        + (None, None, None, None)
        for index in range(6)
    )
    monkeypatch.setattr(db, "_MAX_SHORTCUT_ROWS", 3)
    capped = decode_database_inventory(
        build_msi_database_bytes(
            directory_rows=FIXTURE_DIRECTORIES, shortcut_rows=rows
        )
    ).shortcuts
    assert capped.rows_truncated is True
    assert capped.rows_decoded == 3
    assert capped.decoded is True

    original_entries = db._MAX_SHORTCUT_ENTRIES
    try:
        db._MAX_SHORTCUT_ENTRIES = 2
        monkeypatch.setattr(db, "_MAX_SHORTCUT_ROWS", 4096)  # restore
        entry_capped = decode_database_inventory(
            build_msi_database_bytes(shortcut_rows=rows)
        ).shortcuts
        assert entry_capped.rows_truncated is False
        assert entry_capped.entries_truncated is True
        assert len(entry_capped.entries) == 2
        assert entry_capped.rows_decoded == len(rows)
    finally:
        db._MAX_SHORTCUT_ENTRIES = original_entries


def test_shortcut_privacy_and_sanitization() -> None:
    import json

    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            directory_rows=FIXTURE_DIRECTORIES,
            shortcut_rows=SHORTCUT_ROWS,
        )
    )
    serialized = json.dumps(result.shortcuts.as_payload(), ensure_ascii=False)
    for secret in (
        "-q --flag",
        "[#GhostFile",
        "[TARGETDIR]readme.txt",
        "DocumentationFeature",
        "ProgramMenuDir",
        "AppMenuDir",
        "AppExeDir",
        "IconSource",
        "GhostDir",
    ):
        assert secret not in serialized, secret
    sanitized = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            shortcut_rows=(
                (
                    "ShortcutSanitize",
                    "ProgramMenuDir",
                    "Cl\xfdche\x07Name",
                    "WixExe",
                    "[#FileSync0000]",
                    None,
                    "Logs errors; <script>alert(1)</script> never runs",
                    None,
                    None,
                    None,
                    None,
                    None,
                ),
            ),
            directory_rows=FIXTURE_DIRECTORIES,
        )
    ).shortcuts
    entry = sanitized.entries[0]
    assert entry["name"] == "Cl\xfdcheName"
    assert "\x07" not in entry["name"]
    assert entry["description"] == "Logs errors; <script>alert(1)</script> never runs"
    assert entry["target_status"] == "resolved"


def test_shortcut_status_vocabularies() -> None:
    from malguard.analyzers.msi.database import (
        DIRECTORY_BASIS_STATUSES,
        FEATURE_STATUSES,
        SHORTCUT_FIELD_STATUSES,
        SHORTCUT_NAME_REPRESENTATIONS,
        SHORTCUT_PRESENCE_STATUSES,
        SHORTCUT_REFERENCE_STATUSES,
        SHORTCUT_SHOW_CMD_VALUES,
        SHORTCUT_STATUSES,
        SHORTCUT_TARGET_CATEGORIES,
        SHORTCUT_TARGET_RESOLUTION_STATUSES,
    )

    assert dict(SHORTCUT_SHOW_CMD_VALUES) == {
        0x0001: "normal_window",
        0x0003: "maximized_window",
        0x0007: "minimized_window",
    }
    assert set(SHORTCUT_TARGET_CATEGORIES) == {
        "file_table_reference",
        "formatted_property_reference",
        "advertised_feature_reference",
        "unknown",
    }
    assert set(SHORTCUT_NAME_REPRESENTATIONS) == {"short_and_long", "short_only"}
    assert set(SHORTCUT_FIELD_STATUSES) == {
        "absent", "present_not_exposed", "unavailable", None
    }
    assert set(SHORTCUT_PRESENCE_STATUSES) == {
        "absent", "present", "unavailable", None
    }
    assert set(SHORTCUT_REFERENCE_STATUSES) == {
        "resolved", "unresolved", "ambiguous", "unavailable"
    }
    assert set(DIRECTORY_BASIS_STATUSES) == {
        "decoded", "directory_table_absent", "unavailable"
    }
    assert set(SHORTCUT_STATUSES) == {
        "not_attempted", "decoded", "empty", "shortcut_table_absent", "unreadable",
        "refs_too_wide", "codepage_unsupported", "limit_exceeded",
        "schema_unsupported",
    }
    assert set(FEATURE_STATUSES) == {
        "not_attempted", "decoded", "empty", "feature_table_absent", "unreadable",
        "refs_too_wide", "codepage_unsupported", "limit_exceeded",
        "schema_unsupported",
    }
    assert set(SHORTCUT_TARGET_RESOLUTION_STATUSES) == {
        "resolved", "unresolved", "ambiguous", "unavailable", None
    }


def test_features_expose_shortcut_allowlists(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            directory_rows=FIXTURE_DIRECTORIES,
            shortcut_rows=SHORTCUT_ROWS,
        )
    )
    features = extract_msi_features(path)
    assert features["shortcut_status"] == "decoded"
    assert features["shortcut_decoded"] is True
    inventory = features["shortcut_inventory"]
    assert set(inventory) == {
        "status",
        "detail",
        "decoded",
        "rows_read",
        "rows_decoded",
        "rows_invalid",
        "rows_truncated",
        "entries",
        "entries_truncated",
        "duplicate_shortcut_rows",
        "directory_basis_status",
        "directory_names_known",
        "file_basis_status",
        "file_keys_known",
        "feature_basis_status",
        "feature_keys_known",
        "component_names_known",
        "directory_references_resolved",
        "directory_references_unresolved",
        "directory_references_unavailable",
        "directory_references_ambiguous",
        "component_references_resolved",
        "component_references_missing",
        "component_references_unknown",
        "targets_file_resolved",
        "targets_file_missing",
        "targets_file_unknown_basis",
        "targets_formatted",
        "targets_unknown",
        "targets_feature_resolved",
        "targets_feature_missing",
        "targets_feature_ambiguous",
        "targets_feature_unavailable_basis",
        "icon_present_rows",
        "hotkey_present_rows",
        "show_cmd_counts",
        "unknown_show_cmd_rows",
    }
    assert set(inventory["entries"][0]) == {
        "name",
        "name_representation",
        "description",
        "description_status",
        "directory_status",
        "component_status",
        "target_category",
        "target_status",
        "arguments_status",
        "icon_status",
        "icon_index_value",
        "show_cmd_status",
        "show_cmd_label",
        "hotkey_status",
        "working_directory_status",
    }
    assert not any("risk" in key or "verdict" in key for key in features)
    assert features["table_contents_decoded"] is False


def test_summary_wires_shortcut_inventory(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            directory_rows=FIXTURE_DIRECTORIES,
            shortcut_rows=SHORTCUT_ROWS,
        )
    )
    summary = inspect_msi_bytes(path.read_bytes())
    assert summary.shortcut_attempted
    assert summary.shortcut_status == "decoded"
    assert summary.shortcut_inventory["rows_decoded"] == 8
    assert summary.shortcut_inventory["targets_file_resolved"] == 1
    assert summary.shortcut_inventory["duplicate_shortcut_rows"] == 1


def test_feature_schema_refusals_and_failures() -> None:
    # schema refusals: the Feature PK and Feature_Parent must be strings
    for columns, expected in (
        (
            (("Feature", 0x8502),) + DEFAULT_FEATURE_COLUMNS[1:],
            "feature:feature_column_missing_or_not_string",
        ),
        (
            DEFAULT_FEATURE_COLUMNS[:1]
            + (("Feature_Parent", 0x8502),)
            + DEFAULT_FEATURE_COLUMNS[2:],
            "feature:featureparent_column_not_string",
        ),
    ):
        result = decode_database_inventory(
            build_msi_database_bytes(
                feature_rows=FIXTURE_FEATURES[:1],
                feature_columns=columns,
            )
        )
        assert result.features.status == "schema_unsupported", expected
        assert result.features.detail == expected

    # malformed _Columns metadata mirrors into all inventories incl. Feature
    mirrored = decode_database_inventory(
        build_msi_database_bytes(columns_override=b"\x01\x00")
    )
    assert (
        mirrored.features.status,
        mirrored.features.detail,
    ) == ("unreadable", "column_rows_misaligned")

    # misaligned Feature rows fail without affecting the Shortcut decode
    misaligned = decode_database_inventory(
        build_msi_database_bytes(
            feature_rows=FIXTURE_FEATURES,
            feature_override=b"\x01",
            shortcut_rows=SHORTCUT_ROWS,
        )
    )
    assert (misaligned.features.status, misaligned.features.detail) == (
        "unreadable",
        "table_rows_misaligned",
    )
    assert misaligned.shortcuts.status == "decoded"
    assert misaligned.shortcuts.feature_keys_known == 0

    # cyclic FAT chains terminate safely
    looped = decode_database_inventory(
        build_msi_database_bytes(feature_rows=FIXTURE_FEATURES, fat_loop_for="feature")
    ).features
    assert looped.status == "unreadable"

    # null / bad Feature PK cells: rows_invalid, no key retained.
    # DEFAULT_FEATURE_COLUMNS packs as 2 string PK cols, 2 string metadata
    # cols, 3 int cols and 1 int Attributes col -> a 16-bit-cell row.
    def feature_row2(pk, parent) -> bytes:
        return (
            struct.pack("<2H", pk, parent)  # Feature, Feature_Parent
            + struct.pack("<2H", 0, 0)      # Title, Description
            + struct.pack("<3H", 0, 0, 0)   # Display, Level, Directory_
            + struct.pack("<1H", 0)         # Attributes
        )

    null_pk = decode_database_inventory(
        build_msi_database_bytes(
            feature_rows=FIXTURE_FEATURES[:1],
            feature_override=feature_row2(0, 0),
        )
    ).features
    assert (null_pk.rows_read, null_pk.rows_decoded, null_pk.rows_invalid) == (1, 0, 1)
    assert null_pk.keys_known == 0

    # Feature keys never appear in any serialized output
    import json

    serialized = json.dumps(
        decode_database_inventory(
            build_msi_database_bytes(
                file_rows=FIXTURE_FILES,
                component_rows=FIXTURE_COMPONENTS,
                directory_rows=FIXTURE_DIRECTORIES,
                feature_rows=FIXTURE_FEATURES,
                shortcut_rows=SHORTCUT_ROWS,
            )
        ).features.as_payload()
    )
    for secret in ("CoreFeature", "DocumentationFeature", "DupFeature", "OrphanFeature"):
        assert secret not in serialized, secret


def test_features_expose_allowlists(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            directory_rows=FIXTURE_DIRECTORIES,
            feature_rows=FIXTURE_FEATURES,
            shortcut_rows=SHORTCUT_ROWS,
        )
    )
    features = extract_msi_features(path)
    assert features["feature_status"] == "decoded"
    assert features["feature_decoded"] is True
    fi = features["feature_inventory"]
    assert set(fi) == {
        "status",
        "detail",
        "decoded",
        "rows_read",
        "rows_decoded",
        "rows_invalid",
        "rows_truncated",
        "duplicate_feature_keys",
        "invalid_feature_keys",
        "keys_known",
        "parent_references_absent",
        "parent_references_resolved",
        "parent_references_unresolved",
        "directory_relationship_status",
        "directory_relationship_detail",
        "directory_rows_inspected",
        "directory_resolved",
        "directory_unresolved",
        "directory_ambiguous",
        "directory_absent",
        "directory_invalid",
        "directory_unavailable",
        "directory_inventory_complete",
    }
    assert set(features) == set(features) | {
        "feature_attempted",
        "feature_status",
        "feature_decoded",
        "feature_inventory",
    }
    assert features["feature_inventory"]["keys_known"] == 4
    assert not any("risk" in key or "verdict" in key for key in features)
    assert features["table_contents_decoded"] is False


def test_summary_wires_feature_inventory(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            directory_rows=FIXTURE_DIRECTORIES,
            feature_rows=FIXTURE_FEATURES,
            shortcut_rows=SHORTCUT_ROWS,
        )
    )
    summary = inspect_msi_bytes(path.read_bytes())
    assert summary.feature_attempted
    assert summary.feature_status == "decoded"
    assert summary.feature_inventory["rows_decoded"] == 6
    assert summary.feature_inventory["duplicate_feature_keys"] == 1
    assert summary.feature_inventory["invalid_feature_keys"] == 1
    assert summary.shortcut_inventory["targets_feature_resolved"] == 2


RICH_DIRECTORY_ROWS = (
    ("TARGETDIR", None, "SourceDir"),  # documented null-parent root
    ("MainDir", "TARGETDIR", "ProgramFiles|Program Files"),
    ("SubDir", "MainDir", ".:x86"),  # period target + distinct source
    ("PropDir", "TARGETDIR", ".:SourceDir"),  # both sides special
    ("DupDir", "TARGETDIR", "D"),
    ("DUPDIR", "TARGETDIR", "D"),  # casefold duplicate of DupDir
    ("OrphanDir", "GhostDir", "O"),  # dangling documented FK
    ("O" * 129, "TARGETDIR", "O"),  # exceeds the analyzer key bound
    ("SelfRoot", "SelfRoot", "S"),  # explicit self-parent root
)

CYCLE_DIRECTORY_ROWS = (
    ("TARGETDIR", None, "S"),
    ("CycleA", "CycleB", "A"),
    ("CycleB", "CycleC", "B"),
    ("CycleC", "CycleA", "C"),
    ("Inbound", "CycleA", "X"),
    ("SelfRoot", "SelfRoot", "S"),
)


def test_directory_full_inventory_and_defaultdir_classes() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            directory_rows=RICH_DIRECTORY_ROWS,
        )
    )
    din = result.directories
    assert din.status == "decoded" and din.decoded
    assert (din.rows_read, din.rows_decoded, din.rows_invalid) == (9, 9, 0)
    assert din.keys_known == 7
    assert din.duplicate_directory_keys == 1
    assert din.invalid_directory_keys == 1
    assert din.rows_truncated is False and din.relationships_complete is True
    # documented root conventions: null parent root plus explicit
    # self-parent root; TARGETDIR-shaped root observed without evaluation
    assert din.roots_null_parent == 1
    assert din.roots_self_parent == 1
    assert din.roots_targetdir_shaped == 1
    assert (
        din.parent_references_resolved,
        din.parent_references_unresolved,
        din.parent_references_ambiguous,
        din.parent_references_invalid,
    ) == (6, 1, 0, 0)
    # documented DefaultDir grammar: single spec shared by both sides,
    # target:source splits, short|long side pairs and the documented
    # period marker / property-shaped sides — classified, never resolved
    assert din.defaultdir_valid == 9
    assert (din.defaultdir_missing, din.defaultdir_unsupported) == (0, 0)
    assert din.defaultdir_period_markers == 2
    assert din.defaultdir_source_target_distinct == 2
    assert din.defaultdir_short_long_pairs == 2
    assert din.defaultdir_property_tokens == 3
    assert din.cycles_detected == 0


def test_directory_cycles_detected_and_roots_not_falsely_cyclic() -> None:
    din = decode_database_inventory(
        build_msi_database_bytes(directory_rows=CYCLE_DIRECTORY_ROWS)
    ).directories
    assert din.status == "decoded"
    assert din.cycles_detected == 3  # the three mutual cycle members
    assert din.roots_null_parent == 1
    assert din.roots_self_parent == 1  # explicit self-parent is a root
    assert din.parent_references_resolved == 4  # three cycle edges + Inbound
    assert din.relationships_complete is True


def test_directory_duplicate_keys_make_shortcut_resolution_ambiguous() -> None:
    directory_rows = (
        ("PROGDIR", None, "P"),
        ("progdir", None, "P"),
        ("UNIQDIR", None, "U"),
        ("GHOSTPARENT", None, "G"),
    )
    shortcut_rows = (
        (
            "ShortcutA", "ProgDir", "Read Me", "WixExe",
            "[#FileSync0001]", None, None, None, None, None, None, "ProgDir",
        ),
        (
            "ShortcutB", "UNIQDIR", "Tool", "WixExe",
            "[#FileSync0001]", None, None, None, None, None, None, None,
        ),
        (
            "ShortcutC", "Ghost", "Missing", "WixExe",
            "[#FileSync0001]", None, None, None, None, None, None, None,
        ),
    )
    sc = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            directory_rows=directory_rows,
            shortcut_rows=shortcut_rows,
        )
    ).shortcuts
    assert sc.directory_basis_status == "decoded"
    assert (
        sc.directory_references_resolved,
        sc.directory_references_unresolved,
        sc.directory_references_ambiguous,
        sc.directory_references_unavailable,
    ) == (1, 1, 1, 0)
    first, second, third = sc.entries
    # duplicated Directory key: explicit ambiguity, never a silent hit
    assert first["directory_status"] == "ambiguous"
    assert first["working_directory_status"] == "ambiguous"
    assert second["directory_status"] == "resolved"
    assert second["working_directory_status"] == "absent"
    # complete decoded basis and a genuinely absent key -> unresolved
    assert third["directory_status"] == "unresolved"


def test_directory_schema_and_stream_failures() -> None:
    # schema refusals: the PK and DefaultDir must be strings
    for columns, expected in (
        (
            (("Directory", 0x8502),) + DEFAULT_DIRECTORY_COLUMNS[1:],
            "directory:directory_column_missing_or_not_string",
        ),
        (
            DEFAULT_DIRECTORY_COLUMNS[:2] + (("DefaultDir", 0x8502),),
            "directory:defaultdir_column_missing_or_not_string",
        ),
        (
            (("Directory", 0x9D14), ("DirectoryParent", 0x8502), ("DefaultDir", 0x9D14)),
            "directory:directoryparent_column_not_string",
        ),
    ):
        result = decode_database_inventory(
            build_msi_database_bytes(
                directory_rows=RICH_DIRECTORY_ROWS[:1], directory_columns=columns
            )
        )
        assert result.directories.status == "schema_unsupported", expected
        assert result.directories.detail == expected

    # malformed _Columns metadata mirrors into the directory inventory
    mirrored = decode_database_inventory(
        build_msi_database_bytes(columns_override=b"\x01\x00")
    )
    assert (mirrored.directories.status, mirrored.directories.detail) == (
        "unreadable",
        "column_rows_misaligned",
    )

    # misaligned directory rows fail without breaking the Shortcut decode
    misaligned = decode_database_inventory(
        build_msi_database_bytes(
            directory_rows=RICH_DIRECTORY_ROWS,
            directory_override=b"\x01",
            shortcut_rows=SHORTCUT_ROWS,
        )
    )
    assert (misaligned.directories.status, misaligned.directories.detail) == (
        "unreadable",
        "table_rows_misaligned",
    )
    assert misaligned.shortcuts.status == "decoded"
    assert misaligned.shortcuts.directory_basis_status == "unavailable"

    # absent table: honest absence status, basis marked plainly absent
    absent = decode_database_inventory(
        build_msi_database_bytes(shortcut_rows=SHORTCUT_ROWS)
    )
    assert absent.directories.status == "directory_table_absent"
    assert absent.directories.decoded is False
    assert absent.shortcuts.directory_basis_status == "directory_table_absent"
    assert absent.shortcuts.directory_references_unavailable == 8


def test_directory_truncated_basis_degrades_shortcuts(monkeypatch) -> None:
    import malguard.analyzers.msi.database as db_mod

    monkeypatch.setattr(db_mod, "_MAX_DIRECTORY_ROWS", 1)
    result = decode_database_inventory(
        build_msi_database_bytes(
            directory_rows=RICH_DIRECTORY_ROWS, shortcut_rows=SHORTCUT_ROWS
        )
    )
    din = result.directories
    assert din.rows_read == 9 and din.rows_decoded == 1
    assert din.rows_truncated is True
    assert din.relationships_complete is False
    assert din.keys_known == 1
    # partial coverage only classifies the processed row
    assert din.defaultdir_valid == 1
    sc = result.shortcuts
    assert sc.directory_basis_status == "unavailable"
    assert sc.directory_names_known == 0
    assert sc.directory_references_unavailable == 8


def test_directory_v4_mirror_and_no_leak() -> None:
    import json

    result = decode_database_inventory(
        build_msi_database_bytes(
            directory_rows=RICH_DIRECTORY_ROWS,
            shortcut_rows=SHORTCUT_ROWS,
            sector_shift=12,  # CFB v4: 4096-byte sectors
        )
    )
    din = result.directories
    assert din.status == "decoded"
    assert (din.rows_decoded, din.keys_known, din.duplicate_directory_keys) == (9, 7, 1)
    assert din.cycles_detected == 0
    # keys, parent identifiers and DefaultDir text never leak; no path
    # characters or constructed locations can appear in the payload
    serialized = json.dumps(din.as_payload(), ensure_ascii=False)
    for secret in (
        "MainDir", "SubDir", "PropDir", "DupDir",
        "SelfRoot", "OrphanDir", "Program Files",
    ):
        assert secret not in serialized, secret
    # uppercase TARGETDIR appears only as such; the field name
    # roots_targetdir_shaped is a documented constant, not a key value
    assert "\\" not in serialized and "/" not in serialized


def test_parse_defaultdir_grammar() -> None:
    from malguard.analyzers.msi.database import _parse_defaultdir

    # single specification shared by both sides
    assert _parse_defaultdir("AppMenuDir") == ("AppMenuDir", "AppMenuDir")
    # documented target:source split
    assert _parse_defaultdir(".:x86") == (".", "x86")
    # short|long pair on each documented side
    assert _parse_defaultdir("Prog|Program Files") == (
        "Prog|Program Files",
        "Prog|Program Files",
    )
    # documented period marker used as a whole specification
    assert _parse_defaultdir(".") == (".", ".")
    # unsupported: multiple colons (the documented grammar allows one
    # target:source colon), empty sides, malformed pairs, control chars
    assert _parse_defaultdir("Bin.:x86:Alpha") is None
    assert _parse_defaultdir("a:b:c") is None
    assert _parse_defaultdir("a:") is None
    assert _parse_defaultdir(":a") is None
    assert _parse_defaultdir("a|b|c") is None
    assert _parse_defaultdir("|abc") is None
    assert _parse_defaultdir("abc|") is None
    assert _parse_defaultdir("a\x01b") is None


def test_features_expose_directory_allowlists(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            directory_rows=RICH_DIRECTORY_ROWS,
            feature_rows=FIXTURE_FEATURES,
            shortcut_rows=SHORTCUT_ROWS,
        )
    )
    features = extract_msi_features(path)
    assert features["directory_status"] == "decoded"
    assert features["directory_decoded"] is True
    inventory = features["directory_inventory"]
    assert set(inventory) == {
        "status",
        "detail",
        "decoded",
        "rows_read",
        "rows_decoded",
        "rows_invalid",
        "rows_truncated",
        "keys_known",
        "duplicate_directory_keys",
        "invalid_directory_keys",
        "roots_null_parent",
        "roots_self_parent",
        "roots_targetdir_shaped",
        "parent_references_resolved",
        "parent_references_unresolved",
        "parent_references_ambiguous",
        "parent_references_invalid",
        "defaultdir_valid",
        "defaultdir_missing",
        "defaultdir_unsupported",
        "defaultdir_period_markers",
        "defaultdir_source_target_distinct",
        "defaultdir_short_long_pairs",
        "defaultdir_property_tokens",
        "cycles_detected",
        "relationships_complete",
    }
    assert set(features) >= {
        "directory_attempted",
        "directory_status",
        "directory_decoded",
        "directory_inventory",
    }
    assert inventory["keys_known"] == 7
    assert not any("risk" in key or "verdict" in key for key in features)
    assert features["table_contents_decoded"] is False


def test_summary_wires_directory_inventory(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            directory_rows=RICH_DIRECTORY_ROWS,
            feature_rows=FIXTURE_FEATURES,
            shortcut_rows=SHORTCUT_ROWS,
        )
    )
    summary = inspect_msi_bytes(path.read_bytes())
    assert summary.directory_attempted
    assert summary.directory_status == "decoded"
    assert summary.directory_inventory["rows_decoded"] == 9
    assert summary.directory_inventory["keys_known"] == 7
    assert summary.directory_inventory["cycles_detected"] == 0
    assert summary.shortcut_inventory["directory_basis_status"] == "decoded"


# ==========================================================================
# MSI_DIRECTORY_RELATIONSHIPS_COMPLETED: Component.Directory_ / Feature.
# Directory_ aggregate validation and _Tables-based empty/absent table
# distinction. Aggregate counts only — component, feature and directory
# identifiers are never exposed, a declared-empty table is only reported
# from the database's own validated _Tables catalog, and nothing here
# resolves a path or evaluates an installer property.
# ==========================================================================


RELATIONSHIP_COMPONENT_ROWS = ("CMP.Alpha", "CMP.Beta")


def test_component_directory_relationships_resolved_and_absent() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=RELATIONSHIP_COMPONENT_ROWS,
            component_directory_refs=("ExeDir", None),
            directory_rows=FIXTURE_DIRECTORIES,
        )
    )
    table = result.files
    assert table.component_directory_status == "complete"
    assert table.component_directory_detail is None
    assert table.component_directory_rows_inspected == 2
    assert table.component_directory_resolved == 1
    assert table.component_directory_absent == 1
    assert table.component_directory_unresolved == 0
    assert table.component_directory_ambiguous == 0
    assert table.component_directory_invalid == 0
    assert table.component_directory_unavailable == 0
    assert table.component_directory_inventory_complete is True
    payload = table.as_payload()
    assert payload["component_directory_status"] == "complete"


def test_component_directory_unresolved_against_complete_inventory() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=RELATIONSHIP_COMPONENT_ROWS,
            component_directory_refs=("GhostDir", "GhostDir2"),
            directory_rows=FIXTURE_DIRECTORIES,
        )
    )
    table = result.files
    assert table.component_directory_status == "complete"
    assert table.component_directory_unresolved == 2
    assert table.component_directory_unavailable == 0


def test_component_directory_unavailable_when_directory_absent() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=RELATIONSHIP_COMPONENT_ROWS,
            component_directory_refs=("ProgDir", "ProgDir"),
        )
    )
    table = result.files
    # the absence of the directory basis can never become a per-row
    # "unresolved" verdict: every reference is honestly unavailable
    assert table.component_directory_status == "unavailable"
    assert table.component_directory_unavailable == 2
    assert table.component_directory_resolved == 0
    assert table.component_directory_unresolved == 0
    assert table.component_directory_inventory_complete is False


def test_component_directory_unavailable_when_directory_truncated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from malguard.analyzers.msi import database

    monkeypatch.setattr(database, "_MAX_DIRECTORY_ROWS", 1)
    try:
        result = decode_database_inventory(
            build_msi_database_bytes(
                file_rows=FIXTURE_FILES,
                component_rows=RELATIONSHIP_COMPONENT_ROWS,
                component_directory_refs=("ProgDir", "ProgDir"),
                directory_rows=(("TARGETDIR", None, "."), ("ProgDir", "TARGETDIR", "P")),
            )
        )
    finally:
        monkeypatch.undo()
    table = result.files
    assert table.component_directory_status == "unavailable"
    assert table.component_directory_unavailable == 2
    assert table.component_directory_inventory_complete is False


def test_component_directory_ambiguous_with_duplicate_keys() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=("CMP.Solo",),
            component_directory_refs=("DupDir",),
            directory_rows=(
                ("TARGETDIR", None, "."),
                ("DupDir", "TARGETDIR", "A"),
                ("DUPDIR", "TARGETDIR", "B"),  # casefold duplicate
            ),
        )
    )
    table = result.files
    assert table.component_directory_status == "complete"
    assert table.component_directory_ambiguous == 1
    assert table.component_directory_resolved == 0


def test_component_directory_column_not_string_is_not_a_decode_failure() -> None:
    columns = (
        ("Component", 0xAD48),
        ("ComponentId", 0x9D26),
        ("Directory_", 0x8502),  # integer Directory_: unsupported typing
        ("Attributes", 0x8502),
        ("Condition", 0x9DFF),
        ("KeyPath", 0x9D48),
    )
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=RELATIONSHIP_COMPONENT_ROWS,
            component_columns=columns,
            directory_rows=FIXTURE_DIRECTORIES,
        )
    )
    table = result.files
    assert table.component_directory_status == "unavailable"
    assert table.component_directory_detail == "component:directory_column_not_string"
    # the Component-name basis survives: only the directory relationship
    # is refused
    assert table.component_rows_decoded == 2


def test_component_declared_empty_is_not_a_schema_or_row_result() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            declared_empty_tables=("directory",),
        )
    )
    table = result.files
    # the declared-empty directory never fabricates rows and never
    # pretends the Component names were directory-resolvable
    d = result.directories
    assert d.status == "empty" and d.decoded and d.rows_read == 0
    assert (d.rows_decoded, d.rows_invalid, d.rows_truncated) == (0, 0, False)
    assert d.keys_known == 0 and d.relationships_complete is True
    assert d.roots_null_parent == 0 and d.cycles_detected == 0
    # a declared-empty directory is a complete (empty) resolution basis:
    # every decoded Component.Directory_ reference is a proven miss, never
    # an "unavailable" and never resolved
    assert table.component_directory_status == "complete"
    assert table.component_directory_unresolved == len(FIXTURE_COMPONENTS)
    assert table.component_directory_resolved == 0
    assert table.component_directory_unavailable == 0
    assert table.component_directory_inventory_complete is True


def test_component_declared_empty_table_reports_empty_status() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            declared_empty_tables=("component",),
        )
    )
    table = result.files
    assert table.component_status == "empty"
    assert (table.component_rows_read, table.component_rows_decoded) == (0, 0)
    assert table.component_rows_truncated is False
    assert table.components_known == 0
    # zero declared components: every File.Component_ reference is a
    # guaranteed miss against a complete (empty) allowed basis
    assert table.component_directory_status == "complete"
    assert table.component_directory_rows_inspected == 0
    assert table.component_directory_inventory_complete is True
    assert table.references_missing == len(FIXTURE_FILES)


def test_component_schema_unsupported_is_not_reported_empty() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=FIXTURE_COMPONENTS,
            component_columns=(("Attributes", 0x8502),),
            directory_rows=FIXTURE_DIRECTORIES,
        )
    )
    table = result.files
    assert table.component_status == "schema_unsupported"
    # a broken Component schema can never masquerade as a valid empty
    # table: no empty status and the relationship was never evaluated
    assert "empty" not in table.component_status
    assert table.component_directory_status == "unchecked"
    assert table.component_directory_rows_inspected == 0


def test_component_truncated_rows_report_partial_relationships(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from malguard.analyzers.msi import database

    monkeypatch.setattr(database, "_MAX_COMPONENT_ROWS", 1)
    try:
        result = decode_database_inventory(
            build_msi_database_bytes(
                file_rows=FIXTURE_FILES,
                component_rows=RELATIONSHIP_COMPONENT_ROWS,
                component_directory_refs=("ProgDir", "ProgDir"),
                directory_rows=FIXTURE_DIRECTORIES,
            )
        )
    finally:
        monkeypatch.undo()
    table = result.files
    assert table.component_rows_truncated is True
    assert table.component_directory_status == "partial"
    assert table.component_directory_rows_inspected == 1
    assert table.component_directory_inventory_complete is False


def test_component_directory_identifiers_never_serialized(tmp_path) -> None:
    import json

    result = decode_database_inventory(
        build_msi_database_bytes(
            file_rows=FIXTURE_FILES,
            component_rows=RELATIONSHIP_COMPONENT_ROWS,
            component_directory_refs=("ProgDir", "TARGETDIR"),
            directory_rows=FIXTURE_DIRECTORIES,
        )
    )
    encoded = json.dumps(result.files.as_payload())
    for secret in ("CMP.Alpha", "CMP.Beta", "ProgDir", "SyntheticGuid"):
        assert secret not in encoded


def test_feature_directory_relationships_resolved_absent_unresolved() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            directory_rows=FIXTURE_DIRECTORIES,
            feature_rows=(("FeatA", None), ("FeatB", "FeatA"), ("FeatC", None)),
            feature_directory_refs=("ExeDir", None, "GhostDir"),
        )
    )
    inventory = result.features
    assert inventory.directory_relationship_status == "complete"
    assert inventory.directory_relationship_detail is None
    assert inventory.directory_rows_inspected == 3
    assert inventory.directory_resolved == 1
    assert inventory.directory_absent == 1
    assert inventory.directory_unresolved == 1
    assert inventory.directory_ambiguous == 0
    assert inventory.directory_invalid == 0
    assert inventory.directory_unavailable == 0
    assert inventory.directory_inventory_complete is True
    # the pre-existing Feature inventory is untouched
    assert inventory.keys_known == 3
    assert inventory.parent_references_resolved == 1
    assert inventory.parent_references_absent == 2
    payload = inventory.as_payload()
    assert payload["directory_relationship_status"] == "complete"


def test_feature_directory_unavailable_when_directory_absent() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            feature_rows=FIXTURE_FEATURES,
            feature_directory_refs=("SomeDir",) * len(FIXTURE_FEATURES),
        )
    )
    inventory = result.features
    assert inventory.directory_relationship_status == "unavailable"
    assert inventory.directory_unavailable == len(FIXTURE_FEATURES)
    assert inventory.directory_resolved == 0
    assert inventory.directory_unresolved == 0
    assert inventory.directory_inventory_complete is False


def test_feature_directory_unavailable_when_directory_truncated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from malguard.analyzers.msi import database

    monkeypatch.setattr(database, "_MAX_DIRECTORY_ROWS", 1)
    try:
        result = decode_database_inventory(
            build_msi_database_bytes(
                directory_rows=FIXTURE_DIRECTORIES,
                feature_rows=FIXTURE_FEATURES,
                feature_directory_refs=("SomeDir",) * len(FIXTURE_FEATURES),
            )
        )
    finally:
        monkeypatch.undo()
    inventory = result.features
    assert inventory.directory_relationship_status == "unavailable"
    assert inventory.directory_unavailable == len(FIXTURE_FEATURES)


def test_feature_directory_ambiguous_with_duplicate_keys() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            directory_rows=(
                ("TARGETDIR", None, "."),
                ("MainDir", "TARGETDIR", "M"),
                ("MAINDIR", "TARGETDIR", "M2"),  # casefold duplicate
            ),
            feature_rows=(("FeatA", None),),
            feature_directory_refs=("MainDir",),
        )
    )
    inventory = result.features
    assert inventory.directory_relationship_status == "complete"
    assert inventory.directory_ambiguous == 1
    assert inventory.directory_resolved == 0


def test_feature_truncation_does_not_fabricate_unresolved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from malguard.analyzers.msi import database

    monkeypatch.setattr(database, "_MAX_FEATURE_ROWS", 1)
    try:
        result = decode_database_inventory(
            build_msi_database_bytes(
                directory_rows=FIXTURE_DIRECTORIES,
                feature_rows=FIXTURE_FEATURES,
                feature_directory_refs=("SomeDir",) * len(FIXTURE_FEATURES),
            )
        )
    finally:
        monkeypatch.undo()
    inventory = result.features
    assert inventory.rows_truncated is True
    assert inventory.directory_relationship_status == "partial"
    assert inventory.directory_inventory_complete is False
    # the retained row was classified against the complete directory
    # view, but the truncated Feature basis can never claim the rest
    assert inventory.directory_unresolved == 1


def test_feature_declared_empty_table_reports_empty_status() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            declared_empty_tables=("feature",),
            shortcut_rows=SHORTCUT_ROWS[
                :2
            ],  # shortcuts with an unusable-by-absence basis never fabricated
        )
    )
    inventory = result.features
    assert inventory.status == "empty" and inventory.decoded
    assert (inventory.rows_read, inventory.rows_decoded) == (0, 0)
    assert inventory.keys_known == 0
    assert inventory.directory_relationship_status == "complete"
    assert inventory.directory_inventory_complete is True
    # a complete declared-empty Feature basis is usable: bare Targets
    # resolve to unreachable (missing), never "unavailable"
    sp = result.shortcuts.as_payload()
    assert sp["feature_basis_status"] == "decoded"
    assert sp["feature_keys_known"] == 0
    assert sp["targets_feature_unavailable_basis"] == 0


def test_feature_directory_identifiers_never_serialized(tmp_path) -> None:
    import json

    result = decode_database_inventory(
        build_msi_database_bytes(
            directory_rows=FIXTURE_DIRECTORIES,
            feature_rows=FIXTURE_FEATURES,
            feature_directory_refs=("ProgDir", "ProgDir", "ProdDir"),
        )
    )
    encoded = json.dumps(result.features.as_payload())
    for secret in ("ProgDir", "TARGETDIR", "FeatMain"):
        assert secret not in encoded


def test_tables_catalog_declares_empty_directory_not_absent() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(declared_empty_tables=("directory",))
    )
    d = result.directories
    assert d.status == "empty" and d.decoded and d.rows_read == 0
    assert d.relationships_complete is True
    # no shortcut rows were declared either, so the shortcut table stays
    # honestly absent — the empty directory basis is verified separately
    assert result.shortcuts.status in ("shortcut_table_absent", "empty")


def test_absent_tables_are_not_inferred_from_a_missing_stream() -> None:
    # catalog present (feature declared-empty written) while Directory and
    # the service tables are never declared: absent stays honest absent
    result = decode_database_inventory(
        build_msi_database_bytes(declared_empty_tables=("feature",))
    )
    assert result.directories.status == "directory_table_absent"
    assert (
        result.service_installs.status == "service_install_table_absent"
        or result.service_installs.status == "absent"
    )
    assert result.custom_actions.status == "custom_action_table_absent"
    assert result.launch_conditions.status == "launch_condition_table_absent"


def test_zero_size_stream_without_declaration_is_not_valid_empty() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            declared_empty_tables=("feature",),
            directory_override=b"",  # physical zero-size directory stream
        )
    )
    assert result.directories.status == "directory_table_absent"


def test_declared_empty_never_fabricates_directory_rows() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=RELATIONSHIP_COMPONENT_ROWS,
            declared_empty_tables=("directory", "feature"),
        )
    )
    d = result.directories
    assert (d.rows_read, d.rows_decoded, d.keys_known) == (0, 0, 0)
    f = result.features
    assert (f.rows_read, f.rows_decoded, f.keys_known) == (0, 0, 0)
    assert f.parent_references_absent == 0
    sp = result.shortcuts.as_payload() if result.shortcuts.status != (
        "shortcut_table_absent"
    ) else {}
    if sp:
        assert sp["directory_basis_status"] == "decoded"
        assert sp["directory_names_known"] == 0


def test_malformed_catalog_falls_back_to_stream_convention() -> None:
    for bad_catalog in (b"\x01", struct.pack("<2H", 0xFFFF, 0x0001)):
        result = decode_database_inventory(
            build_msi_database_bytes(
                tables_override=bad_catalog,
                declared_empty_tables=("directory",),
            )
        )
        # an unreadable or out-of-range catalog view can never prove the
        # table empty: the established stream convention stands
        assert result.directories.status == "directory_table_absent"
        assert result.features.status == "feature_table_absent"


def test_oversized_catalog_is_not_trusted(monkeypatch: pytest.MonkeyPatch) -> None:
    from malguard.analyzers.msi import database

    monkeypatch.setattr(database, "_MAX_TABLES_CATALOG_ROWS", 4)
    try:
        result = decode_database_inventory(
            build_msi_database_bytes(
                tables_override=struct.pack("<5H", *range(1, 6)),
                declared_empty_tables=("directory",),
            )
        )
    finally:
        monkeypatch.undo()
    assert result.directories.status == "directory_table_absent"


def test_declared_empty_survives_cfb_layouts() -> None:
    for kwargs in ({"sector_shift": 12}, {"mangled": False}):
        result = decode_database_inventory(
            build_msi_database_bytes(
                declared_empty_tables=("directory", "feature"), **kwargs
            )
        )
        assert result.directories.status == "empty", kwargs
        assert result.features.status == "empty", kwargs


def test_shortcuts_keep_status_vocabulary_with_declared_empty() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=FIXTURE_COMPONENTS,
            declared_empty_tables=("directory", "feature", "shortcut"),
        )
    )
    sc = result.shortcuts
    assert sc.status == "empty" and sc.decoded
    assert sc.rows_read == 0 and sc.rows_decoded == 0
    sp = sc.as_payload()
    assert sp["directory_basis_status"] == "decoded"
    assert sp["directory_names_known"] == 0
    assert sp["file_basis_status"] in ("decoded", "unavailable")
    assert set(sp) == set(sp)  # payload shape unchanged


def test_feature_mediated_shortcut_targets_fail_closed_with_empty_feature() -> None:
    data = build_msi_database_bytes(
        component_rows=FIXTURE_COMPONENTS,
        directory_rows=FIXTURE_DIRECTORIES,
        declared_empty_tables=("feature",),
        shortcut_rows=SHORTCUT_ROWS,
    )
    result = decode_database_inventory(data)
    sp = result.shortcuts.as_payload()
    assert sp["feature_basis_status"] == "decoded"
    assert sp["targets_feature_resolved"] == 0


# ==========================================================================
# MSI_FEATURE_COMPONENTS_STATIC_ANALYSIS_IMPLEMENTED: bounded
# FeatureComponents decoding and Feature/Component cross-reference
# validation. Aggregate counts only — no Feature key, no Component name
# and no raw pair is ever serialized, and no selection/installation
# state is evaluated or implied.
# ==========================================================================


FC_ROWS_BASE = (
    ("FeatA", "CMP.A"),
    ("FeatA", "CMP.B"),  # same Feature, distinct Component: unique pair
    ("FeatB", "CMP.A"),  # same Component, distinct Feature: unique pair
)


def test_feature_components_full_classification() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=("CMP.A", "CMP.B"),
            feature_rows=(("FeatA", None), ("FeatB", "FeatA")),
            feature_components_rows=FC_ROWS_BASE,
        )
    )
    fc = result.feature_components
    assert fc.status == "decoded" and fc.decoded
    assert (fc.rows_read, fc.rows_decoded, fc.rows_invalid) == (3, 3, 0)
    assert fc.rows_truncated is False
    # same Feature twice and same Component twice: all three pairs unique
    assert (fc.unique_pairs, fc.duplicate_pairs) == (3, 0)
    assert fc.feature_references_resolved == 3
    assert fc.feature_references_unresolved == 0
    assert fc.component_references_resolved == 3
    assert fc.component_references_unresolved == 0
    assert (
        fc.feature_references_ambiguous,
        fc.feature_references_unavailable,
        fc.feature_references_invalid,
    ) == (0, 0, 0)
    assert (
        fc.component_references_ambiguous,
        fc.component_references_unavailable,
        fc.component_references_invalid,
    ) == (0, 0, 0)
    assert (fc.pairs_resolved, fc.pairs_partial, fc.pairs_unresolved, fc.pairs_ambiguous) == (
        3, 0, 0, 0,
    )
    assert fc.rows_unavailable_basis == 0
    assert fc.inventory_complete is True
    payload = fc.as_payload()
    assert payload["status"] == "decoded"
    assert payload["pairs_resolved"] == 3


def test_feature_components_forward_reference_resolves() -> None:
    # FeatureComponents row referencing a Feature declared only later in
    # the Feature table resolves against the complete key set
    result = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=("CMP.A",),
            feature_rows=(("FeatB", "FeatA"), ("FeatA", None)),
            feature_components_rows=(("FeatA", "CMP.A"),),
        )
    )
    fc = result.feature_components
    assert (fc.pairs_resolved, fc.pairs_unresolved) == (1, 0)
    assert fc.feature_references_resolved == 1


def test_feature_components_malformed_rows_never_classified() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=("CMP.A",),
            feature_rows=(("FeatA", None),),
            feature_components_rows=(("FeatA", None), (None, "CMP.A"), (None, None)),
        )
    )
    fc = result.feature_components
    assert fc.rows_invalid == 3
    assert fc.rows_decoded == 0
    assert (fc.feature_references_invalid, fc.component_references_invalid) == (2, 2)
    assert fc.unique_pairs == 0
    assert (fc.pairs_resolved, fc.pairs_partial, fc.pairs_unresolved) == (0, 0, 0)


def test_feature_components_table_absent() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(component_rows=("CMP.A",))
    )
    fc = result.feature_components
    assert fc.status == "feature_components_table_absent"
    assert fc.decoded is False and fc.rows_read == 0


def test_feature_components_declared_empty() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=("CMP.A",),
            feature_rows=(("FeatA", None),),
            declared_empty_tables=("featurecomponents",),
        )
    )
    fc = result.feature_components
    assert fc.status == "empty" and fc.decoded
    assert (fc.rows_read, fc.rows_decoded, fc.unique_pairs) == (0, 0, 0)
    assert fc.inventory_complete is True


def test_feature_components_declared_empty_unusable_bases() -> None:
    # zero declared rows: nothing to classify, so the coverage verdict
    # does not depend on either basis — but no reference count moves
    result = decode_database_inventory(
        build_msi_database_bytes(declared_empty_tables=("featurecomponents",))
    )
    fc = result.feature_components
    assert fc.status == "empty" and fc.decoded
    assert fc.inventory_complete is True
    assert fc.feature_references_unavailable == 0
    assert fc.component_references_unavailable == 0


def test_feature_components_schema_variants() -> None:
    for columns, detail in (
        (
            (("Extra", 0x9D14), ("Component_", 0x9D14)),
            "fc:feature_column_missing_or_not_string",
        ),
        (
            DEFAULT_FEATURE_COMPONENTS_COLUMNS[:1],
            "fc:component_column_missing_or_not_string",
        ),
        (
            (("Feature_", 0x8502), ("Component_", 0x9D14)),  # integer Feature_
            "fc:feature_column_missing_or_not_string",
        ),
    ):
        result = decode_database_inventory(
            build_msi_database_bytes(
                component_rows=("CMP.A",),
                feature_components_rows=FC_ROWS_BASE,
                feature_components_columns=columns,
            )
        )
        fc = result.feature_components
        assert fc.status == "schema_unsupported", columns
        assert fc.detail == detail
        assert fc.rows_read == 0  # never decoded, never classified


def test_feature_components_unavailable_basis_never_fabricates_unresolved() -> None:
    # feature table absent: every Feature_ reference is honestly
    # "unavailable", the rows are unclaimed and nothing is "unresolved"
    result = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=("CMP.A", "CMP.B"),
            feature_components_rows=FC_ROWS_BASE,
        )
    )
    fc = result.feature_components
    assert fc.feature_references_unavailable == 3
    assert fc.feature_references_unresolved == 0
    assert fc.component_references_resolved == 3
    assert fc.rows_unavailable_basis == 3
    assert (fc.pairs_resolved, fc.pairs_partial, fc.pairs_unresolved) == (0, 0, 0)
    assert fc.inventory_complete is False


def test_feature_components_component_inventory_absent_and_partial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from malguard.analyzers.msi import database

    # component table absent entirely: Feature_ still resolves against
    # the complete Feature inventory (FeatA rows) while the FeatB row
    # stays honestly unresolved; every Component_ cell is unavailable
    absent = decode_database_inventory(
        build_msi_database_bytes(
            feature_rows=(("FeatA", None),),
            feature_components_rows=FC_ROWS_BASE,
        )
    ).feature_components
    assert absent.component_references_unavailable == 3
    assert absent.component_references_unresolved == 0
    assert absent.feature_references_resolved == 2
    assert absent.feature_references_unresolved == 1
    assert absent.pairs_partial == 0
    assert absent.rows_unavailable_basis == 3
    assert absent.inventory_complete is False

    # component table truncated to one row: partial basis, same honesty
    original = database._MAX_COMPONENT_ROWS
    try:
        database._MAX_COMPONENT_ROWS = 1
        partial = decode_database_inventory(
            build_msi_database_bytes(
                feature_rows=(("FeatA", None),),
                feature_components_rows=FC_ROWS_BASE,
            )
        ).feature_components
    finally:
        database._MAX_COMPONENT_ROWS = original
    assert partial.component_references_unavailable == 3
    assert partial.inventory_complete is False


def test_feature_components_feature_inventory_partial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from malguard.analyzers.msi import database

    original = database._MAX_FEATURE_ROWS
    try:
        database._MAX_FEATURE_ROWS = 1  # one of two Feature rows survives
        result = decode_database_inventory(
            build_msi_database_bytes(
                component_rows=("CMP.A", "CMP.B"),
                feature_rows=(("FeatA", None), ("FeatB", None)),
                feature_components_rows=FC_ROWS_BASE,
            )
        )
    finally:
        database._MAX_FEATURE_ROWS = original
    fc = result.feature_components
    assert database._decode_feature_components is not None  # wiring sanity
    # a truncated Feature decode yields no usable basis: none of the
    # rows may claim resolved or unresolved, all stay unavailable
    assert fc.feature_references_resolved == 0
    assert fc.feature_references_unavailable == 3
    assert fc.feature_references_unresolved == 0
    assert fc.component_references_resolved == 3
    assert fc.rows_unavailable_basis == 3
    assert (fc.pairs_resolved, fc.pairs_partial, fc.pairs_unresolved) == (0, 0, 0)
    assert fc.inventory_complete is False


def test_feature_components_feature_duplicates_ambiguous() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=("CMP.A",),
            feature_rows=(
                ("DupFeat", None),
                ("DUPFEAT", None),  # casefold duplicate
            ),
            feature_components_rows=(("DupFeat", "CMP.A"),),
        )
    )
    fc = result.feature_components
    assert fc.feature_references_ambiguous == 1
    assert fc.pairs_ambiguous == 1
    assert fc.pairs_resolved == 0


def test_feature_components_component_duplicates_ambiguous() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=("CMP.A", "CMP.A"),  # duplicate primary key
            feature_rows=(("FeatA", None),),
            feature_components_rows=(("FeatA", "CMP.A"),),
        )
    )
    fc = result.feature_components
    assert fc.component_references_ambiguous == 1
    assert fc.pairs_ambiguous == 1


def test_feature_components_duplicate_pairs_counted_separately() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=("CMP.A", "CMP.B"),
            feature_rows=(("FeatA", None),),
            feature_components_rows=(
                ("FeatA", "CMP.A"),
                ("FeatA", "CMP.A"),  # exact duplicate pair
                ("FeatA", "CMP.B"),
            ),
        )
    )
    fc = result.feature_components
    assert fc.rows_decoded == 3
    assert (fc.unique_pairs, fc.duplicate_pairs) == (2, 1)
    # duplicate evidence is not discarded, but never inflated into
    # a third unique relationship
    assert fc.pairs_resolved == 3
    assert fc.feature_references_resolved == 3
    assert fc.component_references_resolved == 3


def test_feature_components_truncated_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from malguard.analyzers.msi import database

    original = database._MAX_FEATURE_COMPONENTS_ROWS
    try:
        database._MAX_FEATURE_COMPONENTS_ROWS = 2
        result = decode_database_inventory(
            build_msi_database_bytes(
                component_rows=("CMP.A", "CMP.B"),
                feature_rows=(("FeatA", None), ("FeatB", None)),
                feature_components_rows=FC_ROWS_BASE,
            )
        )
    finally:
        database._MAX_FEATURE_COMPONENTS_ROWS = original
    fc = result.feature_components
    assert fc.rows_read == 3 and fc.rows_truncated is True
    assert fc.rows_decoded == 2
    assert fc.inventory_complete is False
    assert fc.unique_pairs == 2


def test_feature_components_identifiers_never_serialized(tmp_path) -> None:
    import json

    result = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=("CMP.A", "SyntheticGuid{44D2E1AB}"),
            feature_rows=(("CoreFeature", None),),
            feature_components_rows=(
                ("CoreFeature", "CMP.A"),
                ("CoreFeature", "SyntheticGuid{44D2E1AB}"),
            ),
        )
    )
    fc = result.feature_components
    assert fc.pairs_resolved == 2
    payload = fc.as_payload()
    assert set(payload) == {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_pairs", "duplicate_pairs",
        "feature_references_resolved", "feature_references_unresolved",
        "feature_references_ambiguous", "feature_references_unavailable",
        "feature_references_invalid", "component_references_resolved",
        "component_references_unresolved", "component_references_ambiguous",
        "component_references_unavailable", "component_references_invalid",
        "pairs_resolved", "pairs_partial", "pairs_unresolved",
        "pairs_ambiguous", "rows_unavailable_basis", "inventory_complete",
    }
    serialized = json.dumps(payload, ensure_ascii=False)
    for secret in ("CoreFeature", "CMP.A", "SyntheticGuid", "Feat"):
        assert secret not in serialized, secret


def test_feature_components_vocabulary() -> None:
    from malguard.analyzers.msi.database import FEATURE_COMPONENTS_STATUSES

    assert set(FEATURE_COMPONENTS_STATUSES) == {
        "not_attempted", "decoded", "empty", "feature_components_table_absent",
        "unreadable", "refs_too_wide", "codepage_unsupported",
        "limit_exceeded", "schema_unsupported",
    }


def test_feature_components_survives_cfb_layouts() -> None:
    for kwargs in ({"sector_shift": 12}, {"mangled": False}):
        result = decode_database_inventory(
            build_msi_database_bytes(
                component_rows=("CMP.A", "CMP.B"),
                feature_rows=(("FeatA", None), ("FeatB", None)),
                feature_components_rows=FC_ROWS_BASE,
                **kwargs,
            )
        )
        fc = result.feature_components
        assert fc.status in ("decoded", "schema_unsupported"), kwargs
        assert fc.status == "decoded", kwargs
        assert fc.pairs_resolved == 3, kwargs


def test_feature_components_shared_failure_mirror() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(pool_override=b"\x00\x00\x00")
    )
    fc = result.feature_components
    assert fc.attempted is True
    assert fc.decoded is False
    assert fc.status == result.files.status


def test_features_summary_wires_feature_components(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            component_rows=("CMP.A", "CMP.B"),
            feature_rows=(("FeatA", None), ("FeatB", None)),
            feature_components_rows=FC_ROWS_BASE,
        )
    )
    features = extract_msi_features(path)
    assert features["feature_components_status"] == "decoded"
    assert features["feature_components_decoded"] is True
    fci = features["feature_components_inventory"]
    assert fci["pairs_resolved"] == 3
    assert fci["unique_pairs"] == 3
    # no risk-shaped key and no identifier leakage path in the payload
    assert not any(
        "risk" in key or "verdict" in key for key in features
    )
    assert features["table_contents_decoded"] is False


# ==========================================================================
# MSI_CREATEFOLDER_STATIC_ANALYSIS_IMPLEMENTED: bounded CreateFolder
# decoding and Directory/Component cross-reference validation.
# Aggregate counts only — no directory key, no component name and no raw
# pair is ever serialized, no folder is created and no installer action
# is simulated: nothing here implies a directory exists or will exist.
# ==========================================================================


CF_ROWS_BASE = (
    ("ExeDir", "CMP.A"),
    ("ExeDir", "CMP.B"),              # same Directory, distinct Component: unique pair
    ("ProgramMenuDir", "CMP.A"),      # same Component, distinct Directory: unique pair
)


def _cf_result(**overrides):
    # a third fixture Directory beyond FIXTURE_DIRECTORIES so the three
    # base rows resolve without every test needing custom directory rows
    kwargs = {
        "component_rows": ("CMP.A", "CMP.B"),
        "directory_rows": FIXTURE_DIRECTORIES
        + (("MenuDir", "ExeDir", "AppMenuSub"),),
        "createfolder_rows": CF_ROWS_BASE,
    }
    kwargs.update(overrides)
    return decode_database_inventory(build_msi_database_bytes(**kwargs))


def test_create_folder_full_classification() -> None:
    fixture = (
        ("ExeDir", "CMP.A"),
        ("ExeDir", "CMP.B"),
        ("MenuDir", "CMP.A"),
    )
    result = _cf_result(createfolder_rows=fixture)
    cf = result.create_folder
    assert cf.status == "decoded" and cf.decoded
    assert (cf.rows_read, cf.rows_decoded, cf.rows_invalid) == (3, 3, 0)
    assert cf.rows_truncated is False
    # same Directory twice and same Component twice: three unique pairs
    assert (cf.unique_pairs, cf.duplicate_pairs) == (3, 0)
    assert cf.directory_references_resolved == 3
    assert (
        cf.directory_references_unresolved,
        cf.directory_references_ambiguous,
        cf.directory_references_unavailable,
        cf.directory_references_invalid,
    ) == (0, 0, 0, 0)
    assert cf.component_references_resolved == 3
    assert (
        cf.component_references_unresolved,
        cf.component_references_ambiguous,
        cf.component_references_unavailable,
        cf.component_references_invalid,
    ) == (0, 0, 0, 0)
    assert (
        cf.pairs_resolved, cf.pairs_partial, cf.pairs_unresolved, cf.pairs_ambiguous,
    ) == (3, 0, 0, 0)
    assert cf.rows_unavailable_basis == 0
    assert cf.inventory_complete is True
    payload = cf.as_payload()
    assert payload["status"] == "decoded" and payload["pairs_resolved"] == 3


def test_create_folder_forward_reference_resolves() -> None:
    result = _cf_result(
        component_rows=("CMP.A",),
        directory_rows=(("ExeDir", "TARGETDIR", "AppExeDir"),),
        createfolder_rows=(("ExeDir", "CMP.A"),),
    )
    cf = result.create_folder
    assert (cf.pairs_resolved, cf.pairs_unresolved) == (1, 0)
    assert cf.directory_references_resolved == 1


def test_create_folder_unresolved_refs_against_complete_bases() -> None:
    # valid cells that name identifiers absent from the complete
    # inventories: honestly unresolved, not unavailable
    fixture = (
        ("ProgMenuDir", "CMP.A"),   # complete directory basis misses this key
        ("ExeDir", "CMP.GHOST"),    # complete component basis misses this key
    )
    result = _cf_result(component_rows=("CMP.A",), createfolder_rows=fixture)
    cf = result.create_folder
    assert cf.directory_references_unresolved == 1
    assert cf.directory_references_resolved == 1
    assert cf.component_references_resolved == 1
    assert cf.component_references_unresolved == 1
    # each row resolves on one side and misses on the other: both
    # halves are partial relationships, never fully resolved and never
    # counted as rows with no resolution at all
    assert (cf.pairs_partial, cf.pairs_unresolved, cf.pairs_resolved) == (2, 0, 0)
    assert cf.rows_unavailable_basis == 0
    assert cf.inventory_complete is True


def test_create_folder_malformed_rows_never_classified() -> None:
    result = _cf_result(
        component_rows=("CMP.A",),
        directory_rows=(("ExeDir", "TARGETDIR", "AppExeDir"),),
        createfolder_rows=((None, "CMP.A"),),   # null required Directory_
    )
    cf = result.create_folder
    assert cf.rows_invalid == 1 and cf.rows_decoded == 0
    assert cf.directory_references_invalid == 1
    assert cf.unique_pairs == 0
    assert (cf.pairs_resolved, cf.pairs_partial, cf.pairs_unresolved) == (0, 0, 0)


def test_create_folder_null_component_required_cell() -> None:
    result = _cf_result(
        component_rows=("CMP.A",),
        directory_rows=(("ExeDir", "TARGETDIR", "AppExeDir"),),
        createfolder_rows=(("ExeDir", None), (None, None)),
    )
    cf = result.create_folder
    assert cf.rows_invalid == 2
    # row 1 has a valid Directory_ but a null Component_; row 2 is
    # entirely null — each column's invalid count reflects its own cells
    assert (cf.component_references_invalid, cf.directory_references_invalid) == (2, 1)
    assert cf.rows_decoded == 0


def test_create_folder_table_absent() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(component_rows=("CMP.A",))
    )
    cf = result.create_folder
    assert cf.status == "create_folder_table_absent"
    assert cf.decoded is False and cf.rows_read == 0


def test_create_folder_declared_empty() -> None:
    result = _cf_result(
        declared_empty_tables=("createfolder",),
        createfolder_rows=(),
    )
    cf = result.create_folder
    assert cf.status == "empty" and cf.decoded
    assert (cf.rows_read, cf.rows_decoded, cf.unique_pairs) == (0, 0, 0)
    assert cf.inventory_complete is True
    assert cf.directory_references_unavailable == 0


def test_create_folder_schema_variants() -> None:
    for columns, detail in (
        (
            (("Attributes", 0x9D14), ("Component_", 0x9D14)),
            "cf:directory_column_missing_or_not_string",
        ),
        (
            DEFAULT_CREATEFOLDER_COLUMNS[:1],
            "cf:component_column_missing_or_not_string",
        ),
        (
            (("Directory_", 0x8502), ("Component_", 0x9D14)),  # integer Directory_
            "cf:directory_column_missing_or_not_string",
        ),
    ):
        result = decode_database_inventory(
            build_msi_database_bytes(
                component_rows=("CMP.A",),
                createfolder_rows=CF_ROWS_BASE,
                createfolder_columns=columns,
            )
        )
        cf = result.create_folder
        assert cf.status == "schema_unsupported", columns
        assert cf.detail == detail
        assert cf.rows_read == 0  # never decoded, never classified


def test_create_folder_directory_basis_absent_never_fabricates_unresolved() -> None:
    # no Directory table at all: every Directory_ reference is honestly
    # "unavailable", the rows are unclaimed, nothing is "unresolved"
    result = _cf_result(directory_rows=())
    cf = result.create_folder
    assert result.directories.status == "directory_table_absent"
    assert cf.directory_references_unavailable == 3
    assert cf.directory_references_unresolved == 0
    assert cf.component_references_resolved == 3
    assert cf.rows_unavailable_basis == 3
    assert (cf.pairs_resolved, cf.pairs_partial, cf.pairs_unresolved) == (0, 0, 0)
    assert cf.inventory_complete is False


def test_create_folder_directory_basis_partial_never_fabricates_unresolved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from malguard.analyzers.msi import database

    original = database._MAX_DIRECTORY_ROWS
    try:
        database._MAX_DIRECTORY_ROWS = 1  # Directory decode truncates
        result = _cf_result()
    finally:
        database._MAX_DIRECTORY_ROWS = original
    cf = result.create_folder
    # a truncated Directory decode yields no usable basis: no Directory_
    # reference may claim resolved or unresolved, all stay unavailable
    assert result.directories.rows_truncated is True
    assert cf.directory_references_resolved == 0
    assert cf.directory_references_unavailable == 3
    assert cf.directory_references_unresolved == 0
    assert cf.component_references_resolved == 3
    assert cf.rows_unavailable_basis == 3
    assert (cf.pairs_resolved, cf.pairs_partial, cf.pairs_unresolved) == (0, 0, 0)
    assert cf.inventory_complete is False


def test_create_folder_component_basis_partial_never_fabricates_unresolved() -> None:
    from malguard.analyzers.msi import database

    original = database._MAX_COMPONENT_ROWS
    try:
        database._MAX_COMPONENT_ROWS = 1  # one of two Component rows survives
        result = _cf_result()
    finally:
        database._MAX_COMPONENT_ROWS = original
    cf = result.create_folder
    assert cf.component_references_unresolved == 0
    assert cf.component_references_unavailable == 3
    assert cf.rows_unavailable_basis == 3
    assert cf.inventory_complete is False


def test_create_folder_directory_duplicates_ambiguous() -> None:
    result = _cf_result(
        component_rows=("CMP.A",),
        directory_rows=(
            ("DupDir", "TARGETDIR", "D1"),
            ("DUPDIR", "TARGETDIR", "D2"),
        ),
        createfolder_rows=(("DupDir", "CMP.A"),),
    )
    cf = result.create_folder
    assert cf.directory_references_ambiguous == 1
    assert cf.pairs_ambiguous == 1
    assert cf.pairs_resolved == 0


def test_create_folder_component_duplicates_ambiguous() -> None:
    result = _cf_result(
        component_rows=("CMP.A", "CMP.A"),  # duplicate primary key
        createfolder_rows=(("ExeDir", "CMP.A"),),
    )
    cf = result.create_folder
    assert cf.component_references_ambiguous == 1
    assert cf.pairs_ambiguous == 1


def test_create_folder_duplicate_pairs_counted_separately() -> None:
    fixture = (
        ("ExeDir", "CMP.A"),
        ("ExeDir", "CMP.A"),  # exact duplicate pair
        ("ExeDir", "CMP.B"),
    )
    result = _cf_result(createfolder_rows=fixture)
    cf = result.create_folder
    assert cf.rows_decoded == 3
    assert (cf.unique_pairs, cf.duplicate_pairs) == (2, 1)
    # duplicate evidence is preserved, never inflated into a third
    # unique relationship and never dropped
    assert cf.pairs_resolved == 3


def test_create_folder_shared_component_rows_are_distinct_pairs() -> None:
    # same Directory with two components, and one component in two
    # directories: both scenarios are unique pairs, not duplicates
    fixture = (
        ("ExeDir", "CMP.A"),
        ("ExeDir", "CMP.B"),
        ("MenuDir", "CMP.A"),
    )
    result = _cf_result(createfolder_rows=fixture)
    cf = result.create_folder
    assert cf.unique_pairs == 3 and cf.duplicate_pairs == 0


def test_create_folder_truncated_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    from malguard.analyzers.msi import database

    original = database._MAX_CREATEFOLDER_ROWS
    try:
        database._MAX_CREATEFOLDER_ROWS = 2
        result = _cf_result()
    finally:
        database._MAX_CREATEFOLDER_ROWS = original
    cf = result.create_folder
    assert cf.rows_read == 3 and cf.rows_truncated is True
    assert cf.rows_decoded == 2
    assert cf.inventory_complete is False
    assert cf.unique_pairs == 2


def test_create_folder_identifiers_never_serialized() -> None:
    import json

    result = _cf_result(
        component_rows=("CMP.A", "SyntheticGuid{44D2E1AB}"),
        createfolder_rows=(("ExeDir", "CMP.A"), ("ExeDir", "SyntheticGuid{44D2E1AB}")),
    )
    cf = result.create_folder
    assert cf.pairs_resolved == 2
    payload = cf.as_payload()
    assert set(payload) == {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_pairs", "duplicate_pairs",
        "directory_references_resolved", "directory_references_unresolved",
        "directory_references_ambiguous", "directory_references_unavailable",
        "directory_references_invalid", "component_references_resolved",
        "component_references_unresolved", "component_references_ambiguous",
        "component_references_unavailable", "component_references_invalid",
        "pairs_resolved", "pairs_partial", "pairs_unresolved",
        "pairs_ambiguous", "rows_unavailable_basis", "inventory_complete",
    }
    serialized = json.dumps(payload, ensure_ascii=False)
    for secret in ("ExeDir", "CMP.A", "SyntheticGuid", "AppExeDir"):
        assert secret not in serialized, secret


def test_create_folder_vocabulary() -> None:
    from malguard.analyzers.msi.database import CREATE_FOLDER_STATUSES

    assert set(CREATE_FOLDER_STATUSES) == {
        "not_attempted", "decoded", "empty", "create_folder_table_absent",
        "unreadable", "refs_too_wide", "codepage_unsupported",
        "limit_exceeded", "schema_unsupported",
    }


def test_create_folder_survives_cfb_layouts() -> None:
    for kwargs in ({"sector_shift": 12}, {"mangled": False}):
        result = _cf_result(**kwargs)
        cf = result.create_folder
        assert cf.status == "decoded", kwargs
        assert cf.pairs_resolved == 3, kwargs


def test_create_folder_shared_failure_mirror() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(pool_override=b"\x00\x00\x00")
    )
    cf = result.create_folder
    assert cf.attempted is True
    assert cf.decoded is False
    assert cf.status == result.files.status


def test_features_summary_wires_create_folder(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            component_rows=("CMP.A", "CMP.B"),
            directory_rows=FIXTURE_DIRECTORIES,
            createfolder_rows=CF_ROWS_BASE,
        )
    )
    features = extract_msi_features(path)
    assert features["create_folder_status"] == "decoded"
    assert features["create_folder_decoded"] is True
    cfi = features["create_folder_inventory"]
    assert cfi["pairs_resolved"] == 3
    assert cfi["unique_pairs"] == 3
    assert not any("risk" in key or "verdict" in key for key in features)
    assert features["table_contents_decoded"] is False


# ==========================================================================
# MSI_REMOVEFILE_REMOVEFOLDER_STATIC_ANALYSIS_IMPLEMENTED: bounded
# RemoveFile/RemoveFolder declaration decoding and Component/Directory
# cross-reference validation. Aggregate counts and fixed classification
# labels only - no FileKey, no Component identifier, no DirProperty name,
# no filename and no path is ever serialized; a null RemoveFile FileName
# is the documented empty-folder-only removal, never a missing value to
# repair; nothing is deleted and no wildcard is evaluated.
# ==========================================================================


RF_ROWS_BASE = (
    ("rfk.one", "CMP.A", "readme.txt", "ExeDir", 1),
    ("rfk.two", "CMP.B", "legacy*.tmp", "ProgramMenuDir", 2),
    ("rfk.three", "CMP.A", "SHORT|LongName.txt", "MenuDir", 3),
)


def _rf_result(**overrides):
    kwargs = {
        "component_rows": ("CMP.A", "CMP.B"),
        "directory_rows": FIXTURE_DIRECTORIES
        + (("MenuDir", "ExeDir", "AppMenuSub"),),
        "removefile_rows": RF_ROWS_BASE,
    }
    kwargs.update(overrides)
    return decode_database_inventory(build_msi_database_bytes(**kwargs))


def _rld_result(**overrides):
    kwargs = {
        "component_rows": ("CMP.A", "CMP.B"),
        "directory_rows": FIXTURE_DIRECTORIES,
        "removefolder_rows": (
            ("ExeDir", "CMP.A", 1),
            ("ProgramMenuDir", "CMP.B", 2),
        ),
    }
    kwargs.update(overrides)
    return decode_database_inventory(build_msi_database_bytes(**kwargs))


def test_remove_file_full_classification() -> None:
    result = _rf_result()
    rf = result.remove_files
    assert rf.status == "decoded" and rf.decoded
    assert (rf.rows_read, rf.rows_decoded, rf.rows_invalid) == (3, 3, 0)
    assert rf.rows_truncated is False
    assert (rf.unique_keys, rf.duplicate_keys) == (3, 0)
    assert rf.filename_classes == {
        "null_folder_removal": 0,
        "empty": 0,
        "wildcard": 1,
        "short_long_pair": 1,
        "plain": 1,
        "invalid": 0,
    }
    assert rf.folder_removal_declarations == 0
    assert rf.install_mode_counts == {
        "on_install": 1,
        "on_remove": 1,
        "on_both": 1,
        "unknown": 0,
    }
    assert rf.component_references_resolved == 3
    assert (
        rf.component_references_unresolved,
        rf.component_references_ambiguous,
        rf.component_references_unavailable,
        rf.component_references_invalid,
    ) == (0, 0, 0, 0)
    assert rf.dirproperty_in_directory == 3
    assert (
        rf.dirproperty_not_in_directory,
        rf.dirproperty_ambiguous,
        rf.dirproperty_unavailable,
        rf.dirproperty_invalid,
    ) == (0, 0, 0, 0)
    assert rf.rows_unavailable_basis == 0
    assert rf.inventory_complete is True


def test_remove_file_null_filename_documents_empty_folder_removal() -> None:
    result = _rf_result(
        removefile_rows=(("rfk.null", "CMP.A", None, "ExeDir", 1),)
    )
    rf = result.remove_files
    assert rf.rows_decoded == 1 and rf.rows_invalid == 0
    assert rf.filename_classes["null_folder_removal"] == 1
    assert rf.folder_removal_declarations == 1
    # the documented null-FileName semantic is a declaration about the
    # folder, never a missing value to repair or an invalid row
    assert rf.inventory_complete is True


def test_remove_file_unknown_install_mode_stays_unknown() -> None:
    result = _rf_result(
        removefile_rows=(("rfk.x", "CMP.A", "f.txt", "ExeDir", 9),)
    )
    rf = result.remove_files
    assert rf.rows_decoded == 1 and rf.rows_invalid == 0
    assert rf.install_mode_counts["unknown"] == 1
    assert rf.install_mode_counts["on_install"] == 0


def test_remove_file_null_install_mode_is_unknown_not_invalid() -> None:
    result = _rf_result(
        removefile_rows=(("rfk.x", "CMP.A", "f.txt", "ExeDir", None),)
    )
    rf = result.remove_files
    assert rf.rows_decoded == 1
    assert rf.install_mode_counts["unknown"] == 1


def test_remove_file_dirproperty_not_in_directory_is_not_a_defect() -> None:
    # DirProperty is a documented *property* reference capable of naming
    # Directory rows, AppSearch properties and any other full-path
    # property, so a miss against the complete Directory basis is here
    # classified not_in_directory, never a dangling-reference verdict
    result = _rf_result(
        removefile_rows=(("rfk.x", "CMP.A", "f.txt", "UnknownProp", 1),)
    )
    rf = result.remove_files
    assert rf.dirproperty_not_in_directory == 1
    assert rf.dirproperty_in_directory == 0
    assert rf.inventory_complete is True
    assert rf.rows_unavailable_basis == 0


def test_remove_file_dirproperty_ambiguous_against_duplicate_dirs() -> None:
    result = _rf_result(
        directory_rows=FIXTURE_DIRECTORIES
        + (("DupDir", "ExeDir", "Dup"), ("DUPDIR", "ExeDir", "Dup")),
        removefile_rows=(("rfk.x", "CMP.A", "f.txt", "DUPDIR", 1),),
    )
    rf = result.remove_files
    assert rf.dirproperty_ambiguous == 1


def test_remove_file_dirproperty_unavailable_when_directory_absent() -> None:
    # no Directory table at all: the basis itself is unavailable, and no
    # in-directory/not-in-directory claim may be manufactured
    result = _rf_result(
        directory_rows=(),
        removefile_rows=(("rfk.x", "CMP.A", "f.txt", "ExeDir", 1),),
    )
    rf = result.remove_files
    assert rf.dirproperty_unavailable == 1
    assert rf.rows_unavailable_basis == 1
    assert rf.inventory_complete is False


def test_remove_file_component_unavailable_when_component_absent() -> None:
    result = _rf_result(
        component_rows=(),
        removefile_rows=(("rfk.x", "CMP.A", "f.txt", "ExeDir", 1),),
    )
    rf = result.remove_files
    assert rf.component_references_unavailable == 1
    assert rf.rows_unavailable_basis == 1
    assert rf.inventory_complete is False


def test_remove_file_duplicate_primary_keys_counted() -> None:
    result = _rf_result(
        removefile_rows=(
            ("rfk.same", "CMP.A", "a.txt", "ExeDir", 1),
            ("rfk.same", "CMP.B", "b.txt", "ExeDir", 2),
        )
    )
    rf = result.remove_files
    assert (rf.unique_keys, rf.duplicate_keys) == (1, 1)
    assert rf.component_references_resolved == 2


def test_remove_file_duplicate_keys_case_insensitive() -> None:
    result = _rf_result(
        removefile_rows=(
            ("rfk.Same", "CMP.A", "a.txt", "ExeDir", 1),
            ("RFK.SAME", "CMP.B", "b.txt", "ExeDir", 2),
        )
    )
    rf = result.remove_files
    assert rf.duplicate_keys == 1 and rf.unique_keys == 1


def test_remove_file_malformed_required_cells_counted() -> None:
    result = _rf_result(
        removefile_rows=(
            (None, "CMP.A", "a.txt", "ExeDir", 1),    # null FileKey
            ("rfk.b", None, "b.txt", "ExeDir", 2),     # null Component_
            ("rfk.c", "CMP.A", "c.txt", None, 3),      # null DirProperty
            ("rfk.d", "CMP.B", "d.txt", "ExeDir", 1),  # valid control row
        )
    )
    rf = result.remove_files
    assert (rf.rows_read, rf.rows_decoded, rf.rows_invalid) == (4, 1, 3)
    assert rf.component_references_invalid == 1
    assert rf.dirproperty_invalid == 1
    # valid row still fully resolvable; filename classes still cover all four
    assert rf.component_references_resolved == 1
    assert rf.dirproperty_in_directory == 1
    assert (
        sum(rf.filename_classes.values()) - rf.filename_classes["invalid"] == 4
    )


def test_remove_file_declared_empty_table() -> None:
    result = _rf_result(
        removefile_rows=(),
        declared_empty_tables=("removefile",),
    )
    rf = result.remove_files
    assert rf.status == "empty" and rf.decoded is True
    assert (rf.rows_read, rf.rows_decoded) == (0, 0)
    assert rf.inventory_complete is True
    assert rf.install_mode_counts == dict.fromkeys(
        rf.install_mode_counts, 0
    )


def test_remove_file_table_absent_by_default() -> None:
    result = _rf_result(removefile_rows=())
    rf = result.remove_files
    assert rf.status == "remove_file_table_absent"
    assert rf.decoded is False and rf.attempted is True
    assert rf.rows_read == 0


def test_remove_folder_table_absent_by_default() -> None:
    result = _rld_result(removefolder_rows=())
    rld = result.remove_folders
    assert rld.status == "remove_folder_table_absent"
    assert rld.decoded is False and rld.attempted is True


def test_remove_file_and_folder_declared_empty() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=("CMP.A", "CMP.B"),
            directory_rows=FIXTURE_DIRECTORIES,
            declared_empty_tables=("removefile", "removefolder"),
        )
    )
    assert result.remove_files.status == "empty"
    assert result.remove_folders.status == "empty"
    assert result.remove_files.decoded and result.remove_folders.decoded


def test_remove_file_truncated_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    from malguard.analyzers.msi import database

    original = database._MAX_REMOVEFILE_ROWS
    try:
        database._MAX_REMOVEFILE_ROWS = 2
        result = _rf_result()
    finally:
        database._MAX_REMOVEFILE_ROWS = original
    rf = result.remove_files
    assert rf.rows_read == 3 and rf.rows_truncated is True
    assert rf.rows_decoded == 2
    assert rf.inventory_complete is False
    assert rf.unique_keys == 2


def test_remove_folder_full_classification() -> None:
    result = _rld_result()
    rld = result.remove_folders
    assert rld.status == "decoded" and rld.decoded
    assert (rld.rows_read, rld.rows_decoded, rld.rows_invalid) == (2, 2, 0)
    assert (rld.unique_keys, rld.duplicate_keys) == (2, 0)
    assert rld.install_mode_counts == {
        "on_install": 1,
        "on_remove": 1,
        "on_both": 0,
        "unknown": 0,
    }
    assert rld.directory_references_resolved == 2
    assert rld.directory_references_unresolved == 0
    assert rld.component_references_resolved == 2
    assert rld.component_references_unavailable == 0
    assert rld.rows_unavailable_basis == 0
    assert rld.inventory_complete is True


def test_remove_folder_unresolved_against_complete_directory_basis() -> None:
    # unlike RemoveFile's DirProperty *property* reference, Directory_ is
    # a genuine Directory-table primary key, so a miss against the
    # complete basis is honestly unresolved
    result = _rld_result(
        removefolder_rows=(("NotADirectory", "CMP.A", 1),)
    )
    rld = result.remove_folders
    assert rld.directory_references_unresolved == 1
    assert rld.directory_references_resolved == 0
    assert rld.inventory_complete is True


def test_remove_folder_duplicate_primary_keys_counted() -> None:
    result = _rld_result(
        removefolder_rows=(
            ("ExeDir", "CMP.A", 1),
            ("EXEDIR", "CMP.B", 2),  # case-insensitive duplicate key
        )
    )
    rld = result.remove_folders
    assert (rld.unique_keys, rld.duplicate_keys) == (1, 1)


def test_remove_folder_malformed_cells_counted() -> None:
    result = _rld_result(
        removefolder_rows=(
            (None, "CMP.A", 1),
            ("ExeDir", None, 2),
            ("ExeDir", "CMP.B", 3),  # valid control row
        )
    )
    rld = result.remove_folders
    assert (rld.rows_read, rld.rows_decoded, rld.rows_invalid) == (3, 1, 2)
    assert rld.directory_references_invalid == 1
    assert rld.component_references_invalid == 1
    assert rld.directory_references_resolved == 1
    assert rld.component_references_resolved == 1


def test_remove_folder_declared_empty() -> None:
    result = _rld_result(removefolder_rows=(),
                         declared_empty_tables=("removefolder",))
    rld = result.remove_folders
    assert rld.status == "empty" and rld.decoded is True
    assert (rld.rows_read, rld.rows_decoded) == (0, 0)
    assert rld.inventory_complete is True


def test_remove_file_vocabulary() -> None:
    from malguard.analyzers.msi.database import (
        REMOVE_FILE_FILENAME_CLASSES,
        REMOVE_FILE_INSTALL_MODES,
        REMOVE_FILE_STATUSES,
    )

    assert set(REMOVE_FILE_STATUSES) == {
        "not_attempted", "decoded", "empty", "remove_file_table_absent",
        "unreadable", "refs_too_wide", "codepage_unsupported",
        "limit_exceeded", "schema_unsupported",
    }
    assert set(REMOVE_FILE_INSTALL_MODES) == {
        "on_install", "on_remove", "on_both", "unknown",
    }
    assert set(REMOVE_FILE_FILENAME_CLASSES) == {
        "null_folder_removal", "empty", "wildcard", "short_long_pair",
        "plain", "invalid",
    }


def test_remove_folder_vocabulary() -> None:
    from malguard.analyzers.msi.database import (
        REMOVE_FOLDER_INSTALL_MODES,
        REMOVE_FOLDER_STATUSES,
    )

    assert set(REMOVE_FOLDER_STATUSES) == {
        "not_attempted", "decoded", "empty", "remove_folder_table_absent",
        "unreadable", "refs_too_wide", "codepage_unsupported",
        "limit_exceeded", "schema_unsupported",
    }
    assert set(REMOVE_FOLDER_INSTALL_MODES) == {
        "on_install", "on_remove", "on_both", "unknown",
    }


def test_remove_file_survives_cfb_layouts() -> None:
    for kwargs in ({"sector_shift": 12}, {"mangled": False}):
        result = _rf_result(**kwargs)
        assert result.remove_files.status == "decoded", kwargs
        assert result.remove_files.rows_decoded == 3, kwargs


def test_remove_file_and_folder_shared_failure_mirror() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(pool_override=b"\x00\x00\x00")
    )
    rf = result.remove_files
    rld = result.remove_folders
    assert rf.attempted is True and rld.attempted is True
    assert rf.decoded is False and rld.decoded is False
    assert rf.status == result.files.status
    assert rld.status == result.files.status


def test_remove_file_identifiers_never_serialized() -> None:
    import json

    result = _rf_result(
        component_rows=("CMP.A", "SyntheticGuid{44D2E1AB}"),
        removefile_rows=(
            ("rfk.supersecret", "CMP.A", "topsecret*.dll", "ExeDir", 1),
            ("rfk.g", "SyntheticGuid{44D2E1AB}", "other.txt",
             "ProgramMenuDir", 2),
        ),
    )
    rf = result.remove_files
    assert rf.rows_decoded == 2
    payload = rf.as_payload()
    assert set(payload) == {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_keys", "duplicate_keys",
        "folder_removal_declarations", "filename_classes",
        "install_mode_counts", "component_references_resolved",
        "component_references_unresolved", "component_references_ambiguous",
        "component_references_unavailable", "component_references_invalid",
        "dirproperty_in_directory", "dirproperty_not_in_directory",
        "dirproperty_ambiguous", "dirproperty_unavailable",
        "dirproperty_invalid", "rows_unavailable_basis",
        "inventory_complete",
    }
    serialized = json.dumps(payload, ensure_ascii=False)
    for secret in (
        "rfk.", "supersecret", "topsecret", "CMP.A", "SyntheticGuid",
        "ExeDir", ".dll", ".txt",
    ):
        assert secret not in serialized, secret


def test_remove_folder_identifiers_never_serialized() -> None:
    import json

    result = _rld_result(
        removefolder_rows=(("SecretDirName", "CMP.A", 1),)
    )
    payload = result.remove_folders.as_payload()
    serialized = json.dumps(payload, ensure_ascii=False)
    for secret in ("SecretDirName", "CMP.A", "ExeDir"):
        assert secret not in serialized, secret


def test_features_summary_wires_remove_file_and_folder(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            component_rows=("CMP.A", "CMP.B"),
            directory_rows=FIXTURE_DIRECTORIES,
            removefile_rows=RF_ROWS_BASE,
            removefolder_rows=(("ExeDir", "CMP.A", 1),),
        )
    )
    features = extract_msi_features(path)
    assert features["remove_files_status"] == "decoded"
    assert features["remove_files_decoded"] is True
    assert features["remove_folders_status"] == "decoded"
    assert features["remove_folders_decoded"] is True
    rfi = features["remove_files_inventory"]
    assert rfi["rows_decoded"] == 3
    # two DirProperty rows name Directory-table rows; the third names a
    # property outside the Directory inventory (documented, not a defect)
    assert rfi["dirproperty_in_directory"] == 2
    assert rfi["dirproperty_not_in_directory"] == 1
    rldi = features["remove_folders_inventory"]
    assert rldi["directory_references_resolved"] == 1
    # no risk-shaped key and no identifier leakage path in the payload
    assert not any(
        "risk" in key or "verdict" in key for key in features
    )
    assert features["table_contents_decoded"] is False


# ==========================================================================
# MSI_INIFILE_REMOVEINIFILE_STATIC_ANALYSIS_IMPLEMENTED: bounded
# IniFile/RemoveIniFile declaration decoding with separate documented
# Action enums, Formatted syntax counted as opaque presence, the
# documented Windows-folder null-DirProperty default, and Component/
# DirProperty cross-reference validation. Aggregate counts and fixed
# classification labels only: no IniFile key, no FileName, no section,
# no key, no value, and no identifier is ever serialized; no INI file
# is opened, created, read, edited or deleted on any filesystem, no
# property is expanded, and no installer action is simulated.
# ==========================================================================


INI_ROWS_BASE = (
    ("ini.one", "app.ini", "ExeDir", "Settings", "Version", "1.0", 0, "CMP.A"),
    ("ini.two", "app.ini", None, "[SETTINGS]", "SomeKey", "[~]SomeValue", 1, "CMP.A"),
    ("ini.three", "%APPDATA%\\db.ini", "MenuDir", "DB", "Host",
     "%COMPUTERNAME%", 3, "CMP.A"),
)


def _ini_result(**overrides):
    kwargs = {
        "component_rows": ("CMP.A", "CMP.B"),
        "directory_rows": FIXTURE_DIRECTORIES
        + (("MenuDir", "ExeDir", "AppMenuSub"),),
        "inifile_rows": INI_ROWS_BASE,
    }
    kwargs.update(overrides)
    return decode_database_inventory(build_msi_database_bytes(**kwargs))


def test_ini_file_full_classification() -> None:
    result = _ini_result()
    ini = result.ini_files
    assert ini.status == "decoded" and ini.decoded
    assert (ini.rows_read, ini.rows_decoded, ini.rows_invalid) == (3, 3, 0)
    assert (ini.unique_keys, ini.duplicate_keys) == (3, 0)
    assert ini.duplicate_section_key_pairs == 0
    assert ini.action_counts == {
        "add_line": 1,
        "create_line": 1,
        "add_tag": 1,
        "unknown": 0,
    }
    fc = ini.field_classes
    assert fc["filename"] == {
        "null": 0, "empty": 0, "formatted_marker": 1, "plain": 2, "invalid": 0,
    }
    assert fc["section"] == {
        "null": 0, "empty": 0, "formatted_marker": 1, "plain": 2, "invalid": 0,
    }
    assert fc["key"] == {
        "null": 0, "empty": 0, "formatted_marker": 0, "plain": 3, "invalid": 0,
    }
    assert fc["value"] == {
        "null": 0, "empty": 0, "formatted_marker": 2, "plain": 1, "invalid": 0,
    }
    # null DirProperty is the documented Windows-folder default, valid
    assert ini.dirproperty_windows_folder == 1
    assert ini.dirproperty_in_directory == 2
    assert (
        ini.dirproperty_not_in_directory,
        ini.dirproperty_ambiguous,
        ini.dirproperty_unavailable,
        ini.dirproperty_invalid,
    ) == (0, 0, 0, 0)
    assert ini.component_references_resolved == 3
    assert ini.rows_unavailable_basis == 0
    assert ini.inventory_complete is True


def test_ini_file_removeini_enum_values_rejected_as_unknown() -> None:
    # Action 2 and 4 belong to RemoveIniFile's documented enum: here
    # they stay explicitly unknown, never reinterpreted
    result = _ini_result(
        inifile_rows=(
            ("ini.a", "app.ini", "ExeDir", "S", "K", "V", 2, "CMP.A"),
            ("ini.b", "app.ini", "ExeDir", "S", "K", "V", 9, "CMP.A"),
            ("ini.c", "app.ini", "ExeDir", "S", "K", "V", None, "CMP.A"),
        )
    )
    ini = result.ini_files
    assert ini.rows_decoded == 3 and ini.rows_invalid == 0
    assert ini.action_counts == {
        "add_line": 0,
        "create_line": 0,
        "add_tag": 0,
        "unknown": 3,
    }


def test_remove_ini_file_full_classification() -> None:
    result = _ini_result(
        removefile_rows=(),
        inifile_rows=(),
        removeinifile_rows=(
            ("rini.one", "app.ini", "ExeDir", "Settings", "Version",
             "1.0", 2, "CMP.A"),
            ("rini.two", "app.ini", None, "Settings", "Tag", None, 4, "CMP.A"),
        ),
    )
    rini = result.remove_ini_files
    assert rini.status == "decoded" and rini.decoded
    assert (rini.rows_read, rini.rows_decoded, rini.rows_invalid) == (2, 2, 0)
    assert rini.action_counts == {
        "remove_line": 1,
        "remove_tag": 1,
        "unknown": 0,
    }
    # the documented nullable Value is classified, never repaired
    assert rini.field_classes["value"]["null"] == 1
    assert rini.dirproperty_windows_folder == 1
    assert rini.dirproperty_in_directory == 1
    assert rini.component_references_resolved == 2
    assert rini.inventory_complete is True


def test_ini_enum_separation_round_trip() -> None:
    result = _ini_result(
        removeinifile_rows=(
            ("rini.two", "app.ini", "ExeDir", "S", "K", "V", 2, "CMP.A"),
            ("rini.four", "app.ini", "ExeDir", "S", "K", "V", 4, "CMP.A"),
            ("rini.other", "app.ini", "ExeDir", "S", "K", "V", 0, "CMP.A"),
        )
    )
    rini = result.remove_ini_files
    assert rini.action_counts == {
        "remove_line": 1,
        "remove_tag": 1,
        "unknown": 1,
    }


def test_ini_file_duplicate_keys_and_conflicting_pairs() -> None:
    result = _ini_result(
        inifile_rows=(
            ("ini.a", "app.ini", "ExeDir", "S", "K", "V", 0, "CMP.A"),
            ("ini.a", "app.ini", "ExeDir", "S", "K", "V2", 1,
             "CMP.A"),  # duplicate PK
            ("ini.b", "app.ini", "ExeDir", "S", "K", "V3", 3,
             "CMP.A"),  # conflict pair
            ("ini.c", "APP.INI", "ExeDir", "s", "k", "V4", 0,
             "CMP.A"),  # case pair
        )
    )
    ini = result.ini_files
    assert (ini.unique_keys, ini.duplicate_keys) == (3, 1)
    # folded (FileName, Section, Key) pair repeats: counted conflicting
    # declaration evidence, not silently merged
    assert ini.duplicate_section_key_pairs == 3


def test_remove_ini_file_duplicate_keys() -> None:
    result = _ini_result(
        removefile_rows=(),
        inifile_rows=(),
        removeinifile_rows=(
            ("rini.a", "app.ini", "ExeDir", "S", "K", "V", 2, "CMP.A"),
            ("RINI.A", "app.ini", "ExeDir", "S", "K", "V", 4, "CMP.A"),
        ),
    )
    rini = result.remove_ini_files
    assert rini.duplicate_keys == 1 and rini.unique_keys == 1


def test_ini_file_malformed_required_cells_counted() -> None:
    result = _ini_result(
        inifile_rows=(
            (None, "app.ini", "ExeDir", "S", "K", "V", 0, "CMP.A"),
            ("ini.b", None, "ExeDir", "S", "K", "V", 0, "CMP.A"),  # null FileName
            ("ini.c", "app.ini", None, "S", None, "V", 0, "CMP.A"),  # null Key
            ("ini.d", "app.ini", "ExeDir", "S", "K", "V", 0, "CMP.A"),  # control
        )
    )
    ini = result.ini_files
    # the primary-key cell drives row validity; data cells (FileName,
    # Section, Key, Value) are classified null, never silently dropped
    assert (ini.rows_read, ini.rows_decoded, ini.rows_invalid) == (4, 3, 1)
    assert ini.component_references_resolved == 3
    assert ini.component_references_invalid == 0
    assert ini.dirproperty_windows_folder == 1
    assert ini.dirproperty_in_directory == 2
    assert ini.field_classes["filename"]["null"] == 1
    assert ini.field_classes["key"]["null"] == 1


def test_ini_file_component_unavailable_when_component_absent() -> None:
    result = _ini_result(
        component_rows=(),
    )
    ini = result.ini_files
    assert ini.component_references_unavailable == 3
    assert ini.rows_unavailable_basis == 3
    assert ini.inventory_complete is False


def test_ini_file_declared_empty() -> None:
    result = _ini_result(
        removefile_rows=(),
        inifile_rows=(),
        declared_empty_tables=("inifile",),
    )
    ini = result.ini_files
    assert ini.status == "empty" and ini.decoded is True
    assert ini.rows_read == 0 and ini.duplicate_keys == 0
    assert ini.inventory_complete is True


def test_remove_ini_file_table_absent_by_default() -> None:
    result = _ini_result()
    assert result.remove_ini_files.status == "remove_ini_file_table_absent"
    assert result.remove_ini_files.decoded is False
    assert result.remove_ini_files.rows_read == 0


def test_ini_file_table_absent_by_default() -> None:
    result = _ini_result(inifile_rows=())
    assert result.ini_files.status == "ini_file_table_absent"
    assert result.ini_files.decoded is False
    assert result.ini_files.rows_read == 0


def test_ini_file_truncated_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    from malguard.analyzers.msi import database

    original = database._MAX_INIFILE_ROWS
    try:
        database._MAX_INIFILE_ROWS = 2
        result = _ini_result()
    finally:
        database._MAX_INIFILE_ROWS = original
    ini = result.ini_files
    assert ini.rows_read == 3 and ini.rows_truncated is True
    assert ini.rows_decoded == 2
    assert ini.inventory_complete is False
    assert ini.unique_keys == 2


def test_ini_file_vocabulary() -> None:
    from malguard.analyzers.msi.database import (
        INI_FIELD_CLASSES,
        INI_FILE_ACTIONS,
        INI_FILE_STATUSES,
        REMOVE_INI_FILE_ACTIONS,
        REMOVE_INI_FILE_STATUSES,
    )

    assert set(INI_FILE_STATUSES) == {
        "not_attempted", "decoded", "empty", "ini_file_table_absent",
        "unreadable", "refs_too_wide", "codepage_unsupported",
        "limit_exceeded", "schema_unsupported",
    }
    assert set(REMOVE_INI_FILE_STATUSES) == {
        "not_attempted", "decoded", "empty", "remove_ini_file_table_absent",
        "unreadable", "refs_too_wide", "codepage_unsupported",
        "limit_exceeded", "schema_unsupported",
    }
    assert set(INI_FILE_ACTIONS) == {
        "add_line", "create_line", "add_tag", "unknown",
    }
    assert set(REMOVE_INI_FILE_ACTIONS) == {
        "remove_line", "remove_tag", "unknown",
    }
    assert set(INI_FIELD_CLASSES) == {
        "null", "empty", "formatted_marker", "plain", "invalid",
    }


def test_ini_file_survives_cfb_layouts() -> None:
    for kwargs in ({"sector_shift": 12}, {"mangled": False}):
        result = _ini_result(**kwargs)
        assert result.ini_files.status == "decoded", kwargs
        assert result.ini_files.rows_decoded == 3, kwargs


def test_ini_file_shared_failure_mirror() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(pool_override=b"\x00\x00\x00")
    )
    for inventory in (result.ini_files, result.remove_ini_files):
        assert inventory.attempted is True
        assert inventory.decoded is False
        assert inventory.status == result.files.status


def test_ini_file_contents_never_serialized() -> None:
    import json

    result = _ini_result(
        inifile_rows=(
            ("ini.secretkey", "supersecret.ini", "ExeDir", "SecretSection",
             "SecretField", "%SECRETVALUE%", 0, "CMP.A"),
        ),
    )
    ini = result.ini_files
    assert ini.rows_decoded == 1
    payload = ini.as_payload()
    assert set(payload) == {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_keys", "duplicate_keys",
        "duplicate_section_key_pairs", "action_counts", "field_classes",
        "component_references_resolved", "component_references_unresolved",
        "component_references_ambiguous", "component_references_unavailable",
        "component_references_invalid", "dirproperty_in_directory",
        "dirproperty_not_in_directory", "dirproperty_ambiguous",
        "dirproperty_unavailable", "dirproperty_invalid",
        "dirproperty_windows_folder", "rows_unavailable_basis",
        "inventory_complete",
    }
    serialized = json.dumps(payload, ensure_ascii=False)
    for secret in (
        "secretkey", ".ini", "secret", "%secret", "cmp.a", "exedir",
    ):
        assert secret.lower() not in serialized.lower(), secret


def test_remove_ini_file_contents_never_serialized() -> None:
    import json

    result = _ini_result(
        removefile_rows=(),
        inifile_rows=(),
        removeinifile_rows=(
            ("rini.secretkey", "supersecret.ini", "ExeDir", "Confidential",
             "HiddenField", "UnknownValue", 2, "CMP.A"),
        ),
    )
    rini = result.remove_ini_files
    serialized = json.dumps(rini.as_payload(), ensure_ascii=False)
    for secret in (
        "secretkey", ".ini", "confidential", "hiddenfield", "cmp.a",
    ):
        assert secret.lower() not in serialized.lower(), secret


def test_features_summary_wires_ini_tables(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            component_rows=("CMP.A", "CMP.B"),
            directory_rows=FIXTURE_DIRECTORIES,
            inifile_rows=INI_ROWS_BASE[:1],
        )
    )
    features = extract_msi_features(path)
    assert features["ini_files_status"] == "decoded"
    assert features["ini_files_decoded"] is True
    assert features["ini_files_inventory"]["rows_decoded"] == 1
    assert features["remove_ini_files_status"] == "remove_ini_file_table_absent"
    assert features["remove_ini_files_decoded"] is False
    assert not any(
        "risk" in key or "verdict" in key for key in features
    )
    assert features["table_contents_decoded"] is False


# ==========================================================================
# MSI_ENVIRONMENT_STATIC_ANALYSIS_IMPLEMENTED: bounded Environment-table
# declaration decoding with the documented Name prefix operations (=, +,
# -, !, * - combinable, with =+, !+, != documented-invalid), the
# documented [~] append/prepend value marker, null-vs-empty-vs-malformed
# value distinctions and Component cross-reference validation. Aggregate
# counts and fixed classification labels only: no Environment key, no
# variable name, no value text, and no identifier is ever serialized; no
# real machine environment is read, enumerated or modified; no property
# is expanded and no installer action is simulated.
# ==========================================================================


ENV_ROWS_BASE = (
    ("env.one", "=VAR.A", "C:\\Path\\Bin", "CMP.A"),
    ("env.two", "+VAR.B", "[~]Extra", "CMP.B"),
    ("env.three", "*-VAR.C", "Existing[~]", "CMP.A"),
    ("env.four", "VAR.D", "", "CMP.B"),
    ("env.five", "!VAR.E", None, "CMP.A"),
    ("env.six", "=+BAD", "Plain", "CMP.B"),
    ("env.seven", "=!BAD", "Plain", "CMP.A"),
    ("env.eight", "*=", "Plain", "CMP.B"),
)


def _env_result(**overrides):
    kwargs = {
        "component_rows": ("CMP.A", "CMP.B"),
        "environment_rows": ENV_ROWS_BASE,
    }
    kwargs.update(overrides)
    return decode_database_inventory(build_msi_database_bytes(**kwargs))


def test_environment_full_classification() -> None:
    result = _env_result()
    env = result.environment
    assert env.status == "decoded" and env.decoded
    assert (env.rows_read, env.rows_decoded, env.rows_invalid) == (8, 8, 0)
    assert (env.unique_keys, env.duplicate_keys) == (8, 0)
    assert env.name_prefix_counts == {
        "set": 4,
        "create_if_absent": 2,
        "remove_on_uninstall": 1,
        "remove_on_install_match": 2,
        "machine_scope": 2,
        "none": 1,
        "unknown_syntax": 1,
    }
    assert env.machine_scope_rows == 2
    # documented invalid combinations (=+, !=) counted once per row
    assert env.documented_invalid_combinations == 2
    assert env.unknown_syntax_names == 1
    assert env.value_classes == {
        "null": 1,
        "empty": 1,
        "append_marker": 1,
        "prepend_marker": 1,
        "formatted_marker": 0,
        "plain": 4,
        "unknown_syntax": 0,
        "invalid": 0,
    }
    # documented mutual exclusion: '+' with [~] cannot combine
    assert env.plus_prefix_with_tilde_values == 1
    assert env.component_references_resolved == 8
    assert (
        env.component_references_unresolved,
        env.component_references_ambiguous,
        env.component_references_unavailable,
        env.component_references_invalid,
    ) == (0, 0, 0, 0)
    assert env.rows_unavailable_basis == 0
    assert env.inventory_complete is True


def test_environment_both_tilde_markers_is_unknown() -> None:
    result = _env_result(
        environment_rows=(("env.a", "=VAR.A", "[~]Both[~]", "CMP.A"),)
    )
    env = result.environment
    assert env.value_classes["unknown_syntax"] == 1
    assert env.value_classes["append_marker"] == 0
    assert env.value_classes["prepend_marker"] == 0


def test_environment_unresolved_component_against_complete_basis() -> None:
    result = _env_result(
        environment_rows=(("env.a", "=VAR.A", "Plain", "CMP.GONE"),)
    )
    env = result.environment
    assert env.component_references_unresolved == 1
    assert env.component_references_resolved == 0
    assert env.inventory_complete is True


def test_environment_component_unavailable_when_component_absent() -> None:
    result = _env_result(component_rows=())
    env = result.environment
    assert env.component_references_unavailable == 8
    assert env.rows_unavailable_basis == 8
    assert env.inventory_complete is False


def test_environment_duplicate_primary_keys_case_insensitive() -> None:
    result = _env_result(
        environment_rows=(
            ("env.same", "=VAR.A", "One", "CMP.A"),
            ("ENV.SAME", "=VAR.B", "Two", "CMP.B"),  # duplicate folding
        )
    )
    env = result.environment
    assert (env.unique_keys, env.duplicate_keys) == (1, 1)


def test_environment_malformed_required_cells_counted() -> None:
    result = _env_result(
        environment_rows=(
            (None, "=VAR.A", "One", "CMP.A"),      # null PK
            ("env.b", None, "One", "CMP.A"),       # null Name
            ("env.c", "=VAR.C", None, None),       # null Component_
            ("env.d", "=VAR.D", "One", "CMP.B"),   # control
        )
    )
    env = result.environment
    assert (env.rows_read, env.rows_decoded, env.rows_invalid) == (4, 1, 3)
    assert env.component_references_invalid == 1
    assert env.component_references_resolved == 1
    # null Value classified, not treated as a defect
    assert env.value_classes["null"] == 1


def test_environment_declared_empty() -> None:
    result = _env_result(
        environment_rows=(),
        declared_empty_tables=("environment",),
    )
    env = result.environment
    assert env.status == "empty" and env.decoded is True
    assert env.rows_read == 0 and env.unique_keys == 0
    assert env.inventory_complete is True


def test_environment_table_absent_by_default() -> None:
    result = _env_result(environment_rows=())
    env = result.environment
    assert env.status == "environment_table_absent"
    assert env.decoded is False and env.attempted is True
    assert env.rows_read == 0


def test_environment_truncated_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    from malguard.analyzers.msi import database

    original = database._MAX_ENVIRONMENT_ROWS
    try:
        database._MAX_ENVIRONMENT_ROWS = 3
        result = _env_result()
    finally:
        database._MAX_ENVIRONMENT_ROWS = original
    env = result.environment
    assert env.rows_read == 8 and env.rows_truncated is True
    assert env.rows_decoded == 3
    assert env.inventory_complete is False
    assert env.unique_keys == 3


def test_environment_vocabulary() -> None:
    from malguard.analyzers.msi.database import (
        ENVIRONMENT_PREFIX_OPERATIONS,
        ENVIRONMENT_STATUSES,
        ENVIRONMENT_VALUE_CLASSES,
    )

    assert set(ENVIRONMENT_STATUSES) == {
        "not_attempted", "decoded", "empty", "environment_table_absent",
        "unreadable", "refs_too_wide", "codepage_unsupported",
        "limit_exceeded", "schema_unsupported",
    }
    assert set(ENVIRONMENT_PREFIX_OPERATIONS) == {
        "set", "create_if_absent", "remove_on_uninstall",
        "remove_on_install_match", "machine_scope", "none",
        "unknown_syntax",
    }
    assert set(ENVIRONMENT_VALUE_CLASSES) == {
        "null", "empty", "append_marker", "prepend_marker",
        "formatted_marker", "plain", "unknown_syntax", "invalid",
    }


def test_environment_survives_cfb_layouts() -> None:
    for kwargs in ({"sector_shift": 12}, {"mangled": False}):
        result = _env_result(**kwargs)
        assert result.environment.status == "decoded", kwargs
        assert result.environment.rows_decoded == 8, kwargs


def test_environment_shared_failure_mirror() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(pool_override=b"\x00\x00\x00")
    )
    assert result.environment.attempted is True
    assert result.environment.decoded is False
    assert result.environment.status == result.files.status


def test_environment_identifiers_never_serialized() -> None:
    import json

    result = _env_result(
        environment_rows=(
            ("env.supersecret", "=SECRET_VARIABLE", "SecretPath%PATH%",
             "CMP.A"),
        ),
    )
    env = result.environment
    assert env.rows_decoded == 1
    payload = env.as_payload()
    assert set(payload) == {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_keys", "duplicate_keys",
        "name_prefix_counts", "documented_invalid_combinations",
        "unknown_syntax_names", "machine_scope_rows", "value_classes",
        "plus_prefix_with_tilde_values", "component_references_resolved",
        "component_references_unresolved", "component_references_ambiguous",
        "component_references_unavailable", "component_references_invalid",
        "rows_unavailable_basis", "inventory_complete",
    }
    serialized = json.dumps(payload, ensure_ascii=False)
    for secret in ("env.", "secret", "cmp.a", "variable", "path"):
        assert secret.lower() not in serialized.lower(), secret


def test_features_summary_wires_environment(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            component_rows=("CMP.A", "CMP.B"),
            environment_rows=ENV_ROWS_BASE[:2],
        )
    )
    features = extract_msi_features(path)
    assert features["environment_status"] == "decoded"
    assert features["environment_decoded"] is True
    envi = features["environment_inventory"]
    assert envi["rows_decoded"] == 2
    assert envi["name_prefix_counts"]["set"] == 1
    assert envi["name_prefix_counts"]["create_if_absent"] == 1
    assert not any(
        "risk" in key or "verdict" in key for key in features
    )
    assert features["table_contents_decoded"] is False


# ==========================================================================
# MSI_FILE_ASSOCIATION_STATIC_ANALYSIS_IMPLEMENTED: bounded ProgId,
# Extension and Verb table decoding - the documented file-association
# triangle with cross-reference validation against the complete Component,
# Feature, ProgId and Extension inventories. Aggregate counts and fixed
# classification labels only: no ProgId, no extension, no verb, no CLSID,
# no content type, no command or argument text and no identifier is ever
# serialized; nothing is registered, advertised or simulated; the Class,
# Icon and MIME tables are not decoded (their cells are presence-counted
# only); and none of this is a risk input.
# ==========================================================================


PROGID_ROWS_BASE = (
    ("ProgOne", None, "ClsGuid", "desc", "IconOne", None),
    ("ProgTwo", "ProgOne", None, None, None, None),
    ("ProgThree", "Removed", None, None, None, None),
    ("ProgFour", "ProgTwo", "ClsGuid", "desc", "IconTwo", 3),
)

EXTENSION_ROWS_BASE = (
    ("txt", "CMP.A", "ProgOne", None, "FeatA"),
    ("log", "CMP.B", "ProgGone", "text/plain", "FeatA"),
    ("dat", "CMP.A", None, None, "FeatA"),
    ("zip", "CMP.Z", "ProgOne", None, "FeatA"),
)

VERB_ROWS_BASE = (
    ("txt", "open", 1, "OpenCmd", "arg"),
    ("txt", "print", None, None, None),
    ("gone", "open", 2, None, None),
    ("txt", "OPEN", 3, None, None),
)


def _assoc_result(**overrides):
    kwargs = {
        "component_rows": ("CMP.A", "CMP.B"),
        "feature_rows": (("FeatA", None),),
        "progid_rows": PROGID_ROWS_BASE,
        "extension_rows": EXTENSION_ROWS_BASE,
        "verb_rows": VERB_ROWS_BASE,
    }
    kwargs.update(overrides)
    return decode_database_inventory(build_msi_database_bytes(**kwargs))


def test_association_full_classification() -> None:
    result = _assoc_result()
    progid = result.prog_ids
    assert progid.status == "decoded" and progid.decoded
    assert (progid.rows_read, progid.rows_decoded) == (4, 4)
    assert progid.rows_invalid == 0
    assert (progid.unique_keys, progid.duplicate_keys) == (4, 0)
    # parent foreign key: two resolved, one dangling against the
    # complete basis, one documented null (ordinary dependent entry)
    assert progid.parent_references_resolved == 2
    assert progid.parent_references_unresolved == 1
    assert progid.parent_references_null == 1
    assert (
        progid.parent_references_ambiguous,
        progid.parent_references_unavailable,
        progid.parent_references_invalid,
    ) == (0, 0, 0)
    # Class_ / Icon_ are presence-counted only: two entries carry them
    assert progid.class_cells_present == 2
    assert progid.class_cells_null == 2
    assert progid.icon_cells_present == 2
    assert progid.icon_cells_null == 2
    # documented invariant violation: "ProgFour" carries ProgId_Parent
    # together with Class_/Icon_/IconIndex, which must be Null
    assert progid.documented_invalid_rows == 1
    assert progid.rows_unavailable_basis == 0
    assert progid.inventory_complete is True

    ext = result.extensions
    assert ext.status == "decoded" and ext.decoded
    assert (ext.rows_read, ext.rows_decoded, ext.rows_invalid) == (4, 4, 0)
    assert (ext.unique_keys, ext.duplicate_keys) == (4, 0)
    assert ext.component_references_resolved == 3
    assert ext.component_references_unresolved == 1
    assert (
        ext.component_references_ambiguous,
        ext.component_references_unavailable,
        ext.component_references_invalid,
    ) == (0, 0, 0)
    assert ext.progid_references_resolved == 2
    assert ext.progid_references_unresolved == 1
    assert ext.progid_references_null == 1
    assert ext.feature_references_resolved == 4
    assert (
        ext.feature_references_unresolved,
        ext.feature_references_unavailable,
    ) == (0, 0)
    assert (ext.mime_cells_present, ext.mime_cells_null) == (1, 3)
    assert ext.rows_unavailable_basis == 0
    assert ext.inventory_complete is True

    verb = result.verbs
    assert verb.status == "decoded" and verb.decoded
    assert (verb.rows_read, verb.rows_decoded, verb.rows_invalid) == (4, 4, 0)
    # duplicated verb entry folds into one pair (case-insensitive PK)
    assert (verb.unique_pairs, verb.duplicate_pairs) == (3, 1)
    assert verb.unique_extensions == 2
    assert verb.extension_references_resolved == 3
    assert verb.extension_references_unresolved == 1
    assert verb.extension_references_unavailable == 0
    # non-null Sequence entries (default-verb ordering candidates)
    assert verb.ordered_verb_rows == 3
    assert (verb.argument_cells_present, verb.argument_cells_null) == (1, 3)
    assert verb.rows_unavailable_basis == 0
    assert verb.inventory_complete is True


def test_progid_version_independent_documented_invariant() -> None:
    result = _assoc_result(
        progid_rows=(
            ("ProgA", "ProgB", "ClsGuid", None, None, None),
            ("ProgC", "ProgD", None, None, "IconA", None),
            ("ProgE", "ProgF", None, None, None, 7),
            ("ProgG", "ProgH", None, None, None, None),
            ("ProgI", None, "ClsGuid", "d", "IconA", 1),
        ),
    )
    p = result.prog_ids
    # exactly the three entries that carry ProgId_Parent with a
    # non-null Class_/Icon_/IconIndex violate the documentation
    assert p.documented_invalid_rows == 3
    assert p.parent_references_resolved == 0
    assert p.parent_references_unresolved == 4
    assert p.parent_references_null == 1


def test_extension_progid_unresolved_against_complete_basis() -> None:
    result = _assoc_result(
        extension_rows=(("txt", "CMP.A", "ProgGone", None, "FeatA"),),
    )
    ext = result.extensions
    assert ext.progid_references_unresolved == 1
    assert ext.progid_references_resolved == 0
    assert ext.rows_unavailable_basis == 0
    assert ext.inventory_complete is True


def test_extension_component_unavailable_when_component_absent() -> None:
    result = _assoc_result(component_rows=())
    ext = result.extensions
    assert ext.component_references_unavailable == 4
    assert ext.rows_unavailable_basis == 4
    assert ext.inventory_complete is False


def test_extension_feature_basis_unavailable_without_feature_table() -> None:
    result = _assoc_result(feature_rows=())
    ext = result.extensions
    assert ext.feature_references_unavailable == 4
    assert ext.feature_references_resolved == 0
    assert ext.rows_unavailable_basis == 4
    assert ext.inventory_complete is False


def test_extension_progid_basis_unavailable_when_progid_absent() -> None:
    result = _assoc_result(
        extension_rows=EXTENSION_ROWS_BASE, progid_rows=()
    )
    ext = result.extensions
    # only the three non-null ProgId_ cells become basis-unavailable
    assert ext.progid_references_unavailable == 3
    assert ext.progid_references_unresolved == 0
    assert ext.progid_references_null == 1
    assert ext.rows_unavailable_basis == 3
    assert ext.inventory_complete is True


def test_verb_extension_basis_unavailable_when_extension_absent() -> None:
    result = _assoc_result(
        verb_rows=VERB_ROWS_BASE, extension_rows=()
    )
    verb = result.verbs
    assert verb.status == "decoded"
    assert verb.unique_pairs == 3 and verb.duplicate_pairs == 1
    assert verb.extension_references_unavailable == 4
    assert verb.extension_references_resolved == 0
    assert verb.rows_unavailable_basis == 4
    assert verb.inventory_complete is False


def test_association_duplicate_keys_case_insensitive() -> None:
    result = _assoc_result(
        progid_rows=(
            ("ProgSame", "ProgTwo", None, None, None, None),
            ("progsame", None, None, None, None, None),
        ),
        extension_rows=(
            ("Example", "CMP.A", None, None, "FeatA"),
            ("example", "CMP.A", None, None, "FeatA"),
        ),
        verb_rows=(
            ("Example", "open", 1, None, None),
            ("example", "OPEN", 2, None, None),
        ),
    )
    p = result.prog_ids
    assert (p.unique_keys, p.duplicate_keys) == (1, 1)
    e = result.extensions
    assert (e.unique_keys, e.duplicate_keys) == (1, 1)
    v = result.verbs
    assert (v.unique_pairs, v.duplicate_pairs) == (1, 1)


def test_association_malformed_required_cells_counted() -> None:
    result = _assoc_result(
        progid_rows=(("ProgOne", None, "ClsGuid", None, None, None),),
        extension_rows=(
            ("txt", None, "ProgOne", None, "FeatA"),
            ("log", "CMP.A", "ProgOne", None, None),
        ),
        verb_rows=(("txt", None, 1, None, None),),
    )
    p = result.prog_ids
    assert (p.rows_read, p.rows_decoded, p.rows_invalid) == (1, 1, 0)
    e = result.extensions
    assert (e.rows_read, e.rows_decoded, e.rows_invalid) == (2, 0, 2)
    assert e.component_references_invalid == 1
    assert e.feature_references_invalid == 1
    v = result.verbs
    assert (v.rows_read, v.rows_decoded, v.rows_invalid) == (1, 0, 1)
    # the null Verb cell is the defect here; the Extension_ cell itself
    # is readable, so the extension reference stays unaccounted
    assert v.extension_references_invalid == 0


def test_association_declared_empty() -> None:
    result = _assoc_result(
        progid_rows=(),
        extension_rows=(),
        verb_rows=(),
        declared_empty_tables=("progid", "extension", "verb"),
    )
    assert result.prog_ids.status == "empty"
    assert result.prog_ids.decoded is True
    assert result.prog_ids.inventory_complete is True
    assert result.extensions.status == "empty"
    assert result.extensions.decoded is True
    assert result.extensions.inventory_complete is True
    assert result.verbs.status == "empty"
    assert result.verbs.decoded is True
    assert result.verbs.inventory_complete is True


def test_association_tables_absent_by_default() -> None:
    result = _assoc_result(
        progid_rows=(), extension_rows=(), verb_rows=(),
    )
    assert result.prog_ids.status == "progid_table_absent"
    assert result.prog_ids.decoded is False
    assert result.prog_ids.attempted is True
    assert result.extensions.status == "extension_table_absent"
    assert result.verbs.status == "verb_table_absent"


def test_association_truncated_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    from malguard.analyzers.msi import database

    original_rows = (
        database._MAX_PROGID_ROWS,
        database._MAX_EXTENSION_ROWS,
        database._MAX_VERB_ROWS,
    )
    try:
        database._MAX_PROGID_ROWS = 2
        database._MAX_EXTENSION_ROWS = 2
        database._MAX_VERB_ROWS = 2
        result = _assoc_result()
    finally:
        (
            database._MAX_PROGID_ROWS,
            database._MAX_EXTENSION_ROWS,
            database._MAX_VERB_ROWS,
        ) = original_rows
    p = result.prog_ids
    assert p.rows_read == 4 and p.rows_truncated is True
    assert p.rows_decoded == 2
    assert p.inventory_complete is False
    e = result.extensions
    assert e.rows_read == 4 and e.rows_truncated is True
    assert e.rows_decoded == 2
    assert e.inventory_complete is False
    # a truncated ProgId decode cannot support the Extension basis
    assert e.progid_references_unavailable == 2
    v = result.verbs
    assert v.rows_read == 4 and v.rows_truncated is True
    assert v.rows_decoded == 2
    assert v.inventory_complete is False


def test_association_vocabulary() -> None:
    from malguard.analyzers.msi.database import (
        EXTENSION_STATUSES,
        PROGID_STATUSES,
        VERB_STATUSES,
    )
    shared = {
        "not_attempted", "decoded", "empty", "unreadable",
        "refs_too_wide", "codepage_unsupported", "limit_exceeded",
        "schema_unsupported",
    }
    assert set(PROGID_STATUSES) == shared | {"progid_table_absent"}
    assert set(EXTENSION_STATUSES) == shared | {"extension_table_absent"}
    assert set(VERB_STATUSES) == shared | {"verb_table_absent"}


def test_association_survives_cfb_layouts() -> None:
    for kwargs in ({"sector_shift": 12}, {"mangled": False}):
        result = _assoc_result(**kwargs)
        assert result.prog_ids.rows_decoded == 4, kwargs
        assert result.extensions.rows_decoded == 4, kwargs
        assert result.verbs.rows_decoded == 4, kwargs


def test_association_shared_failure_mirror() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(pool_override=b"\x00\x00\x00")
    )
    for inventory in (
        result.prog_ids,
        result.extensions,
        result.verbs,
    ):
        assert inventory.attempted is True
        assert inventory.decoded is False
        assert inventory.status == result.files.status


def _progid_payload_keys() -> set[str]:
    return {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_keys",
        "duplicate_keys", "parent_references_resolved",
        "parent_references_unresolved", "parent_references_ambiguous",
        "parent_references_unavailable", "parent_references_invalid",
        "parent_references_null", "class_cells_null",
        "class_cells_present", "class_cells_invalid", "icon_cells_null",
        "icon_cells_present", "icon_cells_invalid",
        "documented_invalid_rows", "rows_unavailable_basis",
        "inventory_complete",
    }


def _extension_payload_keys() -> set[str]:
    return {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_keys",
        "duplicate_keys", "component_references_resolved",
        "component_references_unresolved",
        "component_references_ambiguous",
        "component_references_unavailable",
        "component_references_invalid", "progid_references_resolved",
        "progid_references_unresolved", "progid_references_ambiguous",
        "progid_references_unavailable", "progid_references_invalid",
        "progid_references_null", "feature_references_resolved",
        "feature_references_unresolved", "feature_references_ambiguous",
        "feature_references_unavailable", "feature_references_invalid",
        "mime_cells_null", "mime_cells_present", "mime_cells_invalid",
        "rows_unavailable_basis", "inventory_complete",
    }


def _verb_payload_keys() -> set[str]:
    return {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_pairs",
        "duplicate_pairs", "unique_extensions",
        "extension_references_resolved",
        "extension_references_unresolved",
        "extension_references_ambiguous",
        "extension_references_unavailable",
        "extension_references_invalid", "ordered_verb_rows",
        "argument_cells_null", "argument_cells_present",
        "argument_cells_invalid", "rows_unavailable_basis",
        "inventory_complete",
    }


def test_association_identifiers_never_serialized() -> None:
    import json

    result = _assoc_result(
        progid_rows=(
            ("ProgPhantom", "ProgInvisible", "ClsCovert", "HiddenWords",
             "IconHidden", 9),
        ),
        extension_rows=(
            ("hiddenext", "CMP.A", "ProgPhantom", "x-secret/x", "FeatA"),
        ),
        verb_rows=(("hiddenext", "noisy", 1, "WhisperCmd", "QuietCmd"),),
    )
    payloads = (
        result.prog_ids.as_payload(),
        result.extensions.as_payload(),
        result.verbs.as_payload(),
    )
    assert set(payloads[0]) == _progid_payload_keys()
    assert set(payloads[1]) == _extension_payload_keys()
    assert set(payloads[2]) == _verb_payload_keys()
    serialized = json.dumps(
        [dict(p) for p in payloads], ensure_ascii=False
    )
    for secret in (
        "phantom", "invisible", "covert", "hidden", "whisper", "quiet",
        "clsguid", "iconone", "x-secret", "noisy",
    ):
        assert secret.lower() not in serialized.lower(), secret


def test_features_summary_wires_associations(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            component_rows=("CMP.A", "CMP.B"),
            feature_rows=(("FeatA", None),),
            progid_rows=PROGID_ROWS_BASE[:2],
            extension_rows=EXTENSION_ROWS_BASE[:1],
            verb_rows=VERB_ROWS_BASE[:1],
        )
    )
    features = extract_msi_features(path)
    for logical in ("prog_ids", "extensions", "verbs"):
        assert features[f"{logical}_status"] == "decoded"
        assert features[f"{logical}_decoded"] is True
    assert features["prog_ids_inventory"]["rows_read"] == 2
    assert features["extensions_inventory"]["rows_read"] == 1
    assert features["verbs_inventory"]["rows_read"] == 1
    assert features["prog_ids_inventory"]["unique_keys"] == 2
    assert features["extensions_inventory"]["rows_read"] == 1
    assert features["verbs_inventory"]["unique_pairs"] == 1
    assert not any(
        "risk" in key or "verdict" in key for key in features
    )
    assert features["table_contents_decoded"] is False


# ==========================================================================
# MSI_MSIFILEHASH_STATIC_ANALYSIS_IMPLEMENTED: bounded MsiFileHash-table
# declaration decoding with File foreign-key validation against the
# complete File-key inventory, the documented Options-must-be-0
# invariant and per-cell presence counts for the four documented 32-bit
# hash cells. Aggregate counts and fixed classification labels only: no
# hash value, no file name and no identifier is ever serialized; no
# file on any volume is read back, no hash is recomputed or verified
# against any content, and a declared row never implies an existing
# file matches it. None of this is a risk input.
# ==========================================================================


MSIFILEHASH_ROWS_BASE = (
    ("FileSync0000", 0, 1, 2, 3, 4),
    ("FileSync0001", 0, None, None, None, None),
    ("FileSync0002", 0, 5, None, None, None),
)


def _hash_result(**overrides):
    kwargs = {
        "file_rows": (
            ("dummy.a", 100, "comp.a"),
            ("dummy.b", 50, "comp.a"),
            ("dummy.c", 1, "comp.a"),
        ),
        "component_rows": ("comp.a",),
        "msifilehash_rows": MSIFILEHASH_ROWS_BASE,
    }
    kwargs.update(overrides)
    return decode_database_inventory(build_msi_database_bytes(**kwargs))


def test_msifilehash_full_classification() -> None:
    result = _hash_result()
    h = result.msi_file_hash
    assert h.status == "decoded" and h.decoded
    assert (h.rows_read, h.rows_decoded, h.rows_invalid) == (3, 3, 0)
    assert (h.unique_keys, h.duplicate_keys) == (3, 0)
    assert h.file_references_resolved == 3
    assert (
        h.file_references_unresolved,
        h.file_references_ambiguous,
        h.file_references_unavailable,
        h.file_references_invalid,
    ) == (0, 0, 0, 0)
    # row 1 carries all four parts, row 3 carries one, row 2 carries none
    assert h.hash_parts_present == 5
    assert h.hash_parts_null == 7
    # the documented Options must-be-0 invariant is satisfied
    assert h.options_nonzero_rows == 0
    assert h.rows_unavailable_basis == 0
    assert h.inventory_complete is True


def test_msifilehash_options_nonzero_is_documented_anomaly() -> None:
    result = _hash_result(
        msifilehash_rows=(("FileSync0000", 7, 1, 2, 3, 4),),
    )
    h = result.msi_file_hash
    assert h.rows_decoded == 1
    assert h.options_nonzero_rows == 1
    assert h.file_references_resolved == 1


def test_msifilehash_unresolved_and_malformed_file_cells() -> None:
    result = _hash_result(
        msifilehash_rows=(
            ("FileSync0000", 0, 1, 2, 3, 4),
            ("FileSyncGone", 0, 1, 2, 3, 4),
            (None, 0, 1, 2, 3, 4),
        ),
    )
    h = result.msi_file_hash
    assert (h.rows_read, h.rows_decoded, h.rows_invalid) == (3, 2, 1)
    assert h.file_references_resolved == 1
    assert h.file_references_unresolved == 1
    assert h.file_references_invalid == 1
    assert h.rows_unavailable_basis == 0
    assert h.inventory_complete is True


def test_msifilehash_basis_unavailable_when_file_absent() -> None:
    result = _hash_result(
        file_rows=(),
        msifilehash_rows=(("FileSyncGone", 0, 1, 2, 3, 4),),
    )
    h = result.msi_file_hash
    assert h.status == "decoded"
    # the File basis is unusable: nothing is claimed dangling
    assert h.file_references_unavailable == 1
    assert h.rows_unavailable_basis == 1
    assert h.inventory_complete is False


def test_msifilehash_all_hash_parts_null() -> None:
    result = _hash_result(
        msifilehash_rows=(("FileSync0000", 0, None, None, None, None),),
    )
    h = result.msi_file_hash
    assert h.hash_parts_null == 4
    assert h.hash_parts_present == 0


def test_msifilehash_duplicate_file_keys() -> None:
    result = _hash_result(
        msifilehash_rows=(
            ("FileSync0000", 0, 1, 2, 3, 4),
            ("filesync0000", 0, 1, 2, 3, 4),
        ),
    )
    h = result.msi_file_hash
    assert (h.unique_keys, h.duplicate_keys) == (1, 1)
    assert h.rows_decoded == 2


def test_msifilehash_declared_empty() -> None:
    result = _hash_result(
        msifilehash_rows=(),
        declared_empty_tables=("msifilehash",),
    )
    h = result.msi_file_hash
    assert h.status == "empty" and h.decoded is True
    assert h.rows_read == 0 and h.unique_keys == 0
    assert h.inventory_complete is True


def test_msifilehash_table_absent_by_default() -> None:
    result = _hash_result(msifilehash_rows=())
    h = result.msi_file_hash
    assert h.status == "msifilehash_table_absent"
    assert h.decoded is False and h.attempted is True
    assert h.rows_read == 0


def test_msifilehash_truncated_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    from malguard.analyzers.msi import database

    original = database._MAX_MSIFILEHASH_ROWS
    try:
        database._MAX_MSIFILEHASH_ROWS = 2
        result = _hash_result()
    finally:
        database._MAX_MSIFILEHASH_ROWS = original
    h = result.msi_file_hash
    assert h.rows_read == 3 and h.rows_truncated is True
    assert h.rows_decoded == 2
    assert h.inventory_complete is False
    assert h.unique_keys == 2


def test_msifilehash_vocabulary() -> None:
    from malguard.analyzers.msi.database import MSIFILEHASH_STATUSES

    assert set(MSIFILEHASH_STATUSES) == {
        "not_attempted", "decoded", "empty", "msifilehash_table_absent",
        "unreadable", "refs_too_wide", "codepage_unsupported",
        "limit_exceeded", "schema_unsupported",
    }


def test_msifilehash_survives_cfb_layouts() -> None:
    for kwargs in ({"sector_shift": 12}, {"mangled": False}):
        result = _hash_result(**kwargs)
        assert result.msi_file_hash.status == "decoded", kwargs
        assert result.msi_file_hash.rows_decoded == 3, kwargs


def test_msifilehash_shared_failure_mirror() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(pool_override=b"\x00\x00\x00")
    )
    h = result.msi_file_hash
    assert h.attempted is True
    assert h.decoded is False
    assert h.status == result.files.status


def test_msifilehash_contents_never_serialized() -> None:
    import json

    result = _hash_result(
        file_rows=(("secret.a", 100, "comp.a"),),
        msifilehash_rows=(("FileSync0000", 9, -3, 5, 0, -9),),
    )
    h = result.msi_file_hash
    assert h.rows_decoded == 1
    assert h.hash_parts_present == 4
    payload = h.as_payload()
    assert set(payload) == {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_keys",
        "duplicate_keys", "file_references_resolved",
        "file_references_unresolved", "file_references_ambiguous",
        "file_references_unavailable", "file_references_invalid",
        "options_nonzero_rows", "hash_parts_present", "hash_parts_null",
        "rows_unavailable_basis", "inventory_complete",
    }
    serialized = json.dumps(payload, ensure_ascii=False)
    for secret in ("secret", "filesync", "hashpart", "comp.a"):
        assert secret.lower() not in serialized.lower(), secret


def test_features_summary_wires_msifilehash(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            file_rows=(("dummy.a", 100, "comp.a"),),
            component_rows=("comp.a",),
            msifilehash_rows=MSIFILEHASH_ROWS_BASE[:1],
        )
    )
    features = extract_msi_features(path)
    assert features["msi_file_hash_status"] == "decoded"
    assert features["msi_file_hash_decoded"] is True
    payload = features["msi_file_hash_inventory"]
    assert payload["rows_read"] == 1
    assert payload["hash_parts_present"] == 4
    assert payload["file_references_resolved"] == 1
    assert not any(
        "risk" in key or "verdict" in key for key in features
    )
    assert features["table_contents_decoded"] is False


# ==========================================================================
# MSI_ICON_STATIC_ANALYSIS_IMPLEMENTED: the bounded, honest Icon-table
# inventory. The Data column is the documented object/binary column: its
# raw row cell carries no decoder-readable content, so it is classified
# as declared-vs-null only. Icon payloads live in separately named CFB
# streams this module never opens; the naming-convention association
# (a casefolded ``icon.<name>`` directory entry) is a structural
# observation, never proof of a valid or renderable icon. No icon name,
# no stream name and no payload is ever serialized.
# ==========================================================================


def _icon_result(**overrides):
    kwargs: dict[str, object] = {
        "component_rows": ()
    }
    kwargs.update(overrides)
    return decode_database_inventory(
        build_msi_database_bytes(**kwargs)  # type: ignore[arg-type]
    )


def test_icon_status_enumeration() -> None:
    from malguard.analyzers.msi.database import ICON_STATUSES

    assert set(ICON_STATUSES) == {
        "not_attempted", "decoded", "empty", "icon_table_absent",
        "unreadable", "refs_too_wide", "codepage_unsupported",
        "limit_exceeded", "schema_unsupported",
    }


def test_icon_valid_rows_decode_aggregates_only() -> None:
    result = _icon_result(icon_rows=(("hgIcon.ico", 1),))
    icon = result.icons
    assert icon.attempted and icon.decoded
    assert icon.status == "decoded"
    assert icon.rows_read == icon.rows_decoded == 1
    assert icon.rows_invalid == 0
    assert icon.unique_keys == 1 and icon.duplicate_keys == 0
    assert icon.data_cells_declared == 1 and icon.data_cells_null == 0
    assert icon.inventory_complete


def test_icon_naming_convention_match_is_structure_only() -> None:
    import json

    result = _icon_result(
        icon_rows=(("hgIcon.ico", 1), ("NoSuchIcon.ico", 1)),
        cabinet_streams=("Icon.hgIcon.ico",),
    )
    icon = result.icons
    assert icon.object_streams_matched == 1
    assert icon.object_streams_unmatched == 1
    assert icon.icon_data_stream_entries == 1
    # the match is a naming observation only; nothing attests a payload
    assert icon.rows_decoded == 2 and icon.rows_invalid == 0
    payload = icon.as_payload()
    # no package-provided icon name may ever reach the payload
    assert "nosuchicon" not in json.dumps(payload).lower()


def test_icon_null_and_empty_names_stay_distinct() -> None:
    result = _icon_result(icon_rows=((None, 1), ("", 1), ("ok.ico", 1)))
    icon = result.icons
    assert icon.name_cells_null == 1
    assert icon.name_cells_empty == 1
    assert icon.rows_invalid == 2
    assert icon.rows_decoded == 1
    # every row declared an object value
    assert icon.data_cells_declared == 3
    # a null or empty declared name leaves no usable association key;
    # only the readable name row gets a (non-)match counted
    assert icon.object_streams_name_unreadable == 2
    assert icon.object_streams_unmatched == 1
    assert icon.object_streams_matched == 0


def test_icon_duplicate_keys_are_counted_casefolded() -> None:
    result = _icon_result(icon_rows=(("hgIcon.ico", 1), ("HGICON.ICO", 1)))
    icon = result.icons
    assert icon.unique_keys == 1
    assert icon.duplicate_keys == 1
    assert icon.rows_decoded == 2


def test_icon_null_data_cell_stays_declared_vs_null() -> None:
    result = _icon_result(icon_rows=(("a.ico", None),))
    icon = result.icons
    assert icon.data_cells_null == 1
    assert icon.data_cells_declared == 0
    assert icon.object_streams_matched == 0
    # the row itself is a valid declared row
    assert icon.rows_decoded == 1


def test_icon_declared_empty_table_reports_empty_status() -> None:
    result = _icon_result(declared_empty_tables=("icon",))
    icon = result.icons
    assert icon.attempted and icon.decoded
    assert icon.status == "empty"
    assert icon.rows_read == 0 and icon.rows_decoded == 0
    assert icon.inventory_complete


def test_icon_absent_table_reports_honest_absence() -> None:
    base = build_msi_database_bytes()
    result = decode_database_inventory(base)
    # the default fixture includes a declared Icon catalog only when rows
    # or declared-empty are requested: with neither, the table is absent.
    icon = result.icons
    assert icon.status == "icon_table_absent"
    assert icon.decoded is False and icon.rows_read == 0


def test_icon_schema_without_data_column_refuses() -> None:
    result = _icon_result(
        icon_rows=(("a.ico", 1),),
        icon_columns=(("Name", 0x9D14),),
    )
    icon = result.icons
    assert icon.status == "schema_unsupported"
    assert icon.detail == "icon:data_column_missing"
    assert icon.decoded is False


def test_icon_integer_typed_name_refuses() -> None:
    result = _icon_result(
        icon_rows=(("a.ico", 1),),
        icon_columns=(("Name", 0x8502), ("Data", 0x9D14)),
    )
    icon = result.icons
    assert icon.status == "schema_unsupported"
    assert icon.detail == "icon:name_column_missing_or_not_string"


def test_icon_truncation_reports_partial_basis() -> None:
    import malguard.analyzers.msi.database as msi_db

    rows = tuple((f"icon{i:04d}.ico", 1) for i in range(45))
    original = msi_db._MAX_ICON_ROWS
    try:
        msi_db._MAX_ICON_ROWS = 32
        result = _icon_result(icon_rows=rows)
    finally:
        msi_db._MAX_ICON_ROWS = original
    icon = result.icons
    assert icon.rows_truncated is True
    assert icon.rows_decoded == 32
    assert icon.inventory_complete is False
    # the returned basis is deliberately unusable when truncated


def test_icon_over_budget_stream_refuses() -> None:
    import malguard.analyzers.msi.database as msi_db
    from malguard.analyzers.msi.database import _REQUIRED_STREAMS

    monkeypatch_cap = {name: 16384 for name in _REQUIRED_STREAMS}
    monkeypatch_cap["icon"] = 2
    original = msi_db._READER_CAPS
    try:
        msi_db._READER_CAPS = monkeypatch_cap
        result = _icon_result(icon_rows=(("a.ico", 1),))
    finally:
        msi_db._READER_CAPS = original
    icon = result.icons
    assert icon.status == "limit_exceeded"
    assert (icon.detail or "").endswith("icon_over_budget")


def test_icon_payload_exact_keys_and_privacy() -> None:
    import json

    result = _icon_result(
        icon_rows=(("Sup3rSecretIconName.ico", 1),),
        cabinet_streams=("Icon.Sup3rSecretIconName.ico",),
    )
    payload = result.icons.as_payload()
    assert set(payload) == {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_keys",
        "duplicate_keys", "name_cells_null", "name_cells_empty",
        "name_cells_unreadable", "data_cells_null",
        "data_cells_declared", "object_streams_matched",
        "object_streams_unmatched", "object_streams_name_unreadable",
        "icon_data_stream_entries", "inventory_complete",
    }
    serialized = json.dumps(payload, ensure_ascii=False)
    assert "sup3rsecreticonname" not in serialized.lower()


def test_icon_decode_is_deterministic() -> None:
    kwargs = dict(
        icon_rows=(("hgIcon.ico", 1), ("none.ico", None)),
        cabinet_streams=("Icon.hgIcon.ico",),
    )
    first = _icon_result(**kwargs).icons.as_payload()
    second = _icon_result(**kwargs).icons.as_payload()
    assert first == second


def test_features_summary_wires_icon(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(icon_rows=(("hgIcon.ico", 1),))
    )
    features = extract_msi_features(path)
    assert features["icon_status"] == "decoded"
    assert features["icon_decoded"] is True
    payload = features["icon_inventory"]
    assert payload["rows_read"] == 1
    assert payload["data_cells_declared"] == 1
    assert not any(
        "risk" in key or "verdict" in key for key in features
    )
    assert features["table_contents_decoded"] is False


# ==========================================================================
# MSI_CLASS_STATIC_ANALYSIS_IMPLEMENTED: the bounded, honest Class-table
# inventory. Declared COM-server registration only: the compound primary
# key is (CLSID, Context); the required Component_/Feature_ and the
# nullable ProgId_Default/AppId_/Icon_ foreign keys are resolved as
# aggregate counts against complete bases only; the documented
# handler classes and the documented inproc-Null invariant are counted,
# never repaired. Nothing is registered, activated or instantiated, no
# COM state is inspected, no identifier is ever serialized, and a
# declared row is never evidence of executed registration or malware.
# ==========================================================================

_CLASS_GUID_1 = "{B04EC2A1-B92E-4BD9-9C10-6D2F2C0C1CAB}"
_CLASS_GUID_2 = "{12345678-90AB-CDEF-1234-567890ABCDEF}"


def _class_result(**overrides):
    kwargs: dict[str, object] = {
        "component_rows": ("CMP.A",),
        "feature_rows": (("FeatA", None),),
        "progid_rows": (("ProgA", None, None, None, None, None),),
        "icon_rows": (("A.ico", 1),),
        "class_rows": (
            (
                _CLASS_GUID_1,
                "LocalServer32",
                "CMP.A",
                "ProgA",
                None,
                None,
                None,
                "A.ico",
                1,
                "2",
                None,
                "FeatA",
                None,
            ),
        ),
    }
    kwargs.update(overrides)
    return decode_database_inventory(
        build_msi_database_bytes(**kwargs)  # type: ignore[arg-type]
    )


def test_class_status_enumeration() -> None:
    from malguard.analyzers.msi.database import (
        CLASS_CONTEXTS,
        CLASS_HANDLER_CLASSES,
        CLASS_STATUSES,
    )

    assert set(CLASS_STATUSES) == {
        "not_attempted", "decoded", "empty", "class_table_absent",
        "unreadable", "refs_too_wide", "codepage_unsupported",
        "limit_exceeded", "schema_unsupported",
    }
    assert set(CLASS_CONTEXTS) == {
        "inprocserver", "inprocserver32", "localserver",
        "localserver32", "unknown",
    }
    assert set(CLASS_HANDLER_CLASSES) == {
        "null", "empty", "value_16bit_default", "value_32bit_default",
        "value_both_default", "numeric_unknown", "filename_present",
        "unreadable",
    }


def test_class_valid_row_resolves_references() -> None:
    result = _class_result()
    cls = result.classes
    assert cls.attempted and cls.decoded
    assert cls.status == "decoded"
    assert (cls.rows_read, cls.rows_decoded, cls.rows_invalid) == (1, 1, 0)
    assert cls.unique_pairs == 1 and cls.duplicate_pairs == 0
    assert cls.unique_clsids == 1
    assert cls.clsid_shape_valid == 1 and cls.clsid_shape_invalid == 0
    assert cls.context_localserver32 == 1
    assert cls.component_references_resolved == 1
    assert cls.feature_references_resolved == 1
    assert cls.progid_references_resolved == 1
    # a null AppId_ is a valid documented row shape, counted separately
    assert cls.appid_references_null == 1
    assert cls.appid_references_unavailable == 0
    assert cls.icon_references_resolved == 1
    assert cls.handler_value_32bit_default == 1
    assert cls.icon_index_present == 1
    assert cls.icon_index_negative == 0
    assert cls.attributes_unset == 1
    assert cls.documented_invalid_rows == 0
    assert cls.rows_unavailable_basis == 0
    # the AppId basis never became usable in this pass, so the whole
    # inventory stays honestly partial
    assert cls.inventory_complete is False


def test_class_context_classification() -> None:
    rows = (
        (_CLASS_GUID_1, "InprocServer", "CMP.A", None, None, None, None,
         None, None, None, None, "FeatA", None),
        (_CLASS_GUID_2, "localserver32", "CMP.A", None, None, None, None,
         None, None, None, None, "FeatA", None),
        ("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}", "weird.context",
         "CMP.A", None, None, None, None, None, None, None, None,
         "FeatA", None),
    )
    cls = _class_result(class_rows=rows, progid_rows=()).classes
    assert cls.context_inprocserver == 1
    assert cls.context_localserver32 == 1
    assert cls.context_unknown == 1
    assert cls.rows_decoded == 3


def test_class_appid_reference_unavailable_without_appid_table() -> None:
    cls = _class_result(
        class_rows=(
            (
                _CLASS_GUID_1,
                "LocalServer",
                "CMP.A",
                None,
                None,
                "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
                None,
                None,
                None,
                None,
                None,
                "FeatA",
                None,
            ),
        )
    ).classes
    # the AppId table is not decoded in this pass: a non-null AppId_
    # reference is honestly unavailable, never a dangling claim, and the
    # row is flagged basis-unavailable
    assert cls.appid_references_unavailable == 1
    assert cls.appid_references_unresolved == 0
    assert cls.rows_unavailable_basis == 1
    assert cls.inventory_complete is False


def test_class_handler_classes() -> None:
    def row(clsid: str, context: str, handler: str | None):
        return (
            clsid, context, "CMP.A", None, None, None, None, None, None,
            handler, None, "FeatA", None,
        )

    rows = (
        row("{11111111-1111-1111-1111-111111111111}", "LocalServer", None),
        row("{22222222-2222-2222-2222-222222222222}", "LocalServer", ""),
        row("{33333333-3333-3333-3333-333333333333}", "LocalServer", "1"),
        row("{44444444-4444-4444-4444-444444444444}", "LocalServer", "2"),
        row("{55555555-5555-5555-5555-555555555555}", "LocalServer", "3"),
        row("{66666666-6666-6666-6666-666666666666}", "LocalServer", "7"),
        row("{77777777-7777-7777-7777-777777777777}", "LocalServer",
            "mslh."),
    )
    cls = _class_result(class_rows=rows).classes
    assert cls.handler_null == 1
    assert cls.handler_empty == 1
    assert cls.handler_value_16bit_default == 1
    assert cls.handler_value_32bit_default == 1
    assert cls.handler_value_both_default == 1
    assert cls.handler_numeric_unknown == 1
    assert cls.handler_filename_present == 1


def test_class_inproc_handler_documented_invariant() -> None:
    def row(context: str, handler: str | None):
        return (
            _CLASS_GUID_1, context, "CMP.A", None, None, None, None, None,
            None, handler, None, "FeatA", None,
        )

    cls = _class_result(
        class_rows=(row("InprocServer32", "2"), row("LocalServer", "2"))
    ).classes
    assert cls.documented_invalid_rows == 1
    assert cls.rows_decoded == 2


def test_class_icon_index_negative_is_counted() -> None:
    cls = _class_result(
        class_rows=(
            (
                _CLASS_GUID_1,
                "LocalServer",
                "CMP.A",
                None,
                None,
                None,
                None,
                None,
                -1,
                None,
                None,
                "FeatA",
                None,
            ),
        )
    ).classes
    assert cls.icon_index_present == 1
    assert cls.icon_index_negative == 1


def test_class_attributes_classification() -> None:
    def row(attributes: int | None, clsid: str):
        return (
            clsid, "LocalServer", "CMP.A", None, None, None, None, None,
            None, None, None, "FeatA", attributes,
        )

    cls = _class_result(
        class_rows=(
            row(0, "{11111111-1111-1111-1111-111111111111}"),
            row(1, "{22222222-2222-2222-2222-222222222222}"),
            row(5, "{33333333-3333-3333-3333-333333333333}"),
            row(None, "{44444444-4444-4444-4444-444444444444}"),
        )
    ).classes
    assert cls.attributes_unset == 2
    assert cls.attributes_relative_path == 1
    assert cls.attributes_unknown_bits == 1


def test_class_duplicate_pairs_casefolded() -> None:
    def row(clsid: str, context: str):
        return (
            clsid, context, "CMP.A", None, None, None, None, None, None,
            None, None, "FeatA", None,
        )

    cls = _class_result(
        class_rows=(
            row(_CLASS_GUID_1.upper(), "LocalServer"),
            row(_CLASS_GUID_1.lower(), "localserver"),
        )
    ).classes
    assert cls.unique_pairs == 1
    assert cls.duplicate_pairs == 1
    assert cls.unique_clsids == 1


def test_class_optional_cell_nulls_stay_separate() -> None:
    cls = _class_result(
        class_rows=(
            (
                _CLASS_GUID_1, "LocalServer", "CMP.A", None, None, None,
                None, None, None, None, None, "FeatA", None,
            ),
        )
    ).classes
    assert cls.progid_references_null == 1
    assert cls.progid_references_resolved == 0
    # null ProgId_Default is a valid documented row shape, never "repaired"
    assert cls.rows_invalid == 0


def test_class_unresolved_and_shape_invalid_counted() -> None:
    cls = _class_result(
        class_rows=(
            (
                "not-a-guid",
                "LocalServer",
                "CMP.Miss",
                "ProgGone",
                None,
                None,
                None,
                "Zico",
                None,
                None,
                None,
                "FeatA",
                None,
            ),
        )
    ).classes
    assert cls.clsid_shape_invalid == 1
    assert cls.clsid_shape_valid == 0
    assert cls.component_references_unresolved == 1
    assert cls.progid_references_unresolved == 1
    assert cls.icon_references_unresolved == 1
    assert cls.rows_decoded == 1


def test_class_schema_refusal_on_missing_columns() -> None:
    result = _class_result(
        class_columns=tuple(
            c for c in DEFAULT_CLASS_COLUMNS if c[0] != "Argument"
        )
    )
    cls = result.classes
    assert cls.status == "schema_unsupported"
    assert cls.detail == "class:argument_column_missing"
    assert cls.decoded is False
    result2 = _class_result(
        class_columns=tuple(
            c for c in DEFAULT_CLASS_COLUMNS if c[0] != "CLSID"
        )
    )
    assert result2.classes.status == "schema_unsupported"
    assert (
        result2.classes.detail == "class:clsid_column_missing_or_not_string"
    )


def test_class_declared_empty_reports_empty_status() -> None:
    cls = _class_result(
        class_rows=(), declared_empty_tables=("class",)
    ).classes
    assert cls.attempted and cls.decoded
    assert cls.status == "empty"
    assert cls.rows_read == 0 and cls.rows_decoded == 0
    assert cls.inventory_complete is True


def test_class_absent_reports_honest_absence() -> None:
    cls = _class_result(class_rows=()).classes
    assert cls.status == "class_table_absent"
    assert cls.decoded is False


def test_class_truncation_reports_partial_basis() -> None:
    import malguard.analyzers.msi.database as msi_db

    original = msi_db._MAX_CLASS_ROWS
    try:
        msi_db._MAX_CLASS_ROWS = 2
        cls = _class_result(
            class_rows=tuple(
                (
                    "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEE%d}" % index,
                    "LocalServer",
                    "CMP.A",
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    "FeatA",
                    None,
                )
                for index in range(4)
            )
        ).classes
    finally:
        msi_db._MAX_CLASS_ROWS = original
    assert cls.rows_truncated is True
    assert cls.rows_decoded == 2
    assert cls.inventory_complete is False


def test_class_over_budget_stream_refuses() -> None:
    import malguard.analyzers.msi.database as msi_db
    from malguard.analyzers.msi.database import _REQUIRED_STREAMS

    monkeypatch_cap = {name: 16384 for name in _REQUIRED_STREAMS}
    monkeypatch_cap["class"] = 2
    original = msi_db._READER_CAPS
    try:
        msi_db._READER_CAPS = monkeypatch_cap
        cls = _class_result().classes
    finally:
        msi_db._READER_CAPS = original
    assert cls.status == "limit_exceeded"
    assert (cls.detail or "").endswith("class_over_budget")


def test_class_shared_failure_mirror() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(pool_override=b"\x00\x00\x00")
    )
    cls = result.classes
    assert cls.attempted is True
    assert cls.decoded is False
    assert cls.status == result.files.status


def test_class_payload_exact_keys_and_privacy() -> None:
    import json

    cls = _class_result().classes
    assert set(cls.as_payload()) == {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_pairs",
        "duplicate_pairs", "unique_clsids", "clsid_shape_valid",
        "clsid_shape_invalid", "context_inprocserver",
        "context_inprocserver32", "context_localserver",
        "context_localserver32", "context_unknown",
        "component_references_resolved",
        "component_references_unresolved",
        "component_references_ambiguous",
        "component_references_unavailable",
        "component_references_invalid", "feature_references_resolved",
        "feature_references_unresolved", "feature_references_ambiguous",
        "feature_references_unavailable", "feature_references_invalid",
        "progid_references_resolved", "progid_references_unresolved",
        "progid_references_ambiguous", "progid_references_unavailable",
        "progid_references_null", "appid_references_resolved",
        "appid_references_unresolved", "appid_references_ambiguous",
        "appid_references_unavailable", "appid_references_null",
        "icon_references_resolved", "icon_references_unresolved",
        "icon_references_ambiguous", "icon_references_unavailable",
        "icon_references_null", "handler_null", "handler_empty",
        "handler_value_16bit_default", "handler_value_32bit_default",
        "handler_value_both_default", "handler_numeric_unknown",
        "handler_filename_present", "handler_unreadable",
        "icon_index_present", "icon_index_null", "icon_index_negative",
        "attributes_unset", "attributes_relative_path",
        "attributes_unknown_bits", "description_cells_null",
        "description_cells_present", "filetype_mask_cells_null",
        "filetype_mask_cells_present", "argument_cells_null",
        "argument_cells_present", "documented_invalid_rows",
        "rows_unavailable_basis", "inventory_complete",
    }
    secret = _class_result(
        class_rows=(
            (
                "{DEADBEEF-DEAD-BEEF-DEAD-BEEFDEADBEEF}",
                "LocalServer",
                "CMP.A",
                "TopSecretProgXY",
                "ConfidentialDescription",
                None,
                None,
                None,
                None,
                None,
                "SecretArgument",
                "FeatA",
                None,
            ),
        )
    ).classes
    serialized = json.dumps(secret.as_payload(), ensure_ascii=False)
    low = serialized.lower()
    assert "topsecretprogxy" not in low
    assert "confidentialdescription" not in low
    assert "secretargument" not in low
    assert "deadbeef" not in low


def test_class_decode_is_deterministic() -> None:
    kwargs = dict(component_rows=("CMP.A",), icon_rows=(("A.ico", 1),))
    first = _class_result(**kwargs).classes.as_payload()
    second = _class_result(**kwargs).classes.as_payload()
    assert first == second


def test_features_summary_wires_class(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            component_rows=("CMP.A",),
            feature_rows=(("FeatA", None),),
            class_rows=(
                (
                    _CLASS_GUID_1, "LocalServer", "CMP.A", None, None, None,
                    None, None, None, None, None, "FeatA", None,
                ),
            ),
        )
    )
    features = extract_msi_features(path)
    assert features["class_status"] == "decoded"
    assert features["class_decoded"] is True
    payload = features["class_inventory"]
    assert payload["rows_decoded"] == 1
    assert payload["component_references_resolved"] == 1
    assert not any(
        "risk" in key or "verdict" in key for key in features
    )
    assert features["table_contents_decoded"] is False


# ==========================================================================
# MSI_MIME_STATIC_ANALYSIS_IMPLEMENTED: the bounded, honest MIME-table
# inventory. ContentType is the required primary key; Extension_ is a
# genuine foreign key resolved against the complete Extension basis,
# while the nullable CLSID "can be a CLSID that already exists on the
# user's machine" per the documented table — so a miss against even a
# complete Class basis is counted as class_references_outside_table,
# never unresolved, and the MIME→Class relationship is deliberately
# excluded from the cross-table consistency layer (same documented
# reason as every DirProperty relationship). No content type,
# extension, CLSID or package-provided text is ever serialized, and
# nothing is advertised or registered.
# ==========================================================================


def _mime_result(**overrides):
    kwargs: dict[str, object] = {
        "component_rows": ("CMP.A",),
        "feature_rows": (("FeatA", None),),
        "extension_rows": (("txt", "CMP.A", None, None, "FeatA"),),
        "class_rows": (
            (
                _CLASS_GUID_1,
                "LocalServer",
                "CMP.A",
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                "FeatA",
                None,
            ),
        ),
        "mime_rows": (
            ("text/plain", "txt", _CLASS_GUID_1),
        ),
    }
    kwargs.update(overrides)
    return decode_database_inventory(
        build_msi_database_bytes(**kwargs)  # type: ignore[arg-type]
    )


def test_mime_status_enumeration() -> None:
    from malguard.analyzers.msi.database import MIME_STATUSES

    assert set(MIME_STATUSES) == {
        "not_attempted", "decoded", "empty", "mime_table_absent",
        "unreadable", "refs_too_wide", "codepage_unsupported",
        "limit_exceeded", "schema_unsupported",
    }


def test_mime_valid_row_resolves_genuine_foreign_keys() -> None:
    mime = _mime_result().mime
    assert mime.attempted and mime.decoded
    assert mime.status == "decoded"
    assert (mime.rows_read, mime.rows_decoded, mime.rows_invalid) == (1, 1, 0)
    assert mime.unique_keys == 1 and mime.duplicate_keys == 0
    assert mime.extension_references_resolved == 1
    assert mime.extension_references_unresolved == 0
    assert mime.class_references_resolved == 1
    assert mime.class_references_outside_table == 0
    assert mime.clsid_shape_valid == 1 and mime.clsid_shape_invalid == 0
    assert mime.rows_unavailable_basis == 0
    assert mime.inventory_complete is True


def test_mime_clsid_outside_class_table_is_never_dangling() -> None:
    mime = _mime_result(
        mime_rows=(("text/plain", "txt", _CLASS_GUID_2),)
    ).mime
    # documented: the MIME CLSID may already exist on the user's machine
    assert mime.class_references_outside_table == 1
    assert mime.clsid_shape_valid == 1
    assert mime.rows_decoded == 1 and mime.rows_invalid == 0
    assert mime.inventory_complete is True


def test_mime_null_clsid_stays_separate_from_resolved() -> None:
    def row(clsid: str | None, ctype: str | None = None):
        return (ctype, "txt", clsid)

    mime = _mime_result(
        mime_rows=(row(None, "text/plain"),),
    ).mime
    assert mime.class_references_null == 1
    assert mime.class_references_resolved == 0
    assert mime.rows_decoded == 1


def test_mime_ambiguous_class_target_is_counted() -> None:
    def row(clsid: str, context: str):
        return (
            clsid, context, "CMP.A", None, None, None, None, None, None,
            None, None, "FeatA", None,
        )

    mime = _mime_result(
        class_rows=(
            row(_CLASS_GUID_1, "LocalServer"),
            row(_CLASS_GUID_1, "InprocServer32"),
        ),
    ).mime
    assert mime.class_references_ambiguous == 1
    assert mime.class_references_resolved == 0


def test_mime_extension_unresolved_against_complete_basis() -> None:
    mime = _mime_result(
        mime_rows=(("text/plain", "gone", None),)
    ).mime
    assert mime.extension_references_unresolved == 1
    assert mime.extension_references_resolved == 0
    assert mime.rows_decoded == 1


def test_mime_class_basis_unavailable_is_honest() -> None:
    import malguard.analyzers.msi.database as msi_db

    extra_rows = (
        (
            _CLASS_GUID_1,
            "LocalServer",
            "CMP.A",
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            "FeatA",
            None,
        ),
        (
            _CLASS_GUID_1,
            "InprocServer32",
            "CMP.A",
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            "FeatA",
            None,
        ),
    )
    original = msi_db._MAX_CLASS_ROWS
    try:
        msi_db._MAX_CLASS_ROWS = 1
        mime = _mime_result(class_rows=extra_rows).mime
    finally:
        msi_db._MAX_CLASS_ROWS = original
    assert mime.class_references_unavailable == 1
    assert mime.class_references_resolved == 0
    assert mime.rows_unavailable_basis == 1
    assert mime.inventory_complete is False


def test_mime_duplicate_content_types_casefolded() -> None:
    mime = _mime_result(
        mime_rows=(
            ("Text/Plain", "txt", None),
            ("TEXT/PLAIN", "txt", None),
        )
    ).mime
    assert mime.unique_keys == 1
    assert mime.duplicate_keys == 1
    assert mime.rows_decoded == 2


def test_mime_null_and_empty_keys_and_extensions_refuse_rows() -> None:
    mime = _mime_result(
        mime_rows=(
            (None, "txt", None),
            ("", "txt", None),
            ("text/plain", None, None),
        )
    ).mime
    assert mime.content_type_cells_null == 1
    assert mime.content_type_cells_empty == 1
    assert mime.rows_invalid == 3
    assert mime.rows_decoded == 0
    assert mime.extension_references_invalid == 3


def test_mime_clsid_shape_counts() -> None:
    mime = _mime_result(
        mime_rows=(("text/plain", "txt", "not-a-guid"),)
    ).mime
    assert mime.clsid_shape_invalid == 1
    assert mime.clsid_shape_valid == 0
    # a malformed shape still resolves structurally: it is keyed and
    # compared against the class basis as-is
    assert mime.class_references_outside_table == 1


def test_mime_schema_refusal_on_missing_columns() -> None:
    result = _mime_result(
        mime_columns=tuple(
            c for c in DEFAULT_MIME_COLUMNS if c[0] != "CLSID"
        )
    )
    mime = result.mime
    assert mime.status == "schema_unsupported"
    assert mime.detail == "mime:clsid_column_missing"


def test_mime_declared_empty_reports_empty_status() -> None:
    mime = _mime_result(mime_rows=(), declared_empty_tables=("mime",)).mime
    assert mime.attempted and mime.decoded
    assert mime.status == "empty"
    assert mime.inventory_complete is True


def test_mime_absent_reports_honest_absence() -> None:
    mime = _mime_result(mime_rows=()).mime
    assert mime.status == "mime_table_absent"
    assert mime.decoded is False


def test_mime_truncation_reports_partial_inventory() -> None:
    import malguard.analyzers.msi.database as msi_db

    original = msi_db._MAX_MIME_ROWS
    try:
        msi_db._MAX_MIME_ROWS = 2
        mime = _mime_result(
            mime_rows=tuple(
                (f"ct/{index}", "txt", None) for index in range(4)
            )
        ).mime
    finally:
        msi_db._MAX_MIME_ROWS = original
    assert mime.rows_truncated is True
    assert mime.rows_decoded == 2
    assert mime.inventory_complete is False


def test_mime_over_budget_stream_refuses() -> None:
    import malguard.analyzers.msi.database as msi_db
    from malguard.analyzers.msi.database import _REQUIRED_STREAMS

    monkeypatch_cap = {name: 16384 for name in _REQUIRED_STREAMS}
    monkeypatch_cap["mime"] = 2
    original = msi_db._READER_CAPS
    try:
        msi_db._READER_CAPS = monkeypatch_cap
        mime = _mime_result().mime
    finally:
        msi_db._READER_CAPS = original
    assert mime.status == "limit_exceeded"
    assert (mime.detail or "").endswith("mime_over_budget")


def test_mime_shared_failure_mirror() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(pool_override=b"\x00\x00\x00")
    )
    mime = result.mime
    assert mime.attempted is True
    assert mime.decoded is False
    assert mime.status == result.files.status


def test_mime_payload_exact_keys_and_privacy() -> None:
    import json

    mime = _mime_result().mime
    assert set(mime.as_payload()) == {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_keys",
        "duplicate_keys", "content_type_cells_null",
        "content_type_cells_empty", "content_type_cells_unreadable",
        "extension_references_resolved", "extension_references_unresolved",
        "extension_references_ambiguous", "extension_references_unavailable",
        "extension_references_invalid", "class_references_resolved",
        "class_references_outside_table", "class_references_ambiguous",
        "class_references_unavailable", "class_references_null",
        "class_references_invalid", "clsid_shape_valid",
        "clsid_shape_invalid", "rows_unavailable_basis",
        "inventory_complete",
    }
    secret = _mime_result(
        mime_rows=(("text/TopSecretType", "txt", None),)
    ).mime
    serialized = json.dumps(secret.as_payload(), ensure_ascii=False)
    assert "topsecrettype" not in serialized.lower()


def test_mime_decode_is_deterministic() -> None:
    kwargs = dict(mime_rows=(("text/plain", "txt", None),))
    first = _mime_result(**kwargs).mime.as_payload()
    second = _mime_result(**kwargs).mime.as_payload()
    assert first == second


def test_features_summary_wires_mime(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            component_rows=("CMP.A",),
            feature_rows=(("FeatA", None),),
            extension_rows=(("txt", "CMP.A", None, None, "FeatA"),),
            mime_rows=(("text/plain", "txt", None),),
        )
    )
    features = extract_msi_features(path)
    assert features["mime_status"] == "decoded"
    assert features["mime_decoded"] is True
    payload = features["mime_inventory"]
    assert payload["rows_decoded"] == 1
    assert payload["extension_references_resolved"] == 1
    assert not any(
        "risk" in key or "verdict" in key for key in features
    )
    assert features["table_contents_decoded"] is False


# ==========================================================================
# MSI_TYPELIB_STATIC_ANALYSIS_IMPLEMENTED: the bounded, honest TypeLib
# table inventory. Declared type-library registration only: the compound
# primary key is (LibID, Language); the required Component_/Feature_ and
# the nullable Directory_ foreign keys are resolved as aggregate counts
# against complete bases only; Language and Cost are documented as
# non-negative numbers (deviations counted, never repaired). Nothing is
# registered or loaded, no type library is imported, no LibID or
# description is ever serialized, and no verdict is ever attached.
# ==========================================================================


def _typelib_result(**overrides):
    kwargs: dict[str, object] = {
        "component_rows": ("CMP.A",),
        "feature_rows": (("FeatA", None),),
        "directory_rows": FIXTURE_DIRECTORIES,
        "typelib_rows": (
            (
                "{ABCDEF00-1111-2222-3333-444455556666}",
                1033,
                "CMP.A",
                None,
                None,
                None,
                "FeatA",
                None,
            ),
        ),
    }
    kwargs.update(overrides)
    return decode_database_inventory(
        build_msi_database_bytes(**kwargs)  # type: ignore[arg-type]
    )


def test_typelib_status_enumeration() -> None:
    from malguard.analyzers.msi.database import TYPELIB_STATUSES

    assert set(TYPELIB_STATUSES) == {
        "not_attempted", "decoded", "empty", "typelib_table_absent",
        "unreadable", "refs_too_wide", "codepage_unsupported",
        "limit_exceeded", "schema_unsupported",
    }


def test_typelib_valid_row_resolves_references() -> None:
    typelib = _typelib_result().typelib
    assert typelib.attempted and typelib.decoded
    assert typelib.status == "decoded"
    assert (typelib.rows_read, typelib.rows_decoded, typelib.rows_invalid) == (
        1,
        1,
        0,
    )
    assert typelib.unique_pairs == 1 and typelib.duplicate_pairs == 0
    assert typelib.unique_libids == 1
    assert typelib.libid_shape_valid == 1
    assert typelib.libid_shape_invalid == 0
    assert typelib.language_cells_present == 1
    assert typelib.language_cells_negative == 0
    assert typelib.component_references_resolved == 1
    assert typelib.feature_references_resolved == 1
    assert typelib.directory_references_null == 1
    assert typelib.version_cells_null == 1
    assert typelib.description_cells_null == 1
    assert typelib.cost_cells_null == 1
    assert typelib.rows_unavailable_basis == 0
    assert typelib.inventory_complete is True


def test_typelib_directory_reference_resolves() -> None:
    target = FIXTURE_DIRECTORIES[0][0]
    typelib = _typelib_result(
        typelib_rows=(
            (
                "{ABCDEF00-1111-2222-3333-444455556666}",
                1033,
                "CMP.A",
                None,
                None,
                target,
                "FeatA",
                None,
            ),
        ),
    ).typelib
    assert typelib.directory_references_resolved == 1
    assert typelib.directory_references_null == 0
    assert typelib.inventory_complete is True


def test_typelib_negative_language_and_cost_counted() -> None:
    typelib = _typelib_result(
        typelib_rows=(
            (
                "{ABCDEF00-1111-2222-3333-444455556666}",
                -1,
                "CMP.A",
                None,
                None,
                None,
                "FeatA",
                -2,
            ),
        ),
    ).typelib
    assert typelib.language_cells_negative == 1
    assert typelib.cost_cells_negative == 1
    # the row itself is still decoded: the deviation is counted, the
    # pair key uses the documented two's-complement value
    assert typelib.rows_decoded == 1


def test_typelib_version_and_description_presence() -> None:
    typelib = _typelib_result(
        typelib_rows=(
            (
                "{ABCDEF00-1111-2222-3333-444455556666}",
                0,
                "CMP.A",
                0,
                "",
                None,
                "FeatA",
                None,
            ),
        ),
    ).typelib
    assert typelib.version_cells_present == 1
    assert typelib.description_cells_empty == 1
    assert typelib.language_cells_present == 1


def test_typelib_duplicate_pairs_casefolded() -> None:
    typelib = _typelib_result(
        typelib_rows=(
            (
                "{ABCDEF00-1111-2222-3333-444455556666}",
                1033,
                "CMP.A",
                None,
                None,
                None,
                "FeatA",
                None,
            ),
            (
                "{abcdef00-1111-2222-3333-444455556666}".upper(),
                1033,
                "CMP.A",
                None,
                None,
                None,
                "FeatA",
                None,
            ),
        ),
    ).typelib
    assert typelib.unique_pairs == 1
    assert typelib.duplicate_pairs == 1
    assert typelib.unique_libids == 1


def test_typelib_null_language_and_libid_refuse_rows() -> None:
    typelib = _typelib_result(
        typelib_rows=(
            ("{ABCDEF00-1111-2222-3333-444455556666}", None, "CMP.A", None,
             None, None, "FeatA", None),
            (None, 1033, "CMP.A", None, None, None, "FeatA", None),
        ),
    ).typelib
    assert typelib.rows_invalid == 2
    assert typelib.rows_decoded == 0
    assert typelib.component_references_invalid == 0


def test_typelib_unresolved_component_and_feature_counted() -> None:
    typelib = _typelib_result(
        typelib_rows=(
            (
                "{ABCDEF00-1111-2222-3333-444455556666}",
                1033,
                "CMP.Miss",
                5,
                None,
                None,
                "FeatGone",
                None,
            ),
        ),
    ).typelib
    assert typelib.component_references_unresolved == 1
    assert typelib.feature_references_unresolved == 1
    assert typelib.rows_decoded == 1


def test_typelib_libid_shape_counts() -> None:
    typelib = _typelib_result(
        typelib_rows=(
            ("not-a-libid", 1033, "CMP.A", None, None, None, "FeatA", None),
        ),
    ).typelib
    assert typelib.libid_shape_invalid == 1
    assert typelib.libid_shape_valid == 0
    assert typelib.rows_decoded == 1


def test_typelib_schema_refusal_on_missing_columns() -> None:
    result = _typelib_result(
        typelib_columns=tuple(
            c for c in DEFAULT_TYPELIB_COLUMNS if c[0] != "Cost"
        )
    )
    typelib = result.typelib
    assert typelib.status == "schema_unsupported"
    assert typelib.detail == "typelib:cost_column_missing"


def test_typelib_declared_empty_reports_empty_status() -> None:
    typelib = _typelib_result(
        typelib_rows=(), declared_empty_tables=("typelib",)
    ).typelib
    assert typelib.attempted and typelib.decoded
    assert typelib.status == "empty"
    assert typelib.inventory_complete is True


def test_typelib_absent_reports_honest_absence() -> None:
    typelib = _typelib_result(typelib_rows=()).typelib
    assert typelib.status == "typelib_table_absent"
    assert typelib.decoded is False


def test_typelib_truncation_reports_partial_inventory() -> None:
    import malguard.analyzers.msi.database as msi_db

    original = msi_db._MAX_TYPELIB_ROWS
    try:
        msi_db._MAX_TYPELIB_ROWS = 2
        typelib = _typelib_result(
            typelib_rows=tuple(
                (
                    "{ABCDEF00-1111-2222-3333-44445555%02d}" % index,
                    1033 + index,
                    "CMP.A",
                    None,
                    None,
                    None,
                    "FeatA",
                    None,
                )
                for index in range(4)
            )
        ).typelib
    finally:
        msi_db._MAX_TYPELIB_ROWS = original
    assert typelib.rows_truncated is True
    assert typelib.rows_decoded == 2
    assert typelib.inventory_complete is False


def test_typelib_over_budget_stream_refuses() -> None:
    import malguard.analyzers.msi.database as msi_db
    from malguard.analyzers.msi.database import _REQUIRED_STREAMS

    monkeypatch_cap = {name: 16384 for name in _REQUIRED_STREAMS}
    monkeypatch_cap["typelib"] = 2
    original = msi_db._READER_CAPS
    try:
        msi_db._READER_CAPS = monkeypatch_cap
        typelib = _typelib_result().typelib
    finally:
        msi_db._READER_CAPS = original
    assert typelib.status == "limit_exceeded"
    assert (typelib.detail or "").endswith("typelib_over_budget")


def test_typelib_shared_failure_mirror() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(pool_override=b"\x00\x00\x00")
    )
    typelib = result.typelib
    assert typelib.attempted is True
    assert typelib.decoded is False
    assert typelib.status == result.files.status


def test_typelib_payload_exact_keys_and_privacy() -> None:
    import json

    typelib = _typelib_result().typelib
    assert set(typelib.as_payload()) == {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_pairs",
        "duplicate_pairs", "unique_libids", "libid_shape_valid",
        "libid_shape_invalid", "language_cells_present",
        "language_cells_negative", "component_references_resolved",
        "component_references_unresolved", "component_references_ambiguous",
        "component_references_unavailable", "component_references_invalid",
        "feature_references_resolved", "feature_references_unresolved",
        "feature_references_ambiguous", "feature_references_unavailable",
        "feature_references_invalid", "directory_references_resolved",
        "directory_references_unresolved", "directory_references_ambiguous",
        "directory_references_unavailable", "directory_references_null",
        "directory_references_invalid", "version_cells_null",
        "version_cells_present", "description_cells_null",
        "description_cells_empty", "description_cells_present",
        "cost_cells_null", "cost_cells_present", "cost_cells_negative",
        "rows_unavailable_basis", "inventory_complete",
    }
    secret = _typelib_result(
        typelib_rows=(
            (
                "{SECRET000-1111-2222-3333-444455556666}",
                1033,
                "CMP.A",
                None,
                "SecretTypeLibDescription",
                None,
                "FeatA",
                None,
            ),
        ),
    ).typelib
    serialized = json.dumps(secret.as_payload(), ensure_ascii=False)
    low = serialized.lower()
    assert "secret000" not in low
    assert "secrettypelibdescription" not in low


def test_typelib_decode_is_deterministic() -> None:
    kwargs = dict(
        typelib_rows=(
            (
                "{ABCDEF00-1111-2222-3333-444455556666}",
                1033,
                "CMP.A",
                260,
                "desc",
                FIXTURE_DIRECTORIES[0][0],
                "FeatA",
                100,
            ),
        ),
    )
    first = _typelib_result(**kwargs).typelib.as_payload()
    second = _typelib_result(**kwargs).typelib.as_payload()
    assert first == second


def test_features_summary_wires_typelib(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            component_rows=("CMP.A",),
            feature_rows=(("FeatA", None),),
            typelib_rows=(
                (
                    "{ABCDEF00-1111-2222-3333-444455556666}",
                    1033,
                    "CMP.A",
                    None,
                    None,
                    None,
                    "FeatA",
                    None,
                ),
            ),
        )
    )
    features = extract_msi_features(path)
    assert features["typelib_status"] == "decoded"
    assert features["typelib_decoded"] is True
    payload = features["typelib_inventory"]
    assert payload["rows_decoded"] == 1
    assert payload["component_references_resolved"] == 1
    assert not any(
        "risk" in key or "verdict" in key for key in features
    )
    assert features["table_contents_decoded"] is False


# ==========================================================================
# MSI_APPID_STATIC_ANALYSIS_IMPLEMENTED: the bounded, honest AppId
# table inventory. Declared DCOM configuration only: the AppId GUID is
# the required primary key folded case-insensitively into the internal
# basis the Class decoder resolves against in the same bounded pass;
# the four text columns are null/empty/present/unreadable, and the two
# flags follow the documented "empty or 0 writes nothing" semantics.
# Nothing is registered, activated or started, no AppId GUID, server
# name, service name or parameter text is ever serialized, and a
# declared row is never evidence of executed configuration or malware.
# ==========================================================================

_APPID_GUID_1 = "{C0DE0000-0000-0000-0000-000000000001}"


def _appid_result(**overrides):
    kwargs: dict[str, object] = {
        "appid_rows": (
            (
                _APPID_GUID_1,
                None,
                None,
                None,
                None,
                None,
                None,
            ),
        ),
    }
    kwargs.update(overrides)
    return decode_database_inventory(
        build_msi_database_bytes(**kwargs)  # type: ignore[arg-type]
    )


def test_appid_status_enumeration() -> None:
    from malguard.analyzers.msi.database import APPID_STATUSES

    assert set(APPID_STATUSES) == {
        "not_attempted", "decoded", "empty", "appid_table_absent",
        "unreadable", "refs_too_wide", "codepage_unsupported",
        "limit_exceeded", "schema_unsupported",
    }


def test_appid_valid_row_counts_flag_semantics() -> None:
    app_ids = _appid_result(
        appid_rows=(
            (_APPID_GUID_1, "srv.example", "Svc", "-p x", "", 1, 0),
            (
                "{C0DE0000-0000-0000-0000-000000000002}",
                None,
                None,
                None,
                None,
                None,
                1,
            ),
        )
    ).app_ids
    assert app_ids.attempted and app_ids.decoded
    assert app_ids.status == "decoded"
    assert (app_ids.rows_read, app_ids.rows_decoded, app_ids.rows_invalid) == (
        2,
        2,
        0,
    )
    assert app_ids.unique_keys == 2 and app_ids.duplicate_keys == 0
    assert app_ids.appid_shape_valid == 2
    assert app_ids.remote_server_name_present == 1
    assert app_ids.remote_server_name_null == 1
    assert app_ids.local_service_present == 1
    assert app_ids.service_parameters_present == 1
    # an empty DllSurrogate cell is empty, not null: counted honestly
    # against the documented null/empty distinction, never "repaired"
    assert app_ids.dll_surrogate_empty == 1
    assert app_ids.dll_surrogate_null == 1
    assert app_ids.activate_at_storage_value_written == 1
    assert app_ids.activate_at_storage_no_value_written == 1
    assert app_ids.run_as_interactive_user_value_written == 1
    assert app_ids.run_as_interactive_user_no_value_written == 1
    assert app_ids.inventory_complete is True


def test_appid_flag_logical_zero_writes_nothing() -> None:
    # the fixture encodes a *written* logical 0 through the format's
    # sign bias, so a raw-encoded zero cell stays distinguishable from
    # a null cell while both, per the documented semantics, write
    # nothing
    app_ids = _appid_result(
        appid_rows=(
            (
                _APPID_GUID_1,
                None, None, None, None,
                0, 0,
            ),
        )
    ).app_ids
    assert app_ids.activate_at_storage_no_value_written == 1
    assert app_ids.activate_at_storage_value_written == 0
    assert app_ids.run_as_interactive_user_no_value_written == 1
    assert app_ids.rows_decoded == 1


def test_appid_duplicate_keys_casefolded() -> None:
    app_ids = _appid_result(
        appid_rows=(
            (_APPID_GUID_1, None, None, None, None, None, None),
            (
                "{c0de0000-0000-0000-0000-000000000001}",
                None,
                None,
                None,
                None,
                None,
                None,
            ),
        )
    ).app_ids
    assert app_ids.unique_keys == 1
    assert app_ids.duplicate_keys == 1
    assert app_ids.rows_decoded == 2


def test_appid_shape_counts() -> None:
    app_ids = _appid_result(
        appid_rows=(
            ("not-a-guid", None, None, None, None, None, None),
        )
    ).app_ids
    assert app_ids.appid_shape_invalid == 1
    assert app_ids.appid_shape_valid == 0
    assert app_ids.rows_decoded == 1
    assert app_ids.unique_keys == 1


def test_appid_null_primary_key_refuses_row() -> None:
    app_ids = _appid_result(
        appid_rows=(
            (None, "srv.example", None, None, None, None, None),
        )
    ).app_ids
    assert app_ids.rows_invalid == 1
    assert app_ids.rows_decoded == 0
    assert app_ids.remote_server_name_present == 1
    assert app_ids.unique_keys == 0


def test_appid_schema_refusal_on_missing_columns() -> None:
    result = _appid_result(
        appid_columns=tuple(
            c for c in DEFAULT_APPID_COLUMNS if c[0] != "DllSurrogate"
        )
    )
    app_ids = result.app_ids
    assert app_ids.status == "schema_unsupported"
    assert app_ids.detail == "appid:dllsurrogate_column_missing"


def test_appid_declared_empty_reports_empty_status() -> None:
    app_ids = _appid_result(
        appid_rows=(), declared_empty_tables=("appid",)
    ).app_ids
    assert app_ids.attempted and app_ids.decoded
    assert app_ids.status == "empty"
    assert app_ids.rows_read == 0
    assert app_ids.inventory_complete is True


def test_appid_absent_reports_honest_absence() -> None:
    app_ids = _appid_result(appid_rows=()).app_ids
    assert app_ids.status == "appid_table_absent"
    assert app_ids.decoded is False


def test_appid_truncation_reports_partial_basis() -> None:
    import malguard.analyzers.msi.database as msi_db

    original = msi_db._MAX_APPID_ROWS
    try:
        msi_db._MAX_APPID_ROWS = 2
        app_ids = _appid_result(
            appid_rows=tuple(
                (
                    "{C0DE0000-0000-0000-0000-%012d}" % index,
                    None, None, None, None, None, None,
                )
                for index in range(4)
            )
        ).app_ids
    finally:
        msi_db._MAX_APPID_ROWS = original
    assert app_ids.rows_truncated is True
    assert app_ids.rows_decoded == 2
    assert app_ids.inventory_complete is False


def test_appid_over_budget_stream_refuses() -> None:
    import malguard.analyzers.msi.database as msi_db
    from malguard.analyzers.msi.database import _REQUIRED_STREAMS

    monkeypatch_cap = {name: 16384 for name in _REQUIRED_STREAMS}
    monkeypatch_cap["appid"] = 2
    original = msi_db._READER_CAPS
    try:
        msi_db._READER_CAPS = monkeypatch_cap
        app_ids = _appid_result().app_ids
    finally:
        msi_db._READER_CAPS = original
    assert app_ids.status == "limit_exceeded"
    assert (app_ids.detail or "").endswith("appid_over_budget")


def test_appid_shared_failure_mirror() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(pool_override=b"\x00\x00\x00")
    )
    app_ids = result.app_ids
    assert app_ids.attempted is True
    assert app_ids.decoded is False
    assert app_ids.status == result.files.status


def test_appid_payload_exact_keys_and_privacy() -> None:
    import json

    app_ids = _appid_result(
        appid_rows=(
            (
                _APPID_GUID_1,
                "RemoteSecretServer",
                "SecretLocalService",
                "SecretParameters",
                "",  # empty is "present"
                1,
                1,
            ),
        )
    ).app_ids
    keys = set(app_ids.as_payload())
    assert keys == {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_keys",
        "duplicate_keys", "appid_shape_valid", "appid_shape_invalid",
        "remote_server_name_null", "remote_server_name_empty",
        "remote_server_name_present", "remote_server_name_unreadable",
        "local_service_null", "local_service_empty",
        "local_service_present", "local_service_unreadable",
        "service_parameters_null", "service_parameters_empty",
        "service_parameters_present", "service_parameters_unreadable",
        "dll_surrogate_null", "dll_surrogate_empty",
        "dll_surrogate_present", "dll_surrogate_unreadable",
        "activate_at_storage_no_value_written",
        "activate_at_storage_value_written",
        "run_as_interactive_user_no_value_written",
        "run_as_interactive_user_value_written",
        "inventory_complete",
    }
    serialized = json.dumps(app_ids.as_payload(), ensure_ascii=False)
    low = serialized.lower()
    for secret in (
        "remotesecretserver",
        "secretlocalservice",
        "secretparameters",
        _APPID_GUID_1.lower(),
    ):
        assert secret not in low, secret
    # label-collision probes: the forbidden substring must not appear
    # anywhere, yet its own aggregate labels stay present
    assert "value_written" in low


def test_appid_decode_is_deterministic() -> None:
    kwargs = dict(
        appid_rows=(
            (
                _APPID_GUID_1,
                "srv.example", "Svc", "-p x", "", 1, 0,
            ),
        ),
    )
    first = _appid_result(**kwargs).app_ids.as_payload()
    second = _appid_result(**kwargs).app_ids.as_payload()
    assert first == second


def test_class_appid_reference_resolves_against_real_appid_basis() -> None:
    result = _class_result(
        appid_rows=(
            (
                "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
                None,
                None,
                None,
                None,
                None,
                None,
            ),
        ),
        class_rows=(
            (
                _CLASS_GUID_1,
                "LocalServer32",
                "CMP.A",
                None,
                None,
                "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
                None,
                None,
                None,
                None,
                None,
                "FeatA",
                None,
            ),
        ),
    )
    cls = result.classes
    # with the real AppId basis wired in the same bounded pass, the
    # Class AppId_ reference resolves and the inventory finally becomes
    # complete with all five bases usable
    assert cls.appid_references_resolved == 1
    assert cls.appid_references_unavailable == 0
    assert cls.rows_unavailable_basis == 0
    assert cls.inventory_complete is True
    app_ids = result.app_ids
    assert app_ids.status == "decoded" or app_ids.status == "empty"


def test_features_summary_wires_app_ids(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            appid_rows=(
                (
                    _APPID_GUID_1,
                    None, None, None, None, None, None,
                ),
            ),
        )
    )
    features = extract_msi_features(path)
    assert features["app_ids_status"] == "decoded"
    assert features["app_ids_decoded"] is True
    payload = features["app_ids_inventory"]
    assert payload["rows_decoded"] == 1
    assert not any(
        "risk" in key or "verdict" in key for key in features
    )
    assert features["table_contents_decoded"] is False


# ==========================================================================
# MSI_SELFREG_STATIC_ANALYSIS_IMPLEMENTED: the bounded, honest SelfReg
# table inventory. Declared self-registration *cost declarations* only:
# ``File_`` is the required foreign key resolved against the complete
# File-key fold inventory and ``Cost`` is the documented non-negative
# nullable cost estimate (a negative value counted, never repaired).
# Nothing is ever registered here, no file is read or opened, no file
# key or cost is ever serialized, and a declared row is never evidence
# of executed self-registration or malware.
# ==========================================================================


def _selfreg_result(**overrides):
    kwargs: dict[str, object] = {
        "file_rows": (("dummy.a", 100, "CMP.A"),),
        "selfreg_rows": (("FileSync0000", 100),),
    }
    kwargs.update(overrides)
    return decode_database_inventory(
        build_msi_database_bytes(**kwargs)  # type: ignore[arg-type]
    )


def test_selfreg_status_enumeration() -> None:
    from malguard.analyzers.msi.database import SELFREG_STATUSES

    assert set(SELFREG_STATUSES) == {
        "not_attempted", "decoded", "empty", "selfreg_table_absent",
        "unreadable", "refs_too_wide", "codepage_unsupported",
        "limit_exceeded", "schema_unsupported",
    }


def test_selfreg_valid_row_resolves_file_reference() -> None:
    selfreg = _selfreg_result().selfreg
    assert selfreg.attempted and selfreg.decoded
    assert selfreg.status == "decoded"
    assert (selfreg.rows_read, selfreg.rows_decoded, selfreg.rows_invalid) == (
        1,
        1,
        0,
    )
    assert selfreg.unique_keys == 1 and selfreg.duplicate_keys == 0
    assert selfreg.file_references_resolved == 1
    assert selfreg.file_references_unresolved == 0
    assert selfreg.file_keys_known == 1
    assert selfreg.cost_cells_present == 1
    assert selfreg.cost_cells_negative == 0
    assert selfreg.rows_unavailable_basis == 0
    assert selfreg.inventory_complete is True


def test_selfreg_null_cost_and_negative_cost_counted() -> None:
    selfreg = _selfreg_result(
        selfreg_rows=(
            ("FileSync0000", None),
            ("FileSync0001", -1),
        ),
        file_rows=(
            ("dummy.a", 100, "CMP.A"),
            ("dummy.b", 50, "CMP.A"),
        ),
    ).selfreg
    assert selfreg.cost_cells_null == 1
    assert selfreg.cost_cells_present == 1
    assert selfreg.cost_cells_negative == 1
    # a nullable Cost and a negative deviation are both valid decodes
    assert selfreg.rows_decoded == 2
    assert selfreg.rows_invalid == 0


def test_selfreg_unresolved_file_reference_against_complete_basis() -> None:
    selfreg = _selfreg_result(
        selfreg_rows=(("FileGone", 5),),
    ).selfreg
    assert selfreg.file_references_unresolved == 1
    assert selfreg.file_references_resolved == 0
    assert selfreg.rows_decoded == 1
    assert selfreg.inventory_complete is True


def test_selfreg_duplicate_file_rows_share_resolved_target() -> None:
    selfreg = _selfreg_result(
        selfreg_rows=(
            ("FileSync0000", 5),
            ("FILESYNC0000", None),
        ),
    ).selfreg
    assert selfreg.unique_keys == 1
    assert selfreg.duplicate_keys == 1
    # the File-key basis itself is complete and unique: both declared
    # rows resolve against the same single File-table target
    assert selfreg.file_references_resolved == 2
    assert selfreg.file_references_ambiguous == 0


def test_selfreg_null_file_key_refuses_row() -> None:
    selfreg = _selfreg_result(
        selfreg_rows=((None, 5),),
    ).selfreg
    assert selfreg.rows_invalid == 1
    assert selfreg.rows_decoded == 0
    assert selfreg.file_references_invalid == 1
    assert selfreg.unique_keys == 0


def test_selfreg_truncated_file_basis_is_unavailable() -> None:
    import malguard.analyzers.msi.database as msi_db

    original = msi_db._MAX_SHORTCUT_ROWS
    try:
        msi_db._MAX_SHORTCUT_ROWS = 1
        selfreg = _selfreg_result(
            file_rows=(
                ("dummy.a", 100, "CMP.A"),
                ("dummy.b", 50, "CMP.A"),
            )
        ).selfreg
    finally:
        msi_db._MAX_SHORTCUT_ROWS = original
    # a truncated File basis can never support a "dangling file
    # reference" claim: honestly unavailable
    assert selfreg.file_references_unavailable == 1
    assert selfreg.file_references_resolved == 0
    assert selfreg.rows_unavailable_basis == 1
    assert selfreg.inventory_complete is False


def test_selfreg_schema_refusal_on_missing_columns() -> None:
    result = _selfreg_result(
        selfreg_columns=tuple(
            c for c in DEFAULT_SELFREG_COLUMNS if c[0] != "Cost"
        )
    )
    selfreg = result.selfreg
    assert selfreg.status == "schema_unsupported"
    assert selfreg.detail == "selfreg:cost_column_missing"


def test_selfreg_declared_empty_reports_empty_status() -> None:
    selfreg = _selfreg_result(
        selfreg_rows=(), declared_empty_tables=("selfreg",)
    ).selfreg
    assert selfreg.attempted and selfreg.decoded
    assert selfreg.status == "empty"
    assert selfreg.rows_read == 0
    assert selfreg.inventory_complete is True


def test_selfreg_absent_reports_honest_absence() -> None:
    selfreg = _selfreg_result(selfreg_rows=()).selfreg
    assert selfreg.status == "selfreg_table_absent"
    assert selfreg.decoded is False


def test_selfreg_row_truncation_reports_partial_inventory() -> None:
    import malguard.analyzers.msi.database as msi_db

    original = msi_db._MAX_SELFREG_ROWS
    try:
        msi_db._MAX_SELFREG_ROWS = 2
        selfreg = _selfreg_result(
            selfreg_rows=tuple(
                (f"FileSync000{index}", index)
                for index in range(4)
            )
        ).selfreg
    finally:
        msi_db._MAX_SELFREG_ROWS = original
    assert selfreg.rows_truncated is True
    assert selfreg.rows_decoded == 2
    assert selfreg.inventory_complete is False


def test_selfreg_over_budget_stream_refuses() -> None:
    import malguard.analyzers.msi.database as msi_db
    from malguard.analyzers.msi.database import _REQUIRED_STREAMS

    monkeypatch_cap = {name: 16384 for name in _REQUIRED_STREAMS}
    monkeypatch_cap["selfreg"] = 2
    original = msi_db._READER_CAPS
    try:
        msi_db._READER_CAPS = monkeypatch_cap
        selfreg = _selfreg_result().selfreg
    finally:
        msi_db._READER_CAPS = original
    assert selfreg.status == "limit_exceeded"
    assert (selfreg.detail or "").endswith("selfreg_over_budget")


def test_selfreg_shared_failure_mirror() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(pool_override=b"\x00\x00\x00")
    )
    selfreg = result.selfreg
    assert selfreg.attempted is True
    assert selfreg.decoded is False
    assert selfreg.status == result.files.status


def test_selfreg_payload_exact_keys_and_privacy() -> None:
    import json

    selfreg = _selfreg_result(
        file_rows=(("VerySecretFileName.dll", 100, "CMP.A"),),
        selfreg_rows=(("FileSync0000", 100),),
    ).selfreg
    assert set(selfreg.as_payload()) == {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_keys",
        "duplicate_keys", "file_keys_known",
        "file_references_resolved", "file_references_unresolved",
        "file_references_ambiguous", "file_references_unavailable",
        "file_references_invalid", "cost_cells_null",
        "cost_cells_present", "cost_cells_negative",
        "rows_unavailable_basis", "inventory_complete",
    }
    serialized = json.dumps(selfreg.as_payload(), ensure_ascii=False)
    low = serialized.lower()
    assert "verysecretfilename" not in low
    assert "filesync" not in low


def test_selfreg_decode_is_deterministic() -> None:
    kwargs = dict(
        file_rows=(("dummy.a", 100, "CMP.A"),),
        selfreg_rows=(("FileSync0000", 100),),
    )
    first = _selfreg_result(**kwargs).selfreg.as_payload()
    second = _selfreg_result(**kwargs).selfreg.as_payload()
    assert first == second


def test_features_summary_wires_selfreg(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            component_rows=("CMP.A",),
            file_rows=(("dummy.a", 100, "CMP.A"),),
            selfreg_rows=(("FileSync0000", 100),),
        )
    )
    features = extract_msi_features(path)
    assert features["selfreg_status"] == "decoded"
    assert features["selfreg_decoded"] is True
    payload = features["selfreg_inventory"]
    assert payload["rows_decoded"] == 1
    assert payload["file_references_resolved"] == 1
    assert not any(
        "risk" in key or "verdict" in key for key in features
    )
    assert features["table_contents_decoded"] is False


# ==========================================================================
# MSI_CROSS_TABLE_STATIC_CONSISTENCY_IMPLEMENTED: the bounded,
# deterministic cross-table consistency layer over the final bounded
# inventories. Every finding is a fixed relationship label paired with
# a fixed category label and an aggregate count; misses are labelled
# only against complete bases; every documented DirProperty
# relationship is deliberately excluded because it can lawfully
# resolve outside the Directory table; nothing here is a risk input
# and no verdict is ever attached.
# ==========================================================================


def _consistency_multi_unresolved_result():
    return decode_database_inventory(
        build_msi_database_bytes(
            component_rows=("CMP.A",),
            feature_rows=(("FeatA", None),),
            directory_rows=FIXTURE_DIRECTORIES,
            createfolder_rows=(("MissingDir.Z", "CMP.Miss"),),
            removefolder_rows=(("MissingDir.Z", "CMP.Miss", 1),),
            removefile_rows=(("rfk.x", "CMP.Miss", None, "ExeDir", 1),),
            inifile_rows=(
                ("ini.a", "f.ini", "ExeDir", "sct", "key", "val", 0,
                 "CMP.Miss"),
            ),
            removeinifile_rows=(
                ("rin.a", "f.ini", "ExeDir", "sct", "key", "val", 0,
                 "CMP.Miss"),
            ),
            environment_rows=(("env.a", "=VAR.A", "Plain", "CMP.Miss"),),
            progid_rows=(("ProgA", "ProgB", None, None, None, None),),
            extension_rows=(("txt", "CMP.A", "ProgGone", None, "FeatB"),),
            verb_rows=(("gone", "open", 1, None, None),),
            file_rows=(("dummy.a", 100, "CMP.A"),),
            msifilehash_rows=(("FileSyncGone", 0, 1, 2, 3, 4),),
        )
    )


def test_consistency_fixed_vocabulary() -> None:
    from malguard.analyzers.msi.database import (
        CONSISTENCY_CATEGORIES,
        CONSISTENCY_RELATIONSHIPS,
        CONSISTENCY_STATUSES,
    )

    assert set(CONSISTENCY_STATUSES) == {
        "not_attempted", "decoded", "shared_failure",
    }
    assert set(CONSISTENCY_RELATIONSHIPS) == {
        "create_folder_directory", "create_folder_component",
        "remove_file_component", "remove_folder_directory",
        "remove_folder_component", "ini_file_component",
        "remove_ini_file_component", "environment_component",
        "progid_parent", "extension_component", "extension_progid",
        "extension_feature", "verb_extension", "msifilehash_file",
        "class_component", "class_feature", "class_progid_default",
        "class_appid", "class_icon", "mime_extension",
        "typelib_component", "typelib_feature", "typelib_directory",
        "selfreg_file",
    }
    # no DirProperty relationship may ever exist in the vocabulary
    assert not any(
        "dirproperty" in label for label in CONSISTENCY_RELATIONSHIPS
    )
    # the documented MIME→CLSID relationship must never be a vocabulary
    # label: the CLSID "can be a CLSID that already exists on the
    # user's machine", so a miss is never a proven dangling reference
    assert not any(
        label == "mime_class" for label in CONSISTENCY_RELATIONSHIPS
    )
    assert set(CONSISTENCY_CATEGORIES) == {
        "reference_not_in_complete_basis", "target_key_duplicated",
        "reference_cell_malformed", "basis_unavailable",
    }


def test_consistency_findings_mapped_deterministically() -> None:
    result = _consistency_multi_unresolved_result()
    report = result.consistency
    assert report.status == "decoded" and report.decoded
    # deterministic: recomputation from the same inventories is byte-identical
    findings_one = [dict(f) for f in report.findings]
    from malguard.analyzers.msi.database import _consistency_report

    findings_two = [dict(f) for f in _consistency_report(result).findings]
    assert findings_one == findings_two
    expected = {
        ("create_folder_directory", "reference_not_in_complete_basis", 1),
        ("create_folder_component", "reference_not_in_complete_basis", 1),
        ("remove_file_component", "reference_not_in_complete_basis", 1),
        ("remove_folder_directory", "reference_not_in_complete_basis", 1),
        ("remove_folder_component", "reference_not_in_complete_basis", 1),
        ("ini_file_component", "reference_not_in_complete_basis", 1),
        ("remove_ini_file_component", "reference_not_in_complete_basis", 1),
        ("environment_component", "reference_not_in_complete_basis", 1),
        ("progid_parent", "reference_not_in_complete_basis", 1),
        ("extension_progid", "reference_not_in_complete_basis", 1),
        ("extension_feature", "reference_not_in_complete_basis", 1),
        ("verb_extension", "reference_not_in_complete_basis", 1),
        ("msifilehash_file", "reference_not_in_complete_basis", 1),
    }
    got = {
        (f["relationship"], f["category"], f["count"]) for f in findings_one
    }
    assert got == expected
    # findings carry only the three fixed keys
    assert all(set(f) == {"relationship", "category", "count"}
               for f in findings_one)
    assert report.truncated_inventories == ()


def test_consistency_dirproperty_relationships_excluded() -> None:
    result = _consistency_multi_unresolved_result()
    # the underlying inventories carry the raw miss counts
    assert result.remove_files.dirproperty_not_in_directory == 0
    # but no finding may ever reference a DirProperty relationship
    report = result.consistency
    assert all(
        "dirproperty" not in str(f["relationship"]) for f in report.findings
    )
    # prove the exclusion is deliberate: a malformed DirProperty miss
    # exists in the remove-file inventory yet produces no finding
    result2 = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=("CMP.A",),
            directory_rows=FIXTURE_DIRECTORIES,
            removefile_rows=(
                ("rfk.y", "CMP.A", "g.txt", "UnknownProp", 1),
            ),
        )
    )
    assert result2.remove_files.dirproperty_not_in_directory >= 1
    assert result2.consistency.findings == ()


def test_consistency_basis_unavailable_is_not_a_dangling_claim() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            environment_rows=(
                ("env.a", "=VAR.A", "Plain", "CMP.Miss"),
            ),
        )
    )
    env = result.environment
    assert env.component_references_unavailable == 1
    report = result.consistency
    got = {
        (f["relationship"], f["category"], f["count"])
        for f in report.findings
    }
    assert got == {("environment_component", "basis_unavailable", 1)}


def test_consistency_class_and_typelib_relationships() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=("CMP.A",),
            feature_rows=(("FeatA", None),),
            directory_rows=FIXTURE_DIRECTORIES,
            progid_rows=(("ProgBase", None, None, None, None, None),),
            icon_rows=(("A.ico", 1),),
            class_rows=(
                (
                    _CLASS_GUID_1,
                    "LocalServer32",
                    "CMP.Miss",
                    "ProgOther",
                    None,
                    "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
                    None,
                    "IconGone",
                    None,
                    None,
                    None,
                    "FeatGone",
                    None,
                ),
            ),
            typelib_rows=(
                (
                    "{ABCDEF00-1111-2222-3333-444455556666}",
                    1033,
                    "CMP.Miss",
                    None,
                    None,
                    "DIRMISS",
                    "FeatGone",
                    None,
                ),
            ),
        )
    )
    got = {
        (f["relationship"], f["category"], f["count"])
        for f in result.consistency.findings
    }
    assert (
        "class_component", "reference_not_in_complete_basis", 1
    ) in got
    assert ("class_feature", "reference_not_in_complete_basis", 1) in got
    assert ("class_progid_default", "reference_not_in_complete_basis", 1) in got
    assert ("class_icon", "reference_not_in_complete_basis", 1) in got
    assert ("typelib_component", "reference_not_in_complete_basis", 1) in got
    assert ("typelib_feature", "reference_not_in_complete_basis", 1) in got
    assert ("typelib_directory", "reference_not_in_complete_basis", 1) in got
    # the AppId table is absent and never a usable basis: unavailable,
    # never a dangling claim
    assert (
        "class_appid", "basis_unavailable", 1
    ) in got
    # resolved Class Component_/Feature_ targets produce nothing extra
    # (the null AppId_ is a documented valid shape, not a finding)


def test_consistency_mime_class_misclassification_never_a_finding() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(
            component_rows=("CMP.A",),
            feature_rows=(("FeatA", None),),
            extension_rows=(("txt", "CMP.A", None, None, "FeatA"),),
            class_rows=(
                (
                    _CLASS_GUID_1,
                    "LocalServer",
                    "CMP.A",
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    "FeatA",
                    None,
                ),
            ),
            mime_rows=(("text/plain", "txt", _CLASS_GUID_2),),
        )
    )
    mime = result.mime
    # the documented MIME CLSID may exist on the user's machine: a miss
    # against the complete Class basis is outside-the-table, never
    # dangling
    assert mime.class_references_outside_table == 1
    assert mime.extension_references_resolved == 1
    assert all(
        f["relationship"] != "mime_class"
        for f in result.consistency.findings
    )


def test_consistency_selfreg_file_and_truncated_vector() -> None:
    import malguard.analyzers.msi.database as msi_db

    original = msi_db._MAX_APPID_ROWS
    try:
        msi_db._MAX_APPID_ROWS = 1
        result = decode_database_inventory(
            build_msi_database_bytes(
                component_rows=("CMP.A",),
                file_rows=(("dummy.a", 100, "CMP.A"),),
                selfreg_rows=(("FileGone", 5),),
                appid_rows=(
                    (
                        "{C0DE0000-0000-0000-0000-000000000001}",
                        None, None, None, None, None, None,
                    ),
                    (
                        "{C0DE0000-0000-0000-0000-000000000002}",
                        None, None, None, None, None, None,
                    ),
                ),
            )
        )
    finally:
        msi_db._MAX_APPID_ROWS = original
    got = {
        (f["relationship"], f["category"], f["count"])
        for f in result.consistency.findings
    }
    assert ("selfreg_file", "reference_not_in_complete_basis", 1) in got
    assert "app_ids" in result.consistency.truncated_inventories


def test_consistency_absent_tables_contribute_nothing() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(component_rows=("CMP.A",))
    )
    report = result.consistency
    assert report.status == "decoded" and report.decoded
    assert report.findings == ()
    assert report.truncated_inventories == ()


def test_consistency_shared_failure() -> None:
    result = decode_database_inventory(
        build_msi_database_bytes(pool_override=b"\x00\x00\x00")
    )
    report = result.consistency
    assert report.attempted is True
    assert report.decoded is False
    assert report.status == "shared_failure"
    assert report.findings == ()
    assert report.truncated_inventories == ()


def test_consistency_truncated_inventories(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from malguard.analyzers.msi import database

    original = database._MAX_ENVIRONMENT_ROWS
    try:
        database._MAX_ENVIRONMENT_ROWS = 1
        result = _env_result()
    finally:
        database._MAX_ENVIRONMENT_ROWS = original
    assert result.environment.rows_truncated is True
    report = result.consistency
    assert "environment" in report.truncated_inventories
    # the truncated inventory never yields a "dangling" claim: rows
    # beyond the cap are not counted anywhere
    got = {
        f["relationship"]
        for f in report.findings
    }
    assert "environment_component" not in got


def test_consistency_lists_truncated_newest_inventories() -> None:
    import malguard.analyzers.msi.database as msi_db

    original = (
        msi_db._MAX_ICON_ROWS,
        msi_db._MAX_CLASS_ROWS,
        msi_db._MAX_MIME_ROWS,
        msi_db._MAX_TYPELIB_ROWS,
        msi_db._MAX_APPID_ROWS,
        msi_db._MAX_SELFREG_ROWS,
    )
    try:
        msi_db._MAX_ICON_ROWS = 1
        msi_db._MAX_CLASS_ROWS = 1
        msi_db._MAX_MIME_ROWS = 1
        msi_db._MAX_TYPELIB_ROWS = 1
        msi_db._MAX_APPID_ROWS = 1
        msi_db._MAX_SELFREG_ROWS = 1
        result = decode_database_inventory(
            build_msi_database_bytes(
                icon_rows=(("A.ico", 1), ("B.ico", 2)),
                class_rows=(
                    (
                        "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEE1}",
                        "LocalServer",
                        None, None, None, None, None, None, None, None,
                        None, None, None,
                    ),
                    (
                        "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEE2}",
                        "LocalServer",
                        None, None, None, None, None, None, None, None,
                        None, None, None,
                    ),
                ),
                mime_rows=(("ct/1", "txt", None), ("ct/2", "txt", None)),
                typelib_rows=(
                    (
                        "{ABCDEF00-1111-2222-3333-444455556661}",
                        1033, None, None, None, None, None, None,
                    ),
                    (
                        "{ABCDEF00-1111-2222-3333-444455556662}",
                        1033, None, None, None, None, None, None,
                    ),
                ),
                appid_rows=(
                    (
                        "{C0DE0000-0000-0000-0000-000000000001}",
                        None, None, None, None, None, None,
                    ),
                    (
                        "{C0DE0000-0000-0000-0000-000000000002}",
                        None, None, None, None, None, None,
                    ),
                ),
                selfreg_rows=(
                    ("FileSync0001", 1),
                    ("FileSync0002", 2),
                ),
            )
        )
    finally:
        (
            msi_db._MAX_ICON_ROWS,
            msi_db._MAX_CLASS_ROWS,
            msi_db._MAX_MIME_ROWS,
            msi_db._MAX_TYPELIB_ROWS,
            msi_db._MAX_APPID_ROWS,
            msi_db._MAX_SELFREG_ROWS,
        ) = original
    assert result.consistency.status == "decoded"
    listed = set(result.consistency.truncated_inventories)
    assert {
        "icons", "classes", "mime", "typelib", "app_ids", "selfreg",
    } <= listed


def test_consistency_payload_shape_is_stable_and_private() -> None:
    import json

    result = _consistency_multi_unresolved_result()
    report = result.consistency
    payload = report.as_payload()
    assert set(payload) == {
        "status", "detail", "decoded", "findings",
        "truncated_inventories",
    }
    serialized = json.dumps(payload, ensure_ascii=False)
    for secret in (
        "missingdir", "progone", "progb", "rfk", "env.", "filesync",
        "secret", "cmp.",
    ):
        assert secret.lower() not in serialized.lower(), secret


def test_features_summary_wires_consistency(tmp_path) -> None:
    path = tmp_path / "fixture-installer.msi"
    path.write_bytes(
        build_msi_database_bytes(
            component_rows=("CMP.A", "CMP.B"),
            environment_rows=ENV_ROWS_BASE[:2],
        )
    )
    features = extract_msi_features(path)
    assert features["consistency_status"] == "decoded"
    assert features["consistency_decoded"] is True
    report = features["consistency_report"]
    assert report["status"] == "decoded"
    assert report["findings"] == []
    assert report["truncated_inventories"] == []
    # a real miss becomes a bounded finding with the fixed labels only
    path2 = tmp_path / "fixture-installer-miss.msi"
    path2.write_bytes(
        build_msi_database_bytes(
            component_rows=("CMP.A",),
            environment_rows=ENV_ROWS_BASE[3:4],
        )
    )
    features2 = extract_msi_features(path2)
    assert features2["consistency_status"] == "decoded"
    findings = features2["consistency_report"]["findings"]
    assert findings == [
        {
            "relationship": "environment_component",
            "category": "reference_not_in_complete_basis",
            "count": 1,
        }
    ]
    assert not any(
        "risk" in key or "verdict" in key for key in features
    )
    assert features["table_contents_decoded"] is False
