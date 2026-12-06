"""Bounded, read-only decoding of an MSI database's Property and File tables.

The directory inventory (``malguard.analyzers.msi.package``) proves that a
package *is* an installer database without reading one stream body. This
module goes exactly one step further, reading the database streams the
allowlisted metadata and the file inventory need — ``_StringPool``,
``_StringData``, ``_Columns``, ``Property``, ``File`` and ``Component`` —
and decoding only the five allowlisted properties (``ProductName``,
``Manufacturer``, ``ProductVersion``, ``ProductCode``, ``UpgradeCode``)
plus a bounded inventory of the ``File`` table rows (display filename,
extension, declared size) cross-checked against ``Component`` names, and a
bounded ``Media`` table decoder mapping ``File.Sequence`` values to
validated ``LastSequence`` boundaries with cabinet-reference
classification (``#``-prefix embedded declarations compared against the
CFB directory as a structural observation). This
is deliberately *not* a general Windows Installer database engine: no other
table's rows are ever decoded (``CustomAction`` targets, ``Directory``,
embedded cabinets), file payloads are not read, nothing is written,
executed, installed or followed, and every read is bounds-checked inside
the family's inspection window.

Format notes (validated against three genuine packages in real-file
acceptance and against the rust-msi / Wine / msitools references):

* stream names: table streams are prefixed with the ``0x4840`` marker;
  name payloads pack two 6-bit alphabet characters per UTF-16 unit at
  ``0x3800 + (second << 6) + first``, one at ``0x4800 + first``
  (alphabet ``0-9A-Za-z._``, values 0–63).
* ``_StringPool``: a uint16 codepage (``0x80000000`` = "long refs" flag)
  plus ``(length, refcount)`` uint16 entries; a zero length with a
  non-zero refcount continues with a uint32 length. ``_StringData`` is the
  flat concatenation of the pooled strings; row refs are 1-based indices
  (id 0 = the empty first entry).
* ``_Columns``: column-major ``(Table, Number, Name, Type)`` uint16 rows.
  ``Type`` carries the bitfield the format uses for column attributes
  (``0x800`` = string-typed); a numeric column's low byte is its cell byte
  width (``0x02`` → 2 bytes, ``0x04`` → 4 bytes, observed as
  ``0x8104`` FileSize/Sequence and ``0x9502`` Attributes).
* ``Property``: column-major ``(Property, Value)`` string-ref rows.
* ``File`` (8 columns) / ``Component`` (6 columns): column-major cells of
  the *validated* per-column widths — string cells hold 2-byte 1-based
  pool refs (0 = null), integer cells hold the width-sized raw value
  XOR-masked with ``0x8000``/``0x80000000`` (raw 0 = null). Verified on
  three genuine packages during acceptance (WiX / Node.js / Mercurial),
  e.g. Node's ``node.exe`` row decoding as 86,973,768 declared bytes.
* Streams below the 4 KiB mini-stream cutoff live in the root entry's
  mini stream (64-byte mini sectors chained through the mini FAT);
  larger streams are chained through the FAT.

Dishonesty is impossible here: when anything is missing, malformed, wider
than supported (long refs) or over budget, the status below says so and
*no* value is reported. A decoded ``Manufacturer`` is package text or a
filename is inert data — neither is evidence of publisher identity or of
malice (that is what Authenticode and content inspection are for) and
none of these values ever contributes to a risk score.
"""

from __future__ import annotations

import bisect
import codecs
import re
import struct
from dataclasses import dataclass, field

__all__ = [
    "COMPONENT_STATUSES",
    "FILE_TABLE_STATUSES",
    "PROPERTIES_COLUMN_NAMES",
    "PROPERTIES_STATUSES",
    "DatabaseInventory",
    "FileTableInventory",
    "MediaInventory",
    "MEDIA_STATUSES",
    "MAPPING_STATUSES",
    "CustomActionInventory",
    "CUSTOM_ACTION_STATUSES",
    "SEQUENCE_STATUSES",
    "RESOLUTION_STATUSES",
    "CUSTOM_ACTION_BASE_TYPES",
    "LaunchConditionInventory",
    "LAUNCH_CONDITION_STATUSES",
    "CONDITION_CELL_STATUSES",
    "UpgradeInventory",
    "UPGRADE_STATUSES",
    "UPGRADE_ATTRIBUTE_FLAGS",
    "LANGUAGE_STATUSES",
    "REMOVE_STATUSES",
    "ACTION_PROPERTY_STATUSES",
    "VERSION_BOUND_STATUSES",
    "RegistryInventory",
    "REGISTRY_STATUSES",
    "REGISTRY_ROOT_LABELS",
    "REGISTRY_NAME_STATUSES",
    "REGISTRY_VALUE_STATUSES",
    "REGISTRY_VALUE_CATEGORIES",
    "REGISTRY_DECLARED_OPERATIONS",
    "REGISTRY_COMPONENT_STATUSES",
    "ServiceInstallInventory",
    "SERVICE_INSTALL_STATUSES",
    "SERVICE_TYPE_FLAGS",
    "SERVICE_START_TYPES",
    "SERVICE_ERROR_CONTROL_BASE",
    "SERVICE_FIELD_STATUSES",
    "SERVICE_DEPENDENCY_STATUSES",
    "SERVICE_GROUP_STATUSES",
    "ServiceControlInventory",
    "SERVICE_CONTROL_STATUSES",
    "SERVICE_CONTROL_INSTALL_EVENTS",
    "SERVICE_CONTROL_UNINSTALL_EVENTS",
    "SERVICE_WAIT_STATUSES",
    "SERVICE_DEFINITION_STATUSES",
    "ShortcutInventory",
    "SHORTCUT_STATUSES",
    "FEATURE_COMPONENTS_STATUSES",
    "CREATE_FOLDER_STATUSES",
    "RemoveFileInventory",
    "REMOVE_FILE_STATUSES",
    "REMOVE_FILE_INSTALL_MODES",
    "REMOVE_FILE_FILENAME_CLASSES",
    "RemoveFolderInventory",
    "REMOVE_FOLDER_STATUSES",
    "REMOVE_FOLDER_INSTALL_MODES",
    "IniFileInventory",
    "INI_FILE_STATUSES",
    "INI_FILE_ACTIONS",
    "INI_FIELD_CLASSES",
    "RemoveIniFileInventory",
    "REMOVE_INI_FILE_STATUSES",
    "REMOVE_INI_FILE_ACTIONS",
    "EnvironmentInventory",
    "ENVIRONMENT_STATUSES",
    "ENVIRONMENT_PREFIX_OPERATIONS",
    "ENVIRONMENT_VALUE_CLASSES",
    "ProgIdInventory",
    "PROGID_STATUSES",
    "ExtensionInventory",
    "EXTENSION_STATUSES",
    "VerbInventory",
    "VERB_STATUSES",
    "MsiFileHashInventory",
    "MSIFILEHASH_STATUSES",
    "IconInventory",
    "ICON_STATUSES",
    "ClassInventory",
    "CLASS_STATUSES",
    "CLASS_CONTEXTS",
    "CLASS_HANDLER_CLASSES",
    "MimeInventory",
    "MIME_STATUSES",
    "TypeLibInventory",
    "TYPELIB_STATUSES",
    "AppIdInventory",
    "APPID_STATUSES",
    "SelfRegInventory",
    "SELFREG_STATUSES",
    "ConsistencyReport",
    "CONSISTENCY_STATUSES",
    "CONSISTENCY_RELATIONSHIPS",
    "CONSISTENCY_CATEGORIES",
    "SHORTCUT_TARGET_CATEGORIES",
    "SHORTCUT_NAME_REPRESENTATIONS",
    "SHORTCUT_SHOW_CMD_VALUES",
    "SHORTCUT_FIELD_STATUSES",
    "SHORTCUT_PRESENCE_STATUSES",
    "SHORTCUT_REFERENCE_STATUSES",
    "DIRECTORY_BASIS_STATUSES",
    "FeatureTableInventory",
    "FEATURE_STATUSES",
    "SHORTCUT_TARGET_RESOLUTION_STATUSES",
    "DirectoryInventory",
    "DIRECTORY_STATUSES",
    "PackageProperties",
    "decode_database_inventory",
    "decode_package_properties",
    "decode_stream_name",
    "encode_stream_name",
]

#: The only property rows this module ever decodes or reports. Deliberately
#: narrow: other installer properties can hold licence keys, credentials and
#: unrelated configuration, so they are never surfaced.
PROPERTIES_COLUMN_NAMES: tuple[str, ...] = (
    "ProductName",
    "Manufacturer",
    "ProductVersion",
    "ProductCode",
    "UpgradeCode",
)

#: Honest, mutually exclusive outcomes of one Property decode attempt.
PROPERTIES_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "streams_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one File-table decode attempt.
FILE_TABLE_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "streams_absent",
    "file_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest states of the optional Component-table cross-check.
COMPONENT_STATUSES: tuple[str, ...] = (
    "unchecked",
    "decoded",
    "empty",
    "absent",
    "unreadable",
    "schema_unsupported",
    "limit_exceeded",
)

#: Honest, mutually exclusive outcomes of one Media-table decode attempt.
MEDIA_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "streams_absent",
    "media_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Sequence-mapping states: the Media boundaries and File.Sequence values
#: either validated into an assignment ("mapped"), covered only a
#: truncated File table ("partial"), or could not validate at all
#: ("unavailable" — never guessed).
MAPPING_STATUSES: tuple[str, ...] = ("unavailable", "mapped", "partial")

#: Honest states of the optional directory comparison for embedded cabinet
#: declarations — a structural observation, never a payload validation.
CABINET_ENTRY_STATES: tuple[str, ...] = ("present", "absent", "unknown", None)

#: Honest, mutually exclusive outcomes of one CustomAction-table decode.
CUSTOM_ACTION_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "custom_action_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest outcomes of one sequence-table decode (InstallExecuteSequence /
#: InstallUISequence); the field carrying it disambiguates the table.
SEQUENCE_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "sequence_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Cross-table resolution states: references were validated against the
#: decoded CustomAction identifiers ("mapped"), cover only truncated
#: input ("partial"), or the CustomAction table could not decode at all
#: ("unavailable").
RESOLUTION_STATUSES: tuple[str, ...] = ("unavailable", "mapped", "partial")

#: Honest per-row conditions state — a condition expression is never
#: decoded, exposed or evaluated.
CONDITION_STATUSES: tuple[str, ...] = (
    "present_not_evaluated",
    "absent",
    "unavailable",
    None,
)

#: Honest per-row resolution of a sequence Action reference.
REFERENCE_RESOLUTIONS: tuple[str, ...] = (
    "custom_action",
    "not_found_in_decoded_custom_actions",
)

#: Basic CustomAction types with semantics from the Microsoft Learn
#: CustomAction table documentation ("Summary list of all custom action
#: types"). Anything outside this map stays unknown — never guessed.
#: Mapping: base type -> (source category, target category).
CUSTOM_ACTION_BASE_TYPES: dict[int, tuple[str, str]] = {
    1: ("embedded_binary", "entry_point"),
    2: ("embedded_binary", "command_arguments"),
    5: ("embedded_binary", "script_function_or_text"),
    6: ("embedded_binary", "script_function_or_text"),
    17: ("installed_file", "entry_point"),
    18: ("installed_file", "command_arguments"),
    19: ("declared_absent", "formatted_error_text"),
    21: ("installed_file", "script_function_or_text"),
    22: ("installed_file", "script_function_or_text"),
    34: ("directory", "command_arguments"),
    35: ("directory", "formatted_directory_value"),
    37: ("declared_absent", "script_text"),
    38: ("declared_absent", "script_text"),
    50: ("property", "command_arguments"),
    51: ("property", "formatted_property_value"),
    53: ("property", "script_function_or_text"),
    54: ("property", "script_function_or_text"),
}

#: Script base types where the 0x1000 64-bit-script bit is documented to
#: apply (Microsoft Learn, "64-Bit Custom Actions").
_SCRIPT_BASE_TYPES = (5, 6, 21, 22, 37, 38, 53, 54)

#: Honest, mutually exclusive outcomes of one LaunchCondition-table decode
#: and one Upgrade-table decode.
LAUNCH_CONDITION_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "launch_condition_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)
UPGRADE_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "upgrade_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest per-row condition-cell states. Expressions are never decoded,
#: exposed, expanded or evaluated.
CONDITION_CELL_STATUSES: tuple[str, ...] = (
    "present",
    "empty",
    "unavailable",
    None,
)

#: Honest per-row version-bound states: an absent bound (null) is distinct
#: from text that failed to decode.
VERSION_BOUND_STATUSES: tuple[str, ...] = (
    "absent",
    "decoded",
    "unavailable",
)

#: Honest Upgrade attributes decomposition — the six bit flags documented
#: on the Microsoft Learn "Upgrade Table" page. Anything outside this set
#: decodes but is reported as an unknown bit — never interpreted.
_UPGRADE_DOCUMENTED_ATTRIBUTE_MASK = (
    0x0001  # msidbUpgradeAttributesMigrateFeatures
    | 0x0002  # msidbUpgradeAttributesOnlyDetect
    | 0x0004  # msidbUpgradeAttributesIgnoreRemoveFailure
    | 0x0100  # msidbUpgradeAttributesVersionMinInclusive
    | 0x0200  # msidbUpgradeAttributesVersionMaxInclusive
    | 0x0400  # msidbUpgradeAttributesLanguagesExclusive
)
UPGRADE_ATTRIBUTE_FLAGS: tuple[tuple[int, str], ...] = (
    (0x0001, "migrate_features"),
    (0x0002, "only_detect"),
    (0x0004, "ignore_remove_failure"),
    (0x0100, "version_min_inclusive"),
    (0x0200, "version_max_inclusive"),
    (0x0400, "languages_exclusive"),
)

#: Honest per-row language-field states (Upgrade.Language is a
#: comma-separated numeric LANGID list per the documented table).
LANGUAGE_STATUSES: tuple[str, ...] = (
    "absent",
    "present",
    "malformed",
    "unavailable",
    None,
)

#: Honest per-row Remove-field states (Upgrade.Remove is a Formatted,
#: comma-delimited feature list per the documented table; a null field
#: means the installer sets REMOVE=ALL).
REMOVE_STATUSES: tuple[str, ...] = (
    "all_products",
    "empty",
    "present",
    "unavailable",
    None,
)

#: Honest per-row ActionProperty states (a documented MSI Identifier;
#: invalid patterned values are reported, never exposed).
ACTION_PROPERTY_STATUSES: tuple[str, ...] = (
    "decoded",
    "invalid",
    "absent",
    "unavailable",
)

#: An UpgradeCode is a GUID in braces: 8-4-4-4-12 hex digits.
_GUID_PATTERN = re.compile(
    r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
    r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$"
)

#: A documented MSI Identifier begins with a letter or underscore and
#: continues with letters, digits, underscores or periods.
_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,254}$")

#: Honest, mutually exclusive outcomes of one Registry-table decode.
REGISTRY_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "registry_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Documented Registry.Root meanings (Microsoft Learn "Registry Table").
#: -1 keeps the root installation-context dependent (per-user → HKCU,
#: per-machine → HKLM); 0 declares HKEY_CLASSES_ROOT with the same
#: context-dependent hive write; 1/2/3 declare HKCU/HKLM/HKUS. Any other
#: decoded value is reported as unknown — never guessed.
REGISTRY_ROOT_LABELS: dict[int, str] = {
    -1: "installation_context_dependent",
    0: "hkey_classes_root",
    1: "hkey_current_user",
    2: "hkey_local_machine",
    3: "hkey_users",
}

#: Honest per-row Name-cell states. A null Name is documented as "the
#: Value data are written to the default registry key" — never silently
#: replaced with an arbitrary name.
REGISTRY_NAME_STATUSES: tuple[str, ...] = (
    "present",
    "default_value",
    "unavailable",
    None,
)

#: Honest per-row Value-cell states. Raw payload text is never exposed;
#: only presence, a bounded length and the documented prefix category.
REGISTRY_VALUE_STATUSES: tuple[str, ...] = (
    "present_not_exposed",
    "absent",
    "unavailable",
)

#: Documented Registry.Value prefix categories (Microsoft Learn
#: "Registry Table"): ``#x`` hex → REG_BINARY, ``#%`` → REG_EXPAND_SZ,
#: ``#`` → REG_DWORD, a contained ``[~]`` → REG_MULTI_SZ, ``##``-leading
#: values have the first ``#`` documented as ignored and stay strings,
#: everything else is REG_SZ. Category labels are declared metadata
#: only — data is never interpreted beyond the prefix.
REGISTRY_VALUE_CATEGORIES: tuple[str, ...] = (
    "string",
    "integer",
    "hex_binary",
    "expandable_string",
    "multi_string",
    "malformed",
)

#: Conservative declared-operation classification backed by the
#: documented Name/Value interplay: a Name of ``+``/``-``/``*`` with a
#: null Value declares key create/delete/manage behavior; a null Name
#: with data declares a default-value write; otherwise a value
#: declaration. Nothing here proves a write succeeded or will happen.
REGISTRY_DECLARED_OPERATIONS: tuple[str, ...] = (
    "value_declared",
    "default_value_declared",
    "key_create_on_install",
    "key_delete_on_uninstall",
    "key_create_and_delete_on_uninstall",
    "unknown",
)

#: Honest per-row Component_ relationship states (existing bounded
#: Component-table inventory).
REGISTRY_COMPONENT_STATUSES: tuple[str, ...] = (
    "resolved",
    "unresolved",
    "unknown",
)

#: Honest, mutually exclusive outcomes of one ServiceInstall-table decode
#: and one ServiceControl-table decode.
SERVICE_INSTALL_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "service_install_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)
SERVICE_CONTROL_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "service_control_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Documented ServiceInstall.ServiceType bit flags (Microsoft Learn
#: "ServiceInstall Table"). 0x0001/0x0002 are documented service types
#: the installer itself cannot install; 0x0010/0x0020/0x0100 are the
#: installable Win32 categories. Any other bit is unknown, never guessed.
SERVICE_TYPE_FLAGS: tuple[tuple[int, str], ...] = (
    (0x0001, "kernel_driver"),
    (0x0002, "file_system_driver"),
    (0x0010, "win32_own_process"),
    (0x0020, "win32_shared_process"),
    (0x0100, "interactive"),
)
_SERVICE_DOCUMENTED_TYPE_MASK = 0x0001 | 0x0002 | 0x0010 | 0x0020 | 0x0100

#: Documented ServiceInstall.StartType values. A service-start
#: declaration is package metadata, not a configured machine state.
SERVICE_START_TYPES: dict[int, str] = {
    0x0002: "auto_start",
    0x0003: "demand_start",
    0x0004: "disabled",
}

#: Documented ServiceInstall.ErrorControl base values plus the
#: msidbServiceInstallErrorControlVital composite bit (0x8000).
SERVICE_ERROR_CONTROL_BASE: dict[int, str] = {
    0x0000: "ignore",
    0x0001: "normal",
    0x0003: "critical",
}
_SERVICE_ERROR_CONTROL_VITAL = 0x8000
_SERVICE_ERROR_CONTROL_MASK = 0x0003 | 0x8000

#: Documented ServiceControl.Event bit fields, per Microsoft Learn's
#: "ServiceControl Table": install-time (0x0001 start, 0x0002 stop,
#: 0x0008 delete) and uninstall-time (0x0010 start, 0x0020 stop,
#: 0x0080 delete) events; 0x0004/0x0040 are documented as reserved and
#: carry no event semantics, so they trip the unknown-bits flag too.
SERVICE_CONTROL_INSTALL_EVENTS: tuple[tuple[int, str], ...] = (
    (0x0001, "start"),
    (0x0002, "stop"),
    (0x0008, "delete"),
)
SERVICE_CONTROL_UNINSTALL_EVENTS: tuple[tuple[int, str], ...] = (
    (0x0010, "start"),
    (0x0020, "stop"),
    (0x0080, "delete"),
)
_SERVICE_EVENT_MASK = 0x0001 | 0x0002 | 0x0008 | 0x0010 | 0x0020 | 0x0080

#: Honest per-row account/password/arguments field states — presence
#: only, established from the raw string-pool reference without ever
#: decoding the sensitive content.
SERVICE_FIELD_STATUSES: tuple[str, ...] = (
    "absent",
    "present_not_exposed",
    "unavailable",
    None,
)

#: Honest per-row Dependency-field states ([~]-null-separated documented
#: list; token counts only, names never exposed).
SERVICE_DEPENDENCY_STATUSES: tuple[str, ...] = (
    "absent",
    "empty",
    "present",
    "unavailable",
    None,
)

#: Honest per-row LoadOrderGroup states.
SERVICE_GROUP_STATUSES: tuple[str, ...] = (
    "absent",
    "empty",
    "decoded",
    "unavailable",
    None,
)

#: Honest per-row Wait states: null is documented (wait 30 s), 0 and 1
#: are the documented values; anything else stays unknown.
SERVICE_WAIT_STATUSES: tuple[str, ...] = (
    "absent",
    "decoded",
    "unknown",
    "unavailable",
    None,
)

#: Honest ServiceControl.Name -> ServiceInstall.Name mapping outcomes.
SERVICE_DEFINITION_STATUSES: tuple[str, ...] = (
    "resolved",
    "ambiguous",
    "not_found_in_decoded_service_installs",
    "unavailable",
)

#: Honest, mutually exclusive outcomes of one Shortcut-table decode.
SHORTCUT_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "shortcut_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one FeatureComponents-table
#: decode attempt (the Feature↔Component association table).
FEATURE_COMPONENTS_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "feature_components_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one CreateFolder-table decode
#: attempt (the documented Directory↔Component folder-creation table).
CREATE_FOLDER_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "create_folder_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one RemoveFile-table decode.
REMOVE_FILE_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "remove_file_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one RemoveFolder-table decode.
REMOVE_FOLDER_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "remove_folder_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one IniFile-table decode.
INI_FILE_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "ini_file_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one RemoveIniFile-table decode.
REMOVE_INI_FILE_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "remove_ini_file_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Documented IniFile Action values (the documented enum is its own:
#: 0 = add line, 1 = create line, 3 = add tag; value 2 belongs to the
#: RemoveIniFile enum below and must never be accepted here).
INI_FILE_ACTIONS: tuple[str, ...] = (
    "add_line",
    "create_line",
    "add_tag",
    "unknown",
)

#: Documented RemoveIniFile Action values (2 = remove line, 4 = remove
#: tag). A fully separate enum: never collapsed with IniFile actions.
REMOVE_INI_FILE_ACTIONS: tuple[str, ...] = (
    "remove_line",
    "remove_tag",
    "unknown",
)

#: Shared fixed classifications per text field (FileName, Section, Key,
#: Value): ``formatted_marker`` counts documented Formatted syntax
#: (``[prop]`` property references, ``[~]`` null markers, ``%env%``
#: references) as opaque presence indicators only, never expanded.
INI_FIELD_CLASSES: tuple[str, ...] = (
    "null",
    "empty",
    "formatted_marker",
    "plain",
    "invalid",
)

#: Honest, mutually exclusive outcomes of one Environment-table decode.
ENVIRONMENT_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "environment_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Documented Environment ``Name`` prefix operations. The five documented
#: leading characters are counted per row (they combine: ``=-``, ``!-``,
#: ``*-`` are documented valid); ``none`` means no prefix character, and
#: ``unknown_syntax`` means a name consisting only of prefix characters
#: with no variable name. Documented invalid combinations (``=+``, ``!+``,
#: ``!=``) are counted separately and never reinterpreted.
ENVIRONMENT_PREFIX_OPERATIONS: tuple[str, ...] = (
    "set",
    "create_if_absent",
    "remove_on_uninstall",
    "remove_on_install_match",
    "machine_scope",
    "none",
    "unknown_syntax",
)

#: Documented Environment ``Value`` classifications. ``[~]`` is the
#: documented shared-value null marker: leading means append and trailing
#: means prepend to the existing value; both is an unknown shape and
#: counted as ``unknown_syntax``. ``null`` and ``empty`` stay distinct
#: (a blank value is the documented removal form). Markers are counted
#: as opaque presence only, never expanded or evaluated.
ENVIRONMENT_VALUE_CLASSES: tuple[str, ...] = (
    "null",
    "empty",
    "append_marker",
    "prepend_marker",
    "formatted_marker",
    "plain",
    "unknown_syntax",
    "invalid",
)

#: Honest, mutually exclusive outcomes of one ProgId-table decode.
PROGID_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "progid_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one Extension-table decode.
EXTENSION_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "extension_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one Verb-table decode.
VERB_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "verb_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one MsiFileHash-table decode.
MSIFILEHASH_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "msifilehash_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one Icon-table decode.
ICON_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "icon_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Documented Class ``Context`` values (Microsoft Learn "Class Table"):
#: the four documented server-context registry keys. Everything else —
#: any other identifier, including undocumented or renamed contexts —
#: stays ``unknown``, never guessed into a documented label.
CLASS_CONTEXTS: tuple[str, ...] = (
    "inprocserver",
    "inprocserver32",
    "localserver",
    "localserver32",
    "unknown",
)

#: Documented Class ``DefInprocHandler`` classifications. ``1``/``2``/``3``
#: are the documented default-handler values; a further numeric value is
#: ``numeric_unknown``; any other text is documented as "a system file
#: serving as the in-process handler" and is counted
#: ``filename_present`` — the file name itself is never exposed.
CLASS_HANDLER_CLASSES: tuple[str, ...] = (
    "null",
    "empty",
    "value_16bit_default",
    "value_32bit_default",
    "value_both_default",
    "numeric_unknown",
    "filename_present",
    "unreadable",
)

#: Honest, mutually exclusive outcomes of one Class-table decode.
CLASS_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "class_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one MIME-table decode.
MIME_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "mime_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one TypeLib-table decode.
TYPELIB_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "typelib_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one AppId-table decode.
APPID_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "appid_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one SelfReg-table decode.
SELFREG_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "selfreg_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest, mutually exclusive outcomes of one cross-table consistency
#: computation: it consumes the final bounded inventories and either
#: reports or inherits a shared decode failure.
CONSISTENCY_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "shared_failure",
)

#: Fixed cross-table relationship labels. Each label names one documented
#: foreign-key relationship whose aggregate reference counters a final
#: bounded inventory already carries. The layer never opens a table and
#: never reads package-provided data beyond these inventories.
CONSISTENCY_RELATIONSHIPS: tuple[str, ...] = (
    "create_folder_directory",
    "create_folder_component",
    "remove_file_component",
    "remove_folder_directory",
    "remove_folder_component",
    "ini_file_component",
    "remove_ini_file_component",
    "environment_component",
    "progid_parent",
    "extension_component",
    "extension_progid",
    "extension_feature",
    "verb_extension",
    "msifilehash_file",
    "class_component",
    "class_feature",
    "class_progid_default",
    "class_appid",
    "class_icon",
    "mime_extension",
    "typelib_component",
    "typelib_feature",
    "typelib_directory",
    "selfreg_file",
)

#: Fixed finding categories. A finding is always one of these labels
#: paired with a relationship label and a count; a count is never a
#: risk weight and no verdict is ever attached.
CONSISTENCY_CATEGORIES: tuple[str, ...] = (
    "reference_not_in_complete_basis",
    "target_key_duplicated",
    "reference_cell_malformed",
    "basis_unavailable",
)

#: Fixed sources: ``(relationship label, inventory attribute, counter
#: base)``. Deliberately absent: every ``dirproperty`` counter
#: (RemoveFile/IniFile/RemoveIniFile), because DirProperty is
#: documented as a *property* reference resolvable from the Directory
#: table, AppSearch properties or any other full-path property — a miss
#: against the Directory table is not a proven dangling reference, so
#: this layer must not label it as one. Deliberately absent as well:
#: ``mime_class`` — the documented MIME CLSID "can be a CLSID that
#: already exists on the user's machine", so a Class-table miss is
#: counted ``class_references_outside_table`` in the MIME inventory and
#: never a dangling reference; Nullable-shape counters (``*_null``) are
#: documented valid row shapes and are not findings at all.
_CONSISTENCY_SOURCES: tuple[tuple[str, str, str], ...] = (
    ("create_folder_directory", "create_folder", "directory_references"),
    ("create_folder_component", "create_folder", "component_references"),
    ("remove_file_component", "remove_files", "component_references"),
    ("remove_folder_directory", "remove_folders", "directory_references"),
    ("remove_folder_component", "remove_folders", "component_references"),
    ("ini_file_component", "ini_files", "component_references"),
    (
        "remove_ini_file_component",
        "remove_ini_files",
        "component_references",
    ),
    ("environment_component", "environment", "component_references"),
    ("progid_parent", "prog_ids", "parent_references"),
    ("extension_component", "extensions", "component_references"),
    ("extension_progid", "extensions", "progid_references"),
    ("extension_feature", "extensions", "feature_references"),
    ("verb_extension", "verbs", "extension_references"),
    ("msifilehash_file", "msi_file_hash", "file_references"),
    ("class_component", "classes", "component_references"),
    ("class_feature", "classes", "feature_references"),
    ("class_progid_default", "classes", "progid_references"),
    ("class_appid", "classes", "appid_references"),
    ("class_icon", "classes", "icon_references"),
    ("mime_extension", "mime", "extension_references"),
    ("typelib_component", "typelib", "component_references"),
    ("typelib_feature", "typelib", "feature_references"),
    ("typelib_directory", "typelib", "directory_references"),
    ("selfreg_file", "selfreg", "file_references"),
)

#: Fixed category mapping from the shared reference-counter suffixes.
_CONSISTENCY_CATEGORY_BY_SUFFIX: tuple[tuple[str, str], ...] = (
    ("unresolved", "reference_not_in_complete_basis"),
    ("ambiguous", "target_key_duplicated"),
    ("invalid", "reference_cell_malformed"),
    ("unavailable", "basis_unavailable"),
)

#: Fixed logical labels of the bounded inventories checked for
#: truncation. The labels are this module's own vocabulary, never
#: package-provided identifiers.
_CONSISTENCY_TRUNCATED_SOURCES: tuple[tuple[str, str], ...] = (
    ("directories", "directories"),
    ("files", "files"),
    ("features", "features"),
    ("feature_components", "feature_components"),
    ("create_folder", "create_folder"),
    ("remove_files", "remove_files"),
    ("remove_folders", "remove_folders"),
    ("ini_files", "ini_files"),
    ("remove_ini_files", "remove_ini_files"),
    ("environment", "environment"),
    ("prog_ids", "prog_ids"),
    ("extensions", "extensions"),
    ("verbs", "verbs"),
    ("msi_file_hash", "msi_file_hash"),
    ("icons", "icons"),
    ("classes", "classes"),
    ("mime", "mime"),
    ("typelib", "typelib"),
    ("app_ids", "app_ids"),
    ("selfreg", "selfreg"),
)

#: Documented Shortcut target categories (Microsoft Learn "Shortcut
#: Table"): the Target column is of type *Shortcut* — an advertised
#: shortcut's Target is a foreign key into the Feature table (not
#: decoded here), while a non-advertised shortcut's Target evaluates as
#: a Formatted string "that should contain a property identifier
#: enclosed by square brackets". ``[#filekey]`` is the documented
#: Formatted convention that resolves to a File-table record. Anything
#: else — including a bare identifier that could be a Feature key or a
#: plain literal — stays unknown; raw Target text is never exposed.
SHORTCUT_TARGET_CATEGORIES: tuple[str, ...] = (
    "file_table_reference",
    "formatted_property_reference",
    "advertised_feature_reference",
    "unknown",
)

#: Documented Shortcut Name representations (Name is of type *Filename*:
#: "short name|long name", e.g. ``INVOICE~1|Invoice Values``).
SHORTCUT_NAME_REPRESENTATIONS: tuple[str, ...] = (
    "short_and_long",
    "short_only",
)

#: Documented ShowCmd values (Windows ShowWindow constants), per the
#: Shortcut-table page. Everything else stays unknown.
SHORTCUT_SHOW_CMD_VALUES: dict[int, str] = {
    0x0001: "normal_window",  # SW_SHOWNORMAL
    0x0003: "maximized_window",  # SW_SHOWMAXIMIZED
    0x0007: "minimized_window",  # SW_SHOWMINNOACTIVE
}

#: Honest per-row field states for cells whose content is never
#: serialized (Arguments, Icon_ presence — icon payloads are never read).
SHORTCUT_FIELD_STATUSES: tuple[str, ...] = (
    "absent",
    "present_not_exposed",
    "unavailable",
    None,
)

#: Honest per-row Hotkey states: presence only per the task policy; no
#: virtual-key or modifier interpretation is attempted.
SHORTCUT_PRESENCE_STATUSES: tuple[str, ...] = (
    "absent",
    "present",
    "unavailable",
    None,
)

#: Honest per-row relationships to a bounded reference basis (Directory
#: names / File primary keys when that decode is complete and
#: untruncated; otherwise honestly unavailable).
SHORTCUT_REFERENCE_STATUSES: tuple[str, ...] = (
    "resolved",
    "unresolved",
    "ambiguous",
    "unavailable",
)

#: Honest, mutually exclusive outcomes of one Directory-table decode.
DIRECTORY_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "directory_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest Directory-basis outcomes used for Directory_/WkDir mapping.
DIRECTORY_BASIS_STATUSES: tuple[str, ...] = (
    "decoded",
    "directory_table_absent",
    "unavailable",
)

#: Honest, mutually exclusive outcomes of one Feature-table decode.
FEATURE_STATUSES: tuple[str, ...] = (
    "not_attempted",
    "decoded",
    "empty",
    "feature_table_absent",
    "unreadable",
    "refs_too_wide",
    "codepage_unsupported",
    "limit_exceeded",
    "schema_unsupported",
)

#: Honest Shortcut bare-target Feature resolution outcomes, per the
#: documented MSI Shortcut-table semantics: an unbracketed Target is
#: interpreted as an Identifier and must be a valid foreign key into
#: the Feature table.
SHORTCUT_TARGET_RESOLUTION_STATUSES: tuple[str, ...] = (
    "resolved",
    "unresolved",
    "ambiguous",
    "unavailable",
    None,
)

_FREESECT = 0xFFFFFFFF
_ENDOFCHAIN = 0xFFFFFFFE
#: MS-CFB: streams smaller than this live in the root entry's mini stream.
_MINI_STREAM_CUTOFF = 0x1000
#: Fixed MS-CFB mini sector size.
_MINI_SECTOR_SIZE = 64

#: Per-stream resource caps for the *only* streams this module reads. Real
#: packages decoded during acceptance stay far below each cap (mercurial
#: ~65 KiB, Node ~456 KiB of string data), so these are generous, never
#: load-bearing for detection or risk.
_MAX_STRING_DATA_BYTES = 8 * 1024 * 1024
_MAX_STRING_POOL_BYTES = 4 * 1024 * 1024
_MAX_COLUMNS_BYTES = 1024 * 1024
_MAX_PROPERTY_BYTES = 256 * 1024

#: Sanity caps on decoded row counts and returned value sizes.
_MAX_STRING_REFS = 0x10000
_MAX_PROPERTY_ROWS = 4096
_MAX_PROPERTY_VALUE_LENGTH = 512

#: File/Component/Media table caps: real packages decoded during acceptance
#: stay far below each (Node: 2030 file rows / 40 KiB of File stream), so
#: these are generous, never load-bearing for detection or risk. A table
#: beyond a cap is either refused or decoded as a reported *partial*
#: inventory.
_MAX_FILE_TABLE_BYTES = 8 * 1024 * 1024
_MAX_COMPONENT_TABLE_BYTES = 4 * 1024 * 1024
_MAX_MEDIA_TABLE_BYTES = 1024 * 1024
_MAX_CUSTOM_ACTION_BYTES = 2 * 1024 * 1024
_MAX_SEQUENCE_TABLE_BYTES = 2 * 1024 * 1024
_MAX_LAUNCH_CONDITION_BYTES = 512 * 1024
_MAX_UPGRADE_BYTES = 1024 * 1024
_MAX_REGISTRY_BYTES = 2 * 1024 * 1024
_MAX_SERVICE_INSTALL_BYTES = 512 * 1024
_MAX_SERVICE_CONTROL_BYTES = 512 * 1024
_MAX_SHORTCUT_BYTES = 512 * 1024
_MAX_DIRECTORY_BYTES = 256 * 1024
_MAX_FEATURE_BYTES = 512 * 1024
_MAX_FEATURE_COMPONENTS_BYTES = 256 * 1024
_MAX_CREATEFOLDER_BYTES = 256 * 1024
_MAX_REMOVEFILE_BYTES = 256 * 1024
_MAX_REMOVEFOLDER_BYTES = 128 * 1024
_MAX_INIFILE_BYTES = 256 * 1024
_MAX_REMOVEINIFILE_BYTES = 128 * 1024
_MAX_ENVIRONMENT_BYTES = 128 * 1024
_MAX_PROGID_BYTES = 256 * 1024
_MAX_EXTENSION_BYTES = 128 * 1024
_MAX_VERB_BYTES = 256 * 1024
_MAX_MSIFILEHASH_BYTES = 256 * 1024
_MAX_ICON_BYTES = 1024 * 1024
_MAX_CLASS_BYTES = 512 * 1024
_MAX_MIME_BYTES = 128 * 1024
_MAX_TYPELIB_BYTES = 512 * 1024
_MAX_APPID_BYTES = 256 * 1024
_MAX_SELFREG_BYTES = 128 * 1024
_MAX_DEFAULTDIR_LENGTH = 256
_MAX_TABLES_CATALOG_BYTES = 256 * 1024
_MAX_FILE_ROWS = 20000
_MAX_FILE_INVENTORY_ENTRIES = 128
_MAX_COMPONENT_ROWS = 60000
_MAX_MEDIA_ROWS = 4096
_MAX_MEDIA_ENTRIES = 128
_MAX_CUSTOM_ACTION_ROWS = 4096
_MAX_CUSTOM_ACTION_ENTRIES = 128
_MAX_SEQUENCE_ROWS = 4096
_MAX_SEQUENCE_ENTRIES = 128
_MAX_LAUNCH_CONDITION_ROWS = 4096
_MAX_LAUNCH_CONDITION_ENTRIES = 128
_MAX_UPGRADE_ROWS = 4096
_MAX_UPGRADE_ENTRIES = 128
_MAX_REGISTRY_ROWS = 4096
_MAX_REGISTRY_ENTRIES = 128
_MAX_SERVICE_INSTALL_ROWS = 4096
_MAX_SERVICE_INSTALL_ENTRIES = 128
_MAX_SERVICE_CONTROL_ROWS = 4096
_MAX_SERVICE_CONTROL_ENTRIES = 128
_MAX_SHORTCUT_ROWS = 4096
_MAX_SHORTCUT_ENTRIES = 128
_MAX_DIRECTORY_ROWS = 4096
_MAX_FEATURE_ROWS = 4096
_MAX_FEATURE_COMPONENTS_ROWS = 8192
_MAX_CREATEFOLDER_ROWS = 4096
_MAX_REMOVEFILE_ROWS = 8192
_MAX_REMOVEFOLDER_ROWS = 4096
_MAX_INIFILE_ROWS = 8192
_MAX_REMOVEINIFILE_ROWS = 4096
_MAX_ENVIRONMENT_ROWS = 4096
_MAX_PROGID_ROWS = 8192
_MAX_EXTENSION_ROWS = 4096
_MAX_VERB_ROWS = 8192
_MAX_MSIFILEHASH_ROWS = 8192
_MAX_ICON_ROWS = 4096
_MAX_CLASS_ROWS = 8192
_MAX_MIME_ROWS = 4096
_MAX_TYPELIB_ROWS = 8192
_MAX_APPID_ROWS = 8192
_MAX_SELFREG_ROWS = 4096
_MAX_DIRECTORY_KEY_LENGTH = 128  # bounded analyzer limit; merge-module
# style dotted identifiers legitimately exceed short name lengths
_MAX_TABLES_CATALOG_ROWS = 4096
_MAX_FILENAME_LENGTH = 256
_MAX_EXTENSION_LENGTH = 16
_MAX_CABINET_NAME_LENGTH = 128
_MAX_ACTION_ID_LENGTH = 128
_MAX_SEQUENCE_REFS_PER_ACTION = 8
_MAX_DISTINCT_EXTENSIONS = 64
_MAX_DESCRIPTION_LENGTH = 256
_MAX_CONDITION_LENGTH_REPORT = 65535
_MAX_UPGRADE_VALUE_LENGTH = 64
_MAX_ACTION_PROPERTY_LENGTH = 128
_MAX_UPGRADE_CODE_LENGTH = 64
_MAX_LANGUAGE_TOKENS = 65
_MAX_LANGUAGE_ENTRIES = 32
_MAX_REMOVE_ENTRIES = 128
_MAX_REGISTRY_KEY_LENGTH = 256
_MAX_REGISTRY_VALUE_REPORT = 65535
_MAX_SERVICE_NAME_LENGTH = 256
_MAX_LOAD_ORDER_GROUP_LENGTH = 128
_MAX_DEPENDENCY_TOKENS = 64
_MAX_SHORTCUT_NAME_LENGTH = 256
_MAX_DESCRIPTION_LENGTH = 256
_MAX_FEATURE_KEY_LENGTH = 38  # documented maximum Feature identifier length
#: Overflow-safe aggregate bound: declared sizes saturate here and say so
#: instead of growing without bound.
_MAX_DECLARED_SIZE_TOTAL = 1 << 48
_MAX_SCHEMA_COLUMNS = 64

#: ``_Columns``/``Property`` bits this validation relies on.
_COL_STRING_BIT = 0x0800
_COL_NUMBER_MASK = 0x7FFF

#: Logical database streams the Property decode needs. Matched
#: case-insensitively against decoded physical stream names.
_REQUIRED_STREAMS: tuple[str, ...] = (
    "_stringpool",
    "_stringdata",
    "_columns",
    "property",
)

_READ_CAP_STREAMS: tuple[str, ...] = (
    "_stringpool",
    "_stringdata",
    "_columns",
    "property",
    "file",
    "component",
)

_READER_CAPS: dict[str, int] = {
    "_stringdata": _MAX_STRING_DATA_BYTES,
    "_stringpool": _MAX_STRING_POOL_BYTES,
    "_columns": _MAX_COLUMNS_BYTES,
    "property": _MAX_PROPERTY_BYTES,
    "file": _MAX_FILE_TABLE_BYTES,
    "component": _MAX_COMPONENT_TABLE_BYTES,
    "media": _MAX_MEDIA_TABLE_BYTES,
    "customaction": _MAX_CUSTOM_ACTION_BYTES,
    "installexecutesequence": _MAX_SEQUENCE_TABLE_BYTES,
    "installuisequence": _MAX_SEQUENCE_TABLE_BYTES,
    "launchcondition": _MAX_LAUNCH_CONDITION_BYTES,
    "upgrade": _MAX_UPGRADE_BYTES,
    "registry": _MAX_REGISTRY_BYTES,
    "serviceinstall": _MAX_SERVICE_INSTALL_BYTES,
    "servicecontrol": _MAX_SERVICE_CONTROL_BYTES,
    "shortcut": _MAX_SHORTCUT_BYTES,
    "directory": _MAX_DIRECTORY_BYTES,
    "feature": _MAX_FEATURE_BYTES,
    "featurecomponents": _MAX_FEATURE_COMPONENTS_BYTES,
    "createfolder": _MAX_CREATEFOLDER_BYTES,
    "removefile": _MAX_REMOVEFILE_BYTES,
    "removefolder": _MAX_REMOVEFOLDER_BYTES,
    "inifile": _MAX_INIFILE_BYTES,
    "removeinifile": _MAX_REMOVEINIFILE_BYTES,
    "environment": _MAX_ENVIRONMENT_BYTES,
    "progid": _MAX_PROGID_BYTES,
    "extension": _MAX_EXTENSION_BYTES,
    "verb": _MAX_VERB_BYTES,
    "msifilehash": _MAX_MSIFILEHASH_BYTES,
    "icon": _MAX_ICON_BYTES,
    "class": _MAX_CLASS_BYTES,
    "mime": _MAX_MIME_BYTES,
    "typelib": _MAX_TYPELIB_BYTES,
    "appid": _MAX_APPID_BYTES,
    "selfreg": _MAX_SELFREG_BYTES,
    "_tables": 64 * 1024,
}

_TABLE_MARKER = "\u4840"
_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
_ALPHABET_VALUES = {char: index for index, char in enumerate(_ALPHABET)}


def _alphabet_value(value: int) -> str:
    """The alphabet character of a 6-bit value (``_`` for junk)."""
    if value < 10:
        return chr(0x30 + value)
    if value < 36:
        return chr(0x41 + value - 10)
    if value < 62:
        return chr(0x61 + value - 36)
    if value == 62:
        return "."
    return "_"


def decode_stream_name(raw: str) -> tuple[bool, str]:
    """Decode one physical CFB stream name into ``(is_table, payload)``.

    Implements the installer's name packing (Wine ``DecodeStreamName`` /
    rust-msi): ``0x3800..0x47FF`` units carry two alphabet characters,
    ``0x4800..0x483F`` one, ``0x4840`` marks a table stream's payload and
    every other unit (real Unicode, ``\\x05``...) stands for itself. The
    payload of a table stream is the table's own name.
    """
    units = [ord(ch) for ch in raw]
    is_table = bool(units) and units[0] == 0x4840
    out: list[str] = []
    for unit in units[1:] if is_table else units:
        if 0x3800 <= unit < 0x4800:
            value = unit - 0x3800
            out.append(_alphabet_value(value & 0x3F))
            out.append(_alphabet_value(value >> 6))
        elif 0x4800 <= unit < 0x4840:
            out.append(_alphabet_value(unit - 0x4800))
        else:
            out.append(chr(unit))
    return is_table, "".join(out)


def encode_stream_name(name: str, *, is_table: bool) -> str:
    """The authoring-tool inverse of :func:`decode_stream_name`.

    Provided for fixture parity: synthetic database builders need stream
    names exactly as these databases store them, so the decoder is
    exercised round-trip rather than trusted on faith.
    """
    units: list[str] = []
    if is_table:
        units.append(_TABLE_MARKER)
    index = 0
    while index < len(name):
        first = _ALPHABET_VALUES.get(name[index])
        if first is None:
            units.append(name[index])
            index += 1
            continue
        second = (
            _ALPHABET_VALUES.get(name[index + 1])
            if index + 1 < len(name)
            else None
        )
        if second is not None:
            units.append(chr(0x3800 + (second << 6) + first))
            index += 2
        else:
            units.append(chr(0x4800 + first))
            index += 1
    return "".join(units)


@dataclass
class PackageProperties:
    """One bounded, honest attempt at the allowlisted Property metadata."""

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    properties: dict[str, str] = field(default_factory=dict)
    #: Logical database streams actually read, in the order read.
    read_streams: list[str] = field(default_factory=list)


@dataclass
class FileTableInventory:
    """One bounded, honest attempt at the File-table inventory.

    ``decoded`` is ``True`` only when File-table *rows* were actually read
    from the validated ``File`` stream — never merely because a stream
    name exists in the directory. ``entries`` is capped sample metadata
    (display filename, extension, declared size, component-reference
    status); aggregates cover every row processed. Row-by-row fields are
    declared-by-the-database facts, not measured payloads and not verdicts.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    #: Rows present in the validated stream vs rows fully decoded vs rows
    #: skipped as malformed (out-of-range refs). Deciders of "partial".
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    complete: bool = False
    #: Capped per-row allowlist; aggregates cover the processed rows.
    entries: list[dict[str, object]] = field(default_factory=list)
    entries_truncated: bool = False
    extension_counts: dict[str, int] = field(default_factory=dict)
    extension_count_overflow: bool = False
    declared_size_total: int = 0
    declared_size_capped: bool = False
    # ---- Component relationship (optional secondary capability) ----
    component_status: str = "unchecked"
    component_detail: str | None = None
    component_rows_read: int = 0
    component_rows_decoded: int = 0
    component_rows_truncated: bool = False
    components_known: int = 0
    references_resolved: int = 0
    references_missing: int = 0
    # ---- Component.Directory_ aggregate validation ----
    component_directory_status: str = "unchecked"
    component_directory_detail: str | None = None
    component_directory_rows_inspected: int = 0
    component_directory_resolved: int = 0
    component_directory_unresolved: int = 0
    component_directory_ambiguous: int = 0
    component_directory_absent: int = 0
    component_directory_invalid: int = 0
    component_directory_unavailable: int = 0
    component_directory_inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "complete": self.complete,
            "entries": list(self.entries),
            "entries_truncated": self.entries_truncated,
            "extension_counts": dict(self.extension_counts),
            "extension_count_overflow": self.extension_count_overflow,
            "declared_size_total": self.declared_size_total,
            "declared_size_capped": self.declared_size_capped,
            "component_status": self.component_status,
            "component_detail": self.component_detail,
            "component_rows_read": self.component_rows_read,
            "component_rows_decoded": self.component_rows_decoded,
            "component_rows_truncated": self.component_rows_truncated,
            "components_known": self.components_known,
            "references_resolved": self.references_resolved,
            "references_missing": self.references_missing,
            "component_directory_status": self.component_directory_status,
            "component_directory_detail": self.component_directory_detail,
            "component_directory_rows_inspected": self.component_directory_rows_inspected,
            "component_directory_resolved": self.component_directory_resolved,
            "component_directory_unresolved": self.component_directory_unresolved,
            "component_directory_ambiguous": self.component_directory_ambiguous,
            "component_directory_absent": self.component_directory_absent,
            "component_directory_invalid": self.component_directory_invalid,
            "component_directory_unavailable": self.component_directory_unavailable,
            "component_directory_inventory_complete": self.component_directory_inventory_complete,
        }


@dataclass
class MediaInventory:
    """One bounded, honest attempt at the Media table and cabinet mapping.

    ``decoded`` is ``True`` only when Media *rows* were read from a
    validated ``Media`` stream. Cabinet references are package-declared
    names classified by the database's own convention (``#`` prefix =
    embedded declaration) — never proof that a cabinet payload exists or
    is valid, and embedded names are only compared, encoded, against the
    CFB directory as a structural observation. Sequence mapping works
    only from validated boundaries (unique non-null DiskIds, strictly
    increasing non-null LastSequence by DiskId) and validated integer
    ``File.Sequence`` cells; anything else reports ``unavailable``
    instead of a guess.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    entries: list[dict[str, object]] = field(default_factory=list)
    entries_truncated: bool = False
    #: embedded / external / absent / unknown counts over the decoded rows.
    cabinet_types: dict[str, int] = field(default_factory=dict)
    embedded_stream_present: int = 0
    embedded_stream_absent: int = 0
    embedded_stream_unknown: int = 0
    # ---- File.Sequence -> Media.LastSequence mapping ----
    mapping_status: str = "unavailable"
    mapping_detail: str | None = None
    mapping_complete: bool = False
    mapped_file_count: int = 0
    unmapped_file_count: int = 0
    # ---- mapping internals: never serialized ----
    boundaries: list[tuple[int, int, int]] = field(
        default_factory=list, repr=False
    )
    boundaries_valid: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "entries": list(self.entries),
            "entries_truncated": self.entries_truncated,
            "cabinet_types": dict(self.cabinet_types),
            "embedded_stream_present": self.embedded_stream_present,
            "embedded_stream_absent": self.embedded_stream_absent,
            "embedded_stream_unknown": self.embedded_stream_unknown,
            "mapping_status": self.mapping_status,
            "mapping_detail": self.mapping_detail,
            "mapping_complete": self.mapping_complete,
            "mapped_file_count": self.mapped_file_count,
            "unmapped_file_count": self.unmapped_file_count,
        }


@dataclass
class CustomActionInventory:
    """One bounded, honest attempt at the CustomAction/sequence tables.

    Custom actions are only ever *described*: raw ``Source``/``Target``
    values and sequence ``Condition`` expressions are never exposed,
    executed, expanded, resolved against any filesystem, or evaluated —
    only presence, a documented ``Type``-derived category where Microsoft's
    CustomAction-table reference establishes one (raw numeric ``Type`` always
    preserved), and the fact that the database *declares* an execution- or
    UI-sequence reference. A declared reference is not proof any action
    runs in a real installation session.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    entries: list[dict[str, object]] = field(default_factory=list)
    entries_truncated: bool = False
    # ---- InstallExecuteSequence ----
    execute_status: str = "not_attempted"
    execute_detail: str | None = None
    execute_rows_read: int = 0
    execute_rows_decoded: int = 0
    execute_rows_invalid: int = 0
    execute_rows_truncated: bool = False
    execute_rows: list[dict[str, object]] = field(default_factory=list)
    execute_rows_truncated_sample: bool = False
    execute_resolved_rows: int = 0
    execute_unresolved_rows: int = 0
    execute_duplicate_action_rows: int = 0
    # ---- InstallUISequence ----
    ui_status: str = "not_attempted"
    ui_detail: str | None = None
    ui_rows_read: int = 0
    ui_rows_decoded: int = 0
    ui_rows_invalid: int = 0
    ui_rows_truncated: bool = False
    ui_rows: list[dict[str, object]] = field(default_factory=list)
    ui_rows_truncated_sample: bool = False
    ui_resolved_rows: int = 0
    ui_unresolved_rows: int = 0
    ui_duplicate_action_rows: int = 0
    # ---- cross-table resolution completeness ----
    resolution_status: str = "unavailable"
    resolution_detail: str | None = None

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "entries": list(self.entries),
            "entries_truncated": self.entries_truncated,
            "resolution_status": self.resolution_status,
            "resolution_detail": self.resolution_detail,
            "execute_sequence": {
                "status": self.execute_status,
                "detail": self.execute_detail,
                "rows_read": self.execute_rows_read,
                "rows_decoded": self.execute_rows_decoded,
                "rows_invalid": self.execute_rows_invalid,
                "rows_truncated": self.execute_rows_truncated,
                "rows": list(self.execute_rows),
                "rows_truncated_sample": self.execute_rows_truncated_sample,
                "resolved_rows": self.execute_resolved_rows,
                "unresolved_rows": self.execute_unresolved_rows,
                "duplicate_action_rows": self.execute_duplicate_action_rows,
            },
            "ui_sequence": {
                "status": self.ui_status,
                "detail": self.ui_detail,
                "rows_read": self.ui_rows_read,
                "rows_decoded": self.ui_rows_decoded,
                "rows_invalid": self.ui_rows_invalid,
                "rows_truncated": self.ui_rows_truncated,
                "rows": list(self.ui_rows),
                "rows_truncated_sample": self.ui_rows_truncated_sample,
                "resolved_rows": self.ui_resolved_rows,
                "unresolved_rows": self.ui_unresolved_rows,
                "duplicate_action_rows": self.ui_duplicate_action_rows,
            },
        }


@dataclass
class LaunchConditionInventory:
    """One bounded, honest attempt at the LaunchCondition table.

    Condition expressions are *declared installer logic*: they are never
    decoded, exposed, expanded, evaluated or simulated — only their
    presence, a sanitized bounded length and the sanitized user-facing
    description (make-only, inert text). Nothing here proves a condition
    is satisfied or that the package would fail to launch.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    entries: list[dict[str, object]] = field(default_factory=list)
    entries_truncated: bool = False
    duplicate_condition_rows: int = 0
    descriptions_valid: int = 0
    descriptions_absent: int = 0
    descriptions_unavailable: int = 0

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "entries": list(self.entries),
            "entries_truncated": self.entries_truncated,
            "duplicate_condition_rows": self.duplicate_condition_rows,
            "descriptions_valid": self.descriptions_valid,
            "descriptions_absent": self.descriptions_absent,
            "descriptions_unavailable": self.descriptions_unavailable,
        }


@dataclass
class UpgradeInventory:
    """One bounded, honest attempt at the Upgrade table.

    Everything is package-declared upgrade-detection metadata: a validated
    GUID upgrade code, sanitized version bound strings, the documented
    Attributes decomposition, validated numeric LANGID lists and bounded
    entry counts. No condition is evaluated, no registry is consulted,
    no installed product is inspected and no upgrade is performed or
    predicted.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    entries: list[dict[str, object]] = field(default_factory=list)
    entries_truncated: bool = False
    duplicate_action_property_rows: int = 0
    rows_missing_both_version_bounds: int = 0
    upgrade_codes_valid: int = 0
    upgrade_codes_invalid: int = 0
    rows_with_version_min: int = 0
    rows_with_version_max: int = 0
    rows_with_unknown_attribute_bits: int = 0

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "entries": list(self.entries),
            "entries_truncated": self.entries_truncated,
            "duplicate_action_property_rows": self.duplicate_action_property_rows,
            "rows_missing_both_version_bounds": self.rows_missing_both_version_bounds,
            "upgrade_codes_valid": self.upgrade_codes_valid,
            "upgrade_codes_invalid": self.upgrade_codes_invalid,
            "rows_with_version_min": self.rows_with_version_min,
            "rows_with_version_max": self.rows_with_version_max,
            "rows_with_unknown_attribute_bits": self.rows_with_unknown_attribute_bits,
        }


@dataclass
class RegistryInventory:
    """One bounded, honest attempt at the Registry table.

    Nothing here contacts the Windows Registry: rows are *declarations*
    in the installer database. Key paths are sanitized inert text,
    value payload contents are never exposed (presence, bounded length
    and documented prefix categories only), and component references are
    relationship statuses against the already-Decoded Component
    inventory. No row proves a key exists on the machine or that any
    value will be written.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    entries: list[dict[str, object]] = field(default_factory=list)
    entries_truncated: bool = False
    distinct_roots: int = 0
    root_counts: dict[str, int] = field(default_factory=dict)
    default_value_rows: int = 0
    key_operation_rows: int = 0
    value_declared_rows: int = 0
    component_names_known: int = 0
    references_resolved: int = 0
    references_missing: int = 0
    references_unknown: int = 0
    duplicate_registry_rows: int = 0

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "entries": list(self.entries),
            "entries_truncated": self.entries_truncated,
            "distinct_roots": self.distinct_roots,
            "root_counts": dict(self.root_counts),
            "default_value_rows": self.default_value_rows,
            "key_operation_rows": self.key_operation_rows,
            "value_declared_rows": self.value_declared_rows,
            "component_names_known": self.component_names_known,
            "references_resolved": self.references_resolved,
            "references_missing": self.references_missing,
            "references_unknown": self.references_unknown,
            "duplicate_registry_rows": self.duplicate_registry_rows,
        }


@dataclass
class ServiceInstallInventory:
    """One bounded, honest attempt at the ServiceInstall table.

    Rows are *declarations* the installer database makes about services
    it would install. Service names and display names are sanitized
    inert text; the numeric fields are decomposed only where Microsoft
    Learn's ServiceInstall-table page establishes the meaning; account
    (StartName) and Password cells are established from the raw
    string-pool reference alone — their content is never decoded,
    returned, logged or expanded. No service manager is contacted and
    no row proves a service exists on the machine.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    entries: list[dict[str, object]] = field(default_factory=list)
    entries_truncated: bool = False
    duplicate_service_name_rows: int = 0
    unknown_service_type_rows: int = 0
    unknown_start_type_rows: int = 0
    unknown_error_control_rows: int = 0
    component_names_known: int = 0
    references_resolved: int = 0
    references_missing: int = 0
    references_unknown: int = 0
    service_type_counts: dict[str, int] = field(default_factory=dict)
    start_type_counts: dict[str, int] = field(default_factory=dict)
    error_control_counts: dict[str, int] = field(default_factory=dict)
    vital_error_control_rows: int = 0

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "entries": list(self.entries),
            "entries_truncated": self.entries_truncated,
            "duplicate_service_name_rows": self.duplicate_service_name_rows,
            "unknown_service_type_rows": self.unknown_service_type_rows,
            "unknown_start_type_rows": self.unknown_start_type_rows,
            "unknown_error_control_rows": self.unknown_error_control_rows,
            "component_names_known": self.component_names_known,
            "references_resolved": self.references_resolved,
            "references_missing": self.references_missing,
            "references_unknown": self.references_unknown,
            "service_type_counts": dict(self.service_type_counts),
            "start_type_counts": dict(self.start_type_counts),
            "error_control_counts": dict(self.error_control_counts),
            "vital_error_control_rows": self.vital_error_control_rows,
        }


@dataclass
class ServiceControlInventory:
    """One bounded, honest attempt at the ServiceControl table.

    Event bit fields are decomposed exactly per the documented table
    (install-time vs uninstall-time), with unknown bits flagged and the
    validated numeric value preserved. Raw Arguments are never exposed;
    Wait follows the documented null/0/1 semantics with anything else
    unknown. References resolve only against the decoded ServiceInstall
    inventory — a service-control reference without a ServiceInstall
    row targets a service managed elsewhere and is not malicious.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    entries: list[dict[str, object]] = field(default_factory=list)
    entries_truncated: bool = False
    duplicate_service_control_rows: int = 0
    install_event_rows: int = 0
    uninstall_event_rows: int = 0
    unknown_event_rows: int = 0
    component_names_known: int = 0
    references_resolved: int = 0
    references_missing: int = 0
    references_unknown: int = 0
    definitions_resolved: int = 0
    definitions_ambiguous: int = 0
    definitions_not_found: int = 0
    definitions_unavailable: int = 0

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "entries": list(self.entries),
            "entries_truncated": self.entries_truncated,
            "duplicate_service_control_rows": self.duplicate_service_control_rows,
            "install_event_rows": self.install_event_rows,
            "uninstall_event_rows": self.uninstall_event_rows,
            "unknown_event_rows": self.unknown_event_rows,
            "component_names_known": self.component_names_known,
            "references_resolved": self.references_resolved,
            "references_missing": self.references_missing,
            "references_unknown": self.references_unknown,
            "definitions_resolved": self.definitions_resolved,
            "definitions_ambiguous": self.definitions_ambiguous,
            "definitions_not_found": self.definitions_not_found,
            "definitions_unavailable": self.definitions_unavailable,
        }


@dataclass
class ShortcutInventory:
    """One bounded, honest attempt at the Shortcut table.

    Rows are *declarations* the installer database makes about shortcuts
    it would create. Names and descriptions are sanitized inert text
    (Name honoring the documented ``short|long`` filename encoding);
    Target is classified only into the documented Formatted/``[#key]``
    categories with its text and internal identifiers never exposed;
    Arguments and Icon_ are presence-only via their raw string-pool
    references; icon payloads are never read; Hotkey is presence-only
    and ShowCmd/IconIndex follow the documented values with unknown
    values preserved. Directory/WkDir references map against a minimal
    bounded Directory-name basis, targets resolve against the File-key
    basis, and Components resolve against the existing bounded
    inventory. Nothing here creates, opens, executes or resolves any
    shortcut, path or filesystem object, and none of this is a risk
    input.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    entries: list[dict[str, object]] = field(default_factory=list)
    entries_truncated: bool = False
    duplicate_shortcut_rows: int = 0
    directory_basis_status: str = "unavailable"
    directory_names_known: int = 0
    file_basis_status: str = "unavailable"
    file_keys_known: int = 0
    feature_basis_status: str = "unavailable"
    feature_keys_known: int = 0
    component_names_known: int = 0
    directory_references_resolved: int = 0
    directory_references_unresolved: int = 0
    directory_references_unavailable: int = 0
    directory_references_ambiguous: int = 0
    component_references_resolved: int = 0
    component_references_missing: int = 0
    component_references_unknown: int = 0
    targets_file_resolved: int = 0
    targets_file_missing: int = 0
    targets_file_unknown_basis: int = 0
    targets_formatted: int = 0
    targets_unknown: int = 0
    targets_feature_resolved: int = 0
    targets_feature_missing: int = 0
    targets_feature_ambiguous: int = 0
    targets_feature_unavailable_basis: int = 0
    icon_present_rows: int = 0
    hotkey_present_rows: int = 0
    show_cmd_counts: dict[str, int] = field(default_factory=dict)
    unknown_show_cmd_rows: int = 0

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "entries": list(self.entries),
            "entries_truncated": self.entries_truncated,
            "duplicate_shortcut_rows": self.duplicate_shortcut_rows,
            "directory_basis_status": self.directory_basis_status,
            "directory_names_known": self.directory_names_known,
            "file_basis_status": self.file_basis_status,
            "file_keys_known": self.file_keys_known,
            "feature_basis_status": self.feature_basis_status,
            "feature_keys_known": self.feature_keys_known,
            "component_names_known": self.component_names_known,
            "directory_references_resolved": self.directory_references_resolved,
            "directory_references_unresolved": self.directory_references_unresolved,
            "directory_references_unavailable": self.directory_references_unavailable,
            "directory_references_ambiguous": self.directory_references_ambiguous,
            "component_references_resolved": self.component_references_resolved,
            "component_references_missing": self.component_references_missing,
            "component_references_unknown": self.component_references_unknown,
            "targets_file_resolved": self.targets_file_resolved,
            "targets_file_missing": self.targets_file_missing,
            "targets_file_unknown_basis": self.targets_file_unknown_basis,
            "targets_formatted": self.targets_formatted,
            "targets_unknown": self.targets_unknown,
            "targets_feature_resolved": self.targets_feature_resolved,
            "targets_feature_missing": self.targets_feature_missing,
            "targets_feature_ambiguous": self.targets_feature_ambiguous,
            "targets_feature_unavailable_basis": self.targets_feature_unavailable_basis,
            "icon_present_rows": self.icon_present_rows,
            "hotkey_present_rows": self.hotkey_present_rows,
            "show_cmd_counts": dict(self.show_cmd_counts),
            "unknown_show_cmd_rows": self.unknown_show_cmd_rows,
        }


@dataclass
class FeatureTableInventory:
    """One bounded, honest attempt at the Feature table.

    The table exists in this module primarily to back the documented
    advertised-shortcut resolution (Shortcut.Target of type *Shortcut*:
    an unbracketed Target is an Identifier foreign key into the Feature
    table). Primary-key identifiers are validated against the
    documented 38-character maximum, deduplicated casefolded, and kept
    strictly internal — they and every other Feature column are never
    serialized. Feature_Parent is optionally folded into aggregate
    counts only. No feature state, selection, installation level or
    advertisement behavior is ever evaluated, and none of this is a
    risk input.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    duplicate_feature_keys: int = 0
    invalid_feature_keys: int = 0
    keys_known: int = 0
    parent_references_absent: int = 0
    parent_references_resolved: int = 0
    parent_references_unresolved: int = 0
    # ---- Feature.Directory_ aggregate validation (optional secondary) ----
    directory_relationship_status: str = "unchecked"
    directory_relationship_detail: str | None = None
    directory_rows_inspected: int = 0
    directory_resolved: int = 0
    directory_unresolved: int = 0
    directory_ambiguous: int = 0
    directory_absent: int = 0
    directory_invalid: int = 0
    directory_unavailable: int = 0
    directory_inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "duplicate_feature_keys": self.duplicate_feature_keys,
            "invalid_feature_keys": self.invalid_feature_keys,
            "keys_known": self.keys_known,
            "parent_references_absent": self.parent_references_absent,
            "parent_references_resolved": self.parent_references_resolved,
            "parent_references_unresolved": self.parent_references_unresolved,
            "directory_relationship_status": self.directory_relationship_status,
            "directory_relationship_detail": self.directory_relationship_detail,
            "directory_rows_inspected": self.directory_rows_inspected,
            "directory_resolved": self.directory_resolved,
            "directory_unresolved": self.directory_unresolved,
            "directory_ambiguous": self.directory_ambiguous,
            "directory_absent": self.directory_absent,
            "directory_invalid": self.directory_invalid,
            "directory_unavailable": self.directory_unavailable,
            "directory_inventory_complete": self.directory_inventory_complete,
        }


@dataclass
class DirectoryInventory:
    """One bounded, honest attempt at the Directory table.

    Decodes the documented ``Directory`` (Identifier primary key),
    ``Directory_Parent`` (nullable Identifier) and ``DefaultDir``
    (`targetname[:sourcename]`, optional ``short|long`` pairs, documented
    ``.`` no-subdirectory marker) semantics — strictly hierarchically:
    parent references are resolved casefolded against the complete key
    set, roots per the documented null-or-self-parent convention, and
    parent cycles are detected by a bounded iterative walk (no
    recursion, no path construction, no filesystem or property
    evaluation). Primary keys are kept strictly internal in
    ``_key_counts`` — used to back Shortcut ``Directory_``/``WkDir``
    resolution — and are never serialized; every public field is an
    aggregate count or status. None of this is a risk input, and nothing
    here implies a directory exists on the host system.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    keys_known: int = 0
    duplicate_directory_keys: int = 0
    invalid_directory_keys: int = 0
    roots_null_parent: int = 0
    roots_self_parent: int = 0
    roots_targetdir_shaped: int = 0
    parent_references_resolved: int = 0
    parent_references_unresolved: int = 0
    parent_references_ambiguous: int = 0
    parent_references_invalid: int = 0
    defaultdir_valid: int = 0
    defaultdir_missing: int = 0
    defaultdir_unsupported: int = 0
    defaultdir_period_markers: int = 0
    defaultdir_source_target_distinct: int = 0
    defaultdir_short_long_pairs: int = 0
    defaultdir_property_tokens: int = 0
    cycles_detected: int = 0
    relationships_complete: bool = False
    _key_counts: dict[str, int] = field(default_factory=dict, repr=False)

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "keys_known": self.keys_known,
            "duplicate_directory_keys": self.duplicate_directory_keys,
            "invalid_directory_keys": self.invalid_directory_keys,
            "roots_null_parent": self.roots_null_parent,
            "roots_self_parent": self.roots_self_parent,
            "roots_targetdir_shaped": self.roots_targetdir_shaped,
            "parent_references_resolved": self.parent_references_resolved,
            "parent_references_unresolved": self.parent_references_unresolved,
            "parent_references_ambiguous": self.parent_references_ambiguous,
            "parent_references_invalid": self.parent_references_invalid,
            "defaultdir_valid": self.defaultdir_valid,
            "defaultdir_missing": self.defaultdir_missing,
            "defaultdir_unsupported": self.defaultdir_unsupported,
            "defaultdir_period_markers": self.defaultdir_period_markers,
            "defaultdir_source_target_distinct": self.defaultdir_source_target_distinct,
            "defaultdir_short_long_pairs": self.defaultdir_short_long_pairs,
            "defaultdir_property_tokens": self.defaultdir_property_tokens,
            "cycles_detected": self.cycles_detected,
            "relationships_complete": self.relationships_complete,
        }


@dataclass
class FeatureComponentsInventory:
    """One bounded, honest attempt at the FeatureComponents table.

    Decodes the documented Feature↔Component association pairs and
    validates both references against the decoded Feature-key inventory
    and the decoded Component primary-key inventory. Rows, unique pairs
    and every per-reference outcome are aggregate counts only: no
    Feature key, no Component name, no raw pair and no disclosed
    mapping is ever serialized, and no Feature selection, installation
    level or runtime state is evaluated or implied. A reference
    resolution states only that the identifier exists *in the decoded
    inventory text* — never that anything will be installed.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_pairs: int = 0
    duplicate_pairs: int = 0
    feature_references_resolved: int = 0
    feature_references_unresolved: int = 0
    feature_references_ambiguous: int = 0
    feature_references_unavailable: int = 0
    feature_references_invalid: int = 0
    component_references_resolved: int = 0
    component_references_unresolved: int = 0
    component_references_ambiguous: int = 0
    component_references_unavailable: int = 0
    component_references_invalid: int = 0
    pairs_resolved: int = 0
    pairs_partial: int = 0
    pairs_unresolved: int = 0
    pairs_ambiguous: int = 0
    rows_unavailable_basis: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_pairs": self.unique_pairs,
            "duplicate_pairs": self.duplicate_pairs,
            "feature_references_resolved": self.feature_references_resolved,
            "feature_references_unresolved": self.feature_references_unresolved,
            "feature_references_ambiguous": self.feature_references_ambiguous,
            "feature_references_unavailable": self.feature_references_unavailable,
            "feature_references_invalid": self.feature_references_invalid,
            "component_references_resolved": self.component_references_resolved,
            "component_references_unresolved": self.component_references_unresolved,
            "component_references_ambiguous": self.component_references_ambiguous,
            "component_references_unavailable": self.component_references_unavailable,
            "component_references_invalid": self.component_references_invalid,
            "pairs_resolved": self.pairs_resolved,
            "pairs_partial": self.pairs_partial,
            "pairs_unresolved": self.pairs_unresolved,
            "pairs_ambiguous": self.pairs_ambiguous,
            "rows_unavailable_basis": self.rows_unavailable_basis,
            "inventory_complete": self.inventory_complete,
        }


@dataclass
class CreateFolderInventory:
    """One bounded, honest attempt at the CreateFolder table.

    Decodes the documented Directory↔Component folder-creation
    associations and validates both references against the decoded
    Directory key inventory and the decoded Component primary-key
    inventory. Rows, unique pairs and every per-reference outcome are
    aggregate counts only: no Directory key, no Component name, no raw
    pair and no path is ever serialized, and nothing here creates,
    resolves or touches a filesystem directory, evaluates any installer
    action, or implies a folder will exist. An association is only a
    declared relationship between identifiers *in the decoded inventory
    text*; none of it is a risk input.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_pairs: int = 0
    duplicate_pairs: int = 0
    directory_references_resolved: int = 0
    directory_references_unresolved: int = 0
    directory_references_ambiguous: int = 0
    directory_references_unavailable: int = 0
    directory_references_invalid: int = 0
    component_references_resolved: int = 0
    component_references_unresolved: int = 0
    component_references_ambiguous: int = 0
    component_references_unavailable: int = 0
    component_references_invalid: int = 0
    pairs_resolved: int = 0
    pairs_partial: int = 0
    pairs_unresolved: int = 0
    pairs_ambiguous: int = 0
    rows_unavailable_basis: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_pairs": self.unique_pairs,
            "duplicate_pairs": self.duplicate_pairs,
            "directory_references_resolved": self.directory_references_resolved,
            "directory_references_unresolved": self.directory_references_unresolved,
            "directory_references_ambiguous": self.directory_references_ambiguous,
            "directory_references_unavailable": self.directory_references_unavailable,
            "directory_references_invalid": self.directory_references_invalid,
            "component_references_resolved": self.component_references_resolved,
            "component_references_unresolved": self.component_references_unresolved,
            "component_references_ambiguous": self.component_references_ambiguous,
            "component_references_unavailable": self.component_references_unavailable,
            "component_references_invalid": self.component_references_invalid,
            "pairs_resolved": self.pairs_resolved,
            "pairs_partial": self.pairs_partial,
            "pairs_unresolved": self.pairs_unresolved,
            "pairs_ambiguous": self.pairs_ambiguous,
            "rows_unavailable_basis": self.rows_unavailable_basis,
            "inventory_complete": self.inventory_complete,
        }


#: Documented RemoveFile/RemoveFolder InstallMode values. Anything else
#: (including a null cell in a required integer column) is counted under
#: ``unknown`` and never guessed.
REMOVE_FILE_INSTALL_MODES: tuple[str, ...] = (
    "on_install",
    "on_remove",
    "on_both",
    "unknown",
)

REMOVE_FOLDER_INSTALL_MODES: tuple[str, ...] = (
    "on_install",
    "on_remove",
    "on_both",
    "unknown",
)

#: Documented-safe classifications of a RemoveFile ``FileName`` cell.
#: ``null_folder_removal`` is the documented meaning of a *null* FileName:
#: the declared folder is removed only when empty. Wildcards are recognised
#: as the documented ``*``/``?`` characters, ``short_long_pair`` as the
#: Filename ``short|long`` syntax; none of these classes is ever expanded,
#: resolved against a filesystem, or proven to match a real file.
REMOVE_FILE_FILENAME_CLASSES: tuple[str, ...] = (
    "null_folder_removal",
    "empty",
    "wildcard",
    "short_long_pair",
    "plain",
    "invalid",
)


@dataclass
class RemoveFileInventory:
    """One bounded, honest attempt at the RemoveFile table.

    Decodes the documented file-removal declarations: ``FileKey`` is the
    required primary key, ``Component_`` the controlling component and
    ``DirProperty`` a *property* reference whose value is assumed to
    resolve to the folder path (documented sources include the Directory
    table, AppSearch properties and any other full-path property, so a
    miss against a complete Directory inventory is classified
    ``dirproperty_not_in_directory``, never a proven dangling reference).
    ``FileName`` is a nullable WildCardFilename where null is the
    documented empty-folder-only removal. ``InstallMode`` uses the
    documented shared 1/2/3 constants. Every public field is an
    aggregate count, a status, or a fixed classification label: no file
    key, no component identifier, no directory property name, no
    filename and no path is ever serialized. Nothing is deleted, no
    path is resolved against any filesystem, no wildcard is evaluated,
    and a declared removal is never evidence that a file exists or that
    an uninstaller will remove it. None of this is a risk input.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_keys: int = 0
    duplicate_keys: int = 0
    folder_removal_declarations: int = 0
    filename_classes: dict[str, int] = field(
        default_factory=lambda: dict.fromkeys(REMOVE_FILE_FILENAME_CLASSES, 0)
    )
    install_mode_counts: dict[str, int] = field(
        default_factory=lambda: dict.fromkeys(REMOVE_FILE_INSTALL_MODES, 0)
    )
    component_references_resolved: int = 0
    component_references_unresolved: int = 0
    component_references_ambiguous: int = 0
    component_references_unavailable: int = 0
    component_references_invalid: int = 0
    dirproperty_in_directory: int = 0
    dirproperty_not_in_directory: int = 0
    dirproperty_ambiguous: int = 0
    dirproperty_unavailable: int = 0
    dirproperty_invalid: int = 0
    rows_unavailable_basis: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_keys": self.unique_keys,
            "duplicate_keys": self.duplicate_keys,
            "folder_removal_declarations": self.folder_removal_declarations,
            "filename_classes": dict(self.filename_classes),
            "install_mode_counts": dict(self.install_mode_counts),
            "component_references_resolved": self.component_references_resolved,
            "component_references_unresolved": self.component_references_unresolved,
            "component_references_ambiguous": self.component_references_ambiguous,
            "component_references_unavailable": self.component_references_unavailable,
            "component_references_invalid": self.component_references_invalid,
            "dirproperty_in_directory": self.dirproperty_in_directory,
            "dirproperty_not_in_directory": self.dirproperty_not_in_directory,
            "dirproperty_ambiguous": self.dirproperty_ambiguous,
            "dirproperty_unavailable": self.dirproperty_unavailable,
            "dirproperty_invalid": self.dirproperty_invalid,
            "rows_unavailable_basis": self.rows_unavailable_basis,
            "inventory_complete": self.inventory_complete,
        }


@dataclass
class RemoveFolderInventory:
    """One bounded, honest attempt at the RemoveFolder table.

    Decodes the declared folder-removal associations. ``Directory_`` is
    the primary key and a Directory-table reference (unlike the
    RemoveFile ``DirProperty`` *property* reference, a miss against a
    complete Directory basis here is a genuine unresolved reference);
    ``Component_`` is the required controlling component and
    ``InstallMode`` uses the documented shared RemoveFile-family 1/2/3
    constants. Windows Installer documentation no longer publishes a
    dedicated RemoveFolder page, so the column semantics are recorded
    from the package's own ``_Columns`` schema and only the documented
    shared InstallMode constants are labelled. Every public field is an
    aggregate count or status: no directory identifier, component name
    or path is ever serialized. Nothing is deleted, no path is resolved
    against any filesystem, no installer action is simulated, and a
    declared folder removal is never evidence that a folder exists or
    will be removed. None of this is a risk input.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_keys: int = 0
    duplicate_keys: int = 0
    install_mode_counts: dict[str, int] = field(
        default_factory=lambda: dict.fromkeys(REMOVE_FOLDER_INSTALL_MODES, 0)
    )
    directory_references_resolved: int = 0
    directory_references_unresolved: int = 0
    directory_references_ambiguous: int = 0
    directory_references_unavailable: int = 0
    directory_references_invalid: int = 0
    component_references_resolved: int = 0
    component_references_unresolved: int = 0
    component_references_ambiguous: int = 0
    component_references_unavailable: int = 0
    component_references_invalid: int = 0
    rows_unavailable_basis: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_keys": self.unique_keys,
            "duplicate_keys": self.duplicate_keys,
            "install_mode_counts": dict(self.install_mode_counts),
            "directory_references_resolved": self.directory_references_resolved,
            "directory_references_unresolved": self.directory_references_unresolved,
            "directory_references_ambiguous": self.directory_references_ambiguous,
            "directory_references_unavailable": self.directory_references_unavailable,
            "directory_references_invalid": self.directory_references_invalid,
            "component_references_resolved": self.component_references_resolved,
            "component_references_unresolved": self.component_references_unresolved,
            "component_references_ambiguous": self.component_references_ambiguous,
            "component_references_unavailable": self.component_references_unavailable,
            "component_references_invalid": self.component_references_invalid,
            "rows_unavailable_basis": self.rows_unavailable_basis,
            "inventory_complete": self.inventory_complete,
        }


#: Per-field classification helper label set for the INI decoders.
_INI_FIELDS: tuple[str, ...] = ("filename", "section", "key", "value")


def _ini_field_class(text: str | None, unreadable: bool) -> str:
    """One text cell classified without expansion or evaluation."""
    if unreadable:
        return "invalid"
    if text is None:
        return "null"
    if text == "":
        return "empty"
    if "[" in text or "%" in text:
        # documented Formatted markers ([prop] references, [~] null
        # markers, %ENV% references) as opaque presence indicators only
        return "formatted_marker"
    return "plain"


@dataclass
class IniFileInventory:
    """One bounded, honest attempt at the IniFile table.

    Decodes documented INI-write declarations into fixed classifications
    and aggregate counts only: the documented Action enum (0 = add line,
    1 = create line, 3 = add tag) is kept separate from RemoveIniFile's,
    a null ``DirProperty`` is the documented "Windows folder" default and
    never an invalid row, Formatted syntax is counted as opaque
    `%``/``[`` presence and never expanded, and reference statuses reuse
    the established folder-property semantics (a miss against the
    complete Directory basis is ``dirproperty_not_in_directory``, never a
    proven dangling reference). No INI file is opened, created, read,
    edited or deleted, no path is resolved against any filesystem, no
    property is expanded and no installer action is simulated. No raw
    filename, section, key, value or identifier is ever serialized, and
    none of this is a risk input.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_keys: int = 0
    duplicate_keys: int = 0
    duplicate_section_key_pairs: int = 0
    action_counts: dict[str, int] = field(
        default_factory=lambda: dict.fromkeys(INI_FILE_ACTIONS, 0)
    )
    field_classes: dict[str, dict[str, int]] = field(
        default_factory=lambda: {
            name: dict.fromkeys(INI_FIELD_CLASSES, 0) for name in _INI_FIELDS
        }
    )
    component_references_resolved: int = 0
    component_references_unresolved: int = 0
    component_references_ambiguous: int = 0
    component_references_unavailable: int = 0
    component_references_invalid: int = 0
    dirproperty_in_directory: int = 0
    dirproperty_not_in_directory: int = 0
    dirproperty_ambiguous: int = 0
    dirproperty_unavailable: int = 0
    dirproperty_invalid: int = 0
    dirproperty_windows_folder: int = 0
    rows_unavailable_basis: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_keys": self.unique_keys,
            "duplicate_keys": self.duplicate_keys,
            "duplicate_section_key_pairs": self.duplicate_section_key_pairs,
            "action_counts": dict(self.action_counts),
            "field_classes": {
                name: dict(classes) for name, classes in self.field_classes.items()
            },
            "component_references_resolved": self.component_references_resolved,
            "component_references_unresolved": self.component_references_unresolved,
            "component_references_ambiguous": self.component_references_ambiguous,
            "component_references_unavailable": self.component_references_unavailable,
            "component_references_invalid": self.component_references_invalid,
            "dirproperty_in_directory": self.dirproperty_in_directory,
            "dirproperty_not_in_directory": self.dirproperty_not_in_directory,
            "dirproperty_ambiguous": self.dirproperty_ambiguous,
            "dirproperty_unavailable": self.dirproperty_unavailable,
            "dirproperty_invalid": self.dirproperty_invalid,
            "dirproperty_windows_folder": self.dirproperty_windows_folder,
            "rows_unavailable_basis": self.rows_unavailable_basis,
            "inventory_complete": self.inventory_complete,
        }


@dataclass
class RemoveIniFileInventory:
    """One bounded, honest attempt at the RemoveIniFile table.

    Decodes documented INI-delete declarations with its own Action enum
    (2 = remove line, 4 = remove tag, never merged with IniFile's). A
    null ``DirProperty`` is the documented Windows-folder default; a null
    ``Value`` is nullable in this table and only meaningful with the
    documented remove-tag action, so it is classified, never repaired.
    Formatted syntax is counted as opaque presence and never expanded.
    No INI file is opened, created, read, edited or deleted, no path is
    resolved against any filesystem, and no declared deletion implies a
    real line was removed. No raw filename, section, key, value or
    identifier is ever serialized, and none of this is a risk input.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_keys: int = 0
    duplicate_keys: int = 0
    duplicate_section_key_pairs: int = 0
    action_counts: dict[str, int] = field(
        default_factory=lambda: dict.fromkeys(REMOVE_INI_FILE_ACTIONS, 0)
    )
    field_classes: dict[str, dict[str, int]] = field(
        default_factory=lambda: {
            name: dict.fromkeys(INI_FIELD_CLASSES, 0) for name in _INI_FIELDS
        }
    )
    component_references_resolved: int = 0
    component_references_unresolved: int = 0
    component_references_ambiguous: int = 0
    component_references_unavailable: int = 0
    component_references_invalid: int = 0
    dirproperty_in_directory: int = 0
    dirproperty_not_in_directory: int = 0
    dirproperty_ambiguous: int = 0
    dirproperty_unavailable: int = 0
    dirproperty_invalid: int = 0
    dirproperty_windows_folder: int = 0
    rows_unavailable_basis: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_keys": self.unique_keys,
            "duplicate_keys": self.duplicate_keys,
            "duplicate_section_key_pairs": self.duplicate_section_key_pairs,
            "action_counts": dict(self.action_counts),
            "field_classes": {
                name: dict(classes) for name, classes in self.field_classes.items()
            },
            "component_references_resolved": self.component_references_resolved,
            "component_references_unresolved": self.component_references_unresolved,
            "component_references_ambiguous": self.component_references_ambiguous,
            "component_references_unavailable": self.component_references_unavailable,
            "component_references_invalid": self.component_references_invalid,
            "dirproperty_in_directory": self.dirproperty_in_directory,
            "dirproperty_not_in_directory": self.dirproperty_not_in_directory,
            "dirproperty_ambiguous": self.dirproperty_ambiguous,
            "dirproperty_unavailable": self.dirproperty_unavailable,
            "dirproperty_invalid": self.dirproperty_invalid,
            "dirproperty_windows_folder": self.dirproperty_windows_folder,
            "rows_unavailable_basis": self.rows_unavailable_basis,
            "inventory_complete": self.inventory_complete,
        }


@dataclass
class EnvironmentInventory:
    """One bounded, honest attempt at the Environment table.

    Decodes documented environment-variable declarations: ``Environment``
    is the required primary key, ``Component_`` the required controlling
    component, ``Name`` carries the documented prefix characters (``=``,
    ``+``, ``-``, ``!``, ``*`` - combinable, with ``=+``, ``!+``, ``!=``
    documented invalid) and ``Value`` is a nullable Formatted cell where
    the documented ``[~]`` marker means append (leading) or prepend
    (trailing). Every prefix, marker and value is classified as opaque
    presence only: no variable name, no value text, no property is ever
    serialized, expanded or evaluated, no real machine environment is
    read, enumerated or modified, and no declared row implies any
    environment change will occur. None of this is a risk input.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_keys: int = 0
    duplicate_keys: int = 0
    name_prefix_counts: dict[str, int] = field(
        default_factory=lambda: dict.fromkeys(ENVIRONMENT_PREFIX_OPERATIONS, 0)
    )
    documented_invalid_combinations: int = 0
    unknown_syntax_names: int = 0
    machine_scope_rows: int = 0
    value_classes: dict[str, int] = field(
        default_factory=lambda: dict.fromkeys(ENVIRONMENT_VALUE_CLASSES, 0)
    )
    plus_prefix_with_tilde_values: int = 0
    component_references_resolved: int = 0
    component_references_unresolved: int = 0
    component_references_ambiguous: int = 0
    component_references_unavailable: int = 0
    component_references_invalid: int = 0
    rows_unavailable_basis: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_keys": self.unique_keys,
            "duplicate_keys": self.duplicate_keys,
            "name_prefix_counts": dict(self.name_prefix_counts),
            "documented_invalid_combinations": (
                self.documented_invalid_combinations
            ),
            "unknown_syntax_names": self.unknown_syntax_names,
            "machine_scope_rows": self.machine_scope_rows,
            "value_classes": dict(self.value_classes),
            "plus_prefix_with_tilde_values": self.plus_prefix_with_tilde_values,
            "component_references_resolved": self.component_references_resolved,
            "component_references_unresolved": self.component_references_unresolved,
            "component_references_ambiguous": self.component_references_ambiguous,
            "component_references_unavailable": self.component_references_unavailable,
            "component_references_invalid": self.component_references_invalid,
            "rows_unavailable_basis": self.rows_unavailable_basis,
            "inventory_complete": self.inventory_complete,
        }


@dataclass
class ProgIdInventory:
    """One bounded, honest attempt at the ProgId table.

    Decodes documented program-ID declarations: ``ProgId`` is the
    required primary key, ``ProgId_Parent`` is the nullable foreign key
    whose presence defines a version-independent ProgId entry (null is
    a valid documented row shape, counted separately and never
    "repaired"), ``Class_``/``Icon_``/``IconIndex`` are the nullable
    documented cells that must be Null on version-independent entries,
    and ``Description`` is free localized text left unexamined. The
    Class and Icon tables are not decoded by this module, so those
    cells are counted as presence only and never claimed resolved or
    unresolved. All cells are classified as opaque text: no ProgId, no
    parent identifier, no CLSID, no description and no icon name is
    ever serialized, and nothing here registers, advertises or
    simulates any registration action. None of this is a risk input.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_keys: int = 0
    duplicate_keys: int = 0
    parent_references_resolved: int = 0
    parent_references_unresolved: int = 0
    parent_references_ambiguous: int = 0
    parent_references_unavailable: int = 0
    parent_references_invalid: int = 0
    parent_references_null: int = 0
    class_cells_null: int = 0
    class_cells_present: int = 0
    class_cells_invalid: int = 0
    icon_cells_null: int = 0
    icon_cells_present: int = 0
    icon_cells_invalid: int = 0
    documented_invalid_rows: int = 0
    rows_unavailable_basis: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_keys": self.unique_keys,
            "duplicate_keys": self.duplicate_keys,
            "parent_references_resolved": self.parent_references_resolved,
            "parent_references_unresolved": self.parent_references_unresolved,
            "parent_references_ambiguous": self.parent_references_ambiguous,
            "parent_references_unavailable": self.parent_references_unavailable,
            "parent_references_invalid": self.parent_references_invalid,
            "parent_references_null": self.parent_references_null,
            "class_cells_null": self.class_cells_null,
            "class_cells_present": self.class_cells_present,
            "class_cells_invalid": self.class_cells_invalid,
            "icon_cells_null": self.icon_cells_null,
            "icon_cells_present": self.icon_cells_present,
            "icon_cells_invalid": self.icon_cells_invalid,
            "documented_invalid_rows": self.documented_invalid_rows,
            "rows_unavailable_basis": self.rows_unavailable_basis,
            "inventory_complete": self.inventory_complete,
        }


@dataclass
class ExtensionInventory:
    """One bounded, honest attempt at the Extension table.

    Decodes documented file-extension declarations: ``Extension`` is the
    required primary key, ``Component_`` and ``Feature_`` are required
    foreign keys resolved against the complete Component and Feature
    inventories, ``ProgId_`` is the nullable foreign key into the ProgId
    table (null counted separately, never "repaired") and ``MIME_`` is
    the nullable content-type reference into the undecoded MIME table
    (presence only). Partial inventories never fabricate dangling
    claims. No identifier or content type is ever serialized, nothing is
    registered or advertised, and none of this is a risk input.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_keys: int = 0
    duplicate_keys: int = 0
    component_references_resolved: int = 0
    component_references_unresolved: int = 0
    component_references_ambiguous: int = 0
    component_references_unavailable: int = 0
    component_references_invalid: int = 0
    progid_references_resolved: int = 0
    progid_references_unresolved: int = 0
    progid_references_ambiguous: int = 0
    progid_references_unavailable: int = 0
    progid_references_invalid: int = 0
    progid_references_null: int = 0
    feature_references_resolved: int = 0
    feature_references_unresolved: int = 0
    feature_references_ambiguous: int = 0
    feature_references_unavailable: int = 0
    feature_references_invalid: int = 0
    mime_cells_null: int = 0
    mime_cells_present: int = 0
    mime_cells_invalid: int = 0
    rows_unavailable_basis: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_keys": self.unique_keys,
            "duplicate_keys": self.duplicate_keys,
            "component_references_resolved": self.component_references_resolved,
            "component_references_unresolved": (
                self.component_references_unresolved
            ),
            "component_references_ambiguous": (
                self.component_references_ambiguous
            ),
            "component_references_unavailable": (
                self.component_references_unavailable
            ),
            "component_references_invalid": self.component_references_invalid,
            "progid_references_resolved": self.progid_references_resolved,
            "progid_references_unresolved": self.progid_references_unresolved,
            "progid_references_ambiguous": self.progid_references_ambiguous,
            "progid_references_unavailable": self.progid_references_unavailable,
            "progid_references_invalid": self.progid_references_invalid,
            "progid_references_null": self.progid_references_null,
            "feature_references_resolved": self.feature_references_resolved,
            "feature_references_unresolved": self.feature_references_unresolved,
            "feature_references_ambiguous": self.feature_references_ambiguous,
            "feature_references_unavailable": (
                self.feature_references_unavailable
            ),
            "feature_references_invalid": self.feature_references_invalid,
            "mime_cells_null": self.mime_cells_null,
            "mime_cells_present": self.mime_cells_present,
            "mime_cells_invalid": self.mime_cells_invalid,
            "rows_unavailable_basis": self.rows_unavailable_basis,
            "inventory_complete": self.inventory_complete,
        }


@dataclass
class VerbInventory:
    """One bounded, honest attempt at the Verb table.

    Decodes documented shell-verb declarations: the compound primary key
    is ``(Extension_, Verb)``, ``Extension_`` is the required foreign
    key into the Extension table resolved against the complete Extension
    inventory, and ``Sequence`` is the nullable documented default-verb
    ordering cell (null = not considered for the ordered shell list).
    ``Command`` and ``Argument`` are nullable Formatted cells counted as
    presence only, never expanded or evaluated. No extension, no verb,
    no command text, no argument text and no identifier is ever
    serialized, and nothing here is a risk input or implies any shell
    integration will occur.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_pairs: int = 0
    duplicate_pairs: int = 0
    unique_extensions: int = 0
    extension_references_resolved: int = 0
    extension_references_unresolved: int = 0
    extension_references_ambiguous: int = 0
    extension_references_unavailable: int = 0
    extension_references_invalid: int = 0
    ordered_verb_rows: int = 0
    argument_cells_null: int = 0
    argument_cells_present: int = 0
    argument_cells_invalid: int = 0
    rows_unavailable_basis: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_pairs": self.unique_pairs,
            "duplicate_pairs": self.duplicate_pairs,
            "unique_extensions": self.unique_extensions,
            "extension_references_resolved": (
                self.extension_references_resolved
            ),
            "extension_references_unresolved": (
                self.extension_references_unresolved
            ),
            "extension_references_ambiguous": (
                self.extension_references_ambiguous
            ),
            "extension_references_unavailable": (
                self.extension_references_unavailable
            ),
            "extension_references_invalid": self.extension_references_invalid,
            "ordered_verb_rows": self.ordered_verb_rows,
            "argument_cells_null": self.argument_cells_null,
            "argument_cells_present": self.argument_cells_present,
            "argument_cells_invalid": self.argument_cells_invalid,
            "rows_unavailable_basis": self.rows_unavailable_basis,
            "inventory_complete": self.inventory_complete,
        }


@dataclass
class MsiFileHashInventory:
    """One bounded, honest attempt at the MsiFileHash table.

    Decodes documented 128-bit source-file hash declarations: ``File_``
    is the required primary key and foreign key into the File table
    (resolved against the complete File-key inventory), ``Options`` is
    the documented integer that must be 0 (any other value is counted
    as a documentation deviation, never a risk weight), and
    ``HashPart1-4`` are the four 32-bit hash cells counted as
    present/null only. No hash value, no file name and no identifier is
    ever serialized; no file is read back, no hash is recomputed or
    verified against any content, and no unrelated hash-verdict claim
    is made. None of this is a risk input.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_keys: int = 0
    duplicate_keys: int = 0
    file_references_resolved: int = 0
    file_references_unresolved: int = 0
    file_references_ambiguous: int = 0
    file_references_unavailable: int = 0
    file_references_invalid: int = 0
    options_nonzero_rows: int = 0
    hash_parts_present: int = 0
    hash_parts_null: int = 0
    rows_unavailable_basis: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_keys": self.unique_keys,
            "duplicate_keys": self.duplicate_keys,
            "file_references_resolved": self.file_references_resolved,
            "file_references_unresolved": self.file_references_unresolved,
            "file_references_ambiguous": self.file_references_ambiguous,
            "file_references_unavailable": self.file_references_unavailable,
            "file_references_invalid": self.file_references_invalid,
            "options_nonzero_rows": self.options_nonzero_rows,
            "hash_parts_present": self.hash_parts_present,
            "hash_parts_null": self.hash_parts_null,
            "rows_unavailable_basis": self.rows_unavailable_basis,
            "inventory_complete": self.inventory_complete,
        }


@dataclass
class IconInventory:
    """One bounded, honest attempt at the Icon table.

    Decodes documented icon declarations: ``Name`` is the required
    primary key (a valid null or empty identifier is counted as an
    invalid row, never repaired) and ``Data`` is the documented
    *object/binary* column whose decoded row cell carries no
    interpretable content here — real binaries live in separate CFB
    streams the reader never opens, so a cell is classified by raw
    presence only (``0`` = no object value declared). The association
    of a row with its icon payload stream is verified only at the
    naming-convention level: the real installer convention stores icon
    data in a stream named after the row's ``Name`` value. No icon
    payload is ever read, decoded, rendered or validated, no stream
    body is opened, and one matched named entry is never claimed to be
    valid or usable icon data. No icon name or stream name is ever
    serialized; nothing here is a risk input.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_keys: int = 0
    duplicate_keys: int = 0
    name_cells_null: int = 0
    name_cells_empty: int = 0
    name_cells_unreadable: int = 0
    data_cells_null: int = 0
    data_cells_declared: int = 0
    #: Naming-convention stream association aggregates (structure only;
    #: the CFB directory's named entries are compared casefolded against
    #: each row's internal name representation. The comparison never
    #: opens stream bodies and never claims payload validity.)
    object_streams_matched: int = 0
    object_streams_unmatched: int = 0
    #: Declared object values whose name cell was null, empty or
    #: unreadable: no naming association is representable for them at
    #: all (the null/empty/unreadable split itself stays in the
    #: ``name_cells_*`` counters).
    object_streams_name_unreadable: int = 0
    #: Count of casefolded ``icon.``-prefixed data-stream entries visible
    #: in the CFB directory. A structural observation only: an orphaned
    #: entry neither proves a live table row nor a valid payload.
    icon_data_stream_entries: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_keys": self.unique_keys,
            "duplicate_keys": self.duplicate_keys,
            "name_cells_null": self.name_cells_null,
            "name_cells_empty": self.name_cells_empty,
            "name_cells_unreadable": self.name_cells_unreadable,
            "data_cells_null": self.data_cells_null,
            "data_cells_declared": self.data_cells_declared,
            "object_streams_matched": self.object_streams_matched,
            "object_streams_unmatched": self.object_streams_unmatched,
            "object_streams_name_unreadable": (
                self.object_streams_name_unreadable
            ),
            "icon_data_stream_entries": self.icon_data_stream_entries,
            "inventory_complete": self.inventory_complete,
        }


@dataclass
class ClassInventory:
    """One bounded, honest attempt at the Class table.

    Decodes documented COM-server registration *declarations*: the
    compound primary key is ``(CLSID, Context)``, ``Component_`` and
    ``Feature_`` are the required foreign keys resolved against the
    complete Component and Feature inventories, ``ProgId_Default`` is
    the nullable foreign key into the ProgId table, and ``AppId_`` is
    the nullable foreign key into the AppId table (resolved against the
    AppId inventory only once that table is decoded in the same pass;
    until then — and when its basis is unusable — the relationship is
    honestly ``unavailable``, never unresolved). ``Icon_`` is the
    nullable foreign key into the Icon table resolved at the
    naming-inventory level. ``Description``, ``FileTypeMask`` and
    ``Argument`` are free or Formatted text counted as presence only;
    ``DefInprocHandler`` is classified with the documented 1/2/3
    handler values and the documented inproc-Null invariant (deviations
    counted, never repaired). No CLSID, ProgId, AppId, description,
    handler value, argument text, identifier or icon reference is ever
    serialized. Nothing is registered, activated or instantiated, no
    COM state is inspected, and none of this is a risk input: a Class
    row declares a registration the installer may perform, and a
    declaration is never evidence of executed registration or malware.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_pairs: int = 0
    duplicate_pairs: int = 0
    unique_clsids: int = 0
    clsid_shape_valid: int = 0
    clsid_shape_invalid: int = 0
    context_inprocserver: int = 0
    context_inprocserver32: int = 0
    context_localserver: int = 0
    context_localserver32: int = 0
    context_unknown: int = 0
    component_references_resolved: int = 0
    component_references_unresolved: int = 0
    component_references_ambiguous: int = 0
    component_references_unavailable: int = 0
    component_references_invalid: int = 0
    feature_references_resolved: int = 0
    feature_references_unresolved: int = 0
    feature_references_ambiguous: int = 0
    feature_references_unavailable: int = 0
    feature_references_invalid: int = 0
    progid_references_resolved: int = 0
    progid_references_unresolved: int = 0
    progid_references_ambiguous: int = 0
    progid_references_unavailable: int = 0
    progid_references_null: int = 0
    appid_references_resolved: int = 0
    appid_references_unresolved: int = 0
    appid_references_ambiguous: int = 0
    appid_references_unavailable: int = 0
    appid_references_null: int = 0
    icon_references_resolved: int = 0
    icon_references_unresolved: int = 0
    icon_references_ambiguous: int = 0
    icon_references_unavailable: int = 0
    icon_references_null: int = 0
    handler_null: int = 0
    handler_empty: int = 0
    handler_value_16bit_default: int = 0
    handler_value_32bit_default: int = 0
    handler_value_both_default: int = 0
    handler_numeric_unknown: int = 0
    handler_filename_present: int = 0
    handler_unreadable: int = 0
    icon_index_present: int = 0
    icon_index_null: int = 0
    icon_index_negative: int = 0
    attributes_unset: int = 0
    attributes_relative_path: int = 0
    attributes_unknown_bits: int = 0
    description_cells_null: int = 0
    description_cells_present: int = 0
    filetype_mask_cells_null: int = 0
    filetype_mask_cells_present: int = 0
    argument_cells_null: int = 0
    argument_cells_present: int = 0
    #: Documented invariants that do not hold in the declared data,
    #: counted per row. Currently: a Context of ``InprocServer`` or
    #: ``InprocServer32`` with a non-Null ``DefInprocHandler`` (the
    #: documentation requires Null there). Never repaired, never a
    #: risk weight.
    documented_invalid_rows: int = 0
    rows_unavailable_basis: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_pairs": self.unique_pairs,
            "duplicate_pairs": self.duplicate_pairs,
            "unique_clsids": self.unique_clsids,
            "clsid_shape_valid": self.clsid_shape_valid,
            "clsid_shape_invalid": self.clsid_shape_invalid,
            "context_inprocserver": self.context_inprocserver,
            "context_inprocserver32": self.context_inprocserver32,
            "context_localserver": self.context_localserver,
            "context_localserver32": self.context_localserver32,
            "context_unknown": self.context_unknown,
            "component_references_resolved": (
                self.component_references_resolved
            ),
            "component_references_unresolved": (
                self.component_references_unresolved
            ),
            "component_references_ambiguous": (
                self.component_references_ambiguous
            ),
            "component_references_unavailable": (
                self.component_references_unavailable
            ),
            "component_references_invalid": (
                self.component_references_invalid
            ),
            "feature_references_resolved": self.feature_references_resolved,
            "feature_references_unresolved": (
                self.feature_references_unresolved
            ),
            "feature_references_ambiguous": (
                self.feature_references_ambiguous
            ),
            "feature_references_unavailable": (
                self.feature_references_unavailable
            ),
            "feature_references_invalid": self.feature_references_invalid,
            "progid_references_resolved": self.progid_references_resolved,
            "progid_references_unresolved": self.progid_references_unresolved,
            "progid_references_ambiguous": self.progid_references_ambiguous,
            "progid_references_unavailable": (
                self.progid_references_unavailable
            ),
            "progid_references_null": self.progid_references_null,
            "appid_references_resolved": self.appid_references_resolved,
            "appid_references_unresolved": self.appid_references_unresolved,
            "appid_references_ambiguous": self.appid_references_ambiguous,
            "appid_references_unavailable": self.appid_references_unavailable,
            "appid_references_null": self.appid_references_null,
            "icon_references_resolved": self.icon_references_resolved,
            "icon_references_unresolved": self.icon_references_unresolved,
            "icon_references_ambiguous": self.icon_references_ambiguous,
            "icon_references_unavailable": self.icon_references_unavailable,
            "icon_references_null": self.icon_references_null,
            "handler_null": self.handler_null,
            "handler_empty": self.handler_empty,
            "handler_value_16bit_default": self.handler_value_16bit_default,
            "handler_value_32bit_default": self.handler_value_32bit_default,
            "handler_value_both_default": self.handler_value_both_default,
            "handler_numeric_unknown": self.handler_numeric_unknown,
            "handler_filename_present": self.handler_filename_present,
            "handler_unreadable": self.handler_unreadable,
            "icon_index_present": self.icon_index_present,
            "icon_index_null": self.icon_index_null,
            "icon_index_negative": self.icon_index_negative,
            "attributes_unset": self.attributes_unset,
            "attributes_relative_path": self.attributes_relative_path,
            "attributes_unknown_bits": self.attributes_unknown_bits,
            "description_cells_null": self.description_cells_null,
            "description_cells_present": self.description_cells_present,
            "filetype_mask_cells_null": self.filetype_mask_cells_null,
            "filetype_mask_cells_present": self.filetype_mask_cells_present,
            "argument_cells_null": self.argument_cells_null,
            "argument_cells_present": self.argument_cells_present,
            "documented_invalid_rows": self.documented_invalid_rows,
            "rows_unavailable_basis": self.rows_unavailable_basis,
            "inventory_complete": self.inventory_complete,
        }


@dataclass
class MimeInventory:
    """One bounded, honest attempt at the MIME table.

    Decodes documented MIME declarations: ``ContentType`` is the
    required primary key, ``Extension_`` is the required foreign key
    resolved against the complete Extension inventory and ``CLSID`` is
    the nullable foreign key into the Class table — with the documented
    caveat that it *may be a CLSID already on the user's machine*, so a
    miss against even a complete Class basis is never a dangling
    claim: it is counted ``class_references_outside_table`` and this
    relationship is deliberately excluded from the cross-table
    consistency layer (the same reason the DirProperty relationships
    are excluded). The Class-table basis carries duplicate-CLSID
    ambiguity and availability honestly. No content type, extension,
    CLSID or package-provided text is ever serialized, nothing is
    advertised or registered, and none of this is a risk input.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_keys: int = 0
    duplicate_keys: int = 0
    content_type_cells_null: int = 0
    content_type_cells_empty: int = 0
    content_type_cells_unreadable: int = 0
    extension_references_resolved: int = 0
    extension_references_unresolved: int = 0
    extension_references_ambiguous: int = 0
    extension_references_unavailable: int = 0
    extension_references_invalid: int = 0
    class_references_resolved: int = 0
    class_references_outside_table: int = 0
    class_references_ambiguous: int = 0
    class_references_unavailable: int = 0
    class_references_null: int = 0
    class_references_invalid: int = 0
    clsid_shape_valid: int = 0
    clsid_shape_invalid: int = 0
    rows_unavailable_basis: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_keys": self.unique_keys,
            "duplicate_keys": self.duplicate_keys,
            "content_type_cells_null": self.content_type_cells_null,
            "content_type_cells_empty": self.content_type_cells_empty,
            "content_type_cells_unreadable": (
                self.content_type_cells_unreadable
            ),
            "extension_references_resolved": (
                self.extension_references_resolved
            ),
            "extension_references_unresolved": (
                self.extension_references_unresolved
            ),
            "extension_references_ambiguous": (
                self.extension_references_ambiguous
            ),
            "extension_references_unavailable": (
                self.extension_references_unavailable
            ),
            "extension_references_invalid": (
                self.extension_references_invalid
            ),
            "class_references_resolved": self.class_references_resolved,
            "class_references_outside_table": (
                self.class_references_outside_table
            ),
            "class_references_ambiguous": self.class_references_ambiguous,
            "class_references_unavailable": (
                self.class_references_unavailable
            ),
            "class_references_null": self.class_references_null,
            "class_references_invalid": self.class_references_invalid,
            "clsid_shape_valid": self.clsid_shape_valid,
            "clsid_shape_invalid": self.clsid_shape_invalid,
            "rows_unavailable_basis": self.rows_unavailable_basis,
            "inventory_complete": self.inventory_complete,
        }


@dataclass
class TypeLibInventory:
    """One bounded, honest attempt at the TypeLib table.

    Decodes documented type-library registration *declarations*: the
    compound primary key is ``(LibID, Language)``, ``Component_`` and
    ``Feature_`` are the required foreign keys resolved against the
    complete Component and Feature inventories, and ``Directory_`` is
    the nullable foreign key into the Directory table. ``Language`` and
    ``Cost`` are documented as non-negative numbers (a negative value
    is counted as a documentation deviation, never a risk weight);
    ``Version`` and ``Description`` are counted as presence only. No
    LibID, path fragment, description text or identifier is ever
    serialized. Nothing is registered or loaded, no type library is
    imported, and a declared row is never evidence of an executed
    registration or of anything malicious.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_pairs: int = 0
    duplicate_pairs: int = 0
    unique_libids: int = 0
    libid_shape_valid: int = 0
    libid_shape_invalid: int = 0
    language_cells_present: int = 0
    language_cells_negative: int = 0
    component_references_resolved: int = 0
    component_references_unresolved: int = 0
    component_references_ambiguous: int = 0
    component_references_unavailable: int = 0
    component_references_invalid: int = 0
    feature_references_resolved: int = 0
    feature_references_unresolved: int = 0
    feature_references_ambiguous: int = 0
    feature_references_unavailable: int = 0
    feature_references_invalid: int = 0
    directory_references_resolved: int = 0
    directory_references_unresolved: int = 0
    directory_references_ambiguous: int = 0
    directory_references_unavailable: int = 0
    directory_references_null: int = 0
    directory_references_invalid: int = 0
    version_cells_null: int = 0
    version_cells_present: int = 0
    description_cells_null: int = 0
    description_cells_empty: int = 0
    description_cells_present: int = 0
    cost_cells_null: int = 0
    cost_cells_present: int = 0
    cost_cells_negative: int = 0
    rows_unavailable_basis: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_pairs": self.unique_pairs,
            "duplicate_pairs": self.duplicate_pairs,
            "unique_libids": self.unique_libids,
            "libid_shape_valid": self.libid_shape_valid,
            "libid_shape_invalid": self.libid_shape_invalid,
            "language_cells_present": self.language_cells_present,
            "language_cells_negative": self.language_cells_negative,
            "component_references_resolved": (
                self.component_references_resolved
            ),
            "component_references_unresolved": (
                self.component_references_unresolved
            ),
            "component_references_ambiguous": (
                self.component_references_ambiguous
            ),
            "component_references_unavailable": (
                self.component_references_unavailable
            ),
            "component_references_invalid": (
                self.component_references_invalid
            ),
            "feature_references_resolved": self.feature_references_resolved,
            "feature_references_unresolved": (
                self.feature_references_unresolved
            ),
            "feature_references_ambiguous": self.feature_references_ambiguous,
            "feature_references_unavailable": (
                self.feature_references_unavailable
            ),
            "feature_references_invalid": self.feature_references_invalid,
            "directory_references_resolved": (
                self.directory_references_resolved
            ),
            "directory_references_unresolved": (
                self.directory_references_unresolved
            ),
            "directory_references_ambiguous": (
                self.directory_references_ambiguous
            ),
            "directory_references_unavailable": (
                self.directory_references_unavailable
            ),
            "directory_references_null": self.directory_references_null,
            "directory_references_invalid": (
                self.directory_references_invalid
            ),
            "version_cells_null": self.version_cells_null,
            "version_cells_present": self.version_cells_present,
            "description_cells_null": self.description_cells_null,
            "description_cells_empty": self.description_cells_empty,
            "description_cells_present": self.description_cells_present,
            "cost_cells_null": self.cost_cells_null,
            "cost_cells_present": self.cost_cells_present,
            "cost_cells_negative": self.cost_cells_negative,
            "rows_unavailable_basis": self.rows_unavailable_basis,
            "inventory_complete": self.inventory_complete,
        }


@dataclass
class AppIdInventory:
    """One bounded, honest attempt at the AppId table.

    Decodes documented DCOM configuration *declarations*: ``AppId`` is
    the required GUID primary key (folded case-insensitively into the
    internal key basis the Class table resolves against in the same
    bounded pass). ``RemoteServerName``, ``LocalService``,
    ``ServiceParameters`` and ``DllSurrogate`` are text cells counted
    as null/empty/present/unreadable only. ``ActivateAtStorage`` and
    ``RunAsInteractiveUser`` are documented flags where an empty or
    zero value writes nothing and a nonzero value writes the documented
    flag — counted as no_value_written versus value_written, never a
    risk weight and never an evaluated configuration. No AppId GUID,
    service name, server name or parameter text is ever serialized.
    Nothing is registered, activated, started or configured here, and
    a declared row is never evidence of executed configuration or of
    anything malicious.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_keys: int = 0
    duplicate_keys: int = 0
    appid_shape_valid: int = 0
    appid_shape_invalid: int = 0
    remote_server_name_null: int = 0
    remote_server_name_empty: int = 0
    remote_server_name_present: int = 0
    remote_server_name_unreadable: int = 0
    local_service_null: int = 0
    local_service_empty: int = 0
    local_service_present: int = 0
    local_service_unreadable: int = 0
    service_parameters_null: int = 0
    service_parameters_empty: int = 0
    service_parameters_present: int = 0
    service_parameters_unreadable: int = 0
    dll_surrogate_null: int = 0
    dll_surrogate_empty: int = 0
    dll_surrogate_present: int = 0
    dll_surrogate_unreadable: int = 0
    activate_at_storage_no_value_written: int = 0
    activate_at_storage_value_written: int = 0
    run_as_interactive_user_no_value_written: int = 0
    run_as_interactive_user_value_written: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_keys": self.unique_keys,
            "duplicate_keys": self.duplicate_keys,
            "appid_shape_valid": self.appid_shape_valid,
            "appid_shape_invalid": self.appid_shape_invalid,
            "remote_server_name_null": self.remote_server_name_null,
            "remote_server_name_empty": self.remote_server_name_empty,
            "remote_server_name_present": self.remote_server_name_present,
            "remote_server_name_unreadable": (
                self.remote_server_name_unreadable
            ),
            "local_service_null": self.local_service_null,
            "local_service_empty": self.local_service_empty,
            "local_service_present": self.local_service_present,
            "local_service_unreadable": self.local_service_unreadable,
            "service_parameters_null": self.service_parameters_null,
            "service_parameters_empty": self.service_parameters_empty,
            "service_parameters_present": self.service_parameters_present,
            "service_parameters_unreadable": (
                self.service_parameters_unreadable
            ),
            "dll_surrogate_null": self.dll_surrogate_null,
            "dll_surrogate_empty": self.dll_surrogate_empty,
            "dll_surrogate_present": self.dll_surrogate_present,
            "dll_surrogate_unreadable": self.dll_surrogate_unreadable,
            "activate_at_storage_no_value_written": (
                self.activate_at_storage_no_value_written
            ),
            "activate_at_storage_value_written": (
                self.activate_at_storage_value_written
            ),
            "run_as_interactive_user_no_value_written": (
                self.run_as_interactive_user_no_value_written
            ),
            "run_as_interactive_user_value_written": (
                self.run_as_interactive_user_value_written
            ),
            "inventory_complete": self.inventory_complete,
        }


@dataclass
class SelfRegInventory:
    """One bounded, honest attempt at the SelfReg table.

    Decodes documented *self-registration cost declarations*: ``File_``
    is the required foreign key into the File table, resolved against
    the complete File-key fold inventory, and ``Cost`` is the
    documented non-negative cost estimate (nullable, a negative value
    is counted as a documentation deviation, never a risk weight).
    Nothing on any machine is registered here — the table only declares
    which files the installer believes export a RegisterServer entry
    point and never triggers any registration. No file key or any other
    package-provided identifier is ever serialized, and a declared row
    is never evidence of executed self-registration or of anything
    malicious.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    rows_read: int = 0
    rows_decoded: int = 0
    rows_invalid: int = 0
    rows_truncated: bool = False
    unique_keys: int = 0
    duplicate_keys: int = 0
    file_keys_known: int = 0
    file_references_resolved: int = 0
    file_references_unresolved: int = 0
    file_references_ambiguous: int = 0
    file_references_unavailable: int = 0
    file_references_invalid: int = 0
    cost_cells_null: int = 0
    cost_cells_present: int = 0
    cost_cells_negative: int = 0
    rows_unavailable_basis: int = 0
    inventory_complete: bool = False

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "rows_read": self.rows_read,
            "rows_decoded": self.rows_decoded,
            "rows_invalid": self.rows_invalid,
            "rows_truncated": self.rows_truncated,
            "unique_keys": self.unique_keys,
            "duplicate_keys": self.duplicate_keys,
            "file_keys_known": self.file_keys_known,
            "file_references_resolved": self.file_references_resolved,
            "file_references_unresolved": self.file_references_unresolved,
            "file_references_ambiguous": self.file_references_ambiguous,
            "file_references_unavailable": self.file_references_unavailable,
            "file_references_invalid": self.file_references_invalid,
            "cost_cells_null": self.cost_cells_null,
            "cost_cells_present": self.cost_cells_present,
            "cost_cells_negative": self.cost_cells_negative,
            "rows_unavailable_basis": self.rows_unavailable_basis,
            "inventory_complete": self.inventory_complete,
        }


@dataclass
class ConsistencyReport:
    """One bounded, deterministic cross-table consistency computation.

    Consumes only the final bounded inventories of this module: it never
    opens a table and never reads package-provided data beyond those
    inventories. Each finding is a fixed ``relationship`` label paired
    with a fixed ``category`` label and an aggregate count, so the
    report is bounded by its own fixed vocabulary and deterministic
    across runs. Reference misses are labelled only against *complete*
    bases (a truncated basis is never a proven dangling reference), and
    every documented ``dirproperty`` relationship is deliberately
    excluded because it can lawfully resolve outside the Directory
    table. No identifier of any kind is serialized and none of this is
    a risk input: a count is a description of declared relationships,
    not a judgment of the package.
    """

    attempted: bool
    decoded: bool
    status: str
    detail: str | None = None
    findings: tuple[dict[str, object], ...] = ()
    truncated_inventories: tuple[str, ...] = ()

    def as_payload(self) -> dict[str, object]:
        """Serialization-ready bounded payload for the analysis results."""
        return {
            "status": self.status,
            "detail": self.detail,
            "decoded": self.decoded,
            "findings": [dict(f) for f in self.findings],
            "truncated_inventories": list(self.truncated_inventories),
        }


def _consistency_report(
    inventory: DatabaseInventory,
) -> ConsistencyReport:
    """Build the bounded cross-table consistency report.

    Iterates the fixed source list in order, so the finding order is
    deterministic for any given set of inventories. Counts are copied
    from the inventories' own aggregate counters; zero counts are
    omitted; nothing else is read.
    """
    findings: list[dict[str, object]] = []
    truncated: list[str] = []
    for logical, attr in _CONSISTENCY_TRUNCATED_SOURCES:
        source = getattr(inventory, attr)
        if bool(getattr(source, "rows_truncated", False)):
            truncated.append(logical)
    for relationship, attr, base in _CONSISTENCY_SOURCES:
        source = getattr(inventory, attr)
        for suffix, category in _CONSISTENCY_CATEGORY_BY_SUFFIX:
            count = int(getattr(source, f"{base}_{suffix}", 0) or 0)
            if count > 0:
                findings.append(
                    {
                        "relationship": relationship,
                        "category": category,
                        "count": count,
                    }
                )
    return ConsistencyReport(
        attempted=True,
        decoded=True,
        status="decoded",
        findings=tuple(findings),
        truncated_inventories=tuple(truncated),
    )


@dataclass
class DatabaseInventory:
    """Everything one bounded database decode reports."""

    properties: PackageProperties
    files: FileTableInventory
    media: MediaInventory
    custom_actions: CustomActionInventory
    launch_conditions: LaunchConditionInventory
    upgrade: UpgradeInventory
    registry: RegistryInventory
    service_installs: ServiceInstallInventory
    service_controls: ServiceControlInventory
    shortcuts: ShortcutInventory
    feature_components: FeatureComponentsInventory
    create_folder: CreateFolderInventory
    remove_files: RemoveFileInventory
    remove_folders: RemoveFolderInventory
    ini_files: IniFileInventory
    remove_ini_files: RemoveIniFileInventory
    environment: EnvironmentInventory
    prog_ids: ProgIdInventory
    extensions: ExtensionInventory
    verbs: VerbInventory
    msi_file_hash: MsiFileHashInventory
    icons: IconInventory
    classes: ClassInventory
    mime: MimeInventory
    typelib: TypeLibInventory
    app_ids: AppIdInventory
    selfreg: SelfRegInventory
    features: FeatureTableInventory
    directories: DirectoryInventory
    # Appended last: built by _consistency_report after every bounded
    # inventory above has been decoded, purely from their own counters.
    consistency: ConsistencyReport = field(
        default_factory=lambda: ConsistencyReport(
            attempted=False, decoded=False, status="not_attempted"
        )
    )


def _sanitize_text(value: str, limit: int) -> str:
    """Strip control characters, cap the length, keep legitimate Unicode.

    Control characters carry no product meaning and are removed; accented
    or non-Latin text passes through untouched; one pathological string
    can never dominate a response. HTML- or script-like text stays *inert
    data* — serialization and the UI own escaping, exactly like every
    other text field.
    """
    cleaned = "".join(
        ch
        for ch in value
        if ord(ch) >= 0x20 and ord(ch) != 0x7F and not 0x80 <= ord(ch) <= 0x9F
    )
    return cleaned.strip()[:limit]


def _sanitize(value: str) -> str:
    return _sanitize_text(value, _MAX_PROPERTY_VALUE_LENGTH)


class _BoundedCfbReader:
    """Bounds-checked FAT/mini-FAT stream reads inside one analysis window.

    A narrowly scoped sibling of the shared directory walker — identical
    header/DIFAT/FAT interpretation (sector ``N`` at ``(N+1) * sector_size``
    per MS-CFB section 2.1) plus the pieces reading a stream *body* needs:
    mini FAT, the root entry's mini stream, and per-entry sizes. Every
    chain step is loop-checked, length-guarded and offset-validated, and
    nothing larger than the caller's cap is ever materialised.
    """

    def __init__(self, window: bytes):
        self.window = window
        self.sector_size = 1 << int.from_bytes(window[30:32], "little")
        self.per_sector = self.sector_size // 4
        self.chain_limit = len(window) // self.sector_size + 1
        num_fat = int.from_bytes(window[44:48], "little")
        directory_start = int.from_bytes(window[48:52], "little")
        first_minifat = int.from_bytes(window[60:64], "little")

        self.fat: list[int] = []
        fat_ids: list[int] = []
        for index in range(min(109, self.per_sector - 1)):
            sector_id = int.from_bytes(
                window[76 + 4 * index : 80 + 4 * index], "little"
            )
            if sector_id >= _ENDOFCHAIN:
                break
            fat_ids.append(sector_id)
            if len(fat_ids) >= num_fat:
                break
        for sector_id in fat_ids:
            offset = self._sector_offset(sector_id)
            if offset < 0:
                return
            self.fat.extend(
                int.from_bytes(
                    window[offset + 4 * i : offset + 4 * i + 4],
                    "little",
                )
                for i in range(self.per_sector)
            )

        self.root: tuple[str, int, int, int] | None = None
        self.mini_data = b""
        self.minifat: list[int] = []
        for name, object_type, start_sector, size in self._read_entries(
            directory_start
        ):
            if object_type == 5:
                self.root = (name, object_type, start_sector, size)
                break
        if self.root is not None:
            self.minifat = self._read_minifat(first_minifat)
            # The root entry's regular stream is the pool of mini sectors
            # (MS-CFB: the root always lives on the FAT chain, whatever its
            # size), read whole so a partial final mini block still has its
            # full 64 bytes.
            self.mini_data = self._root_mini_pool(self.root[2], self.root[3])

    # ------------------------------------------------------------ directory

    def _sector_offset(self, sector_id: int) -> int:
        # MS-CFB section 2.1, identical to the shared walker's formula.
        offset = (sector_id + 1) * self.sector_size
        if offset < 0 or offset + self.sector_size > len(self.window):
            return -1
        return offset

    def _read_entries(
        self, directory_start: int
    ) -> list[tuple[str, int, int, int]]:
        """``(raw_name, object_type, start_sector, size)`` per live entry."""
        entries: list[tuple[str, int, int, int]] = []
        seen: set[int] = set()
        sector_id = directory_start
        while sector_id not in (_FREESECT, _ENDOFCHAIN) and len(seen) <= self.chain_limit:
            if sector_id in seen or sector_id >= self.chain_limit:
                break
            seen.add(sector_id)
            offset = self._sector_offset(sector_id)
            if offset < 0:
                break
            for slot in range(self.sector_size // 128):
                base = offset + slot * 128
                name_len = int.from_bytes(
                    self.window[base + 64 : base + 66], "little"
                )
                object_type = self.window[base + 66]
                if object_type not in (1, 2, 5) or not (2 <= name_len <= 64):
                    continue
                try:
                    name = self.window[base : base + name_len - 2].decode(
                        "utf-16-le"
                    )
                except UnicodeDecodeError:
                    continue
                start_sector = int.from_bytes(
                    self.window[base + 116 : base + 120], "little"
                )
                size = int.from_bytes(self.window[base + 120 : base + 128], "little")
                returnable = (name, object_type, start_sector, size)
                entries.append(returnable)
            sector_id = (
                self.fat[sector_id] if sector_id < len(self.fat) else _ENDOFCHAIN
            )
        return entries

    # ---------------------------------------------------------- chains/FAT

    def _unique_chain(self, start: int, step, cap: int | None = None) -> list[int]:
        """Follow one allocation chain, refusing cycles and overruns.

        ``cap`` defaults to the sector count of the window; mini-block
        chains pass their own (much larger) block count.
        """
        limit = self.chain_limit if cap is None else cap
        sectors: list[int] = []
        seen: set[int] = set()
        sector_id = start
        while sector_id not in (_FREESECT, _ENDOFCHAIN):
            if sector_id in seen or len(sectors) > limit:
                raise ValueError("cfb_chain_loop_or_overrun")
            seen.add(sector_id)
            sectors.append(sector_id)
            sector_id = step(sector_id)
        return sectors

    def _root_mini_pool(self, start_sector: int, size: int) -> bytes:
        """The root entry's own regular-FAT stream = the pool of mini sectors."""
        def fat_step(sector_id: int) -> int:
            if sector_id < len(self.fat):
                return self.fat[sector_id]
            return _ENDOFCHAIN

        need = ((size + self.sector_size - 1) // self.sector_size) * self.sector_size
        pieces: list[bytes] = []
        have = 0
        seen: set[int] = set()
        sector_id = start_sector
        while sector_id not in (_FREESECT, _ENDOFCHAIN):
            if sector_id in seen or len(pieces) > self.chain_limit:
                raise ValueError("cfb_chain_loop_or_overrun")
            seen.add(sector_id)
            offset = self._sector_offset(sector_id)
            if offset < 0:
                raise ValueError("sector_out_of_window")
            pieces.append(self.window[offset : offset + self.sector_size])
            have += self.sector_size
            if have >= need:
                break
            sector_id = fat_step(sector_id)
        return b"".join(pieces)[:need]

    def _read_minifat(self, first_minifat: int) -> list[int]:
        values: list[int] = []
        seen: set[int] = set()
        sector_id = first_minifat
        while sector_id not in (_FREESECT, _ENDOFCHAIN) and len(seen) <= self.chain_limit:
            if sector_id in seen or sector_id >= self.chain_limit:
                break
            seen.add(sector_id)
            offset = self._sector_offset(sector_id)
            if offset < 0:
                break
            values.extend(
                int.from_bytes(
                    self.window[offset + 4 * i : offset + 4 * i + 4], "little"
                )
                for i in range(self.per_sector)
            )
            sector_id = (
                self.fat[sector_id] if sector_id < len(self.fat) else _ENDOFCHAIN
            )
        return values

    # ---------------------------------------------------------------- read

    def _stream_entry(self, logical: str) -> tuple[str, int, int, int] | None:
        for entry in self._read_cached():
            name, object_type, _start, _size = entry
            if object_type != 2:
                continue
            if decode_stream_name(name)[1].lower() == logical:
                return entry
        return None

    def _read_cached(self) -> list[tuple[str, int, int, int]]:
        if not hasattr(self, "_entries_cache"):
            self._entries_cache = self._read_entries(
                int.from_bytes(self.window[48:52], "little")
            )
        return self._entries_cache

    def _read_body(
        self, start_sector: int, size: int, *, cap: int, padded: bool = False
    ) -> bytes:
        """Materialise one stream body, mini-stream or FAT chain.

        ``padded`` keeps the full sector/mini-block extent (used for the
        root mini-stream pool) instead of clamping at the declared size.
        """
        budget = size if size <= cap else cap + 1
        if size < _MINI_STREAM_CUTOFF:

            def mini_step(mini_id: int) -> int:
                if mini_id < len(self.minifat):
                    return self.minifat[mini_id]
                return _ENDOFCHAIN

            mini_pieces: list[bytes] = []
            have = 0
            mini_cap = len(self.mini_data) // _MINI_SECTOR_SIZE + 1
            for mini_id in self._unique_chain(start_sector, mini_step, cap=mini_cap):
                offset = mini_id * _MINI_SECTOR_SIZE
                if offset + _MINI_SECTOR_SIZE > len(self.mini_data):
                    raise ValueError("mini_stream_overrun")
                piece = self.mini_data[offset : offset + _MINI_SECTOR_SIZE]
                mini_pieces.append(piece)
                have += len(piece)
                if have >= budget:
                    break
            extent = len(mini_pieces) * _MINI_SECTOR_SIZE if padded else size
            return b"".join(mini_pieces)[:extent]

        def fat_step(sector_id: int) -> int:
            if sector_id < len(self.fat):
                return self.fat[sector_id]
            return _ENDOFCHAIN

        sector_pieces: list[bytes] = []
        have = 0
        for sector_id in self._unique_chain(start_sector, fat_step):
            offset = self._sector_offset(sector_id)
            if offset < 0:
                raise ValueError("sector_out_of_window")
            piece = self.window[offset : offset + self.sector_size]
            sector_pieces.append(piece)
            have += len(piece)
            if have >= budget:
                break
        extent = len(sector_pieces) * self.sector_size if padded else size
        return b"".join(sector_pieces)[:extent]

    def read(self, logical: str) -> bytes | None:
        """Read one logical database stream, bounded and loop-checked.

        A missing entry — or one the directory declares with a zero size,
        i.e. no body at all — is ``None``: absent, never "present and
        empty", so callers report honest absence.
        """
        entry = self._stream_entry(logical)
        if entry is None:
            return None
        _name, _otype, start_sector, size = entry
        if size == 0:
            return None
        cap = _READER_CAPS.get(logical)
        if cap is None or size > cap:
            raise ValueError(f"{logical}_over_budget")
        if size > len(self.window):
            raise ValueError(f"{logical}_over_budget")
        return self._read_body(start_sector, size, cap=cap)


def _decode_pool(pool: bytes, data: bytes) -> tuple[list[bytes], int]:
    """Parse ``_StringPool``/``_StringData`` into raw indexed byte strings.

    Returns ``(raw bytes by 1-based index, codepage)``; the long-refs flag
    (``0x80000000``) is honestly refused rather than mis-parsed.
    """
    if len(pool) < 4:
        raise ValueError("string_pool_too_short")
    codepage_field = struct.unpack_from("<I", pool, 0)[0]
    if codepage_field & 0x80000000:
        raise LookupError("long_string_refs")
    codepage = codepage_field & 0x7FFFFFFF
    refs: list[bytes] = []
    poff, doff = 4, 0
    while poff + 4 <= len(pool):
        length, refcount = struct.unpack_from("<HH", pool, poff)
        poff += 4
        if length == 0 and refcount != 0:
            if poff + 4 > len(pool):
                raise ValueError("string_pool_entry_truncated")
            length = struct.unpack_from("<I", pool, poff)[0]
            poff += 4
        if doff + length > len(data):
            raise ValueError("string_data_exhausted")
        refs.append(data[doff : doff + length])
        doff += length
        if len(refs) >= _MAX_STRING_REFS:
            raise ValueError("string_refs_over_budget")
    return refs, codepage


def _decoder_for(codepage: int):
    """Strict byte decoder for the database's declared codepage, or ``None``."""
    if codepage == 65001:
        return lambda raw: raw.decode("utf-8")
    try:
        codecs.lookup(f"cp{codepage}")
    except LookupError:
        return None

    def decode(raw: bytes) -> str:
        return raw.decode(f"cp{codepage}")

    return decode


def _property_schema(strings: list[str], blocks: list[list[int]]) -> list[str]:
    """Validate the ``Property`` table's schema from real ``_Columns`` rows.

    The metadata's own column order is ``(Table, Number, Name, Type)``.
    Exactly two string-typed columns (``0x800``) named ``Property`` and
    ``Value`` must appear, in numeric order ``(1, 2)`` — otherwise refuse
    instead of improvising.
    """
    property_rows: list[tuple[int, int, int]] = []
    for row_tuple in zip(*blocks):
        table_id, number, name_id, col_type = row_tuple
        if not (1 <= table_id <= len(strings)):
            continue
        if strings[table_id - 1].lower() != "property":
            continue
        if not (1 <= name_id <= len(strings)):
            continue
        property_rows.append((number, name_id, col_type))
    if len(property_rows) != 2:
        raise ValueError("property_table_column_count")
    ordered = sorted(property_rows, key=lambda row: row[0] & _COL_NUMBER_MASK)
    names: list[str] = []
    for expected, (number, name_id, col_type) in enumerate(ordered, start=1):
        if (number & _COL_NUMBER_MASK) != expected:
            raise ValueError("property_table_column_numbers")
        if not (col_type & _COL_STRING_BIT):
            raise ValueError("property_table_column_type")
        names.append(strings[name_id - 1].lower())
    return names


def _open_database(
    window: bytes,
) -> tuple[
    _BoundedCfbReader | None,
    dict[str, bytes] | None,
    list[str] | None,
    PackageProperties | None,
]:
    """Read the shared streams and pooled strings for one decode attempt.

    Every failure mode here is shared by both decoders, so the error is
    reported as the same honest ``PackageProperties`` the Property path
    always gave — and the File-table result mirrors its status.
    """
    payloads: dict[str, bytes] = {}
    try:
        reader = _BoundedCfbReader(window)
        for logical in _REQUIRED_STREAMS:
            payload = reader.read(logical)
            if payload is None:
                return None, None, None, PackageProperties(
                    attempted=True,
                    decoded=False,
                    status="streams_absent",
                    detail=f"missing:{logical}",
                )
            payloads[logical] = payload
    except ValueError as exc:
        detail = str(exc) or exc.__class__.__name__
        return None, None, None, PackageProperties(
            attempted=True,
            decoded=False,
            status="limit_exceeded" if "over_budget" in detail else "unreadable",
            detail=detail,
        )

    try:
        refs, codepage = _decode_pool(payloads["_stringpool"], payloads["_stringdata"])
    except LookupError:
        return None, None, None, PackageProperties(
            attempted=True,
            decoded=False,
            status="refs_too_wide",
            detail="long_string_refs",
        )
    except ValueError as exc:
        return None, None, None, PackageProperties(
            attempted=True, decoded=False, status="unreadable", detail=str(exc)
        )
    decoder = _decoder_for(codepage)
    if decoder is None:
        return None, None, None, PackageProperties(
            attempted=True,
            decoded=False,
            status="codepage_unsupported",
            detail=hex(codepage),
        )
    strings: list[str] = []
    for raw in refs:
        try:
            strings.append(decoder(raw))
        except UnicodeDecodeError:
            return None, None, None, PackageProperties(
                attempted=True,
                decoded=False,
                status="unreadable",
                detail="string_decode_failed",
            )
    return reader, payloads, strings, None


def _decode_properties(payloads: dict[str, bytes], strings: list[str]) -> PackageProperties:
    """Decode the allowlisted product properties from opened database streams."""
    columns_payload = payloads["_columns"]
    rows = len(columns_payload) // 8
    if len(columns_payload) % 8 or rows == 0:
        return PackageProperties(
            attempted=True,
            decoded=False,
            status="unreadable",
            detail="column_rows_misaligned",
        )
    blocks = [
        list(struct.unpack_from(f"<{rows}H", columns_payload, index * 2 * rows))
        for index in range(4)
    ]
    try:
        names = _property_schema(strings, blocks)
    except ValueError as exc:
        return PackageProperties(
            attempted=True,
            decoded=False,
            status="schema_unsupported" if "property_table" in str(exc) else "unreadable",
            detail=str(exc),
        )
    if names != ["property", "value"]:
        return PackageProperties(
            attempted=True,
            decoded=False,
            status="schema_unsupported",
            detail="+".join(names),
        )

    property_payload = payloads["property"]
    if len(property_payload) % 4:
        return PackageProperties(
            attempted=True,
            decoded=False,
            status="unreadable",
            detail="property_rows_misaligned",
        )
    row_count = len(property_payload) // 4
    if row_count > _MAX_PROPERTY_ROWS:
        return PackageProperties(
            attempted=True,
            decoded=False,
            status="limit_exceeded",
            detail=f"property_rows:{row_count}>{_MAX_PROPERTY_ROWS}",
        )
    key_ids = list(struct.unpack_from(f"<{row_count}H", property_payload, 0))
    value_ids = list(
        struct.unpack_from(f"<{row_count}H", property_payload, 2 * row_count)
    )
    wanted = {name.lower(): name for name in PROPERTIES_COLUMN_NAMES}
    decoded: list[tuple[str, str]] = []
    for key_id, value_id in zip(key_ids, value_ids):
        if not (1 <= key_id <= len(strings) and 1 <= value_id <= len(strings)):
            return PackageProperties(
                attempted=True,
                decoded=False,
                status="unreadable",
                detail="property_refs_out_of_range",
            )
        key = strings[key_id - 1]
        logical = wanted.get(key.lower())
        if logical and all(existing != logical for existing, _v in decoded):
            decoded.append((logical, _sanitize(strings[value_id - 1])))
    order_of = {name: index for index, name in enumerate(wanted.values())}
    properties = {
        name: value
        for name, value in sorted(decoded, key=lambda pair: order_of[pair[0]])
    }
    return PackageProperties(
        attempted=True,
        decoded=True,
        status="decoded",
        properties=properties,
        read_streams=list(_REQUIRED_STREAMS),
    )


def _table_schema(
    strings: list[str], blocks: list[list[int]], table_name: str
) -> list[tuple[str, int, bool]]:
    """Validated ``(name, byte width, is_string)`` columns in number order.

    The real ``_Columns`` metadata is the only authority for table layouts:
    a table is never decoded at a hard-coded position. A numeric column's
    type low byte is its cell byte width (2 or 4); string cells are always
    2-byte pool refs in the ref-width mode this decoder supports.
    """
    collected: list[tuple[int, str, int]] = []
    for row_tuple in zip(*blocks):
        table_id, number, name_id, col_type = row_tuple
        if not (1 <= table_id <= len(strings)):
            continue
        if strings[table_id - 1].lower() != table_name:
            continue
        if not (1 <= name_id <= len(strings)):
            continue
        collected.append(
            (number & _COL_NUMBER_MASK, strings[name_id - 1].lower(), col_type)
        )
    if not collected:
        raise ValueError(f"{table_name}:no_columns")
    if len(collected) > _MAX_SCHEMA_COLUMNS:
        raise ValueError(f"{table_name}:too_many_columns")
    collected.sort(key=lambda row: row[0])
    columns: list[tuple[str, int, bool]] = []
    for expected, (number, col_name, col_type) in enumerate(collected, start=1):
        if number != expected:
            raise ValueError(f"{table_name}:column_numbers")
        if not col_name:
            raise ValueError(f"{table_name}:{expected}:no_column_name")
        if col_type & _COL_STRING_BIT:
            columns.append((col_name, 2, True))
        else:
            width = col_type & 0xFF
            if width not in (2, 4):
                raise ValueError(f"{table_name}:column_type:{col_type:#x}")
            columns.append((col_name, width, False))
    if len({name for name, _w, _s in columns}) != len(columns):
        raise ValueError(f"{table_name}:duplicate_columns")
    return columns


def _decode_table_cells(
    payload: bytes, columns: list[tuple[str, int, bool]]
) -> tuple[int, dict[str, list[int]]]:
    """Aligned per-column integer cells of one column-major table stream.

    Returns ``(row count, cells by column name)``; anything not an exact
    multiple of the validated row width is ``table_rows_misaligned`` — a
    truncated stream is refused, never half-guessed.
    """
    row_width = sum(width for _name, width, _is in columns)
    rows = len(payload) // row_width
    if len(payload) % row_width:
        raise ValueError("table_rows_misaligned")
    cells: dict[str, list[int]] = {}
    offset = 0
    for name, width, _is in columns:
        fmt = f"<{rows}{'I' if width == 4 else 'H'}"
        cells[name] = list(struct.unpack_from(fmt, payload, offset * rows))
        offset += width
    return rows, cells


def _int_cell(raw: int, width: int) -> int | None:
    """One integer cell: XOR-debiased by the format, raw ``0`` is null."""
    if raw == 0:
        return None
    return raw ^ (0x80000000 if width == 4 else 0x8000)


def _string_cell(raw: int, strings: list[str]) -> str | None:
    """One string cell: pool reference, raw ``0`` is null."""
    if raw == 0:
        return None
    if not 1 <= raw <= len(strings):
        raise ValueError("cell_ref_out_of_range")
    return strings[raw - 1]


def _decode_component_table(
    reader: _BoundedCfbReader,
    strings: list[str],
    blocks: list[list[int]],
    declared: set[str] | None = None,
    directory_keys: dict[str, int] | None = None,
) -> tuple[
    set[str],
    tuple[str, str | None, int, int, bool],
    dict[str, object],
    dict[str, int],
]:
    """Decode the Component names the File rows cross-check against.

    Returns ``(name set, (status, detail, rows_read, rows_decoded,
    rows_truncated), Component.Directory_ relationship aggregates,
    internal Component key fold-counts)``.
    Never friendly-named for reporting: names, directory references and
    key counts are relationship-only data and are never exposed in any
    payload. The Directory_ relationships are aggregate counts only,
    resolved casefolded against the validated Directory inventory; no
    component identifier or directory identifier ever leaves this
    module. The fold-count map backs duplicate-Component-key ambiguity
    detection for the FeatureComponents decoder.
    """
    relationship: dict[str, object] = {
        "status": "unchecked",
        "detail": None,
        "rows_inspected": 0,
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "absent": 0,
        "invalid": 0,
        "unavailable": 0,
        "inventory_complete": False,
    }
    try:
        payload = reader.read("component")
    except ValueError as exc:
        detail = str(exc) or exc.__class__.__name__
        status = "limit_exceeded" if "over_budget" in detail else "unreadable"
        return set(), (status, detail, 0, 0, False), relationship, {}
    declared_empty = False
    if payload is None or not payload:
        if declared is not None and "component" in declared:
            declared_empty = True
        else:
            return set(), ("absent", None, 0, 0, False), relationship, {}
    try:
        columns = _table_schema(strings, blocks, "component")
    except ValueError as exc:
        return set(), ("schema_unsupported", str(exc), 0, 0, False), relationship, {}
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "component" not in widths or not widths["component"][1]:
        return set(), (
            "schema_unsupported",
            "component:component_column_missing_or_not_string",
            0,
            0,
            False,
        ), relationship, {}
    if "directory_" in widths and not widths["directory_"][1]:
        relationship["status"] = "unavailable"
        relationship["detail"] = "component:directory_column_not_string"
    elif "directory_" not in widths:
        relationship["status"] = "unavailable"
        relationship["detail"] = "component:directory_column_missing"
    if declared_empty:
        # reachable only after the Component name column and Directory_
        # typing validated: zero declared rows are a vacuously complete
        # relationship (a bad Directory_ column keeps "unavailable")
        if relationship["status"] == "unchecked":
            relationship["status"] = "complete"
            relationship["inventory_complete"] = True
        return set(), ("empty", None, 0, 0, False), relationship, {}
    try:
        rows, cells = _decode_table_cells(payload, columns)
    except ValueError as exc:
        return set(), ("unreadable", str(exc), 0, 0, False), relationship, {}
    truncated = rows > _MAX_COMPONENT_ROWS
    retained: set[str] = set()
    key_counts: dict[str, int] = {}
    decoded_rows = 0
    directory_refs = cells.get("directory_")
    if (
        directory_keys is None
        or directory_refs is None
        or not widths["directory_"][1]
    ):
        relationship["status"] = "unavailable"
        if relationship["detail"] is None:
            relationship["detail"] = "directory_inventory_unusable"
        if directory_refs is not None and widths["directory_"][1]:
            # a usable schema but an unusable inventory: every decoded
            # reference is counted, none can be classified
            processed_rows = min(rows, _MAX_COMPONENT_ROWS)
            relationship["rows_inspected"] = processed_rows
            for ref in directory_refs[:processed_rows]:
                try:
                    text = _string_cell(ref, strings)
                except ValueError:
                    relationship["invalid"] = int(relationship["invalid"]) + 1
                    continue
                if text is None:
                    relationship["absent"] = int(relationship["absent"]) + 1
                else:
                    relationship["unavailable"] = int(
                        relationship["unavailable"]
                    ) + 1
    else:
        processed_rows = min(rows, _MAX_COMPONENT_ROWS)
        relationship["rows_inspected"] = processed_rows
        relationship["status"] = "partial" if truncated else "complete"
        relationship["inventory_complete"] = not truncated
        for ref in directory_refs[:processed_rows]:
            try:
                text = _string_cell(ref, strings)
            except ValueError:
                relationship["invalid"] = int(relationship["invalid"]) + 1
                continue
            if text is None:
                relationship["absent"] = int(relationship["absent"]) + 1
                continue
            occurrences = directory_keys.get(text.casefold(), 0)
            if occurrences == 1:
                relationship["resolved"] = int(relationship["resolved"]) + 1
            elif occurrences > 1:
                relationship["ambiguous"] = int(relationship["ambiguous"]) + 1
            else:
                relationship["unresolved"] = int(relationship["unresolved"]) + 1
    for ref in cells["component"][: _MAX_COMPONENT_ROWS if truncated else None]:
        try:
            name = _string_cell(ref, strings)
        except ValueError:
            continue
        if name is not None:
            retained.add(name)
            decoded_rows += 1
            folded = name.casefold()
            key_counts[folded] = key_counts.get(folded, 0) + 1
    return (
        retained,
        ("decoded", None, rows, decoded_rows, truncated),
        relationship,
        key_counts,
    )


def _directory_stream_names(reader: _BoundedCfbReader) -> set[str]:
    """Casefolded names of every stream entry in the CFB directory.

    One pass over the already-cached directory entries; used only for the
    bounded structural comparison of declared embedded-cabinet names —
    an observation, never proof of payload validity or existence of content.
    """
    return {
        decode_stream_name(name)[1].casefold()
        for name, object_type, _start, _size in reader._read_cached()
        if object_type == 2
    }


def _decode_media_table(
    reader: _BoundedCfbReader, strings: list[str], blocks: list[list[int]]
) -> MediaInventory:
    """Decode the bounded Media table and its cabinet references.

    Only ``DiskId``, ``LastSequence`` and ``Cabinet`` are decoded —
    ``DiskPrompt``, ``VolumeLabel`` and ``Source`` are deliberately never
    exposed. Sequence boundaries are validated (unique non-null DiskIds,
    strictly increasing non-null LastSequence by DiskId) before any
    mapping: contradictions are reported, never sorted away.
    """
    media = MediaInventory(attempted=True, decoded=False, status="decoded")
    try:
        payload = reader.read("media")
    except ValueError as exc:
        detail = str(exc) or exc.__class__.__name__
        media.status = "limit_exceeded" if "over_budget" in detail else "unreadable"
        media.detail = detail
        return media
    if payload is None:
        media.status = "media_table_absent"
        return media
    try:
        columns = _table_schema(strings, blocks, "media")
    except ValueError as exc:
        media.status = "schema_unsupported"
        media.detail = str(exc)
        return media
    widths = {name: (width, is_str) for name, width, is_str in columns}
    for required, is_string in (
        ("diskid", False),
        ("lastsequence", False),
        ("cabinet", True),
    ):
        if required not in widths or widths[required][1] is not is_string:
            media.status = "schema_unsupported"
            media.detail = f"media:{required}_column_missing_or_not_type"
            return media

    try:
        rows, cells = _decode_table_cells(payload, columns)
    except ValueError as exc:
        media.status = "unreadable"
        media.detail = str(exc)
        return media
    media.rows_read = rows
    if rows > _MAX_MEDIA_ROWS:
        media.rows_truncated = True
    processed = min(rows, _MAX_MEDIA_ROWS)

    disk_cells = cells["diskid"]
    sequence_cells = cells["lastsequence"]
    cabinet_cells = cells["cabinet"]
    directory_names = _directory_stream_names(reader)
    boundaries: list[tuple[int, int, int]] = []
    counts: dict[str, int] = {}
    entries: list[dict[str, object]] = []
    for row_index in range(processed):
        disk_id = _int_cell(disk_cells[row_index], widths["diskid"][0])
        if disk_id is None:
            # DiskId is the Media table's primary key: unusable row.
            media.rows_invalid += 1
            continue
        last_sequence = _int_cell(sequence_cells[row_index], widths["lastsequence"][0])
        cabinet_ok = True
        try:
            cabinet_raw: str | None = _string_cell(
                cabinet_cells[row_index], strings
            )
        except ValueError:
            cabinet_ok = False
            cabinet_raw = None
        cabinet_state = "absent"
        reference: object = None
        stream_state: str | None = None
        if cabinet_ok and cabinet_raw is not None:
            if cabinet_raw.startswith("#"):
                # The database's own embedded-cabinet declaration marker.
                cabinet_state = "embedded"
                reference = _sanitize_text(
                    cabinet_raw[1:], _MAX_CABINET_NAME_LENGTH
                )
                if not reference:
                    stream_state = "unknown"
                    media.embedded_stream_unknown += 1
                elif reference.casefold() in directory_names:
                    stream_state = "present"
                    media.embedded_stream_present += 1
                else:
                    stream_state = "absent"
                    media.embedded_stream_absent += 1
            else:
                cabinet_state = "external"
                reference = _sanitize_text(cabinet_raw, _MAX_CABINET_NAME_LENGTH)
        elif not cabinet_ok:
            cabinet_state = "unknown"
        counts[cabinet_state] = counts.get(cabinet_state, 0) + 1
        entry: dict[str, object] = {
            "disk_id": disk_id,
            "last_sequence": last_sequence,
            "sequence_start": None,  # patched when the mapping validates
            "cabinet_reference_type": cabinet_state,
            "cabinet_reference": reference,
            "cabinet_stream_entry": stream_state,
        }
        media.rows_decoded += 1
        if len(entries) < _MAX_MEDIA_ENTRIES:
            entries.append(entry)
        else:
            media.entries_truncated = True
        boundaries.append((row_index, disk_id, last_sequence))

    media.entries = entries
    media.cabinet_types = counts
    media.decoded = True

    # ---- boundary validation: contradictions reported, not sorted away ----
    detail = None
    disk_ids = [disk_id for _i, disk_id, _last in boundaries]
    if len(set(disk_ids)) != len(disk_ids):
        detail = "media_diskid_duplicate"
    elif any(last is None for _i, _d, last in boundaries):
        detail = "media_lastsequence_null"
    ordered_by_disk = sorted(boundaries, key=lambda boundary: boundary[1])
    sequence_list = [last for _i, _d, last in ordered_by_disk]
    if any(last is not None and last <= 0 for _i, _d, last in boundaries):
        detail = detail or "media_lastsequence_not_positive"
    for previous, current in zip(sequence_list, sequence_list[1:]):
        if current is None or previous is None:
            continue
        if current < previous:
            detail = detail or "media_sequence_not_increasing"
            break
        if current == previous:
            detail = detail or "media_sequence_duplicate"
            break
    if detail:
        media.boundaries = []
        media.boundaries_valid = False
        media.mapping_detail = detail
        return media
    media.boundaries = [
        boundary for boundary in boundaries if boundary[2] is not None
    ]
    media.boundaries_valid = bool(media.boundaries)
    return media


def _apply_media_mapping(
    media: MediaInventory,
    decoded_sequences: list[int | None],
    rows_truncated: bool,
    sequences_available: bool = True,
) -> None:
    """Assign validated ``File.Sequence`` values to media boundaries.

    MSI media semantics: a file belongs to the first DiskId (in validated
    ascending-boundary order) whose ``LastSequence`` >= the file's
    ``Sequence``; ranges are ``(previous boundary, this boundary]``. Any
    unusable data leaves the mapping honestly ``unavailable`` — files are
    then all reported unassigned, not guessed onto a cabinet.
    """
    if not media.boundaries_valid or not sequences_available:
        media.mapping_status = "unavailable"
        media.unmapped_file_count = len(decoded_sequences)
        return
    ordered = sorted(media.boundaries, key=lambda boundary: boundary[1])
    last_sequences = [last for _i, _d, last in ordered]
    per_boundary = [0] * len(ordered)
    # first usable boundary starts at sequence 1 (files with sequence
    # <= the first boundary belong to the first media record)
    starts = [1] + [last + 1 for last in last_sequences[:-1]]
    mapped = 0
    unassigned = 0
    for sequence in decoded_sequences:
        if sequence is None or sequence <= 0:
            unassigned += 1
            continue
        index = bisect.bisect_left(last_sequences, sequence)
        if index == len(ordered):
            unassigned += 1
            continue
        per_boundary[index] += 1
        mapped += 1
    media.mapped_file_count = mapped
    media.unmapped_file_count = unassigned
    truncated = rows_truncated or media.rows_truncated
    media.mapping_status = "partial" if truncated else "mapped"
    media.mapping_complete = not truncated
    for position, (row_index, _disk_id, _last) in enumerate(ordered):
        entry = media.entries[row_index] if row_index < len(media.entries) else None
        if entry is not None:
            entry["sequence_start"] = starts[position]
            entry["mapped_file_count"] = per_boundary[position]


#: Union of every documented Type option bit beyond the 6-bit basic type
#: (Microsoft Learn custom-action option pages + the msidefs.h
#: enumeration). Anything outside this set decodes but is reported as an
#: unknown option bit — never interpreted.
_CA_DOCUMENTED_OPTION_MASK = (
    0x0040  # msidbCustomActionTypeContinue
    | 0x0080  # msidbCustomActionTypeAsync
    | 0x0100  # msidbCustomActionTypeRollback / FirstSequence
    | 0x0200  # msidbCustomActionTypeCommit / OncePerProcess
    | 0x0400  # msidbCustomActionTypeInScript
    | 0x0800  # msidbCustomActionTypeNoImpersonate
    | 0x1000  # msidbCustomActionType64BitScript
    | 0x2000  # msidbCustomActionTypeHideTarget
    | 0x4000  # msidbCustomActionTypeTSAware
    | 0x8000  # msidbCustomActionTypePatchUninstall
)


def _custom_action_semantics(
    type_value: int,
) -> tuple[str, str, dict[str, object]]:
    """Classify a decoded Type value from documented MSI semantics only.

    The 6-bit basic type maps to a source/target category only when
    Microsoft's CustomAction-table summary lists it; everything else stays
    ``unknown``. The ``0x100``/``0x200`` bits mean Rollback/Commit only
    within an in-script (deferred) action and FirstSequence/
    OncePerProcess otherwise — both readings are documented, so the
    context decides them.
    """
    base = type_value & 0x3F
    if base in CUSTOM_ACTION_BASE_TYPES:
        source_category, target_category = CUSTOM_ACTION_BASE_TYPES[base]
    else:
        source_category = target_category = "unknown"
    in_script = bool(type_value & 0x0400)
    first_sequence = bool(type_value & 0x0100)
    once_per_process = bool(type_value & 0x0200)
    if not in_script:
        scheduling = (
            "unknown"
            if first_sequence and once_per_process  # ClientRepeat is a
            # combined value, but its semantics overlap those of two
            # independent flags — reported, not guessed.
            else "once_per_process"
            if once_per_process
            else "first_sequence"
            if first_sequence
            else "immediate"
        )
    elif first_sequence and once_per_process:
        scheduling = "unknown"
    elif first_sequence:
        scheduling = "rollback"
    elif once_per_process:
        scheduling = "commit"
    else:
        scheduling = "deferred"
    is_script = base in _SCRIPT_BASE_TYPES
    semantics: dict[str, object] = {
        "scheduling": scheduling,
        "system_context": bool(type_value & 0x0800)
        if in_script
        else None,  # ICE68: only meaningful with deferred execution
        "asynchronous_return": bool(type_value & 0x0080)
        if not in_script
        else None,  # documented as unusable with script actions
        "continue_on_error": bool(type_value & 0x0040),
        "hide_target": bool(type_value & 0x2000),
        "terminal_server_aware": bool(type_value & 0x4000)
        if in_script
        else None,  # documented as an in-script-only attribute
        "64_bit_script": bool(type_value & 0x1000) if is_script else None,
        "patch_uninstall": bool(type_value & 0x8000),
        "unknown_option_bits": bool(
            type_value & ~(0x00003F | _CA_DOCUMENTED_OPTION_MASK)
        ),
    }
    return source_category, target_category, semantics


def _decode_one_sequence_table(
    reader: _BoundedCfbReader,
    strings: list[str],
    blocks: list[list[int]],
    logical: str,
) -> dict[str, object]:
    """Decode one bounded installation-sequence table.

    Condition expressions are never decoded or exposed — only whether a
    condition cell exists, is empty, or could not be decoded. Row and
    sample caps mirror the File/Media inventories.
    """
    report: dict[str, object] = {
        "status": "decoded",
        "detail": None,
        "rows_read": 0,
        "rows_decoded": 0,
        "rows_invalid": 0,
        "rows_truncated": False,
        "rows": [],
        "rows_truncated_sample": False,
        "duplicate_action_rows": 0,
        "actions": [],  # internals: (folded name, sequence) — never serialized
    }
    try:
        payload = reader.read(logical)
    except ValueError as exc:
        detail = str(exc) or exc.__class__.__name__
        report["status"] = (
            "limit_exceeded" if "over_budget" in detail else "unreadable"
        )
        report["detail"] = detail
        return report
    if payload is None:
        report["status"] = "sequence_table_absent"
        return report
    try:
        columns = _table_schema(strings, blocks, logical)
    except ValueError as exc:
        report["status"] = "schema_unsupported"
        report["detail"] = str(exc)
        return report
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "action" not in widths or not widths["action"][1]:
        report["status"] = "schema_unsupported"
        report["detail"] = f"{logical}:action_column_missing_or_not_string"
        return report
    if "sequence" not in widths or widths["sequence"][1]:
        report["status"] = "schema_unsupported"
        report["detail"] = f"{logical}:sequence_column_missing_or_not_integer"
        return report
    if "condition" in widths and not widths["condition"][1]:
        report["status"] = "schema_unsupported"
        report["detail"] = f"{logical}:condition_column_not_string"
        return report
    try:
        rows, cells = _decode_table_cells(payload, columns)
    except ValueError as exc:
        report["status"] = "unreadable"
        report["detail"] = str(exc)
        return report
    report["rows_read"] = rows
    if rows > _MAX_SEQUENCE_ROWS:
        report["rows_truncated"] = True
    processed = min(rows, _MAX_SEQUENCE_ROWS)
    action_cells = cells["action"]
    sequence_cells = cells["sequence"]
    sequence_width = widths["sequence"][0]
    condition_cells = cells.get("condition")
    seen: set[str] = set()
    for row_index in range(processed):
        try:
            action_text = _string_cell(action_cells[row_index], strings)
        except ValueError:
            report["rows_invalid"] += 1  # Action is the primary key
            continue
        sequence_number = _int_cell(sequence_cells[row_index], sequence_width)
        if condition_cells is None:
            condition_status: str | None = None
        else:
            condition_status = "absent"
            try:
                condition_text = _string_cell(
                    condition_cells[row_index], strings
                )
            except ValueError:
                condition_status = "unavailable"
            else:
                if condition_text is not None:
                    condition_status = "present_not_evaluated"
        folded = action_text.casefold()
        if folded in seen:
            report["duplicate_action_rows"] += 1
        else:
            seen.add(folded)
        report["rows_decoded"] += 1
        if len(report["rows"]) < _MAX_SEQUENCE_ENTRIES:
            report["rows"].append(
                {
                    "action": _sanitize_text(action_text, _MAX_ACTION_ID_LENGTH),
                    "sequence": sequence_number,
                    "condition_status": condition_status,
                }
            )
        else:
            report["rows_truncated_sample"] = True
        report["actions"].append((folded, sequence_number))
    return report


def _column_blocks(
    payloads: dict[str, bytes],
) -> list[list[int]] | None:
    """The four `_Columns` block arrays, or None when misaligned/empty."""
    columns_payload = payloads["_columns"]
    rows = len(columns_payload) // 8
    if len(columns_payload) % 8 or rows == 0:
        return None
    return [
        list(struct.unpack_from(f"<{rows}H", columns_payload, index * 2 * rows))
        for index in range(4)
    ]


def _declared_tables(
    reader: _BoundedCfbReader, strings: list[str]
) -> set[str] | None:
    """Decode the ``_Tables`` catalog: casefolded declared logical tables.

    ``_Tables`` is the database's own inventory of logical tables — its
    ``_Columns`` metadata deliberately does not describe the catalog, so
    this reader validates its documented single string-reference column
    directly: one ``i2`` pool reference per row, correct pool ids only
    (any out-of-range reference into a bounded budget makes the whole
    view unreliable). ``None`` means the catalog is absent, oversized or
    inconsistent, in which case callers fall back to the established
    stream-presence convention instead of claiming declared truth.
    """
    try:
        payload = reader.read("_tables")
    except ValueError:
        return None
    if payload is None or not payload or len(payload) % 2:
        return None
    if len(payload) > _MAX_TABLES_CATALOG_BYTES:
        return None
    rows = len(payload) // 2
    if rows > _MAX_TABLES_CATALOG_ROWS:
        return None
    declared: set[str] = set()
    for raw in struct.unpack_from(f"<{rows}H", payload):
        if raw == 0:
            continue
        if not 1 <= raw <= len(strings):
            return None
        declared.add(strings[raw - 1].casefold())
    return declared


def _table_stream_status(
    reader: _BoundedCfbReader,
    logical: str,
    declared: set[str] | None = None,
) -> tuple[str, str | None, bytes | None]:
    """One capped stream read with the honest absent/empty/refusal statuses.

    Without a readable ``_Tables`` catalog (``declared`` is ``None``) the
    established zero-size-stream convention applies unchanged: a missing
    stream means "absent". With a validated catalog, a table the
    database itself declares but that carries no physical row stream is
    honestly reported ``empty`` — declared existence, never fabricated
    rows and never confused with absence.
    """
    try:
        payload = reader.read(logical)
    except ValueError as exc:
        detail = str(exc) or exc.__class__.__name__
        status = "limit_exceeded" if "over_budget" in detail else "unreadable"
        return status, detail, None
    if payload is None or not payload:
        if declared is not None and logical in declared:
            return "empty", None, None
        return "absent", None, None
    return "present", None, payload


def _decode_launch_conditions(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
) -> LaunchConditionInventory:
    """Decode the bounded LaunchCondition table.

    Condition expressions are never exposed or evaluated — only presence,
    a sanitized bounded length and the sanitized user-facing description
    (inert text). Internal representations of expressions stay local.
    """
    inventory = LaunchConditionInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(status: str, detail: str | None = None) -> LaunchConditionInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    blocks = _column_blocks(payloads)
    if blocks is None:
        return fail("unreadable", "column_rows_misaligned")
    stream_status, stream_detail, payload = _table_stream_status(
        reader, "launchcondition"
    )
    if stream_status == "absent":
        return fail("launch_condition_table_absent")
    if stream_status != "present":
        return fail(stream_status, stream_detail)
    try:
        columns = _table_schema(strings, blocks, "launchcondition")
    except ValueError as exc:
        return fail("schema_unsupported", str(exc))
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "condition" not in widths or not widths["condition"][1]:
        return fail(
            "schema_unsupported",
            "launchcondition:condition_column_missing_or_not_string",
        )
    if "description" in widths and not widths["description"][1]:
        return fail(
            "schema_unsupported", "launchcondition:description_column_not_string"
        )
    try:
        rows, cells = _decode_table_cells(payload, columns)
    except ValueError as exc:
        return fail("unreadable", str(exc))
    inventory.rows_read = rows
    if rows > _MAX_LAUNCH_CONDITION_ROWS:
        inventory.rows_truncated = True
    processed = min(rows, _MAX_LAUNCH_CONDITION_ROWS)
    condition_cells = cells["condition"]
    description_cells = cells.get("description")
    has_description = "description" in widths
    seen_conditions: set[str] = set()
    for row_index in range(processed):
        try:
            condition_text = _string_cell(condition_cells[row_index], strings)
        except ValueError:
            inventory.rows_invalid += 1  # Condition is the primary key
            continue
        if condition_text is None:
            inventory.rows_invalid += 1  # Condition is required (non-null)
            continue
        if condition_text == "":
            condition_status: str | None = "empty"
            condition_length: int | None = 0
            folded: str | None = None
        else:
            condition_status = "present"
            condition_length = min(
                len(condition_text), _MAX_CONDITION_LENGTH_REPORT
            )
            folded = condition_text.casefold()
        if folded is not None and folded in seen_conditions:
            inventory.duplicate_condition_rows += 1
        elif folded is not None:
            seen_conditions.add(folded)
        description: str | None = None
        description_status: str | None
        if not has_description:
            description_status = None
        else:
            try:
                raw_description = _string_cell(
                    description_cells[row_index], strings
                )
            except ValueError:
                inventory.descriptions_unavailable += 1
                description_status = "unavailable"
            else:
                if raw_description is None:
                    inventory.descriptions_absent += 1
                    description_status = "absent"
                else:
                    description = _sanitize_text(
                        raw_description, _MAX_DESCRIPTION_LENGTH
                    )
                    description_status = "decoded"
                    inventory.descriptions_valid += 1
        inventory.rows_decoded += 1
        if len(inventory.entries) < _MAX_LAUNCH_CONDITION_ENTRIES:
            inventory.entries.append(
                {
                    "condition_status": condition_status,
                    "condition_length": condition_length,
                    "description_status": description_status,
                    "description": description,
                }
            )
        else:
            inventory.entries_truncated = True
    inventory.decoded = True
    return inventory


def _parse_upgrade_languages(
    raw: str,
) -> tuple[str, list[int] | None, int | None, bool]:
    """Documented Upgrade.Language semantics: numeric LANGIDs, comma list."""
    if raw == "":
        return "absent", None, None, False
    tokens = raw.split(",")
    if len(tokens) > _MAX_LANGUAGE_TOKENS:
        return "malformed", None, None, False
    parsed: list[int] = []
    for token in tokens:
        token = token.strip()
        if not token.isdigit() or not 0 <= int(token) <= 0xFFFF:
            return "malformed", None, None, False
        parsed.append(int(token))
    count = len(parsed)
    truncated = count > _MAX_LANGUAGE_ENTRIES
    return "present", parsed[:_MAX_LANGUAGE_ENTRIES], count, truncated


def _decode_upgrade(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
) -> UpgradeInventory:
    """Decode the bounded Upgrade table (upgrade-detection declarations).

    UpgradeCode GUIDs are validated against the documented shape, version
    bounds are returned as sanitized declared text, Attributes bits are
    decomposed only where the Microsoft Learn Upgrade-table page
    establishes the meaning, Language is parsed as the documented numeric
    LANGID list, Remove is described by presence and a bounded entry
    count, and ActionProperty is validated against the documented
    Identifier shape before exposure. No upgrade is ever performed,
    predicted, verified against installed products, or claimed to occur.
    """
    inventory = UpgradeInventory(attempted=True, decoded=False, status="decoded")

    def fail(status: str, detail: str | None = None) -> UpgradeInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    blocks = _column_blocks(payloads)
    if blocks is None:
        return fail("unreadable", "column_rows_misaligned")
    stream_status, stream_detail, payload = _table_stream_status(reader, "upgrade")
    if stream_status == "absent":
        return fail("upgrade_table_absent")
    if stream_status != "present":
        return fail(stream_status, stream_detail)
    try:
        columns = _table_schema(strings, blocks, "upgrade")
    except ValueError as exc:
        return fail("schema_unsupported", str(exc))
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "upgradecode" not in widths or not widths["upgradecode"][1]:
        return fail(
            "schema_unsupported",
            "upgrade:upgradecode_column_missing_or_not_string",
        )
    if "attributes" not in widths or widths["attributes"][1]:
        return fail(
            "schema_unsupported", "upgrade:attributes_column_missing_or_not_integer"
        )
    for optional in (
        "versionmin",
        "versionmax",
        "language",
        "remove",
        "actionproperty",
    ):
        if optional in widths and not widths[optional][1]:
            return fail(
                "schema_unsupported", f"upgrade:{optional}_column_not_string"
            )
    try:
        rows, cells = _decode_table_cells(payload, columns)
    except ValueError as exc:
        return fail("unreadable", str(exc))
    inventory.rows_read = rows
    if rows > _MAX_UPGRADE_ROWS:
        inventory.rows_truncated = True
    processed = min(rows, _MAX_UPGRADE_ROWS)

    code_cells = cells["upgradecode"]
    attribute_cells = cells["attributes"]
    attribute_width = widths["attributes"][0]
    seen_action_properties: set[str] = set()
    for row_index in range(processed):
        try:
            code_text = _string_cell(code_cells[row_index], strings)
        except ValueError:
            inventory.rows_invalid += 1  # UpgradeCode is the primary key
            continue
        attribute_value = _int_cell(attribute_cells[row_index], attribute_width)
        if code_text is None or attribute_value is None:
            inventory.rows_invalid += 1  # both required (non-null)
            continue
        upgrade_code: str | None
        code_status: str
        if _GUID_PATTERN.match(code_text):
            upgrade_code = _sanitize_text(code_text, _MAX_UPGRADE_CODE_LENGTH)
            code_status = "decoded"
            inventory.upgrade_codes_valid += 1
        else:
            upgrade_code = None  # declared value fails the documented shape
            code_status = "invalid"
            inventory.upgrade_codes_invalid += 1

        def bound_text(
            column: str, _row_index: int = row_index
        ) -> tuple[str | None, str | None]:
            if column not in widths:
                return None, None
            try:
                raw = _string_cell(cells[column][_row_index], strings)
            except ValueError:
                return None, "unavailable"
            if raw is None:
                return None, "absent"
            return _sanitize_text(raw, _MAX_UPGRADE_VALUE_LENGTH), "decoded"

        version_min, version_min_status = bound_text("versionmin")
        version_max, version_max_status = bound_text("versionmax")

        language_status: str | None
        languages: list[int] | None
        language_count: int | None
        languages_truncated = False
        if "language" not in widths:
            language_status = None
            languages = None
            language_count = None
        else:
            try:
                raw_language = _string_cell(cells["language"][row_index], strings)
            except ValueError:
                language_status = "unavailable"
                languages = None
                language_count = None
            else:
                if raw_language is None:
                    language_status = "absent"
                    languages = None
                    language_count = None
                else:
                    (
                        language_status,
                        languages,
                        language_count,
                        languages_truncated,
                    ) = _parse_upgrade_languages(raw_language)

        remove_status: str | None
        remove_count: int | None
        remove_truncated = False
        if "remove" not in widths:
            remove_status = None
            remove_count = None
        else:
            try:
                raw_remove = _string_cell(cells["remove"][row_index], strings)
            except ValueError:
                remove_status = "unavailable"
                remove_count = None
            else:
                if raw_remove is None:
                    remove_status = "all_products"  # documented REMOVE=ALL
                    remove_count = None
                elif raw_remove == "":
                    remove_status = "empty"
                    remove_count = 0
                else:
                    tokens = [t for t in raw_remove.split(",") if t.strip()]
                    if len(tokens) > _MAX_REMOVE_ENTRIES:
                        remove_truncated = True
                    remove_count = len(tokens)
                    remove_status = "present"

        action_property: str | None
        action_property_status: str | None
        if "actionproperty" not in widths:
            action_property = None
            action_property_status = None
        else:
            try:
                raw_property = _string_cell(
                    cells["actionproperty"][row_index], strings
                )
            except ValueError:
                action_property = None
                action_property_status = "unavailable"
            else:
                if raw_property is None:
                    action_property = None
                    action_property_status = "absent"
                elif _IDENTIFIER_PATTERN.match(raw_property):
                    action_property = _sanitize_text(
                        raw_property, _MAX_ACTION_PROPERTY_LENGTH
                    )
                    action_property_status = "decoded"
                    folded_property = raw_property.casefold()
                    if folded_property in seen_action_properties:
                        inventory.duplicate_action_property_rows += 1
                    else:
                        seen_action_properties.add(folded_property)
                else:
                    action_property = None  # fails the documented shape
                    action_property_status = "invalid"

        if version_min is None and version_max is None:
            # documented rule: VersionMin and VersionMax must not both be null
            inventory.rows_missing_both_version_bounds += 1
        if version_min is not None:
            inventory.rows_with_version_min += 1
        if version_max is not None:
            inventory.rows_with_version_max += 1
        unknown_attribute_bits = bool(
            attribute_value & ~_UPGRADE_DOCUMENTED_ATTRIBUTE_MASK
        )
        if unknown_attribute_bits:
            inventory.rows_with_unknown_attribute_bits += 1
        inventory.rows_decoded += 1
        if len(inventory.entries) < _MAX_UPGRADE_ENTRIES:
            inventory.entries.append(
                {
                    "upgrade_code": upgrade_code,
                    "upgrade_code_status": code_status,
                    "version_min": version_min,
                    "version_min_status": version_min_status,
                    "version_max": version_max,
                    "version_max_status": version_max_status,
                    "attributes_value": attribute_value,
                    "attributes_decomposed": {
                        flag: bool(attribute_value & mask)
                        for mask, flag in UPGRADE_ATTRIBUTE_FLAGS
                    },
                    "unknown_attribute_bits": unknown_attribute_bits,
                    "language_status": language_status,
                    "languages": languages,
                    "language_count": language_count,
                    "languages_truncated": languages_truncated,
                    "remove_status": remove_status,
                    "remove_entry_count": remove_count,
                    "remove_entries_truncated": remove_truncated,
                    "action_property": action_property,
                    "action_property_status": action_property_status,
                }
            )
        else:
            inventory.entries_truncated = True
    inventory.decoded = True
    return inventory


def _signed_int_value(value: int, width: int) -> int:
    """Re-sign an XOR-debiased integer cell by its declared width."""
    bits = width * 8
    if bits and value >= 1 << (bits - 1):
        return value - (1 << bits)
    return value


def _registry_root_label(value: int) -> tuple[int, str | None]:
    """Documented Root meanings only; anything else stays unknown."""
    return value, REGISTRY_ROOT_LABELS.get(value)


def _registry_value_category(text: str) -> str:
    """Documented Registry.Value prefix interpretation only.

    The payload text stays local: this returns a category label, never
    the content. Prefixes verified against Microsoft Learn's Registry
    Table page; any representation that fails the documented shape is
    reported as ``malformed`` rather than guessed.
    """
    if text.startswith("##"):
        # documented: two or more leading '#' — the first is ignored,
        # the value is interpreted and stored as a string
        return "string"
    if text.startswith("#x"):
        rest = text[2:]
        if rest and all(ch in "0123456789abcdefABCDEF" for ch in rest):
            return "hex_binary"
        return "malformed"
    if text.startswith("#%"):
        return "expandable_string" if len(text) > 2 else "malformed"
    if text.startswith("#"):
        rest = text[1:]
        if rest and rest.isdigit():
            return "integer"
        return "malformed"
    if "[~]" in text:
        return "multi_string"
    return "string"


def _decode_registry(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
) -> RegistryInventory:
    """Decode the bounded Registry table (declared registry metadata).

    Key paths are sanitized inert text; value payloads are never
    exposed; roots are labeled only where Microsoft Learn's Registry
    Table page establishes the meaning; component references resolve
    against the existing bounded Component inventory only. Nothing is
    ever read from, written to or resolved on the local machine.
    """
    inventory = RegistryInventory(attempted=True, decoded=False, status="decoded")

    def fail(status: str, detail: str | None = None) -> RegistryInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    blocks = _column_blocks(payloads)
    if blocks is None:
        return fail("unreadable", "column_rows_misaligned")
    stream_status, stream_detail, payload = _table_stream_status(
        reader, "registry"
    )
    if stream_status == "absent":
        return fail("registry_table_absent")
    if stream_status != "present":
        return fail(stream_status, stream_detail)
    try:
        columns = _table_schema(strings, blocks, "registry")
    except ValueError as exc:
        return fail("schema_unsupported", str(exc))
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "registry" not in widths or not widths["registry"][1]:
        return fail(
            "schema_unsupported", "registry:registry_column_missing_or_not_string"
        )
    if "root" not in widths or widths["root"][1]:
        return fail(
            "schema_unsupported", "registry:root_column_missing_or_not_integer"
        )
    if "key" not in widths or not widths["key"][1]:
        return fail("schema_unsupported", "registry:key_column_missing_or_not_string")
    for optional in ("name", "value"):
        if optional in widths and not widths[optional][1]:
            return fail("schema_unsupported", f"registry:{optional}_column_not_string")
    if "component_" not in widths or not widths["component_"][1]:
        return fail(
            "schema_unsupported", "registry:component_column_missing_or_not_string"
        )
    try:
        rows, cells = _decode_table_cells(payload, columns)
    except ValueError as exc:
        return fail("unreadable", str(exc))
    inventory.rows_read = rows
    if rows > _MAX_REGISTRY_ROWS:
        inventory.rows_truncated = True
    processed = min(rows, _MAX_REGISTRY_ROWS)

    registry_cells = cells["registry"]
    root_cells = cells["root"]
    key_cells = cells["key"]
    root_width = widths["root"][0]

    # Component names for relationship status only — the existing helper
    # is reused verbatim and its output never enters any payload.
    component_names, (component_status, _detail, _rr, _rd, _rt), _dir_rel, _ck = (
        _decode_component_table(reader, strings, blocks)
    )
    if component_status in ("decoded", "empty"):
        inventory.component_names_known = len(component_names)

    seen_registry: set[str] = set()
    root_labels: dict[str, int] = {}
    component_folded = {
        name.casefold() for name in component_names
    } if component_status == "decoded" else set()
    for row_index in range(processed):
        try:
            registry_id = _string_cell(registry_cells[row_index], strings)
        except ValueError:
            inventory.rows_invalid += 1  # Registry is the primary key
            continue
        root_raw = _int_cell(root_cells[row_index], root_width)
        try:
            key_text = _string_cell(key_cells[row_index], strings)
        except ValueError:
            key_text = None
        try:
            component_text = _string_cell(
                cells["component_"][row_index], strings
            )
        except ValueError:
            component_text = None
        if (
            registry_id is None
            or root_raw is None
            or key_text is None
            or component_text is None
        ):
            # Registry, Root, Key and Component_ are all required (null
            # is not documented for any of them)
            inventory.rows_invalid += 1
            continue
        folded = registry_id.casefold()
        if folded in seen_registry:
            inventory.duplicate_registry_rows += 1
        else:
            seen_registry.add(folded)
        root_value, root_label = _registry_root_label(
            _signed_int_value(root_raw, root_width)
        )
        root_status: str
        if root_label is None:
            root_status = "unknown"
            root_label = "unknown"
        else:
            root_status = "decoded"
        root_labels[root_label] = root_labels.get(root_label, 0) + 1

        name_status: str | None
        name_text: str | None
        if "name" in widths:
            try:
                name_text = _string_cell(cells["name"][row_index], strings)
            except ValueError:
                name_status = "unavailable"
                name_text = None
            else:
                name_status = "default_value" if name_text is None else "present"
        else:  # Name column entirely absent from the schema
            name_status = None
            name_text = None

        value_status: str | None
        value_length: int | None = None
        value_category: str | None = None
        if "value" in widths:
            try:
                value_text = _string_cell(cells["value"][row_index], strings)
            except ValueError:
                value_status = "unavailable"
            else:
                if value_text is None:
                    value_status = "absent"
                else:
                    value_status = "present_not_exposed"
                    value_length = min(
                        len(value_text), _MAX_REGISTRY_VALUE_REPORT
                    )
                    value_category = _registry_value_category(value_text)
        else:  # Value column entirely absent from the schema
            value_status = None

        if name_status == "present" and value_status in ("absent", None):
            if name_text == "+":
                operation = "key_create_on_install"
            elif name_text == "-":
                operation = "key_delete_on_uninstall"
            elif name_text == "*":
                operation = "key_create_and_delete_on_uninstall"
            else:
                operation = "unknown"
        elif name_status in ("present", "unavailable", None):
            # a present Name with data declares a value; any other shape
            # is not established by the documented table
            operation = (
                "value_declared"
                if name_status == "present" and value_status not in ("absent", None)
                else "unknown"
            )
        else:  # name_status == "default_value"
            operation = (
                "default_value_declared"
                if value_status not in ("absent", None)
                else "unknown"
            )

        if component_status in ("decoded", "empty"):
            if component_text.casefold() in component_folded:
                component_ref_status = "resolved"
                inventory.references_resolved += 1
            else:
                component_ref_status = "unresolved"
                inventory.references_missing += 1
        else:
            component_ref_status = "unknown"
            inventory.references_unknown += 1

        if operation == "default_value_declared":
            inventory.default_value_rows += 1
        elif operation.startswith("key_"):
            inventory.key_operation_rows += 1
        elif operation == "value_declared":
            inventory.value_declared_rows += 1

        inventory.rows_decoded += 1
        if len(inventory.entries) < _MAX_REGISTRY_ENTRIES:
            inventory.entries.append(
                {
                    "root_value": root_value,
                    "root_label": root_label,
                    "root_status": root_status,
                    "key": _sanitize_text(key_text, _MAX_REGISTRY_KEY_LENGTH),
                    "name_status": name_status,
                    "value_data_status": value_status,
                    "value_data_length": value_length,
                    "value_category": value_category,
                    "declared_operation": operation,
                    "component_status": component_ref_status,
                }
            )
        else:
            inventory.entries_truncated = True
    inventory.distinct_roots = len(root_labels)
    inventory.root_counts = root_labels
    inventory.decoded = True
    return inventory


def _service_ref_status(raw_ref: int, strings: list[str]) -> str | None:
    """Presence-only status for one sensitive Formatted cell.

    The raw string-pool reference alone establishes absence (raw ``0``)
    or a valid non-empty presence — the referenced content is never
    decoded, returned, logged or expanded.
    """
    if raw_ref == 0:
        return "absent"
    if 1 <= raw_ref <= len(strings):
        return "present_not_exposed"
    return "unavailable"


def _decode_service_installs(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
) -> ServiceInstallInventory:
    """Decode the bounded ServiceInstall table.

    Service declarations only: names/display names are sanitized inert
    text, numeric fields decompose per the documented ServiceInstall
    TableRow semantics, Dependencies are counted as documented
    ``[~]``-null-separated tokens (never exposed), StartName and
    Password are presence-only via their raw pool references, and
    Components resolve against the existing bounded inventory. Nothing
    is installed, installed, queried or executed.
    """
    inventory = ServiceInstallInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(status: str, detail: str | None = None) -> ServiceInstallInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    blocks = _column_blocks(payloads)
    if blocks is None:
        return fail("unreadable", "column_rows_misaligned")
    stream_status, stream_detail, payload = _table_stream_status(
        reader, "serviceinstall"
    )
    if stream_status == "absent":
        return fail("service_install_table_absent")
    if stream_status != "present":
        return fail(stream_status, stream_detail)
    try:
        columns = _table_schema(strings, blocks, "serviceinstall")
    except ValueError as exc:
        return fail("schema_unsupported", str(exc))
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "serviceinstall" not in widths or not widths["serviceinstall"][1]:
        return fail(
            "schema_unsupported",
            "serviceinstall:serviceinstall_column_missing_or_not_string",
        )
    if "name" not in widths or not widths["name"][1]:
        return fail("schema_unsupported", "serviceinstall:name_column_missing_or_not_string")
    for required_int in ("servicetype", "starttype", "errorcontrol"):
        if required_int not in widths or widths[required_int][1]:
            return fail(
                "schema_unsupported",
                f"serviceinstall:{required_int}_column_missing_or_not_integer",
            )
    if "component_" not in widths or not widths["component_"][1]:
        return fail(
            "schema_unsupported",
            "serviceinstall:component_column_missing_or_not_string",
        )
    for optional in (
        "displayname",
        "loadordergroup",
        "dependencies",
        "startname",
        "password",
        "arguments",
        "description",
    ):
        if optional in widths and not widths[optional][1]:
            return fail(
                "schema_unsupported", f"serviceinstall:{optional}_column_not_string"
            )
    try:
        rows, cells = _decode_table_cells(payload, columns)
    except ValueError as exc:
        return fail("unreadable", str(exc))
    inventory.rows_read = rows
    if rows > _MAX_SERVICE_INSTALL_ROWS:
        inventory.rows_truncated = True
    processed = min(rows, _MAX_SERVICE_INSTALL_ROWS)

    service_type_width = widths["servicetype"][0]
    start_type_width = widths["starttype"][0]
    error_control_width = widths["errorcontrol"][0]

    component_names, (component_status, _detail, _rr, _rd, _rt), _dir_rel, _ck = (
        _decode_component_table(reader, strings, blocks)
    )
    if component_status in ("decoded", "empty"):
        inventory.component_names_known = len(component_names)
    component_folded = (
        {name.casefold() for name in component_names}
        if component_status in ("decoded", "empty")
        else set()
    )

    type_counts: dict[str, int] = {}
    start_counts: dict[str, int] = {}
    error_counts: dict[str, int] = {}

    def bump(counter: dict[str, int], label: str | None) -> None:
        if label is None:
            return
        counter[label] = counter.get(label, 0) + 1

    seen_names: set[str] = set()
    for row_index in range(processed):
        try:
            service_key = _string_cell(
                cells["serviceinstall"][row_index], strings
            )
        except ValueError:
            inventory.rows_invalid += 1  # ServiceInstall is the primary key
            continue
        try:
            name_text = _string_cell(cells["name"][row_index], strings)
        except ValueError:
            name_text = None
        try:
            component_text = _string_cell(
                cells["component_"][row_index], strings
            )
        except ValueError:
            component_text = None
        service_type = _int_cell(cells["servicetype"][row_index], service_type_width)
        start_type = _int_cell(cells["starttype"][row_index], start_type_width)
        error_control = _int_cell(
            cells["errorcontrol"][row_index], error_control_width
        )
        if (
            service_key is None
            or name_text is None
            or service_type is None
            or start_type is None
            or error_control is None
            or component_text is None
        ):
            # ServiceInstall, Name, ServiceType, StartType, ErrorControl
            # and Component_ are all required (non-null per the table)
            inventory.rows_invalid += 1
            continue
        folded_name = name_text.casefold()
        if folded_name in seen_names:
            inventory.duplicate_service_name_rows += 1
        else:
            seen_names.add(folded_name)

        unknown_type_bits = bool(
            service_type & ~_SERVICE_DOCUMENTED_TYPE_MASK
        )
        type_decomposed = {
            flag: bool(service_type & mask) for mask, flag in SERVICE_TYPE_FLAGS
        }
        if unknown_type_bits or service_type == 0:
            type_status = "unknown"
            inventory.unknown_service_type_rows += 1
        else:
            type_status = "decoded"
        if type_status == "decoded":
            for mask, flag in SERVICE_TYPE_FLAGS:
                if type_decomposed[flag]:
                    bump(type_counts, flag)

        start_label = SERVICE_START_TYPES.get(start_type)
        start_status = "decoded" if start_label is not None else "unknown"
        if start_status == "decoded":
            bump(start_counts, start_label)
        else:
            inventory.unknown_start_type_rows += 1

        error_unknown_bits = bool(
            error_control & ~_SERVICE_ERROR_CONTROL_MASK
        )
        error_vital = bool(error_control & _SERVICE_ERROR_CONTROL_VITAL)
        error_label = (
            SERVICE_ERROR_CONTROL_BASE.get(error_control & 0x0003)
            if not error_unknown_bits
            else None
        )
        if error_label is not None and not error_unknown_bits:
            error_status = "decoded"
            bump(error_counts, error_label)
        else:
            error_status = "unknown"
            inventory.unknown_error_control_rows += 1
        if error_vital:
            inventory.vital_error_control_rows += 1

        display_name: str | None = None
        display_status: str | None
        if "displayname" in widths:
            try:
                raw_display = _string_cell(
                    cells["displayname"][row_index], strings
                )
            except ValueError:
                display_status = "unavailable"
            else:
                if raw_display is None:
                    display_status = "absent"
                else:
                    display_name = _sanitize_text(
                        raw_display, _MAX_SERVICE_NAME_LENGTH
                    )
                    display_status = "decoded"
        else:
            display_status = None

        group_status: str | None
        group_text: str | None = None
        if "loadordergroup" in widths:
            try:
                raw_group = _string_cell(
                    cells["loadordergroup"][row_index], strings
                )
            except ValueError:
                group_status = "unavailable"
            else:
                if raw_group is None:
                    group_status = "absent"
                elif raw_group == "":
                    group_status = "empty"  # documented: not in a group
                else:
                    group_status = "decoded"
                    group_text = _sanitize_text(
                        raw_group, _MAX_LOAD_ORDER_GROUP_LENGTH
                    )
        else:
            group_status = None

        dependency_status: str | None
        dependency_count: int | None = None
        dependencies_truncated = False
        if "dependencies" in widths:
            try:
                raw_deps = _string_cell(cells["dependencies"][row_index], strings)
            except ValueError:
                dependency_status = "unavailable"
            else:
                if raw_deps is None:
                    dependency_status = "absent"
                elif raw_deps == "":
                    dependency_status = "empty"
                else:
                    tokens = [t for t in raw_deps.split("[~]") if t.strip()]
                    if len(tokens) > _MAX_DEPENDENCY_TOKENS:
                        dependencies_truncated = True
                    dependency_count = len(tokens)
                    dependency_status = "present"
        else:
            dependency_status = None

        start_name_status: str | None = (
            _service_ref_status(cells["startname"][row_index], strings)
            if "startname" in widths
            else None
        )
        password_status: str | None = (
            _service_ref_status(cells["password"][row_index], strings)
            if "password" in widths
            else None
        )
        arguments_status: str | None = (
            _service_ref_status(cells["arguments"][row_index], strings)
            if "arguments" in widths
            else None
        )

        if component_status in ("decoded", "empty"):
            if component_text.casefold() in component_folded:
                component_ref_status = "resolved"
                inventory.references_resolved += 1
            else:
                component_ref_status = "unresolved"
                inventory.references_missing += 1
        else:
            component_ref_status = "unknown"
            inventory.references_unknown += 1

        inventory.rows_decoded += 1
        if len(inventory.entries) < _MAX_SERVICE_INSTALL_ENTRIES:
            inventory.entries.append(
                {
                    "service_name": _sanitize_text(
                        name_text, _MAX_SERVICE_NAME_LENGTH
                    ),
                    "display_name": display_name,
                    "display_name_status": display_status,
                    "service_type_value": service_type,
                    "service_type_decomposed": type_decomposed,
                    "service_type_unknown_bits": unknown_type_bits,
                    "service_type_status": type_status,
                    "start_type_value": start_type,
                    "start_type_label": start_label,
                    "start_type_status": start_status,
                    "error_control_value": error_control,
                    "error_control_label": error_label,
                    "error_control_vital": error_vital,
                    "error_control_status": error_status,
                    "load_order_group": group_text,
                    "load_order_group_status": group_status,
                    "dependencies_status": dependency_status,
                    "dependency_entry_count": dependency_count,
                    "dependencies_truncated": dependencies_truncated,
                    "start_name_status": start_name_status,
                    "password_status": password_status,
                    "arguments_status": arguments_status,
                    "component_status": component_ref_status,
                }
            )
        else:
            inventory.entries_truncated = True
    inventory.service_type_counts = type_counts
    inventory.start_type_counts = start_counts
    inventory.error_control_counts = error_counts
    inventory.decoded = True
    return inventory


def _decode_service_controls(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    service_installs: ServiceInstallInventory,
) -> ServiceControlInventory:
    """Decode the bounded ServiceControl table.

    Event bits decompose exactly per the documented table, Arguments
    stay presence-only via their raw pool references, Wait follows the
    documented null/0/1 semantics, and every Name reference maps against
    the decoded ServiceInstall names only — honestly unknown when that
    inventory is unavailable or truncated, and never a malicious verdict
    for definitions managed elsewhere.
    """
    inventory = ServiceControlInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(status: str, detail: str | None = None) -> ServiceControlInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    blocks = _column_blocks(payloads)
    if blocks is None:
        return fail("unreadable", "column_rows_misaligned")
    stream_status, stream_detail, payload = _table_stream_status(
        reader, "servicecontrol"
    )
    if stream_status == "absent":
        return fail("service_control_table_absent")
    if stream_status != "present":
        return fail(stream_status, stream_detail)
    try:
        columns = _table_schema(strings, blocks, "servicecontrol")
    except ValueError as exc:
        return fail("schema_unsupported", str(exc))
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "servicecontrol" not in widths or not widths["servicecontrol"][1]:
        return fail(
            "schema_unsupported",
            "servicecontrol:servicecontrol_column_missing_or_not_string",
        )
    if "name" not in widths or not widths["name"][1]:
        return fail(
            "schema_unsupported", "servicecontrol:name_column_missing_or_not_string"
        )
    if "event" not in widths or widths["event"][1]:
        return fail(
            "schema_unsupported", "servicecontrol:event_column_missing_or_not_integer"
        )
    if "component_" not in widths or not widths["component_"][1]:
        return fail(
            "schema_unsupported",
            "servicecontrol:component_column_missing_or_not_string",
        )
    if "arguments" in widths and not widths["arguments"][1]:
        return fail("schema_unsupported", "servicecontrol:arguments_column_not_string")
    if "wait" in widths and widths["wait"][1]:
        return fail(
            "schema_unsupported", "servicecontrol:wait_column_not_integer"
        )
    try:
        rows, cells = _decode_table_cells(payload, columns)
    except ValueError as exc:
        return fail("unreadable", str(exc))
    inventory.rows_read = rows
    if rows > _MAX_SERVICE_CONTROL_ROWS:
        inventory.rows_truncated = True
    processed = min(rows, _MAX_SERVICE_CONTROL_ROWS)
    event_width = widths["event"][0]
    wait_width = widths.get("wait", (2, False))[0]

    component_names, (component_status, _detail, _rr, _rd, _rt), _dir_rel, _ck = (
        _decode_component_table(reader, strings, blocks)
    )
    if component_status in ("decoded", "empty"):
        inventory.component_names_known = len(component_names)
    component_folded = (
        {name.casefold() for name in component_names}
        if component_status in ("decoded", "empty")
        else set()
    )

    # cross-table mapping basis: honest availability only — a truncated
    # ServiceInstall decode (rows or serialized entries) cannot prove a
    # service is NOT defined there
    install_names_available = (
        service_installs.decoded
        and not service_installs.rows_truncated
        and not service_installs.entries_truncated
    )
    definition_counts: dict[str, int] = {}
    if install_names_available:
        for name_fold in (
            str(entry["service_name"]).casefold()
            for entry in service_installs.entries
        ):
            definition_counts[name_fold] = (
                definition_counts.get(name_fold, 0) + 1
            )

    seen_controls: set[str] = set()
    for row_index in range(processed):
        try:
            service_key = _string_cell(
                cells["servicecontrol"][row_index], strings
            )
        except ValueError:
            inventory.rows_invalid += 1  # ServiceControl is the primary key
            continue
        try:
            name_text = _string_cell(cells["name"][row_index], strings)
        except ValueError:
            name_text = None
        try:
            component_text = _string_cell(
                cells["component_"][row_index], strings
            )
        except ValueError:
            component_text = None
        event_value = _int_cell(cells["event"][row_index], event_width)
        if (
            service_key is None
            or name_text is None
            or event_value is None
            or component_text is None
        ):
            # ServiceControl, Name, Event and Component_ are all required
            inventory.rows_invalid += 1
            continue
        folded_key = service_key.casefold()
        if folded_key in seen_controls:
            inventory.duplicate_service_control_rows += 1
        else:
            seen_controls.add(folded_key)

        unknown_event_bits = bool(
            event_value & ~_SERVICE_EVENT_MASK
        )
        install_events = [
            label
            for mask, label in SERVICE_CONTROL_INSTALL_EVENTS
            if event_value & mask
        ]
        uninstall_events = [
            label
            for mask, label in SERVICE_CONTROL_UNINSTALL_EVENTS
            if event_value & mask
        ]
        if install_events:
            inventory.install_event_rows += 1
        if uninstall_events:
            inventory.uninstall_event_rows += 1
        if unknown_event_bits:
            inventory.unknown_event_rows += 1

        wait_value: int | None
        wait_status: str | None
        if "wait" in widths:
            raw_wait = _int_cell(cells["wait"][row_index], wait_width)
            if raw_wait is None:
                wait_status = "absent"  # documented: wait like value 1
                wait_value = None
            elif raw_wait in (0, 1):
                wait_status = "decoded"
                wait_value = raw_wait
            else:
                wait_status = "unknown"
                wait_value = raw_wait
        else:
            wait_status = None
            wait_value = None

        arguments_status: str | None = (
            _service_ref_status(cells["arguments"][row_index], strings)
            if "arguments" in widths
            else None
        )

        if not install_names_available:
            definition_status = "unavailable"
            inventory.definitions_unavailable += 1
        else:
            name_fold = name_text.casefold()
            count = definition_counts.get(name_fold, 0)
            if count == 1:
                definition_status = "resolved"
                inventory.definitions_resolved += 1
            elif count > 1:
                definition_status = "ambiguous"
                inventory.definitions_ambiguous += 1
            else:
                definition_status = "not_found_in_decoded_service_installs"
                inventory.definitions_not_found += 1

        if component_status in ("decoded", "empty"):
            if component_text.casefold() in component_folded:
                component_ref_status = "resolved"
                inventory.references_resolved += 1
            else:
                component_ref_status = "unresolved"
                inventory.references_missing += 1
        else:
            component_ref_status = "unknown"
            inventory.references_unknown += 1

        inventory.rows_decoded += 1
        if len(inventory.entries) < _MAX_SERVICE_CONTROL_ENTRIES:
            inventory.entries.append(
                {
                    "service_name": _sanitize_text(
                        name_text, _MAX_SERVICE_NAME_LENGTH
                    ),
                    "event_value": event_value,
                    "install_events": install_events,
                    "uninstall_events": uninstall_events,
                    "unknown_event_bits": unknown_event_bits,
                    "arguments_status": arguments_status,
                    "wait_status": wait_status,
                    "wait_value": wait_value,
                    "service_definition_status": definition_status,
                    "component_status": component_ref_status,
                }
            )
        else:
            inventory.entries_truncated = True
    inventory.decoded = True
    return inventory


def _decode_file_keys(
    reader: _BoundedCfbReader,
    strings: list[str],
    blocks: list[list[int]],
) -> tuple[dict[str, int] | None, str, str | None, int]:
    """Decode the bounded File-table primary-key basis.

    Returns ``(folded key occurrence map | None, status, detail,
    count)``. The map is internal only — used to resolve ``[#filekey]``
    shortcut targets and MsiFileHash ``File_`` foreign keys — and is
    never serialized. Occurrence counts above 1 expose duplicate File
    keys as ambiguous targets for callers that need the distinction;
    plain membership keeps working for the shortcut resolution. A
    truncated decode yields ``None`` so callers can never claim a
    target is *invalid* merely from partial data.
    """
    stream_status, stream_detail, payload = _table_stream_status(reader, "file")
    if stream_status == "absent":
        return None, "file_table_absent", None, 0
    if stream_status != "present":
        return None, "unavailable", stream_detail, 0
    try:
        columns = _table_schema(strings, blocks, "file")
    except ValueError as exc:
        return None, "unavailable", str(exc), 0
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "file" not in widths or not widths["file"][1]:
        return None, "unavailable", "file:file_column_missing_or_not_string", 0
    try:
        rows, cells = _decode_table_cells(payload, columns)
    except ValueError as exc:
        return None, "unavailable", str(exc), 0
    if rows > _MAX_SHORTCUT_ROWS:
        return None, "unavailable", "file_keys_truncated", 0
    keys: dict[str, int] = {}
    for row_index in range(rows):
        text = _string_cell(cells["file"][row_index], strings)
        if text:
            folded = text.casefold()
            keys[folded] = keys.get(folded, 0) + 1
    return keys, "decoded", None, len(keys)


def _parse_defaultdir(
    text: str,
) -> tuple[str, str] | None:
    """Classify one documented DefaultDir value.

    Per the documented Directory-table grammar: a single specification
    is used for both the target and the source, or a documented single
    colon separates ``targetname:sourcename``; each side may carry a
    ``short|long`` pair. Anything the grammar does not clearly support —
    extra colons, empty sides, malformed pairs or control characters —
    returns ``None`` so callers can report it as unsupported instead of
    guessing. The returned specifications are never resolved to paths.
    """
    if any(ord(char) < 0x20 for char in text):
        return None
    if ":" in text:
        if text.count(":") != 1:
            return None
        target, source = text.split(":")
        if not target or not source:
            return None
    else:
        target = source = text
    for spec in (target, source):
        if spec.count("|") > 1:
            return None
        if "|" in spec and (spec[0] == "|" or spec.endswith("|")):
            return None
    return target, source


def _count_directory_cycles(parent_of: dict[str, str]) -> int:
    """Count distinct directory records that sit on a parent cycle.

    Iterative gray/black walk over the bounded parent graph: every node
    is colored at most once, so the work is linear in the number of
    processed rows and can neither recurse nor loop unboundedly.
    Self-parent and null-parent roots are not graph edges (they are
    documented root declarations) and are therefore never reported as
    cycles.
    """
    WHITE, GRAY, BLACK, CYCLE = 0, 1, 2, 3
    color: dict[str, int] = {}
    cycle_members = 0
    step_guard = _MAX_DIRECTORY_ROWS * 4
    for start in parent_of:
        state = color.get(start, WHITE)
        if state in (BLACK, CYCLE):
            continue
        path: list[str] = []
        node = start
        while True:
            if step_guard <= 0:
                path = []
                break
            step_guard -= 1
            state = color.get(node, WHITE)
            if state == GRAY:
                index = path.index(node)
                cycle_members += len(path) - index
                for member in path[index:]:
                    color[member] = CYCLE
                path = path[:index]
                for member in path:
                    color[member] = BLACK
                path = []
                break
            if state in (BLACK, CYCLE):
                for member in path:
                    color[member] = BLACK
                path = []
                break
            color[node] = GRAY
            path.append(node)
            child = parent_of[node]
            if child not in parent_of:
                # reaching a root terminates the chain honestly
                for member in path:
                    color[member] = BLACK
                path = []
                break
            node = child
        else:
            for member in path:
                color[member] = BLACK
            path = []
    return cycle_members


def _decode_directories(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
) -> DirectoryInventory:
    """Decode one bounded, honest Directory-table inventory.

    Validates the actual ``_Columns`` schema (``directory``/``defaultdir``
    string; ``directory_parent`` string when present), then decodes
    primary keys, parent references, DefaultDir syntax classes and a
    bounded parent graph. Returns the public ``DirectoryInventory``
    aggregate plus the strictly internal casefolded
    ``_key_counts`` resolution basis handed to the Shortcut decoder.
    A truncated decode nulls that basis so callers cannot claim a
    reference is undefined from partial data.
    """
    blocks = _column_blocks(payloads)
    if blocks is None:
        return DirectoryInventory(
            attempted=True,
            decoded=False,
            status="unreadable",
            detail="column_rows_misaligned",
        )
    stream_status, stream_detail, payload = _table_stream_status(
        reader, "directory", declared
    )
    if stream_status == "absent":
        return DirectoryInventory(
            attempted=True, decoded=False, status="directory_table_absent"
        )
    if stream_status not in ("present", "empty"):
        return DirectoryInventory(
            attempted=True, decoded=False, status=stream_status, detail=stream_detail
        )
    declared_empty = stream_status == "empty"
    try:
        columns = _table_schema(strings, blocks, "directory")
    except ValueError as exc:
        return DirectoryInventory(
            attempted=True, decoded=False, status="schema_unsupported", detail=str(exc)
        )
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "directory" not in widths or not widths["directory"][1]:
        return DirectoryInventory(
            attempted=True,
            decoded=False,
            status="schema_unsupported",
            detail="directory:directory_column_missing_or_not_string",
        )
    if "defaultdir" not in widths or not widths["defaultdir"][1]:
        return DirectoryInventory(
            attempted=True,
            decoded=False,
            status="schema_unsupported",
            detail="directory:defaultdir_column_missing_or_not_string",
        )
    # tolerant of the underscore-less "DirectoryParent" spelling some
    # databases author; the canonical documented name wins when present
    parent_column = next(
        (
            name
            for name in widths
            if name == "directory_parent" or name.replace("_", "") == "directoryparent"
        ),
        None,
    )
    if parent_column is not None and not widths[parent_column][1]:
        return DirectoryInventory(
            attempted=True,
            decoded=False,
            status="schema_unsupported",
            detail="directory:directoryparent_column_not_string",
        )
    try:
        rows, cells = _decode_table_cells(payload or b"", columns)
    except ValueError as exc:
        return DirectoryInventory(
            attempted=True, decoded=False, status="unreadable", detail=str(exc)
        )
    inventory = DirectoryInventory(
        attempted=True, decoded=False, status="decoded", rows_read=rows
    )
    if rows > _MAX_DIRECTORY_ROWS:
        inventory.rows_truncated = True
    processed = min(rows, _MAX_DIRECTORY_ROWS)

    key_counts: dict[str, int] = {}
    for row_index in range(processed):
        try:
            key_text = _string_cell(cells["directory"][row_index], strings)
        except ValueError:
            inventory.rows_invalid += 1  # Directory is the required primary key
            continue
        if key_text is None:
            inventory.rows_invalid += 1
            continue
        inventory.rows_decoded += 1
        if len(key_text) > _MAX_DIRECTORY_KEY_LENGTH:
            inventory.invalid_directory_keys += 1
            continue
        folded = key_text.casefold()
        if folded in key_counts:
            inventory.duplicate_directory_keys += 1
        key_counts[folded] = key_counts.get(folded, 0) + 1

    # parent resolution runs against the complete decoded key set, so a
    # forward reference to a later row resolves like any other; the
    # documented null-or-self-parent convention marks root declarations
    parent_of: dict[str, str] = {}
    parent_refs = cells.get(parent_column) if parent_column is not None else None
    if parent_refs is not None:
        for row_index in range(processed):
            try:
                key_text = _string_cell(cells["directory"][row_index], strings)
            except ValueError:
                key_text = None
            try:
                parent_text = _string_cell(parent_refs[row_index], strings)
            except ValueError:
                inventory.parent_references_invalid += 1
                continue
            if key_text is None:
                # identity unreadable (already counted in rows_invalid)
                continue
            if parent_text is None:
                inventory.roots_null_parent += 1
                if key_text.casefold() == "targetdir":
                    inventory.roots_targetdir_shaped += 1
                continue
            if parent_text.casefold() == key_text.casefold():
                # documented explicit self-parent root; never a cycle edge
                inventory.roots_self_parent += 1
                if key_text.casefold() == "targetdir":
                    inventory.roots_targetdir_shaped += 1
                continue
            folded = parent_text.casefold()
            occurrences = key_counts.get(folded, 0)
            if occurrences == 1:
                inventory.parent_references_resolved += 1
            elif occurrences > 1:
                inventory.parent_references_ambiguous += 1
            else:
                inventory.parent_references_unresolved += 1
            if key_text.casefold() in key_counts:
                parent_of[key_text.casefold()] = folded

    # DefaultDir is parsed class-only: nothing is joined into a path and
    # no property (SourceDir, TARGETDIR, folder identifiers) is evaluated
    defaultdir_refs = cells.get("defaultdir")
    if defaultdir_refs is not None:
        for row_index in range(processed):
            try:
                text = _string_cell(defaultdir_refs[row_index], strings)
            except ValueError:
                inventory.defaultdir_unsupported += 1
                continue
            if text is None:
                inventory.defaultdir_missing += 1
                continue
            if len(text) > _MAX_DEFAULTDIR_LENGTH:
                inventory.defaultdir_unsupported += 1
                continue
            parsed = _parse_defaultdir(text)
            if parsed is None:
                inventory.defaultdir_unsupported += 1
                continue
            target_spec, source_spec = parsed
            inventory.defaultdir_valid += 1
            if target_spec != source_spec:
                inventory.defaultdir_source_target_distinct += 1
            for spec in (target_spec, source_spec):
                if spec == ".":
                    # documented no-subdirectory marker; never a path
                    inventory.defaultdir_period_markers += 1
                if "|" in spec:
                    inventory.defaultdir_short_long_pairs += 1
                if spec.casefold() in ("sourcedir", "targetdir"):
                    inventory.defaultdir_property_tokens += 1

    inventory.cycles_detected = (
        _count_directory_cycles(parent_of) if parent_of else 0
    )
    inventory.keys_known = len(key_counts)
    inventory.relationships_complete = not inventory.rows_truncated
    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
    if inventory.rows_truncated:
        # partial inventory: the basis cannot support definite claims
        inventory._key_counts = {}
        return inventory
    inventory._key_counts = key_counts
    return inventory


def _decode_features(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
    directory_keys: dict[str, int] | None = None,
) -> tuple[FeatureTableInventory, dict[str, int] | None]:
    """Decode the minimal bounded Feature-key inventory.

    Primary keys only (validated against the documented 38-character
    maximum and casefolded for matching), with the optional
    Feature_Parent references folded into aggregate counts against the
    same key set and the optional Feature.Directory_ references resolved
    as aggregate counts against the validated Directory inventory.
    Returns ``(inventory, basis)`` where ``basis`` is the internal
    fold→occurrence-count map or ``None`` when the inventory is absent,
    undecodable or truncated — a truncated decode can never support a
    "definitively missing" resolution. Feature keys, titles, descriptions
    and every other column remain internal; no feature state, selection
    or installation level is evaluated.
    """
    inventory = FeatureTableInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(status: str, detail: str | None = None) -> FeatureTableInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    blocks = _column_blocks(payloads)
    if blocks is None:
        return fail("unreadable", "column_rows_misaligned"), None
    stream_status, stream_detail, payload = _table_stream_status(
        reader, "feature", declared
    )
    if stream_status == "absent":
        return fail("feature_table_absent", None), None
    if stream_status not in ("present", "empty"):
        return fail(stream_status, stream_detail), None
    declared_empty = stream_status == "empty"
    try:
        columns = _table_schema(strings, blocks, "feature")
    except ValueError as exc:
        return fail("schema_unsupported", str(exc)), None
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "feature" not in widths or not widths["feature"][1]:
        return (
            fail(
                "schema_unsupported",
                "feature:feature_column_missing_or_not_string",
            ),
            None,
        )
    if "feature_parent" in widths and not widths["feature_parent"][1]:
        return fail("schema_unsupported", "feature:featureparent_column_not_string"), None
    if "directory_" in widths and not widths["directory_"][1]:
        return fail("schema_unsupported", "feature:directory_column_not_string"), None
    try:
        rows, cells = _decode_table_cells(payload or b"", columns)
    except ValueError as exc:
        return fail("unreadable", str(exc)), None
    inventory.rows_read = rows
    if rows > _MAX_FEATURE_ROWS:
        inventory.rows_truncated = True
    processed = min(rows, _MAX_FEATURE_ROWS)

    key_counts: dict[str, int] = {}
    for row_index in range(processed):
        try:
            key_text = _string_cell(cells["feature"][row_index], strings)
        except ValueError:
            inventory.rows_invalid += 1  # Feature is the required primary key
            continue
        if key_text is None:
            inventory.rows_invalid += 1
            continue
        inventory.rows_decoded += 1
        if len(key_text) > _MAX_FEATURE_KEY_LENGTH:
            # documented maximum Feature identifier length exceeded:
            # the row is a safely decoded declaration with an invalid key
            inventory.invalid_feature_keys += 1
            continue
        folded = key_text.casefold()
        if folded in key_counts:
            inventory.duplicate_feature_keys += 1
        key_counts[folded] = key_counts.get(folded, 0) + 1

    # parent resolution runs against the complete decoded key set, so a
    # forward reference to a later row resolves like any other
    parent_refs = cells.get("feature_parent")
    if parent_refs is not None:
        for row_index in range(processed):
            try:
                parent_text = _string_cell(parent_refs[row_index], strings)
            except ValueError:
                parent_text = None
            if parent_text is None:
                # documented: null Feature_Parent marks a root feature
                inventory.parent_references_absent += 1
            elif parent_text.casefold() in key_counts:
                inventory.parent_references_resolved += 1
            else:
                inventory.parent_references_unresolved += 1

    # Feature.Directory_: aggregate relationship counts against the
    # validated Directory inventory only — no identifier is retained.
    directory_refs = cells.get("directory_")
    directory_column_ok = "directory_" in widths and widths["directory_"][1]
    if not directory_column_ok or directory_refs is None:
        inventory.directory_relationship_status = "unavailable"
        inventory.directory_relationship_detail = "feature:directory_column_missing"
    elif processed == 0 and not inventory.rows_truncated:
        # declared-empty: no references exist, so the relationship for the
        # declared zero rows is vacuously complete (never a claim that any
        # directory data was inspected)
        inventory.directory_relationship_status = "complete"
        inventory.directory_inventory_complete = True
    elif directory_keys is None:
        inventory.directory_relationship_status = "unavailable"
        inventory.directory_rows_inspected = processed
        for ref in directory_refs[:processed]:
            try:
                text = _string_cell(ref, strings)
            except ValueError:
                inventory.directory_invalid += 1
                continue
            if text is None:
                inventory.directory_absent += 1
            else:
                inventory.directory_unavailable += 1
    else:
        inventory.directory_rows_inspected = processed
        for ref in directory_refs[:processed]:
            try:
                text = _string_cell(ref, strings)
            except ValueError:
                inventory.directory_invalid += 1
                continue
            if text is None:
                inventory.directory_absent += 1
                continue
            occurrences = directory_keys.get(text.casefold(), 0)
            if occurrences == 1:
                inventory.directory_resolved += 1
            elif occurrences > 1:
                inventory.directory_ambiguous += 1
            else:
                inventory.directory_unresolved += 1
        if inventory.rows_truncated:
            inventory.directory_relationship_status = "partial"
        else:
            inventory.directory_relationship_status = "complete"
            inventory.directory_inventory_complete = True

    inventory.keys_known = len(key_counts)
    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
    if inventory.rows_truncated:
        return inventory, None
    return inventory, key_counts


def _decode_feature_components(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
    feature_basis: dict[str, int] | None = None,
) -> FeatureComponentsInventory:
    """Decode the bounded FeatureComponents association table.

    The documented table relates one Feature to one Component
    ``(Feature_, Component_)``. Both references go through the
    established string-pool decoding and each resolution runs against
    the complete decoded inventories — ``feature_basis`` (the internal
    Feature key fold-counts, or ``None`` when the Feature table is
    absent/truncated/unsupported) and this decoder's own reuse of
    ``_decode_component_table`` for the Component primary keys. Every
    public field is an aggregate count or status; no Feature key, no
    Component name and no raw pair is ever serialized. This table is a
    declared association only: nothing here activates, selects or
    installs anything, and none of it is a risk input.
    """
    inventory = FeatureComponentsInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(status: str, detail: str | None = None) -> FeatureComponentsInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    blocks = _column_blocks(payloads)
    if blocks is None:
        return fail("unreadable", "column_rows_misaligned")
    stream_status, stream_detail, payload = _table_stream_status(
        reader, "featurecomponents", declared
    )
    if stream_status == "absent":
        return fail("feature_components_table_absent", None)
    if stream_status not in ("present", "empty"):
        return fail(stream_status, stream_detail)
    declared_empty = stream_status == "empty"
    try:
        columns = _table_schema(strings, blocks, "featurecomponents")
    except ValueError as exc:
        return fail("schema_unsupported", str(exc))
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "feature_" not in widths or not widths["feature_"][1]:
        return fail("schema_unsupported", "fc:feature_column_missing_or_not_string")
    if "component_" not in widths or not widths["component_"][1]:
        return fail("schema_unsupported", "fc:component_column_missing_or_not_string")

    # Reference bases: the Feature fold-counts handed down from the
    # validated Feature decode, plus one reuse of the Component-name
    # decode (the same bounded read the Shortcut decoder performs). A
    # truncated Component table is a partial basis: like a truncated
    # Feature decode it can never support definitive resolution claims.
    component_names, (component_status, _cd, _cr, _crd, _crt), _cdir, comp_keys = (
        _decode_component_table(reader, strings, blocks, declared=declared)
    )
    component_known = (
        component_status in ("decoded", "empty") and not _crt
    )
    component_basis = comp_keys if component_known else None

    feature_usable = feature_basis is not None
    component_usable = component_basis is not None
    truncated = False

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_FEATURE_COMPONENTS_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_FEATURE_COMPONENTS_ROWS)
        feature_refs = cells["feature_"]
        component_refs = cells["component_"]
        seen_pairs: dict[tuple[str, str], int] = {}
        for row_index in range(processed):
            feature_invalid = False
            component_invalid = False
            try:
                feature_text = _string_cell(feature_refs[row_index], strings)
            except ValueError:
                feature_text = None
                feature_invalid = True
            try:
                component_text = _string_cell(component_refs[row_index], strings)
            except ValueError:
                component_text = None
                component_invalid = True
            if feature_text is None:
                # a null or unreadable cell in a required identifier
                # column is malformed evidence, not an absent relation
                feature_invalid = True
            if component_text is None:
                component_invalid = True
            if feature_invalid:
                inventory.feature_references_invalid += 1
            if component_invalid:
                inventory.component_references_invalid += 1
            if feature_text is None or component_text is None:
                # both columns are required identifier keys: a row whose
                # Feature_ or Component_ cell is unreadable or null is
                # malformed evidence, never a resolvable relationship and
                # never silently discarded
                inventory.rows_invalid += 1
                continue
            inventory.rows_decoded += 1
            folded_pair = (
                feature_text.casefold(),
                component_text.casefold(),
            )
            prior = seen_pairs.get(folded_pair)
            if prior is None:
                seen_pairs[folded_pair] = 1
            else:
                seen_pairs[folded_pair] = prior + 1
                inventory.duplicate_pairs += 1
            occurrences_f = (
                feature_basis.get(folded_pair[0], 0) if feature_usable else None
            )
            occurrences_c = (
                component_basis.get(folded_pair[1], 0) if component_usable else None
            )
            statuses: list[str] = []
            for occurrences in (occurrences_f, occurrences_c):
                if occurrences is None:
                    statuses.append("unavailable")
                elif occurrences == 1:
                    statuses.append("resolved")
                elif occurrences > 1:
                    statuses.append("ambiguous")
                else:
                    statuses.append("unresolved")
            # per-reference counts stay separate from the pair outcome
            if occurrences_f is None:
                inventory.feature_references_unavailable += 1
            elif occurrences_f == 1:
                inventory.feature_references_resolved += 1
            elif occurrences_f > 1:
                inventory.feature_references_ambiguous += 1
            else:
                inventory.feature_references_unresolved += 1
            if occurrences_c is None:
                inventory.component_references_unavailable += 1
            elif occurrences_c == 1:
                inventory.component_references_resolved += 1
            elif occurrences_c > 1:
                inventory.component_references_ambiguous += 1
            else:
                inventory.component_references_unresolved += 1

            if "unavailable" in statuses:
                # an incomplete basis can never yield a definitive claim
                inventory.rows_unavailable_basis += 1
            elif "ambiguous" in statuses:
                inventory.pairs_ambiguous += 1
            elif "resolved" not in statuses:
                inventory.pairs_unresolved += 1
            elif "unresolved" in statuses:
                inventory.pairs_partial += 1
            else:
                inventory.pairs_resolved += 1
        inventory.unique_pairs = len(seen_pairs)
    else:
        # declared-empty: the association table exists with zero rows —
        # counts stay zero and the completeness verdict below reflects
        # only the usable reference bases
        pass

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
        # zero declared rows: every present row (none) is classified, so
        # the relationship coverage itself is complete regardless of the
        # reference bases' availability
        inventory.inventory_complete = not truncated
    else:
        inventory.inventory_complete = (
            not truncated and feature_usable and component_usable
        )
    return inventory


def _decode_create_folder(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
    directory_keys: dict[str, int] | None = None,
) -> CreateFolderInventory:
    """Decode the bounded CreateFolder association table.

    The documented table relates one Directory to one Component
    ``(Directory_, Component_)`` — the folder an installer operation
    may create during Component execution. Both references go through
    the established string-pool decoding and each resolution runs
    against the complete decoded inventories — ``directory_keys`` (the
    internal Directory key fold-counts, or ``None`` when the Directory
    table is absent/truncated/unsupported) and this decoder's own reuse
    of ``_decode_component_table`` for the Component primary keys.
    Every public field is an aggregate count or status; no Directory
    key, no Component name, no raw pair and no path is ever serialized.
    A declared association is never evidence that a folder was or will
    be created: no directory is created, resolved or touched, no
    installer action is simulated, and none of it is a risk input.
    """
    inventory = CreateFolderInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(status: str, detail: str | None = None) -> CreateFolderInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    blocks = _column_blocks(payloads)
    if blocks is None:
        return fail("unreadable", "column_rows_misaligned")
    stream_status, stream_detail, payload = _table_stream_status(
        reader, "createfolder", declared
    )
    if stream_status == "absent":
        return fail("create_folder_table_absent", None)
    if stream_status not in ("present", "empty"):
        return fail(stream_status, stream_detail)
    declared_empty = stream_status == "empty"
    try:
        columns = _table_schema(strings, blocks, "createfolder")
    except ValueError as exc:
        return fail("schema_unsupported", str(exc))
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "directory_" not in widths or not widths["directory_"][1]:
        return fail(
            "schema_unsupported", "cf:directory_column_missing_or_not_string"
        )
    if "component_" not in widths or not widths["component_"][1]:
        return fail(
            "schema_unsupported", "cf:component_column_missing_or_not_string"
        )

    # Reference bases: the Directory fold-counts handed down from the
    # validated Directory decode (a complete declared-empty Directory
    # basis is an empty dict and proves misses, it is never None), plus
    # one reuse of the Component-name decode (the same bounded read the
    # Shortcut and FeatureComponents decoders perform). A truncated
    # Component table is a partial basis: like a truncated Directory
    # decode it can never support definitive resolution claims.
    component_names, (component_status, _cd, _cr, _crd, _crt), _cdir, comp_keys = (
        _decode_component_table(reader, strings, blocks, declared=declared)
    )
    component_known = component_status in ("decoded", "empty") and not _crt
    component_basis = comp_keys if component_known else None

    directory_usable = directory_keys is not None
    component_usable = component_basis is not None
    truncated = False

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_CREATEFOLDER_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_CREATEFOLDER_ROWS)
        directory_refs = cells["directory_"]
        component_refs = cells["component_"]
        seen_pairs: dict[tuple[str, str], int] = {}
        for row_index in range(processed):
            directory_invalid = False
            component_invalid = False
            try:
                directory_text = _string_cell(directory_refs[row_index], strings)
            except ValueError:
                directory_text = None
                directory_invalid = True
            try:
                component_text = _string_cell(component_refs[row_index], strings)
            except ValueError:
                component_text = None
                component_invalid = True
            if directory_text is None:
                # a null or unreadable cell in a required identifier
                # column is malformed evidence, not an absent relation
                directory_invalid = True
            if component_text is None:
                component_invalid = True
            if directory_invalid:
                inventory.directory_references_invalid += 1
            if component_invalid:
                inventory.component_references_invalid += 1
            if directory_text is None or component_text is None:
                # both columns are required identifier keys: a row whose
                # Directory_ or Component_ cell is unreadable or null is
                # malformed evidence, never a resolvable relationship and
                # never silently discarded
                inventory.rows_invalid += 1
                continue
            inventory.rows_decoded += 1
            folded_pair = (
                directory_text.casefold(),
                component_text.casefold(),
            )
            prior = seen_pairs.get(folded_pair)
            if prior is None:
                seen_pairs[folded_pair] = 1
            else:
                seen_pairs[folded_pair] = prior + 1
                inventory.duplicate_pairs += 1
            occurrences_d = (
                directory_keys.get(folded_pair[0], 0) if directory_usable else None
            )
            occurrences_c = (
                component_basis.get(folded_pair[1], 0) if component_usable else None
            )
            statuses: list[str] = []
            for occurrences in (occurrences_d, occurrences_c):
                if occurrences is None:
                    statuses.append("unavailable")
                elif occurrences == 1:
                    statuses.append("resolved")
                elif occurrences > 1:
                    statuses.append("ambiguous")
                else:
                    statuses.append("unresolved")
            # per-reference counts stay separate from the pair outcome
            if occurrences_d is None:
                inventory.directory_references_unavailable += 1
            elif occurrences_d == 1:
                inventory.directory_references_resolved += 1
            elif occurrences_d > 1:
                inventory.directory_references_ambiguous += 1
            else:
                inventory.directory_references_unresolved += 1
            if occurrences_c is None:
                inventory.component_references_unavailable += 1
            elif occurrences_c == 1:
                inventory.component_references_resolved += 1
            elif occurrences_c > 1:
                inventory.component_references_ambiguous += 1
            else:
                inventory.component_references_unresolved += 1

            if "unavailable" in statuses:
                # an incomplete basis can never yield a definitive claim
                inventory.rows_unavailable_basis += 1
            elif "ambiguous" in statuses:
                inventory.pairs_ambiguous += 1
            elif "resolved" not in statuses:
                inventory.pairs_unresolved += 1
            elif "unresolved" in statuses:
                inventory.pairs_partial += 1
            else:
                inventory.pairs_resolved += 1
        inventory.unique_pairs = len(seen_pairs)
    else:
        # declared-empty: the association table exists with zero rows —
        # counts stay zero and the completeness verdict below reflects
        # only the usable reference bases
        pass

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
        # zero declared rows: every present row (none) is classified, so
        # the relationship coverage itself is complete regardless of the
        # reference bases' availability
        inventory.inventory_complete = not truncated
    else:
        inventory.inventory_complete = (
            not truncated and directory_usable and component_usable
        )
    return inventory


class _TableRefusal(Exception):
    """Internal: one honest terminal status for an optional table.

    Raised by ``_open_table`` so every new association/inventory decoder
    can share the identical established stream-status and schema gate.
    Carries only project status labels, never package-provided text.
    """

    def __init__(self, status: str, detail: str | None = None) -> None:
        super().__init__(status)
        self.status = status
        self.detail = detail


def _open_table(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None,
    logical: str,
    table_absent_status: str,
    required: tuple[tuple[str, bool, str], ...],
    missing_label: str,
) -> tuple[list[tuple[str, int, bool]], bytes | None, bool]:
    """Shared stream/schema gate for the optional-table decoders.

    Establishes presence through the validated `_Tables` mechanism
    (`declared` keeps absent and declared-empty distinct), validates the
    actual `_Columns` schema and checks every required column's type.
    ``required`` entries are ``(column_name, must_be_string, detail)``
    where ``detail`` is the fixed failure label. Returns ``(columns,
    payload, declared_empty)``; raises ``_TableRefusal`` otherwise.
    """
    blocks = _column_blocks(payloads)
    if blocks is None:
        raise _TableRefusal("unreadable", "column_rows_misaligned")
    stream_status, stream_detail, payload = _table_stream_status(
        reader, logical, declared
    )
    if stream_status == "absent":
        raise _TableRefusal(table_absent_status, None)
    if stream_status not in ("present", "empty"):
        raise _TableRefusal(stream_status, stream_detail)
    declared_empty = stream_status == "empty"
    try:
        columns = _table_schema(strings, blocks, logical)
    except ValueError as exc:
        raise _TableRefusal("schema_unsupported", str(exc)) from exc
    widths = {name: (width, is_str) for name, width, is_str in columns}
    for name, must_be_string, detail in required:
        if name not in widths:
            raise _TableRefusal("schema_unsupported", f"{missing_label}:{detail}")
        if must_be_string and not widths[name][1]:
            raise _TableRefusal("schema_unsupported", f"{missing_label}:{detail}")
    return columns, payload, declared_empty


def _range_cells(
    cells: dict[str, list[int]],
    max_rows: int,
) -> tuple[int, bool]:
    """Bounded row slice semantics: ``(processed, truncated)``."""
    rows = len(next(iter(cells.values()))) if cells else 0
    return min(rows, max_rows), rows > max_rows


def _tally_ref(
    counts: dict[str, int],
    occurrences: int | None,
    resolved_key: str,
    unresolved_key: str,
    ambiguous_key: str,
    unavailable_key: str,
) -> str:
    """One reference resolution against a fold-count basis.

    Returns the elementary status label: ``resolved`` for a unique hit,
    ``unresolved`` only against a complete basis, ``ambiguous`` on a
    duplicate target key, ``unavailable`` when the basis itself is
    unusable (partial inventories never fabricate dangling claims).
    """
    if occurrences is None:
        counts[unavailable_key] = counts.get(unavailable_key, 0) + 1
        return "unavailable"
    if occurrences == 1:
        counts[resolved_key] = counts.get(resolved_key, 0) + 1
        return "resolved"
    if occurrences > 1:
        counts[ambiguous_key] = counts.get(ambiguous_key, 0) + 1
        return "ambiguous"
    counts[unresolved_key] = counts.get(unresolved_key, 0) + 1
    return "unresolved"


def _install_mode_class(raw: int, width: int) -> str:
    """Documented RemoveFile/RemoveFolder InstallMode classification.

    The shared documented enum: 1 = on install, 2 = on remove, 3 = on
    both. Anything else (including null) stays explicitly unknown —
    never guessed, never a risk input.
    """
    value = _int_cell(raw, width)
    return {1: "on_install", 2: "on_remove", 3: "on_both"}.get(value, "unknown")


def _decode_remove_file(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
    directory_keys: dict[str, int] | None = None,
) -> RemoveFileInventory:
    """Decode the bounded RemoveFile table.

    Documented semantics: ``FileKey`` is the required primary key,
    ``Component_`` and ``DirProperty`` are required identifiers,
    ``FileName`` is a *nullable* WildCardFilename where null means the
    declared folder is removed when empty, and ``InstallMode`` uses the
    documented shared 1/2/3 constants. ``DirProperty`` is documented as
    a *property* reference - it may name a Directory-table row or any
    other full-path property (AppSearch etc.), so a miss against a
    complete Directory inventory is classified as
    ``dirproperty_not_in_directory``, never a proven dangling reference.
    No folder is touched, no file is removed and no path is resolved;
    counts and classes only, identifiers never serialized.
    """
    inventory = RemoveFileInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(status: str, detail: str | None = None) -> RemoveFileInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    try:
        columns, payload, declared_empty = _open_table(
            reader,
            strings,
            payloads,
            declared,
            "removefile",
            "remove_file_table_absent",
            (
                ("filekey", True, "filekey_column_missing_or_not_string"),
                (
                    "component_",
                    True,
                    "component_column_missing_or_not_string",
                ),
                ("filename", True, "filename_column_missing_or_not_string"),
                (
                    "dirproperty",
                    True,
                    "dirproperty_column_missing_or_not_string",
                ),
                ("installmode", False, "installmode_column_missing"),
            ),
            "rf",
        )
    except _TableRefusal as refusal:
        return fail(refusal.status, refusal.detail)
    widths = {name: (width, is_str) for name, width, is_str in columns}

    # Reference bases, mirroring the CreateFolder decoder: one reuse of
    # the bounded Component-name decode, plus the validated Directory
    # fold-counts handed down from the Directory decode (``None`` means
    # the Directory basis itself is absent/truncated/unsupported, so
    # neither in-directory nor not-in-directory claims are supportable).
    blocks = _column_blocks(payloads)
    _cn, (component_status, _cd, _cr, _crd, _crt), _cdir, comp_keys = (
        _decode_component_table(reader, strings, blocks, declared=declared)
    )
    component_known = component_status in ("decoded", "empty") and not _crt
    component_basis = comp_keys if component_known else None

    directory_usable = directory_keys is not None
    component_usable = component_basis is not None
    truncated = False
    component_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    dirproperty_counts = {"in": 0, "out": 0, "amb": 0, "un": 0}

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_REMOVEFILE_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_REMOVEFILE_ROWS)
        key_refs = cells["filekey"]
        component_refs = cells["component_"]
        filename_refs = cells["filename"]
        dirproperty_refs = cells["dirproperty"]
        install_mode_raw = cells["installmode"]
        install_width = widths["installmode"][0]
        seen_keys: dict[str, int] = {}
        for row_index in range(processed):
            try:
                key_text = _string_cell(key_refs[row_index], strings)
            except ValueError:
                key_text = None
            try:
                component_text = _string_cell(
                    component_refs[row_index], strings
                )
            except ValueError:
                component_text = None
            try:
                dirproperty_text = _string_cell(
                    dirproperty_refs[row_index], strings
                )
            except ValueError:
                dirproperty_text = None
            key_invalid = key_text is None
            component_invalid = component_text is None
            dirproperty_invalid = dirproperty_text is None
            # FileName classification runs for every processed row: a
            # null cell is the documented empty-folder-only removal, an
            # unreadable cell is malformed evidence, and none of these
            # classes is ever expanded or matched against a filesystem.
            try:
                filename_text = _string_cell(filename_refs[row_index], strings)
            except ValueError:
                filename_text = None
                inventory.filename_classes["invalid"] += 1
            if filename_text is None:
                inventory.filename_classes["null_folder_removal"] += 1
                inventory.folder_removal_declarations += 1
            elif filename_text == "":
                inventory.filename_classes["empty"] += 1
            elif "|" in filename_text:
                inventory.filename_classes["short_long_pair"] += 1
            elif "*" in filename_text or "?" in filename_text:
                inventory.filename_classes["wildcard"] += 1
            else:
                inventory.filename_classes["plain"] += 1
            folded_key = key_text.casefold() if key_text is not None else None
            if folded_key is not None:
                prior = seen_keys.get(folded_key)
                if prior is None:
                    seen_keys[folded_key] = 1
                else:
                    seen_keys[folded_key] = prior + 1
                    inventory.duplicate_keys += 1
            if key_invalid or component_invalid or dirproperty_invalid:
                # null or unreadable cells in the three required
                # identifier columns are malformed evidence, not absent
                # relations; the row is counted and never discarded
                inventory.rows_invalid += 1
                if component_invalid:
                    inventory.component_references_invalid += 1
                if dirproperty_invalid:
                    inventory.dirproperty_invalid += 1
                continue
            inventory.rows_decoded += 1
            inventory.install_mode_counts[
                _install_mode_class(
                    install_mode_raw[row_index], install_width
                )
            ] += 1
            occurrences_d = (
                directory_keys.get(dirproperty_text.casefold(), 0)
                if directory_usable
                else None
            )
            _tally_ref(
                dirproperty_counts,
                occurrences_d,
                "in",
                "out",
                "amb",
                "un",
            )
            occurrences_c = (
                component_basis.get(component_text.casefold(), 0)
                if component_usable
                else None
            )
            _tally_ref(
                component_counts,
                occurrences_c,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            if occurrences_d is None or occurrences_c is None:
                # an incomplete basis can never yield a definitive claim
                inventory.rows_unavailable_basis += 1
        inventory.unique_keys = len(seen_keys)
        inventory.component_references_resolved = component_counts["resolved"]
        inventory.component_references_unresolved = component_counts[
            "unresolved"
        ]
        inventory.component_references_ambiguous = component_counts["ambiguous"]
        inventory.component_references_unavailable = component_counts[
            "unavailable"
        ]
        inventory.dirproperty_in_directory = dirproperty_counts["in"]
        inventory.dirproperty_not_in_directory = dirproperty_counts["out"]
        inventory.dirproperty_ambiguous = dirproperty_counts["amb"]
        inventory.dirproperty_unavailable = dirproperty_counts["un"]

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
        # zero declared rows: every present row (none) is classified, so
        # the coverage itself is complete regardless of reference bases
        inventory.inventory_complete = not truncated
    else:
        inventory.inventory_complete = (
            not truncated and directory_usable and component_usable
        )
    return inventory


def _decode_remove_folder(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
    directory_keys: dict[str, int] | None = None,
) -> RemoveFolderInventory:
    """Decode the bounded RemoveFolder table.

    ``Directory_`` is both primary key and a genuine Directory-table
    reference (a miss against a complete Directory basis is a real
    unresolved reference here, unlike RemoveFile's ``DirProperty``
    property reference). ``Component_`` is the required controlling
    component and ``InstallMode`` uses the documented shared RemoveFile
    family constants. Counts and classes only, identifiers never
    serialized, nothing deleted or resolved on any filesystem.
    """
    inventory = RemoveFolderInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(status: str, detail: str | None = None) -> RemoveFolderInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    try:
        columns, payload, declared_empty = _open_table(
            reader,
            strings,
            payloads,
            declared,
            "removefolder",
            "remove_folder_table_absent",
            (
                (
                    "directory_",
                    True,
                    "directory_column_missing_or_not_string",
                ),
                (
                    "component_",
                    True,
                    "component_column_missing_or_not_string",
                ),
                ("installmode", False, "installmode_column_missing"),
            ),
            "rfld",
        )
    except _TableRefusal as refusal:
        return fail(refusal.status, refusal.detail)
    widths = {name: (width, is_str) for name, width, is_str in columns}

    blocks = _column_blocks(payloads)
    _cn, (component_status, _cd, _cr, _crd, _crt), _cdir, comp_keys = (
        _decode_component_table(reader, strings, blocks, declared=declared)
    )
    component_known = component_status in ("decoded", "empty") and not _crt
    component_basis = comp_keys if component_known else None

    directory_usable = directory_keys is not None
    component_usable = component_basis is not None
    truncated = False
    directory_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    component_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_REMOVEFOLDER_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_REMOVEFOLDER_ROWS)
        directory_refs = cells["directory_"]
        component_refs = cells["component_"]
        install_mode_raw = cells["installmode"]
        install_width = widths["installmode"][0]
        seen_keys: dict[str, int] = {}
        for row_index in range(processed):
            try:
                directory_text = _string_cell(
                    directory_refs[row_index], strings
                )
            except ValueError:
                directory_text = None
            try:
                component_text = _string_cell(
                    component_refs[row_index], strings
                )
            except ValueError:
                component_text = None
            directory_invalid = directory_text is None
            component_invalid = component_text is None
            folded_key = (
                directory_text.casefold()
                if directory_text is not None
                else None
            )
            if folded_key is not None:
                prior = seen_keys.get(folded_key)
                if prior is None:
                    seen_keys[folded_key] = 1
                else:
                    seen_keys[folded_key] = prior + 1
                    inventory.duplicate_keys += 1
            if directory_invalid or component_invalid:
                # null or unreadable cells in the two required identifier
                # columns are malformed evidence, not absent relations
                inventory.rows_invalid += 1
                if directory_invalid:
                    inventory.directory_references_invalid += 1
                if component_invalid:
                    inventory.component_references_invalid += 1
                continue
            inventory.rows_decoded += 1
            inventory.install_mode_counts[
                _install_mode_class(
                    install_mode_raw[row_index], install_width
                )
            ] += 1
            occurrences_d = (
                directory_keys.get(folded_key, 0)
                if directory_usable
                else None
            )
            occurrences_c = (
                component_basis.get(component_text.casefold(), 0)
                if component_usable
                else None
            )
            _tally_ref(
                directory_counts,
                occurrences_d,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            _tally_ref(
                component_counts,
                occurrences_c,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            if occurrences_d is None or occurrences_c is None:
                # an incomplete basis can never yield a definitive claim
                inventory.rows_unavailable_basis += 1
        inventory.unique_keys = len(seen_keys)
        inventory.directory_references_resolved = directory_counts["resolved"]
        inventory.directory_references_unresolved = directory_counts[
            "unresolved"
        ]
        inventory.directory_references_ambiguous = directory_counts["ambiguous"]
        inventory.directory_references_unavailable = directory_counts[
            "unavailable"
        ]
        inventory.component_references_resolved = component_counts["resolved"]
        inventory.component_references_unresolved = component_counts[
            "unresolved"
        ]
        inventory.component_references_ambiguous = component_counts["ambiguous"]
        inventory.component_references_unavailable = component_counts[
            "unavailable"
        ]

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
        inventory.inventory_complete = not truncated
    else:
        inventory.inventory_complete = (
            not truncated and directory_usable and component_usable
        )
    return inventory


def _decode_ini_file(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
    directory_keys: dict[str, int] | None = None,
) -> IniFileInventory:
    """Decode the bounded IniFile table.

    Documented schema: ``IniFile`` (required primary key), ``FileName``,
    ``Section``, ``Key``, ``Value`` (all required Formatted/text cells),
    ``DirProperty`` (nullable - null is the documented Windows-folder
    default), ``Action`` (documented 0/1/3 enum) and ``Component_``.
    Counts and fixed classifications only; identifiers and text contents
    never serialized; nothing is opened or modified on any filesystem.
    """
    inventory = IniFileInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(status: str, detail: str | None = None) -> IniFileInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    try:
        columns, payload, declared_empty = _open_table(
            reader,
            strings,
            payloads,
            declared,
            "inifile",
            "ini_file_table_absent",
            (
                ("inifile", True, "inifile_column_missing_or_not_string"),
                ("filename", True, "filename_column_missing_or_not_string"),
                ("section", True, "section_column_missing_or_not_string"),
                ("key", True, "key_column_missing_or_not_string"),
                ("value", True, "value_column_missing_or_not_string"),
                ("dirproperty", True, "dirproperty_column_missing_or_not_string"),
                ("component_", True, "component_column_missing_or_not_string"),
                ("action", False, "action_column_missing"),
            ),
            "ini",
        )
    except _TableRefusal as refusal:
        return fail(refusal.status, refusal.detail)
    widths = {name: (width, is_str) for name, width, is_str in columns}

    blocks = _column_blocks(payloads)
    _cn, (component_status, _cd, _cr, _crd, _crt), _cdir, comp_keys = (
        _decode_component_table(reader, strings, blocks, declared=declared)
    )
    component_known = component_status in ("decoded", "empty") and not _crt
    component_basis = comp_keys if component_known else None

    directory_usable = directory_keys is not None
    component_usable = component_basis is not None
    truncated = False
    component_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    dirproperty_counts = {"in": 0, "out": 0, "amb": 0, "un": 0}

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_INIFILE_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_INIFILE_ROWS)
        key_refs = cells["inifile"]
        component_refs = cells["component_"]
        dirproperty_refs = cells["dirproperty"]
        action_raw = cells["action"]
        action_width = widths["action"][0]
        text_refs = {
            name: cells[name] for name in ("filename", "section", "key", "value")
        }
        seen_keys: dict[str, int] = {}
        seen_pairs: dict[tuple[str, str, str], int] = {}
        for row_index in range(processed):
            try:
                key_text = _string_cell(key_refs[row_index], strings)
            except ValueError:
                key_text = None
            try:
                component_text = _string_cell(
                    component_refs[row_index], strings
                )
            except ValueError:
                component_text = None
            raw_dirproperty = dirproperty_refs[row_index]
            try:
                dirproperty_text = (
                    None
                    if raw_dirproperty == 0
                    else _string_cell(raw_dirproperty, strings)
                )
                # the documented null DirProperty (Windows-folder
                # default) is a valid row, never malformed evidence
                dirproperty_invalid = raw_dirproperty != 0 and (
                    dirproperty_text is None
                )
            except ValueError:
                dirproperty_text = None
                dirproperty_invalid = True
            key_invalid = key_text is None
            component_invalid = component_text is None
            folded_key = key_text.casefold() if key_text is not None else None
            if folded_key is not None:
                prior = seen_keys.get(folded_key)
                if prior is None:
                    seen_keys[folded_key] = 1
                else:
                    seen_keys[folded_key] = prior + 1
                    inventory.duplicate_keys += 1
            field_texts: dict[str, str | None] = {}
            for name, refs in text_refs.items():
                try:
                    text = _string_cell(refs[row_index], strings)
                except ValueError:
                    text = None
                    inventory.field_classes[name]["invalid"] += 1
                inventory.field_classes[name][_ini_field_class(text, False)] += 1
                field_texts[name] = text
            # a same-(FileName,Section,Key) second declaration is the
            # documented conflicting-direction evidence, counted only
            if all(
                field_texts[name] is not None for name in ("filename", "section", "key")
            ):
                folded_pair = (
                    field_texts["filename"].casefold(),  # type: ignore[union-attr]
                    field_texts["section"].casefold(),  # type: ignore[union-attr]
                    field_texts["key"].casefold(),  # type: ignore[union-attr]
                )
                prior = seen_pairs.get(folded_pair)
                if prior is None:
                    seen_pairs[folded_pair] = 1
                else:
                    seen_pairs[folded_pair] = prior + 1
                    inventory.duplicate_section_key_pairs += 1
            # null DirProperty is the documented Windows-folder default
            # and a valid row; null or unreadable cells in the required
            # identifier columns are malformed evidence
            if key_invalid or component_invalid or dirproperty_invalid:
                inventory.rows_invalid += 1
                if component_invalid:
                    inventory.component_references_invalid += 1
                if dirproperty_invalid:
                    inventory.dirproperty_invalid += 1
                continue
            inventory.rows_decoded += 1
            raw_action = action_raw[row_index]
            action_value = _int_cell(raw_action, action_width)
            inventory.action_counts[
                {
                    0: "add_line",
                    1: "create_line",
                    3: "add_tag",
                }.get(action_value, "unknown")
            ] += 1
            if dirproperty_text is None:
                # a documented null default cannot be resolved against
                # the Directory basis: Windows-folder rows are not
                # unavailable-basis evidence
                inventory.dirproperty_windows_folder += 1
                dirproperty_basis_unavailable = False
            else:
                occurrences_d = (
                    directory_keys.get(dirproperty_text.casefold(), 0)
                    if directory_usable
                    else None
                )
                _tally_ref(
                    dirproperty_counts,
                    occurrences_d,
                    "in",
                    "out",
                    "amb",
                    "un",
                )
                dirproperty_basis_unavailable = occurrences_d is None
            occurrences_c = (
                component_basis.get(component_text.casefold(), 0)
                if component_usable
                else None
            )
            _tally_ref(
                component_counts,
                occurrences_c,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            if dirproperty_basis_unavailable or occurrences_c is None:
                inventory.rows_unavailable_basis += 1
        inventory.unique_keys = len(seen_keys)
        inventory.component_references_resolved = component_counts["resolved"]
        inventory.component_references_unresolved = component_counts[
            "unresolved"
        ]
        inventory.component_references_ambiguous = component_counts["ambiguous"]
        inventory.component_references_unavailable = component_counts[
            "unavailable"
        ]
        inventory.dirproperty_in_directory = dirproperty_counts["in"]
        inventory.dirproperty_not_in_directory = dirproperty_counts["out"]
        inventory.dirproperty_ambiguous = dirproperty_counts["amb"]
        inventory.dirproperty_unavailable = dirproperty_counts["un"]

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
        inventory.inventory_complete = not truncated
    else:
        inventory.inventory_complete = (
            not truncated and directory_usable and component_usable
        )
    return inventory


def _decode_remove_ini_file(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
    directory_keys: dict[str, int] | None = None,
) -> RemoveIniFileInventory:
    """Decode the bounded RemoveIniFile table.

    Documented schema: ``RemoveIniFile`` (required primary key),
    ``FileName``, ``Section``, ``Key`` (required), ``Value`` (nullable;
    only meaningful with the documented remove-tag action),
    ``DirProperty`` (nullable - null is the documented Windows-folder
    default), ``Action`` (documented 2/4 enum, its own - never merged
    with IniFile's) and ``Component_``. Counts and fixed classifications
    only; identifiers and text contents never serialized; nothing is
    opened or modified on any filesystem.
    """
    inventory = RemoveIniFileInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(
        status: str, detail: str | None = None
    ) -> RemoveIniFileInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    try:
        columns, payload, declared_empty = _open_table(
            reader,
            strings,
            payloads,
            declared,
            "removeinifile",
            "remove_ini_file_table_absent",
            (
                (
                    "removeinifile",
                    True,
                    "removeinifile_column_missing_or_not_string",
                ),
                ("filename", True, "filename_column_missing_or_not_string"),
                ("section", True, "section_column_missing_or_not_string"),
                ("key", True, "key_column_missing_or_not_string"),
                ("value", True, "value_column_missing_or_not_string"),
                ("dirproperty", True, "dirproperty_column_missing_or_not_string"),
                ("component_", True, "component_column_missing_or_not_string"),
                ("action", False, "action_column_missing"),
            ),
            "rini",
        )
    except _TableRefusal as refusal:
        return fail(refusal.status, refusal.detail)
    widths = {name: (width, is_str) for name, width, is_str in columns}

    blocks = _column_blocks(payloads)
    _cn, (component_status, _cd, _cr, _crd, _crt), _cdir, comp_keys = (
        _decode_component_table(reader, strings, blocks, declared=declared)
    )
    component_known = component_status in ("decoded", "empty") and not _crt
    component_basis = comp_keys if component_known else None

    directory_usable = directory_keys is not None
    component_usable = component_basis is not None
    truncated = False
    component_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    dirproperty_counts = {"in": 0, "out": 0, "amb": 0, "un": 0}

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_REMOVEINIFILE_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_REMOVEINIFILE_ROWS)
        key_refs = cells["removeinifile"]
        component_refs = cells["component_"]
        dirproperty_refs = cells["dirproperty"]
        action_raw = cells["action"]
        action_width = widths["action"][0]
        text_refs = {
            name: cells[name] for name in ("filename", "section", "key", "value")
        }
        seen_keys: dict[str, int] = {}
        seen_pairs: dict[tuple[str, str, str], int] = {}
        for row_index in range(processed):
            try:
                key_text = _string_cell(key_refs[row_index], strings)
            except ValueError:
                key_text = None
            try:
                component_text = _string_cell(
                    component_refs[row_index], strings
                )
            except ValueError:
                component_text = None
            raw_dirproperty = dirproperty_refs[row_index]
            try:
                dirproperty_text = (
                    None
                    if raw_dirproperty == 0
                    else _string_cell(raw_dirproperty, strings)
                )
                # the documented null DirProperty (Windows-folder
                # default) is a valid row, never malformed evidence
                dirproperty_invalid = raw_dirproperty != 0 and (
                    dirproperty_text is None
                )
            except ValueError:
                dirproperty_text = None
                dirproperty_invalid = True
            key_invalid = key_text is None
            component_invalid = component_text is None
            folded_key = key_text.casefold() if key_text is not None else None
            if folded_key is not None:
                prior = seen_keys.get(folded_key)
                if prior is None:
                    seen_keys[folded_key] = 1
                else:
                    seen_keys[folded_key] = prior + 1
                    inventory.duplicate_keys += 1
            field_texts: dict[str, str | None] = {}
            for name, refs in text_refs.items():
                try:
                    text = _string_cell(refs[row_index], strings)
                except ValueError:
                    text = None
                    inventory.field_classes[name]["invalid"] += 1
                inventory.field_classes[name][_ini_field_class(text, False)] += 1
                field_texts[name] = text
            if all(
                field_texts[name] is not None for name in ("filename", "section", "key")
            ):
                folded_pair = (
                    field_texts["filename"].casefold(),  # type: ignore[union-attr]
                    field_texts["section"].casefold(),  # type: ignore[union-attr]
                    field_texts["key"].casefold(),  # type: ignore[union-attr]
                )
                prior = seen_pairs.get(folded_pair)
                if prior is None:
                    seen_pairs[folded_pair] = 1
                else:
                    seen_pairs[folded_pair] = prior + 1
                    inventory.duplicate_section_key_pairs += 1
            if key_invalid or component_invalid or dirproperty_invalid:
                inventory.rows_invalid += 1
                if component_invalid:
                    inventory.component_references_invalid += 1
                if dirproperty_invalid:
                    inventory.dirproperty_invalid += 1
                continue
            inventory.rows_decoded += 1
            raw_action = action_raw[row_index]
            action_value = _int_cell(raw_action, action_width)
            inventory.action_counts[
                {2: "remove_line", 4: "remove_tag"}.get(action_value, "unknown")
            ] += 1
            if dirproperty_text is None:
                inventory.dirproperty_windows_folder += 1
                dirproperty_basis_unavailable = False
            else:
                occurrences_d = (
                    directory_keys.get(dirproperty_text.casefold(), 0)
                    if directory_usable
                    else None
                )
                _tally_ref(
                    dirproperty_counts,
                    occurrences_d,
                    "in",
                    "out",
                    "amb",
                    "un",
                )
                dirproperty_basis_unavailable = occurrences_d is None
            occurrences_c = (
                component_basis.get(component_text.casefold(), 0)
                if component_usable
                else None
            )
            _tally_ref(
                component_counts,
                occurrences_c,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            if dirproperty_basis_unavailable or occurrences_c is None:
                inventory.rows_unavailable_basis += 1
        inventory.unique_keys = len(seen_keys)
        inventory.component_references_resolved = component_counts["resolved"]
        inventory.component_references_unresolved = component_counts[
            "unresolved"
        ]
        inventory.component_references_ambiguous = component_counts["ambiguous"]
        inventory.component_references_unavailable = component_counts[
            "unavailable"
        ]
        inventory.dirproperty_in_directory = dirproperty_counts["in"]
        inventory.dirproperty_not_in_directory = dirproperty_counts["out"]
        inventory.dirproperty_ambiguous = dirproperty_counts["amb"]
        inventory.dirproperty_unavailable = dirproperty_counts["un"]

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
        inventory.inventory_complete = not truncated
    else:
        inventory.inventory_complete = (
            not truncated and directory_usable and component_usable
        )
    return inventory


def _decode_environment(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
) -> EnvironmentInventory:
    """Decode the bounded Environment table.

    Documented semantics: ``Environment`` (required primary key),
    ``Component_`` (required controlling component), ``Name`` with the
    documented prefix characters and ``Value`` as the nullable Formatted
    cell with the documented ``[~]`` marker. All of it is classified as
    opaque presence; identifiers and value text never serialized, no
    real environment is touched, and no installer action is simulated.
    """
    inventory = EnvironmentInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(
        status: str, detail: str | None = None
    ) -> EnvironmentInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    try:
        columns, payload, declared_empty = _open_table(
            reader,
            strings,
            payloads,
            declared,
            "environment",
            "environment_table_absent",
            (
                (
                    "environment",
                    True,
                    "environment_column_missing_or_not_string",
                ),
                ("name", True, "name_column_missing_or_not_string"),
                ("value", True, "value_column_missing_or_not_string"),
                ("component_", True, "component_column_missing_or_not_string"),
            ),
            "env",
        )
    except _TableRefusal as refusal:
        return fail(refusal.status, refusal.detail)

    blocks = _column_blocks(payloads)
    _cn, (component_status, _cd, _cr, _crd, _crt), _cdir, comp_keys = (
        _decode_component_table(reader, strings, blocks, declared=declared)
    )
    component_known = component_status in ("decoded", "empty") and not _crt
    component_basis = comp_keys if component_known else None

    component_usable = component_basis is not None
    truncated = False
    component_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_ENVIRONMENT_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_ENVIRONMENT_ROWS)
        key_refs = cells["environment"]
        name_refs = cells["name"]
        value_refs = cells["value"]
        component_refs = cells["component_"]
        seen_keys: dict[str, int] = {}
        for row_index in range(processed):
            try:
                key_text = _string_cell(key_refs[row_index], strings)
            except ValueError:
                key_text = None
            key_invalid = key_text is None
            folded_key = key_text.casefold() if key_text is not None else None
            if folded_key is not None:
                prior = seen_keys.get(folded_key)
                if prior is None:
                    seen_keys[folded_key] = 1
                else:
                    seen_keys[folded_key] = prior + 1
                    inventory.duplicate_keys += 1
            # Name classification: collect the documented leading prefix
            # characters, count each documented operation per row, and
            # keep documented-invalid combinations and prefix-only names
            # explicitly unknown, never reinterpreted
            try:
                name_text = _string_cell(name_refs[row_index], strings)
            except ValueError:
                name_text = None
            name_invalid = name_text is None
            plus_prefix = False
            if not name_invalid:
                index = 0
                collected: set[str] = set()
                while index < len(name_text) and name_text[index] in "=+-!*":
                    collected.add(name_text[index])
                    index += 1
                variable = name_text[index:]
                plus_prefix = "+" in collected
                if not collected:
                    inventory.name_prefix_counts["none"] += 1
                if collected:
                    if "=" in collected:
                        inventory.name_prefix_counts["set"] += 1
                    if "+" in collected:
                        inventory.name_prefix_counts[
                            "create_if_absent"
                        ] += 1
                    if "-" in collected:
                        inventory.name_prefix_counts[
                            "remove_on_uninstall"
                        ] += 1
                    if "!" in collected:
                        inventory.name_prefix_counts[
                            "remove_on_install_match"
                        ] += 1
                    if "*" in collected:
                        inventory.name_prefix_counts["machine_scope"] += 1
                        inventory.machine_scope_rows += 1
                if variable == "":
                    # a name carrying only prefix characters carries no
                    # variable name: explicitly unknown syntax
                    inventory.unknown_syntax_names += 1
                    inventory.name_prefix_counts["unknown_syntax"] += 1
                if (
                    ("=" in collected and "+" in collected)
                    or ("!" in collected and "+" in collected)
                    or ("!" in collected and "=" in collected)
                ):
                    # documented invalid combinations (=+, !+, !=)
                    inventory.documented_invalid_combinations += 1
            # Value classification: the documented [~] marker, null and
            # empty kept distinct, everything opaque
            try:
                value_text = _string_cell(value_refs[row_index], strings)
            except ValueError:
                value_text = None
                inventory.value_classes["invalid"] += 1
            tilde_value = False
            if value_text is None:
                inventory.value_classes["null"] += 1
            elif value_text == "":
                inventory.value_classes["empty"] += 1
            elif (
                value_text.startswith("[~]")
                and value_text.endswith("[~]")
                and len(value_text) >= 6
            ):
                # [~] on both ends is an unknown shape, never split
                inventory.value_classes["unknown_syntax"] += 1
            elif value_text.startswith("[~]"):
                inventory.value_classes["append_marker"] += 1
                tilde_value = True
            elif value_text.endswith("[~]"):
                inventory.value_classes["prepend_marker"] += 1
                tilde_value = True
            elif "[" in value_text or "%" in value_text:
                inventory.value_classes["formatted_marker"] += 1
            else:
                inventory.value_classes["plain"] += 1
            try:
                component_text = _string_cell(
                    component_refs[row_index], strings
                )
            except ValueError:
                component_text = None
            component_invalid = component_text is None
            if key_invalid or name_invalid or component_invalid:
                # null or unreadable cells in the three required columns
                # are malformed evidence, not absent relations
                inventory.rows_invalid += 1
                if component_invalid:
                    inventory.component_references_invalid += 1
                continue
            inventory.rows_decoded += 1
            if plus_prefix and tilde_value:
                # documented mutual exclusion: a '+' prefix (create if
                # absent) and a [~] marker cannot combine
                inventory.plus_prefix_with_tilde_values += 1
            occurrences_c = (
                component_basis.get(component_text.casefold(), 0)
                if component_usable
                else None
            )
            _tally_ref(
                component_counts,
                occurrences_c,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            if occurrences_c is None:
                inventory.rows_unavailable_basis += 1
        inventory.unique_keys = len(seen_keys)
        inventory.component_references_resolved = component_counts["resolved"]
        inventory.component_references_unresolved = component_counts[
            "unresolved"
        ]
        inventory.component_references_ambiguous = component_counts["ambiguous"]
        inventory.component_references_unavailable = component_counts[
            "unavailable"
        ]

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
        inventory.inventory_complete = not truncated
    else:
        inventory.inventory_complete = not truncated and component_usable
    return inventory




def _decode_prog_ids(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
) -> tuple[ProgIdInventory, dict[str, int] | None]:
    """Decode the bounded ProgId table.

    Returns ``(inventory, basis)`` where ``basis`` is the internal
    ProgId-key fold-count map (or ``None`` when the inventory is absent,
    undecodable or truncated, so one decode can never support a
    "definitively missing" parent claim). Documented semantics:
    ``ProgId`` is the required primary key and ``ProgId_Parent`` the
    nullable foreign key whose presence defines a version-independent
    ProgId entry (null is a valid documented row shape, counted
    separately and never repaired); the Class and Icon tables are not
    decoded here, so those cells are only presence-counted.
    Identifiers never serialized, nothing registered or advertised.
    """
    inventory = ProgIdInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(
        status: str, detail: str | None = None
    ) -> tuple[ProgIdInventory, dict[str, int] | None]:
        inventory.status = status
        inventory.detail = detail
        return inventory, None

    try:
        columns, payload, declared_empty = _open_table(
            reader,
            strings,
            payloads,
            declared,
            "progid",
            "progid_table_absent",
            (
                ("progid", True, "progid_column_missing_or_not_string"),
                (
                    "progid_parent",
                    True,
                    "parent_column_missing_or_not_string",
                ),
                ("class_", True, "class_column_missing_or_not_string"),
                ("description", True, "description_column_missing"),
                ("icon_", True, "icon_column_missing_or_not_string"),
                ("iconindex", False, "iconindex_column_missing"),
            ),
            "progid",
        )
    except _TableRefusal as refusal:
        return fail(refusal.status, refusal.detail)

    widths = {name: (width, is_str) for name, width, is_str in columns}
    iconindex_width = widths.get("iconindex", (2, False))[0]
    truncated = False
    parent_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    seen_keys: dict[str, int] = {}

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_PROGID_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_PROGID_ROWS)
        key_refs = cells["progid"]
        parent_refs = cells["progid_parent"]
        class_refs = cells["class_"]
        icon_refs = cells["icon_"]
        iconindex_cells = cells["iconindex"]
        for row_index in range(processed):
            try:
                key_text = _string_cell(key_refs[row_index], strings)
            except ValueError:
                key_text = None
            key_invalid = key_text is None
            folded_key = key_text.casefold() if key_text is not None else None
            if folded_key is not None:
                prior = seen_keys.get(folded_key)
                if prior is None:
                    seen_keys[folded_key] = 1
                else:
                    seen_keys[folded_key] = prior + 1
                    inventory.duplicate_keys += 1
            class_unreadable = False
            try:
                class_text = _string_cell(class_refs[row_index], strings)
            except ValueError:
                class_text = None
                class_unreadable = True
                inventory.class_cells_invalid += 1
            if class_text is None and not class_unreadable:
                # documented null Class_ on a dependent entry:
                # registration through the Extension/Verb path; the
                # Class table is not decoded here, so this stays
                # presence-classified only
                inventory.class_cells_null += 1
            elif class_text is not None:
                inventory.class_cells_present += 1
            icon_unreadable = False
            try:
                icon_text = _string_cell(icon_refs[row_index], strings)
            except ValueError:
                icon_text = None
                icon_unreadable = True
                inventory.icon_cells_invalid += 1
            if icon_text is None and not icon_unreadable:
                inventory.icon_cells_null += 1
            elif icon_text is not None:
                inventory.icon_cells_present += 1
            icon_index_value = _int_cell(
                iconindex_cells[row_index], iconindex_width
            )
            try:
                parent_text = _string_cell(parent_refs[row_index], strings)
            except ValueError:
                parent_text = None
                inventory.parent_references_invalid += 1
            if key_invalid:
                # a null or unreadable primary key is malformed evidence
                inventory.rows_invalid += 1
                continue
            inventory.rows_decoded += 1
            if parent_text is not None and (
                class_text is not None
                or icon_text is not None
                or icon_index_value is not None
            ):
                # documented invariant: Class_, Icon_ and IconIndex
                # must be Null on a version-independent ProgId entry
                # (the row that carries ProgId_Parent). Counted as a
                # static documentation deviation, never a risk weight.
                inventory.documented_invalid_rows += 1
        # second bounded pass: parent resolution against the complete
        # folded key set of this very table, so self- and forward
        # references within one bounded inventory resolve honestly
        for row_index in range(processed):
            try:
                key_text = _string_cell(key_refs[row_index], strings)
            except ValueError:
                continue
            parent_unreadable = False
            try:
                parent_text = _string_cell(parent_refs[row_index], strings)
            except ValueError:
                parent_text = None
                parent_unreadable = True
            if parent_text is None:
                if not parent_unreadable:
                    # documented null parent: an ordinary dependent
                    # ProgId row, a valid row shape counted separately
                    # and never repaired or resolved
                    inventory.parent_references_null += 1
                continue
            # the parent basis is this table's own key set: usable
            # exactly when the decode itself is not truncated
            occurrences = (
                seen_keys.get(parent_text.casefold(), 0)
                if not truncated
                else None
            )
            _tally_ref(
                parent_counts,
                occurrences,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            if occurrences is None:
                # a truncated inventory can never support a definitive
                # "missing parent" claim
                inventory.rows_unavailable_basis += 1
        inventory.unique_keys = len(seen_keys)
        inventory.parent_references_resolved = parent_counts["resolved"]
        inventory.parent_references_unresolved = parent_counts["unresolved"]
        inventory.parent_references_ambiguous = parent_counts["ambiguous"]
        inventory.parent_references_unavailable = parent_counts["unavailable"]

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
    inventory.inventory_complete = not truncated
    return inventory, (None if truncated else dict(seen_keys))


def _decode_extensions(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
    progid_keys: dict[str, int] | None = None,
    feature_keys: dict[str, int] | None = None,
) -> tuple[ExtensionInventory, dict[str, int] | None]:
    """Decode the bounded Extension table.

    Returns ``(inventory, basis)`` where ``basis`` is the internal
    Extension-key fold-count map (or ``None`` when unusable) for the
    Verb decoder. Documented semantics: ``Extension`` is the required
    primary key, ``Component_`` and ``Feature_`` are required foreign
    keys resolved against the complete Component and Feature
    inventories, ``ProgId_`` is the nullable foreign key into the ProgId
    table (null counted separately, never "repaired") and ``MIME_`` is
    counted as presence only because the MIME table is not decoded
    here. A partial basis never fabricates a dangling claim;
    identifiers never serialized, nothing registered.
    """
    inventory = ExtensionInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(
        status: str, detail: str | None = None
    ) -> tuple[ExtensionInventory, dict[str, int] | None]:
        inventory.status = status
        inventory.detail = detail
        return inventory, None

    try:
        columns, payload, declared_empty = _open_table(
            reader,
            strings,
            payloads,
            declared,
            "extension",
            "extension_table_absent",
            (
                ("extension", True, "extension_column_missing_or_not_string"),
                (
                    "component_",
                    True,
                    "component_column_missing_or_not_string",
                ),
                ("progid_", True, "progid_column_missing_or_not_string"),
                ("mime_", True, "mime_column_missing_or_not_string"),
                ("feature_", True, "feature_column_missing_or_not_string"),
            ),
            "extension",
        )
    except _TableRefusal as refusal:
        return fail(refusal.status, refusal.detail)

    blocks = _column_blocks(payloads)
    _cn, (component_status, _cd, _cr, _crd, _crt), _cdir, comp_keys = (
        _decode_component_table(reader, strings, blocks, declared=declared)
    )
    component_known = component_status in ("decoded", "empty") and not _crt
    component_basis = comp_keys if component_known else None

    component_usable = component_basis is not None
    feature_usable = feature_keys is not None
    progid_usable = progid_keys is not None
    truncated = False
    component_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    progid_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    feature_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    seen_keys: dict[str, int] = {}

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_EXTENSION_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_EXTENSION_ROWS)
        key_refs = cells["extension"]
        component_refs = cells["component_"]
        progid_refs = cells["progid_"]
        mime_refs = cells["mime_"]
        feature_refs = cells["feature_"]
        for row_index in range(processed):
            try:
                key_text = _string_cell(key_refs[row_index], strings)
            except ValueError:
                key_text = None
            key_invalid = key_text is None
            folded_key = key_text.casefold() if key_text is not None else None
            if folded_key is not None:
                prior = seen_keys.get(folded_key)
                if prior is None:
                    seen_keys[folded_key] = 1
                else:
                    seen_keys[folded_key] = prior + 1
                    inventory.duplicate_keys += 1
            try:
                component_text = _string_cell(
                    component_refs[row_index], strings
                )
            except ValueError:
                component_text = None
            try:
                progid_text = _string_cell(progid_refs[row_index], strings)
            except ValueError:
                progid_text = None
                inventory.progid_references_invalid += 1
            try:
                mime_text = _string_cell(mime_refs[row_index], strings)
            except ValueError:
                mime_text = None
                inventory.mime_cells_invalid += 1
            if mime_text is None:
                inventory.mime_cells_null += 1
            else:
                inventory.mime_cells_present += 1
            try:
                feature_text = _string_cell(feature_refs[row_index], strings)
            except ValueError:
                feature_text = None
                inventory.feature_references_invalid += 1
            component_invalid = component_text is None
            feature_invalid = feature_text is None
            if key_invalid or component_invalid or feature_invalid:
                # null or unreadable cells in the required identifier
                # columns are malformed evidence, not absent relations
                inventory.rows_invalid += 1
                if component_invalid:
                    inventory.component_references_invalid += 1
                if feature_invalid:
                    inventory.feature_references_invalid += 1
                continue
            inventory.rows_decoded += 1
            occurrences_c = (
                component_basis.get(component_text.casefold(), 0)
                if component_usable
                else None
            )
            _tally_ref(
                component_counts,
                occurrences_c,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            progid_basis_unavailable = False
            if progid_text is None:
                # documented null ProgId_: a valid row shape, counted
                # separately and never resolved or repaired
                inventory.progid_references_null += 1
            else:
                occurrences_p = (
                    progid_keys.get(progid_text.casefold(), 0)
                    if progid_usable
                    else None
                )
                _tally_ref(
                    progid_counts,
                    occurrences_p,
                    "resolved",
                    "unresolved",
                    "ambiguous",
                    "unavailable",
                )
                progid_basis_unavailable = occurrences_p is None
            occurrences_f = (
                feature_keys.get(feature_text.casefold(), 0)
                if feature_usable
                else None
            )
            _tally_ref(
                feature_counts,
                occurrences_f,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            if (
                occurrences_c is None
                or progid_basis_unavailable
                or occurrences_f is None
            ):
                # an incomplete basis can never yield a definitive claim
                inventory.rows_unavailable_basis += 1
        inventory.unique_keys = len(seen_keys)
        inventory.component_references_resolved = component_counts["resolved"]
        inventory.component_references_unresolved = component_counts[
            "unresolved"
        ]
        inventory.component_references_ambiguous = component_counts["ambiguous"]
        inventory.component_references_unavailable = component_counts[
            "unavailable"
        ]
        inventory.progid_references_resolved = progid_counts["resolved"]
        inventory.progid_references_unresolved = progid_counts["unresolved"]
        inventory.progid_references_ambiguous = progid_counts["ambiguous"]
        inventory.progid_references_unavailable = progid_counts["unavailable"]
        inventory.feature_references_resolved = feature_counts["resolved"]
        inventory.feature_references_unresolved = feature_counts["unresolved"]
        inventory.feature_references_ambiguous = feature_counts["ambiguous"]
        inventory.feature_references_unavailable = feature_counts["unavailable"]

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
        inventory.inventory_complete = not truncated
    else:
        inventory.inventory_complete = (
            not truncated and component_usable and feature_usable
        )
    return inventory, (None if truncated else dict(seen_keys))


def _decode_verbs(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
    extension_keys: dict[str, int] | None = None,
) -> VerbInventory:
    """Decode the bounded Verb table.

    Documented semantics: the compound primary key is
    ``(Extension_, Verb)``, ``Extension_`` is the required foreign key
    into the Extension table (resolved against that complete inventory;
    an unusable basis means no dangling claim is ever fabricated) and
    ``Sequence`` is the nullable documented default-ordering cell (null
    = not considered for the ordered shell list). ``Command`` and
    ``Argument`` are counted as presence only, never expanded or
    evaluated. No extension, no verb, no command or argument text is
    ever serialized; nothing is registered and no shell integration is
    implied or simulated.
    """
    inventory = VerbInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(status: str, detail: str | None = None) -> VerbInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    try:
        columns, payload, declared_empty = _open_table(
            reader,
            strings,
            payloads,
            declared,
            "verb",
            "verb_table_absent",
            (
                (
                    "extension_",
                    True,
                    "extension_column_missing_or_not_string",
                ),
                ("verb", True, "verb_column_missing_or_not_string"),
                ("sequence", False, "sequence_column_missing"),
                ("command", True, "command_column_missing_or_not_string"),
                ("argument", True, "argument_column_missing_or_not_string"),
            ),
            "verb",
        )
    except _TableRefusal as refusal:
        return fail(refusal.status, refusal.detail)

    extension_usable = extension_keys is not None
    truncated = False
    extension_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_VERB_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_VERB_ROWS)
        extension_refs = cells["extension_"]
        verb_refs = cells["verb"]
        sequence_cells = cells["sequence"]
        argument_refs = cells["argument"]
        seen_pairs: dict[tuple[str, str], int] = {}
        seen_extensions: set[str] = set()
        for row_index in range(processed):
            try:
                extension_text = _string_cell(
                    extension_refs[row_index], strings
                )
            except ValueError:
                extension_text = None
            extension_invalid = extension_text is None
            try:
                verb_text = _string_cell(verb_refs[row_index], strings)
            except ValueError:
                verb_text = None
            verb_invalid = verb_text is None
            try:
                argument_text = _string_cell(argument_refs[row_index], strings)
            except ValueError:
                argument_text = None
                inventory.argument_cells_invalid += 1
            if argument_text is None:
                inventory.argument_cells_null += 1
            else:
                inventory.argument_cells_present += 1
            if extension_invalid or verb_invalid:
                # null or unreadable cells in the compound primary key
                # are malformed evidence, not absent relations
                inventory.rows_invalid += 1
                if extension_invalid:
                    inventory.extension_references_invalid += 1
                continue
            inventory.rows_decoded += 1
            if _int_cell(sequence_cells[row_index], 2) is not None:
                # non-null Sequence: a documented default-verb ordering
                # candidate, still only a declared atom
                inventory.ordered_verb_rows += 1
            folded_pair = (
                extension_text.casefold(),
                verb_text.casefold(),
            )
            prior = seen_pairs.get(folded_pair)
            if prior is None:
                seen_pairs[folded_pair] = 1
            else:
                seen_pairs[folded_pair] = prior + 1
                inventory.duplicate_pairs += 1
            seen_extensions.add(folded_pair[0])
            occurrences_e = (
                extension_keys.get(folded_pair[0], 0)
                if extension_usable
                else None
            )
            _tally_ref(
                extension_counts,
                occurrences_e,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            if occurrences_e is None:
                inventory.rows_unavailable_basis += 1
        inventory.unique_pairs = len(seen_pairs)
        inventory.unique_extensions = len(seen_extensions)
        inventory.extension_references_resolved = extension_counts["resolved"]
        inventory.extension_references_unresolved = extension_counts[
            "unresolved"
        ]
        inventory.extension_references_ambiguous = extension_counts["ambiguous"]
        inventory.extension_references_unavailable = extension_counts[
            "unavailable"
        ]

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
    inventory.inventory_complete = not truncated and extension_usable
    return inventory




def _decode_msi_file_hash(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
) -> MsiFileHashInventory:
    """Decode the bounded MsiFileHash table.

    Documented semantics: ``File_`` is the required primary key and
    foreign key into the File table (resolved against the complete
    File-key fold inventory), ``Options`` is the documented integer
    that must be 0 (any other declared value is counted as a
    documentation deviation, never a risk weight) and ``HashPart1-4``
    are the four documented 32-bit hash cells, counted as
    present/null only. No hash value, no file name and no identifier
    is ever serialized; no file on any volume is read back, no hash is
    recomputed or compared against any content, and the presence of a
    declared row never implies any existing file matches it.
    """
    inventory = MsiFileHashInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(status: str, detail: str | None = None) -> MsiFileHashInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    try:
        columns, payload, declared_empty = _open_table(
            reader,
            strings,
            payloads,
            declared,
            "msifilehash",
            "msifilehash_table_absent",
            (
                ("file_", True, "file_column_missing_or_not_string"),
                ("options", False, "options_column_missing"),
                ("hashpart1", False, "hashpart_column_missing"),
                ("hashpart2", False, "hashpart_column_missing"),
                ("hashpart3", False, "hashpart_column_missing"),
                ("hashpart4", False, "hashpart_column_missing"),
            ),
            "msifilehash",
        )
    except _TableRefusal as refusal:
        return fail(refusal.status, refusal.detail)

    widths = {name: (width, is_str) for name, width, is_str in columns}
    options_width = widths.get("options", (2, False))[0]
    part_widths = {
        name: widths.get(name, (4, False))[0]
        for name in ("hashpart1", "hashpart2", "hashpart3", "hashpart4")
    }
    blocks = _column_blocks(payloads)
    file_keys, _fk_status, _fk_detail, _fk_count = _decode_file_keys(
        reader, strings, blocks
    )
    file_usable = file_keys is not None
    truncated = False
    file_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    seen_keys: dict[str, int] = {}

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_MSIFILEHASH_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_MSIFILEHASH_ROWS)
        key_refs = cells["file_"]
        options_cells = cells["options"]
        part_cells = [
            cells[name]
            for name in ("hashpart1", "hashpart2", "hashpart3", "hashpart4")
        ]
        for row_index in range(processed):
            try:
                key_text = _string_cell(key_refs[row_index], strings)
            except ValueError:
                key_text = None
            folded_key = key_text.casefold() if key_text is not None else None
            if folded_key is not None:
                prior = seen_keys.get(folded_key)
                if prior is None:
                    seen_keys[folded_key] = 1
                else:
                    seen_keys[folded_key] = prior + 1
                    inventory.duplicate_keys += 1
            options_value = _int_cell(
                options_cells[row_index], options_width
            )
            if options_value not in (None, 0):
                # documented invariant: Options must be 0. Counted as a
                # declared documentation deviation only.
                inventory.options_nonzero_rows += 1
            for part_index, part_cell in enumerate(part_cells):
                if (
                    _int_cell(
                        part_cell[row_index],
                        part_widths[f"hashpart{part_index + 1}"],
                    )
                    is None
                ):
                    inventory.hash_parts_null += 1
                else:
                    inventory.hash_parts_present += 1
            if key_text is None:
                # a null or unreadable foreign key is malformed evidence
                inventory.rows_invalid += 1
                inventory.file_references_invalid += 1
                continue
            inventory.rows_decoded += 1
            occurrences = (
                file_keys.get(folded_key, 0) if file_usable else None
            )
            _tally_ref(
                file_counts,
                occurrences,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            if occurrences is None:
                # a truncated File basis can never support a
                # "dangling file reference" claim
                inventory.rows_unavailable_basis += 1
        inventory.unique_keys = len(seen_keys)
        inventory.file_references_resolved = file_counts["resolved"]
        inventory.file_references_unresolved = file_counts["unresolved"]
        inventory.file_references_ambiguous = file_counts["ambiguous"]
        inventory.file_references_unavailable = file_counts["unavailable"]

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
    inventory.inventory_complete = not truncated and file_usable
    return inventory


def _decode_icons(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
) -> tuple[IconInventory, dict[str, int] | None]:
    """Decode the bounded Icon table.

    Returns ``(inventory, basis)`` where ``basis`` is the internal
    Icon-Name fold-count map (or ``None`` when the inventory is absent,
    undecodable or truncated). Documented semantics: ``Name`` is the
    required primary key and ``Data`` the documented object/binary
    column. Real icon payloads live in separately named CFB streams
    this module never opens: a ``Data`` cell is classifiable only as
    "an object value is declared" versus raw null, so
    ``association`` counters compare each row's internal name against
    the casefolded ``icon.``-prefixed entries of the *directory* — a
    naming-convention match is a structural observation, never proof
    of a valid or readable binary payload. Names and stream names
    never serialized, no payload read back.
    """
    inventory = IconInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(
        status: str, detail: str | None = None
    ) -> tuple[IconInventory, dict[str, int] | None]:
        inventory.status = status
        inventory.detail = detail
        return inventory, None

    try:
        columns, payload, declared_empty = _open_table(
            reader,
            strings,
            payloads,
            declared,
            "icon",
            "icon_table_absent",
            (
                ("name", True, "name_column_missing_or_not_string"),
                ("data", False, "data_column_missing"),
            ),
            "icon",
        )
    except _TableRefusal as refusal:
        return fail(refusal.status, refusal.detail)

    truncated = False
    seen_keys: dict[str, int] = {}
    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_ICON_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_ICON_ROWS)
        name_refs = cells["name"]
        data_cells = cells["data"]
        # structural stream naming-convention observation: real
        # installers store each icon row's payload in a CFB stream whose
        # decoded name is the table name, a dot and the row's Name value
        icon_stream_entries = {
            name
            for name in _directory_stream_names(reader)
            if name.startswith("icon.")
        }
        inventory.icon_data_stream_entries = len(icon_stream_entries)
        for row_index in range(processed):
            try:
                name_text = _string_cell(name_refs[row_index], strings)
            except ValueError:
                name_text = None
                inventory.name_cells_unreadable += 1
            key_declared_valid = name_text is not None and name_text != ""
            if name_text is None and name_refs[row_index] == 0:
                inventory.name_cells_null += 1
            elif name_text == "":
                inventory.name_cells_empty += 1
            if name_text is not None:
                folded_key = name_text.casefold()
                prior = seen_keys.get(folded_key)
                if prior is None:
                    seen_keys[folded_key] = 1
                else:
                    seen_keys[folded_key] = prior + 1
                    inventory.duplicate_keys += 1
            if data_cells[row_index] == 0:
                inventory.data_cells_null += 1
            else:
                inventory.data_cells_declared += 1
                if not name_text:
                    # a null, empty or unreadable declared name leaves
                    # no usable association key at all
                    inventory.object_streams_name_unreadable += 1
                elif f"icon.{name_text}".casefold() in icon_stream_entries:
                    inventory.object_streams_matched += 1
                else:
                    inventory.object_streams_unmatched += 1
            if key_declared_valid:
                inventory.rows_decoded += 1
            else:
                # a null or empty primary key is malformed evidence
                inventory.rows_invalid += 1
        inventory.unique_keys = len(seen_keys)

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
    inventory.inventory_complete = not truncated
    return inventory, (None if truncated else dict(seen_keys))


def _decode_classes(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
    progid_keys: dict[str, int] | None = None,
    feature_keys: dict[str, int] | None = None,
    appid_keys: dict[str, int] | None = None,
    icon_keys: dict[str, int] | None = None,
) -> tuple[ClassInventory, dict[str, int] | None]:
    """Decode the bounded Class table.

    Returns ``(inventory, basis)`` where ``basis`` is the internal
    CLSID fold-count map (or ``None`` when the inventory is absent,
    undecodable or truncated) for the MIME decoder. Documented
    semantics: the compound primary key is ``(CLSID, Context)``,
    ``Component_`` and ``Feature_`` are required foreign keys resolved
    against the complete Component and Feature inventories,
    ``ProgId_Default``/``AppId_``/``Icon_`` are nullable foreign keys
    resolved against the ProgId, AppId and Icon inventories when their
    bases are usable (a partial basis never fabricates a dangling
    claim), ``DefInprocHandler`` is classified with the documented
    1/2/3 handler values and the documented inproc-Null invariant,
    ``IconIndex`` accepts only non-negative values, and
    ``Description``/``FileTypeMask``/``Argument`` are counted as
    presence only. No identifier, description, handler value or
    argument text is ever serialized; nothing is registered or
    activated here, and a declared Class row is never evidence of
    executed registration or of anything malicious.
    """
    inventory = ClassInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(
        status: str, detail: str | None = None
    ) -> tuple[ClassInventory, dict[str, int] | None]:
        inventory.status = status
        inventory.detail = detail
        return inventory, None

    try:
        columns, payload, declared_empty = _open_table(
            reader,
            strings,
            payloads,
            declared,
            "class",
            "class_table_absent",
            (
                ("clsid", True, "clsid_column_missing_or_not_string"),
                ("context", True, "context_column_missing_or_not_string"),
                (
                    "component_",
                    True,
                    "component_column_missing_or_not_string",
                ),
                ("progid_default", True, "progid_column_missing"),
                ("description", True, "description_column_missing"),
                ("appid_", True, "appid_column_missing"),
                ("filetypemask", True, "filetypemask_column_missing"),
                ("icon_", True, "icon_column_missing"),
                ("iconindex", False, "iconindex_column_missing"),
                ("definprochandler", True, "handler_column_missing"),
                ("argument", True, "argument_column_missing"),
                ("feature_", True, "feature_column_missing"),
                ("attributes", False, "attributes_column_missing"),
            ),
            "class",
        )
    except _TableRefusal as refusal:
        return fail(refusal.status, refusal.detail)

    widths = {name: (width, is_str) for name, width, is_str in columns}
    iconindex_width = widths.get("iconindex", (2, False))[0]
    attributes_width = widths.get("attributes", (2, False))[0]
    blocks = _column_blocks(payloads)
    _cn, (component_status, _cd, _cr, _crd, _crt), _cdir, comp_keys = (
        _decode_component_table(reader, strings, blocks, declared=declared)
    )
    component_known = component_status in ("decoded", "empty") and not _crt
    component_basis = comp_keys if component_known else None
    component_usable = component_basis is not None
    feature_usable = feature_keys is not None
    progid_usable = progid_keys is not None
    appid_usable = appid_keys is not None
    icon_usable = icon_keys is not None
    truncated = False
    component_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    feature_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    progid_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    appid_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    icon_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    seen_pairs: dict[tuple[str, str], int] = {}
    seen_clsids: dict[str, int] = {}

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_CLASS_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_CLASS_ROWS)
        clsid_refs = cells["clsid"]
        context_refs = cells["context"]
        component_refs = cells["component_"]
        progid_refs = cells["progid_default"]
        description_refs = cells["description"]
        appid_refs = cells["appid_"]
        filetypemask_refs = cells["filetypemask"]
        icon_refs = cells["icon_"]
        iconindex_cells = cells["iconindex"]
        handler_refs = cells["definprochandler"]
        argument_refs = cells["argument"]
        feature_refs = cells["feature_"]
        attributes_cells = cells["attributes"]
        for row_index in range(processed):
            row_unavailable_basis = False
            try:
                clsid_text = _string_cell(clsid_refs[row_index], strings)
            except ValueError:
                clsid_text = None
            try:
                context_text = _string_cell(context_refs[row_index], strings)
            except ValueError:
                context_text = None
            if clsid_text is not None:
                if _GUID_PATTERN.match(clsid_text):
                    inventory.clsid_shape_valid += 1
                else:
                    inventory.clsid_shape_invalid += 1
                folded = clsid_text.casefold()
                prior = seen_clsids.get(folded)
                if prior is None:
                    seen_clsids[folded] = 1
                else:
                    seen_clsids[folded] = prior + 1
            # documented Context classification: exactly the four
            # documented registry keys; everything else stays unknown
            folded_context: str | None = None
            if context_text is None:
                inventory.context_unknown += 1
            else:
                folded_context = context_text.casefold()
                if folded_context == "inprocserver":
                    inventory.context_inprocserver += 1
                elif folded_context == "inprocserver32":
                    inventory.context_inprocserver32 += 1
                elif folded_context == "localserver":
                    inventory.context_localserver += 1
                elif folded_context == "localserver32":
                    inventory.context_localserver32 += 1
                else:
                    inventory.context_unknown += 1
            try:
                component_text = _string_cell(
                    component_refs[row_index], strings
                )
            except ValueError:
                component_text = None
            try:
                feature_text = _string_cell(feature_refs[row_index], strings)
            except ValueError:
                feature_text = None
            raw_progid = progid_refs[row_index]
            try:
                progid_text = (
                    None
                    if raw_progid == 0
                    else _string_cell(raw_progid, strings)
                )
            except ValueError:
                progid_text = None
            raw_appid = appid_refs[row_index]
            try:
                appid_text = (
                    None
                    if raw_appid == 0
                    else _string_cell(raw_appid, strings)
                )
            except ValueError:
                appid_text = None
            raw_icon = icon_refs[row_index]
            try:
                icon_text = (
                    None
                    if raw_icon == 0
                    else _string_cell(raw_icon, strings)
                )
            except ValueError:
                icon_text = None
            try:
                description_text = _string_cell(
                    description_refs[row_index], strings
                )
            except ValueError:
                description_text = None
            try:
                filemask_text = _string_cell(
                    filetypemask_refs[row_index], strings
                )
            except ValueError:
                filemask_text = None
            raw_argument = argument_refs[row_index]
            try:
                argument_text = (
                    None
                    if raw_argument == 0
                    else _string_cell(raw_argument, strings)
                )
            except ValueError:
                argument_text = None
            try:
                handler_text = _string_cell(handler_refs[row_index], strings)
            except ValueError:
                handler_text = None
                inventory.handler_unreadable += 1
            if handler_text is None and handler_refs[row_index] == 0:
                inventory.handler_null += 1
            elif handler_text == "":
                inventory.handler_empty += 1
            elif handler_text is not None:
                folded_handler = handler_text.casefold()
                if folded_handler == "1":
                    inventory.handler_value_16bit_default += 1
                elif folded_handler == "2":
                    inventory.handler_value_32bit_default += 1
                elif folded_handler == "3":
                    inventory.handler_value_both_default += 1
                elif handler_text.isdecimal():
                    inventory.handler_numeric_unknown += 1
                else:
                    # documented: a non-numeric value names the system
                    # file serving as the in-process handler
                    inventory.handler_filename_present += 1
            icon_index_value = _int_cell(
                iconindex_cells[row_index], iconindex_width
            )
            if icon_index_value is None:
                inventory.icon_index_null += 1
            else:
                inventory.icon_index_present += 1
                # the XOR-debiased form carries the sign in its high bit:
                # a value at or above the width's bias is the documented
                # non-negative-only violation (a negative IconIndex)
                bias = 0x80000000 if iconindex_width == 4 else 0x8000
                if icon_index_value >= bias:
                    inventory.icon_index_negative += 1
            attributes_value = _int_cell(
                attributes_cells[row_index], attributes_width
            )
            if attributes_value in (None, 0):
                inventory.attributes_unset += 1
            elif attributes_value == 1:
                # documented msidbClassAttributesRelativePath bit
                inventory.attributes_relative_path += 1
            else:
                inventory.attributes_unknown_bits += 1
            if description_text is None:
                inventory.description_cells_null += 1
            else:
                inventory.description_cells_present += 1
            if filemask_text is None:
                inventory.filetype_mask_cells_null += 1
            else:
                inventory.filetype_mask_cells_present += 1
            if argument_text is None:
                inventory.argument_cells_null += 1
            else:
                inventory.argument_cells_present += 1
            if (
                folded_context in ("inprocserver", "inprocserver32")
                and handler_text is not None
            ):
                # documented invariant: DefInprocHandler must be Null
                # for an in-process server context
                inventory.documented_invalid_rows += 1
            pair_key = None
            if clsid_text is not None and context_text is not None:
                pair_key = (clsid_text.casefold(), context_text.casefold())
                prior = seen_pairs.get(pair_key)
                if prior is None:
                    seen_pairs[pair_key] = 1
                else:
                    seen_pairs[pair_key] = prior + 1
                    inventory.duplicate_pairs += 1
            if clsid_text is None or context_text is None:
                # a null or unreadable primary key is malformed evidence
                inventory.rows_invalid += 1
                continue
            if component_text is None:
                inventory.rows_invalid += 1
                inventory.component_references_invalid += 1
                continue
            if feature_text is None:
                inventory.rows_invalid += 1
                inventory.feature_references_invalid += 1
                continue
            inventory.rows_decoded += 1
            component_occurrences = (
                component_basis.get(component_text.casefold(), 0)
                if component_usable
                else None
            )
            if component_occurrences is None:
                row_unavailable_basis = True
            _tally_ref(
                component_counts,
                component_occurrences,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            feature_occurrences = (
                feature_keys.get(feature_text.casefold(), 0)
                if feature_usable
                else None
            )
            if feature_occurrences is None:
                row_unavailable_basis = True
            _tally_ref(
                feature_counts,
                feature_occurrences,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            if progid_text is None:
                # documented nullable ProgId_Default: a valid null row
                # shape, counted separately and never "repaired"
                inventory.progid_references_null += 1
            else:
                progid_occurrences = (
                    progid_keys.get(progid_text.casefold(), 0)
                    if progid_usable
                    else None
                )
                if progid_occurrences is None:
                    row_unavailable_basis = True
                _tally_ref(
                    progid_counts,
                    progid_occurrences,
                    "resolved",
                    "unresolved",
                    "ambiguous",
                    "unavailable",
                )
            if appid_text is None:
                inventory.appid_references_null += 1
            else:
                appid_occurrences = (
                    appid_keys.get(appid_text.casefold(), 0)
                    if appid_usable
                    else None
                )
                if appid_occurrences is None:
                    row_unavailable_basis = True
                _tally_ref(
                    appid_counts,
                    appid_occurrences,
                    "resolved",
                    "unresolved",
                    "ambiguous",
                    "unavailable",
                )
            if icon_text is None:
                inventory.icon_references_null += 1
            else:
                icon_occurrences = (
                    icon_keys.get(icon_text.casefold(), 0)
                    if icon_usable
                    else None
                )
                if icon_occurrences is None:
                    row_unavailable_basis = True
                _tally_ref(
                    icon_counts,
                    icon_occurrences,
                    "resolved",
                    "unresolved",
                    "ambiguous",
                    "unavailable",
                )
            if row_unavailable_basis:
                # a partial basis can never support a definitive
                # "dangling reference" claim for any of the row's refs
                inventory.rows_unavailable_basis += 1
        inventory.unique_pairs = len(seen_pairs)
        inventory.unique_clsids = len(seen_clsids)
        inventory.component_references_resolved = component_counts["resolved"]
        inventory.component_references_unresolved = component_counts[
            "unresolved"
        ]
        inventory.component_references_ambiguous = component_counts[
            "ambiguous"
        ]
        inventory.component_references_unavailable = component_counts[
            "unavailable"
        ]
        inventory.feature_references_resolved = feature_counts["resolved"]
        inventory.feature_references_unresolved = feature_counts["unresolved"]
        inventory.feature_references_ambiguous = feature_counts["ambiguous"]
        inventory.feature_references_unavailable = feature_counts[
            "unavailable"
        ]
        inventory.progid_references_resolved = progid_counts["resolved"]
        inventory.progid_references_unresolved = progid_counts["unresolved"]
        inventory.progid_references_ambiguous = progid_counts["ambiguous"]
        inventory.progid_references_unavailable = progid_counts["unavailable"]
        inventory.appid_references_resolved = appid_counts["resolved"]
        inventory.appid_references_unresolved = appid_counts["unresolved"]
        inventory.appid_references_ambiguous = appid_counts["ambiguous"]
        inventory.appid_references_unavailable = appid_counts["unavailable"]
        inventory.icon_references_resolved = icon_counts["resolved"]
        inventory.icon_references_unresolved = icon_counts["unresolved"]
        inventory.icon_references_ambiguous = icon_counts["ambiguous"]
        inventory.icon_references_unavailable = icon_counts["unavailable"]

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
    complete_bases = (
        component_usable and feature_usable and progid_usable
        and appid_usable and icon_usable
    )
    inventory.inventory_complete = not truncated and (
        complete_bases if not declared_empty else not truncated
    )
    return inventory, (None if truncated else dict(seen_clsids))


def _decode_mime(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
    extension_keys: dict[str, int] | None = None,
    class_keys: dict[str, int] | None = None,
) -> MimeInventory:
    """Decode the bounded MIME table.

    Documented semantics: ``ContentType`` is the required primary key,
    ``Extension_`` is the required foreign key resolved against the
    complete Extension inventory and ``CLSID`` is the nullable foreign
    key into the Class table *or* a CLSID that already exists on the
    user's machine — so a miss against even a complete Class basis is
    counted ``class_references_outside_table``, never unresolved, and
    the MIME→CLSID relationship is deliberately excluded from the
    cross-table consistency layer for exactly that documented reason.
    No content type, extension, CLSID or package-provided text is ever
    serialized; nothing is advertised or registered here.
    """
    inventory = MimeInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(status: str, detail: str | None = None) -> MimeInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    try:
        columns, payload, declared_empty = _open_table(
            reader,
            strings,
            payloads,
            declared,
            "mime",
            "mime_table_absent",
            (
                ("contenttype", True, "contenttype_column_missing"),
                ("extension_", True, "extension_column_missing"),
                ("clsid", True, "clsid_column_missing"),
            ),
            "mime",
        )
    except _TableRefusal as refusal:
        return fail(refusal.status, refusal.detail)

    extension_usable = extension_keys is not None
    class_usable = class_keys is not None
    truncated = False
    extension_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    class_counts = {
        "resolved": 0,
        "outside": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    seen_keys: dict[str, int] = {}

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_MIME_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_MIME_ROWS)
        contenttype_refs = cells["contenttype"]
        extension_refs = cells["extension_"]
        clsid_refs = cells["clsid"]
        for row_index in range(processed):
            row_unavailable_basis = False
            try:
                ctype_text = _string_cell(contenttype_refs[row_index], strings)
            except ValueError:
                ctype_text = None
                inventory.content_type_cells_unreadable += 1
            key_usable = ctype_text is not None and ctype_text != ""
            if ctype_text is None and contenttype_refs[row_index] == 0:
                inventory.content_type_cells_null += 1
            elif ctype_text == "":
                inventory.content_type_cells_empty += 1
            if key_usable:
                folded_key = ctype_text.casefold()
                prior = seen_keys.get(folded_key)
                if prior is None:
                    seen_keys[folded_key] = 1
                else:
                    seen_keys[folded_key] = prior + 1
                    inventory.duplicate_keys += 1
            try:
                extension_text = _string_cell(
                    extension_refs[row_index], strings
                )
            except ValueError:
                extension_text = None
            raw_clsid = clsid_refs[row_index]
            try:
                clsid_text = (
                    None
                    if raw_clsid == 0
                    else _string_cell(raw_clsid, strings)
                )
            except ValueError:
                clsid_text = None
            if not key_usable or extension_text is None:
                # a null, empty or unreadable primary key, or a null or
                # unreadable required Extension_ foreign key, is
                # malformed evidence
                inventory.rows_invalid += 1
                if extension_text is None:
                    inventory.extension_references_invalid += 1
                if not key_usable and extension_text is not None:
                    inventory.extension_references_invalid += 1
                continue
            inventory.rows_decoded += 1
            if clsid_text is not None:
                if _GUID_PATTERN.match(clsid_text):
                    inventory.clsid_shape_valid += 1
                else:
                    inventory.clsid_shape_invalid += 1
            extension_occurrences = (
                extension_keys.get(extension_text.casefold(), 0)
                if extension_usable
                else None
            )
            if extension_occurrences is None:
                row_unavailable_basis = True
            _tally_ref(
                extension_counts,
                extension_occurrences,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            if raw_clsid == 0:
                # documented nullable CLSID: a valid row shape counted
                # separately, never "repaired"
                inventory.class_references_null += 1
            elif clsid_text is None:
                inventory.class_references_invalid += 1
            elif clsid_text == "":
                inventory.class_references_invalid += 1
            else:
                class_occurrences = (
                    class_keys.get(clsid_text.casefold(), 0)
                    if class_usable
                    else None
                )
                if class_occurrences is None:
                    row_unavailable_basis = True
                    class_counts["unavailable"] += 1
                elif class_occurrences == 1:
                    class_counts["resolved"] += 1
                elif class_occurrences > 1:
                    class_counts["ambiguous"] += 1
                else:
                    # documented: the MIME CLSID "can be a CLSID that
                    # already exists on the user's machine" — a miss
                    # against even a complete Class basis is never a
                    # dangling claim
                    class_counts["outside"] += 1
            if row_unavailable_basis:
                inventory.rows_unavailable_basis += 1
        inventory.unique_keys = len(seen_keys)
        inventory.extension_references_resolved = extension_counts["resolved"]
        inventory.extension_references_unresolved = extension_counts[
            "unresolved"
        ]
        inventory.extension_references_ambiguous = extension_counts[
            "ambiguous"
        ]
        inventory.extension_references_unavailable = extension_counts[
            "unavailable"
        ]
        inventory.class_references_resolved = class_counts["resolved"]
        inventory.class_references_outside_table = class_counts["outside"]
        inventory.class_references_ambiguous = class_counts["ambiguous"]
        inventory.class_references_unavailable = class_counts["unavailable"]

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
        inventory.inventory_complete = not truncated
    else:
        inventory.inventory_complete = not truncated and (
            extension_usable and class_usable
        )
    return inventory


def _decode_typelibs(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
    directory_keys: dict[str, int] | None = None,
    feature_keys: dict[str, int] | None = None,
) -> TypeLibInventory:
    """Decode the bounded TypeLib table.

    Documented semantics: the compound primary key is ``(LibID,
    Language)``, ``Component_`` and ``Feature_`` are required foreign
    keys resolved against the complete Component and Feature
    inventories and ``Directory_`` is the nullable foreign key into the
    Directory table. ``Language`` and ``Cost`` are documented as
    non-negative numbers — a negative value is counted as a
    documentation deviation and never a risk weight. ``Version`` and
    ``Description`` are counted as presence only; no LibID, description
    or path fragment is ever serialized, nothing is registered or
    loaded and no verdict is ever attached to a declared row.
    """
    inventory = TypeLibInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(status: str, detail: str | None = None) -> TypeLibInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    try:
        columns, payload, declared_empty = _open_table(
            reader,
            strings,
            payloads,
            declared,
            "typelib",
            "typelib_table_absent",
            (
                ("libid", True, "libid_column_missing_or_not_string"),
                ("language", False, "language_column_missing"),
                ("component_", True, "component_column_missing"),
                ("version", False, "version_column_missing"),
                ("description", True, "description_column_missing"),
                ("directory_", True, "directory_column_missing"),
                ("feature_", True, "feature_column_missing"),
                ("cost", False, "cost_column_missing"),
            ),
            "typelib",
        )
    except _TableRefusal as refusal:
        return fail(refusal.status, refusal.detail)

    widths = {name: (width, is_str) for name, width, is_str in columns}
    language_width = widths.get("language", (2, False))[0]
    version_width = widths.get("version", (4, False))[0]
    cost_width = widths.get("cost", (4, False))[0]
    blocks = _column_blocks(payloads)
    _cn, (component_status, _cd, _cr, _crd, _crt), _cdir, comp_keys = (
        _decode_component_table(reader, strings, blocks, declared=declared)
    )
    component_known = component_status in ("decoded", "empty") and not _crt
    component_basis = comp_keys if component_known else None
    component_usable = component_basis is not None
    directory_usable = directory_keys is not None
    feature_usable = feature_keys is not None
    truncated = False
    component_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    feature_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    directory_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    seen_pairs: dict[tuple[str, int], int] = {}
    seen_libids: dict[str, int] = {}

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_TYPELIB_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_TYPELIB_ROWS)
        libid_refs = cells["libid"]
        language_cells = cells["language"]
        component_refs = cells["component_"]
        version_cells = cells["version"]
        description_refs = cells["description"]
        directory_refs = cells["directory_"]
        feature_refs = cells["feature_"]
        cost_cells = cells["cost"]
        for row_index in range(processed):
            row_unavailable_basis = False
            try:
                libid_text = _string_cell(libid_refs[row_index], strings)
            except ValueError:
                libid_text = None
            if libid_text is not None:
                if _GUID_PATTERN.match(libid_text):
                    inventory.libid_shape_valid += 1
                else:
                    inventory.libid_shape_invalid += 1
                folded = libid_text.casefold()
                prior = seen_libids.get(folded)
                if prior is None:
                    seen_libids[folded] = 1
                else:
                    seen_libids[folded] = prior + 1
            language_value = _int_cell(
                language_cells[row_index], language_width
            )
            if language_value is None:
                language_number = None
            else:
                inventory.language_cells_present += 1
                language_bias = (
                    0x80000000 if language_width == 4 else 0x8000
                )
                if language_value >= language_bias:
                    # documented: Language must be a non-negative number
                    inventory.language_cells_negative += 1
                    language_number = language_value - (
                        1 << (language_width * 8)
                    )
                else:
                    language_number = language_value
            try:
                component_text = _string_cell(
                    component_refs[row_index], strings
                )
            except ValueError:
                component_text = None
            try:
                feature_text = _string_cell(feature_refs[row_index], strings)
            except ValueError:
                feature_text = None
            raw_directory = directory_refs[row_index]
            try:
                directory_text = (
                    None
                    if raw_directory == 0
                    else _string_cell(raw_directory, strings)
                )
            except ValueError:
                directory_text = None
            try:
                description_text = _string_cell(
                    description_refs[row_index], strings
                )
            except ValueError:
                description_text = None
            version_value = _int_cell(version_cells[row_index], version_width)
            if version_value is None:
                inventory.version_cells_null += 1
            else:
                inventory.version_cells_present += 1
            cost_value = _int_cell(cost_cells[row_index], cost_width)
            if cost_value is None:
                inventory.cost_cells_null += 1
            else:
                inventory.cost_cells_present += 1
                cost_bias = 0x80000000 if cost_width == 4 else 0x8000
                if cost_value >= cost_bias:
                    # documented: Cost must be a non-negative number
                    inventory.cost_cells_negative += 1
            if description_text is None:
                inventory.description_cells_null += 1
            elif description_text == "":
                inventory.description_cells_empty += 1
            else:
                inventory.description_cells_present += 1
            pair_key = None
            if libid_text is not None and language_number is not None:
                pair_key = (
                    libid_text.casefold(),
                    language_number,
                )
                prior = seen_pairs.get(pair_key)
                if prior is None:
                    seen_pairs[pair_key] = 1
                else:
                    seen_pairs[pair_key] = prior + 1
                    inventory.duplicate_pairs += 1
            if libid_text is None or language_number is None:
                inventory.rows_invalid += 1
                continue
            if component_text is None:
                inventory.rows_invalid += 1
                inventory.component_references_invalid += 1
                continue
            if feature_text is None:
                inventory.rows_invalid += 1
                inventory.feature_references_invalid += 1
                continue
            inventory.rows_decoded += 1
            component_occurrences = (
                component_basis.get(component_text.casefold(), 0)
                if component_usable
                else None
            )
            if component_occurrences is None:
                row_unavailable_basis = True
            _tally_ref(
                component_counts,
                component_occurrences,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            feature_occurrences = (
                feature_keys.get(feature_text.casefold(), 0)
                if feature_usable
                else None
            )
            if feature_occurrences is None:
                row_unavailable_basis = True
            _tally_ref(
                feature_counts,
                feature_occurrences,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            if raw_directory == 0:
                # documented nullable Directory_: a valid row shape
                # counted separately, never "repaired"
                inventory.directory_references_null += 1
            elif directory_text is None:
                inventory.directory_references_invalid += 1
            elif directory_text == "":
                inventory.directory_references_invalid += 1
            else:
                directory_occurrences = (
                    directory_keys.get(directory_text.casefold(), 0)
                    if directory_usable
                    else None
                )
                if directory_occurrences is None:
                    row_unavailable_basis = True
                _tally_ref(
                    directory_counts,
                    directory_occurrences,
                    "resolved",
                    "unresolved",
                    "ambiguous",
                    "unavailable",
                )
            if row_unavailable_basis:
                inventory.rows_unavailable_basis += 1
        inventory.unique_pairs = len(seen_pairs)
        inventory.unique_libids = len(seen_libids)
        inventory.component_references_resolved = component_counts["resolved"]
        inventory.component_references_unresolved = component_counts[
            "unresolved"
        ]
        inventory.component_references_ambiguous = component_counts[
            "ambiguous"
        ]
        inventory.component_references_unavailable = component_counts[
            "unavailable"
        ]
        inventory.feature_references_resolved = feature_counts["resolved"]
        inventory.feature_references_unresolved = feature_counts["unresolved"]
        inventory.feature_references_ambiguous = feature_counts["ambiguous"]
        inventory.feature_references_unavailable = feature_counts[
            "unavailable"
        ]
        inventory.directory_references_resolved = directory_counts["resolved"]
        inventory.directory_references_unresolved = directory_counts[
            "unresolved"
        ]
        inventory.directory_references_ambiguous = directory_counts[
            "ambiguous"
        ]
        inventory.directory_references_unavailable = directory_counts[
            "unavailable"
        ]

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
        inventory.inventory_complete = not truncated
    else:
        inventory.inventory_complete = not truncated and (
            component_usable and feature_usable and directory_usable
        )
    return inventory


def _decode_app_ids(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
) -> tuple[AppIdInventory, dict[str, int] | None]:
    """Decode the bounded AppId table.

    Returns ``(inventory, basis)`` where ``basis`` is the internal
    AppId-GUID fold-count map (or ``None`` when the inventory is
    absent, undecodable or truncated) for the Class decoder, which runs
    in the same bounded pass. Documented semantics: ``AppId`` is the
    required GUID primary key; the four text columns are counted as
    null/empty/present/unreadable only; the two flags are documented as
    "empty or 0 writes nothing, nonzero writes the documented value",
    so they are counted no-value-written versus value-written. Nothing
    is registered, activated or started; no AppId GUID, server name,
    service name or parameter text is ever serialized; and a declared
    row is never evidence of executed DCOM configuration or a risk
    input.
    """
    inventory = AppIdInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(
        status: str, detail: str | None = None
    ) -> tuple[AppIdInventory, dict[str, int] | None]:
        inventory.status = status
        inventory.detail = detail
        return inventory, None

    try:
        columns, payload, declared_empty = _open_table(
            reader,
            strings,
            payloads,
            declared,
            "appid",
            "appid_table_absent",
            (
                ("appid", True, "appid_column_missing_or_not_string"),
                (
                    "remoteservername",
                    True,
                    "remoteservername_column_missing",
                ),
                ("localservice", True, "localservice_column_missing"),
                (
                    "serviceparameters",
                    True,
                    "serviceparameters_column_missing",
                ),
                ("dllsurrogate", True, "dllsurrogate_column_missing"),
                (
                    "activateatstorage",
                    False,
                    "activateatstorage_column_missing",
                ),
                (
                    "runasinteractiveuser",
                    False,
                    "runasinteractiveuser_column_missing",
                ),
            ),
            "appid",
        )
    except _TableRefusal as refusal:
        return fail(refusal.status, refusal.detail)

    widths = {name: (width, is_str) for name, width, is_str in columns}
    activate_width = widths.get("activateatstorage", (2, False))[0]
    runas_width = widths.get("runasinteractiveuser", (2, False))[0]
    truncated = False
    seen_keys: dict[str, int] = {}

    def classify_text(
        raw: int,
        present: str,
        null: str,
        empty: str,
        unreadable: str,
    ) -> None:
        if raw == 0:
            setattr(inventory, null, getattr(inventory, null) + 1)
            return
        try:
            text = _string_cell(raw, strings)
        except ValueError:
            setattr(
                inventory, unreadable, getattr(inventory, unreadable) + 1
            )
            return
        if text == "":
            setattr(inventory, empty, getattr(inventory, empty) + 1)
        else:
            setattr(inventory, present, getattr(inventory, present) + 1)

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_APPID_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_APPID_ROWS)
        appid_refs = cells["appid"]
        remote_refs = cells["remoteservername"]
        local_refs = cells["localservice"]
        params_refs = cells["serviceparameters"]
        surrogate_refs = cells["dllsurrogate"]
        activate_cells = cells["activateatstorage"]
        runas_cells = cells["runasinteractiveuser"]
        for row_index in range(processed):
            try:
                appid_text = _string_cell(appid_refs[row_index], strings)
            except ValueError:
                appid_text = None
            if appid_text is not None:
                if _GUID_PATTERN.match(appid_text):
                    inventory.appid_shape_valid += 1
                else:
                    inventory.appid_shape_invalid += 1
                folded = appid_text.casefold()
                prior = seen_keys.get(folded)
                if prior is None:
                    seen_keys[folded] = 1
                else:
                    seen_keys[folded] = prior + 1
                    inventory.duplicate_keys += 1
            classify_text(
                remote_refs[row_index],
                "remote_server_name_present",
                "remote_server_name_null",
                "remote_server_name_empty",
                "remote_server_name_unreadable",
            )
            classify_text(
                local_refs[row_index],
                "local_service_present",
                "local_service_null",
                "local_service_empty",
                "local_service_unreadable",
            )
            classify_text(
                params_refs[row_index],
                "service_parameters_present",
                "service_parameters_null",
                "service_parameters_empty",
                "service_parameters_unreadable",
            )
            classify_text(
                surrogate_refs[row_index],
                "dll_surrogate_present",
                "dll_surrogate_null",
                "dll_surrogate_empty",
                "dll_surrogate_unreadable",
            )
            activate_value = _int_cell(
                activate_cells[row_index], activate_width
            )
            if activate_value in (None, 0):
                # documented: an empty or 0 value writes nothing
                inventory.activate_at_storage_no_value_written += 1
            else:
                inventory.activate_at_storage_value_written += 1
            runas_value = _int_cell(runas_cells[row_index], runas_width)
            if runas_value in (None, 0):
                inventory.run_as_interactive_user_no_value_written += 1
            else:
                inventory.run_as_interactive_user_value_written += 1
            if appid_text is None:
                # a null or unreadable primary key is malformed evidence
                inventory.rows_invalid += 1
            else:
                inventory.rows_decoded += 1
        inventory.unique_keys = len(seen_keys)

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
    inventory.inventory_complete = not truncated
    return inventory, (None if truncated else dict(seen_keys))


def _decode_selfreg(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    declared: set[str] | None = None,
) -> SelfRegInventory:
    """Decode the bounded SelfReg table.

    Documented semantics: ``File_`` is the required foreign key into
    the File table, resolved against the complete File-key fold
    inventory, and ``Cost`` is the documented non-negative cost
    estimate (nullable; a negative value is counted as a documentation
    deviation). Nothing on any machine is registered here — the table
    only declares which files the installer believes export a
    RegisterServer entry point. No file key or cost value is ever
    serialized, and a declared row is never evidence of executed
    self-registration, never evaluated and never a risk input.
    """
    inventory = SelfRegInventory(
        attempted=True, decoded=False, status="decoded"
    )

    def fail(status: str, detail: str | None = None) -> SelfRegInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    try:
        columns, payload, declared_empty = _open_table(
            reader,
            strings,
            payloads,
            declared,
            "selfreg",
            "selfreg_table_absent",
            (
                ("file_", True, "file_column_missing_or_not_string"),
                ("cost", False, "cost_column_missing"),
            ),
            "selfreg",
        )
    except _TableRefusal as refusal:
        return fail(refusal.status, refusal.detail)

    widths = {name: (width, is_str) for name, width, is_str in columns}
    cost_width = widths.get("cost", (2, False))[0]
    blocks = _column_blocks(payloads)
    file_keys, _fk_status, _fk_detail, _fk_count = _decode_file_keys(
        reader, strings, blocks
    )
    file_usable = file_keys is not None
    if file_keys is not None:
        inventory.file_keys_known = len(file_keys)
    truncated = False
    file_counts = {
        "resolved": 0,
        "unresolved": 0,
        "ambiguous": 0,
        "unavailable": 0,
    }
    seen_keys: dict[str, int] = {}

    if not declared_empty:
        try:
            rows, cells = _decode_table_cells(payload or b"", columns)
        except ValueError as exc:
            return fail("unreadable", str(exc))
        inventory.rows_read = rows
        if rows > _MAX_SELFREG_ROWS:
            inventory.rows_truncated = True
        truncated = inventory.rows_truncated
        processed = min(rows, _MAX_SELFREG_ROWS)
        key_refs = cells["file_"]
        cost_cells = cells["cost"]
        for row_index in range(processed):
            try:
                key_text = _string_cell(key_refs[row_index], strings)
            except ValueError:
                key_text = None
            folded_key = key_text.casefold() if key_text is not None else None
            if folded_key is not None:
                prior = seen_keys.get(folded_key)
                if prior is None:
                    seen_keys[folded_key] = 1
                else:
                    seen_keys[folded_key] = prior + 1
                    inventory.duplicate_keys += 1
            cost_value = _int_cell(cost_cells[row_index], cost_width)
            if cost_value is None:
                # documented nullable cost: a valid row shape counted
                # separately, never "repaired"
                inventory.cost_cells_null += 1
            else:
                inventory.cost_cells_present += 1
                cost_bias = 0x80000000 if cost_width == 4 else 0x8000
                if cost_value >= cost_bias:
                    # documented: NonNegativeInteger; a negative value
                    # is a documentation deviation only
                    inventory.cost_cells_negative += 1
            if key_text is None:
                # a null or unreadable foreign key is malformed evidence
                inventory.rows_invalid += 1
                inventory.file_references_invalid += 1
                continue
            inventory.rows_decoded += 1
            occurrences = (
                file_keys.get(folded_key, 0) if file_usable else None
            )
            _tally_ref(
                file_counts,
                occurrences,
                "resolved",
                "unresolved",
                "ambiguous",
                "unavailable",
            )
            if occurrences is None:
                # a truncated File basis can never support a
                # "dangling file reference" claim
                inventory.rows_unavailable_basis += 1
        inventory.unique_keys = len(seen_keys)
        inventory.file_references_resolved = file_counts["resolved"]
        inventory.file_references_unresolved = file_counts["unresolved"]
        inventory.file_references_ambiguous = file_counts["ambiguous"]
        inventory.file_references_unavailable = file_counts["unavailable"]

    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
    inventory.inventory_complete = not truncated and file_usable
    return inventory


def _decode_shortcuts(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
    directories: DirectoryInventory,
    feature_basis: dict[str, int] | None,
    declared: set[str] | None = None,
) -> ShortcutInventory:
    """Decode the bounded Shortcut table.

    Declared shortcut metadata only: names honor the documented
    ``short|long`` filename encoding, Target is classified into the
    documented Formatted/``[#key]`` categories with raw text withheld,
    Arguments and Icon_ are presence-only, Hotkey is presence-only,
    ShowCmd follows the three documented ShowWindow values, and every
    relationship resolves against a bounded reference basis. Nothing
    creates, opens or executes a shortcut; no filesystem path is built
    and no shortcut payload is ever read.
    """
    inventory = ShortcutInventory(attempted=True, decoded=False, status="decoded")

    def fail(status: str, detail: str | None = None) -> ShortcutInventory:
        inventory.status = status
        inventory.detail = detail
        return inventory

    blocks = _column_blocks(payloads)
    if blocks is None:
        return fail("unreadable", "column_rows_misaligned")
    stream_status, stream_detail, payload = _table_stream_status(
        reader, "shortcut", declared
    )
    if stream_status == "absent":
        return fail("shortcut_table_absent")
    if stream_status not in ("present", "empty"):
        return fail(stream_status, stream_detail)
    declared_empty = stream_status == "empty"
    try:
        columns = _table_schema(strings, blocks, "shortcut")
    except ValueError as exc:
        return fail("schema_unsupported", str(exc))
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "shortcut" not in widths or not widths["shortcut"][1]:
        return fail(
            "schema_unsupported",
            "shortcut:shortcut_column_missing_or_not_string",
        )
    if "directory_" not in widths or not widths["directory_"][1]:
        return fail(
            "schema_unsupported", "shortcut:directory_column_missing_or_not_string"
        )
    if "name" not in widths or not widths["name"][1]:
        return fail("schema_unsupported", "shortcut:name_column_missing_or_not_string")
    if "component_" not in widths or not widths["component_"][1]:
        return fail(
            "schema_unsupported",
            "shortcut:component_column_missing_or_not_string",
        )
    if "target" not in widths or not widths["target"][1]:
        return fail(
            "schema_unsupported", "shortcut:target_column_missing_or_not_string"
        )
    for optional_string in (
        "arguments",
        "description",
        "icon_",
        "wkdir",
        "displayresourcedll",
        "descriptionresourcedll",
    ):
        if optional_string in widths and not widths[optional_string][1]:
            return fail(
                "schema_unsupported", f"shortcut:{optional_string}_column_not_string"
            )
    for optional_int in (
        "hotkey",
        "iconindex",
        "showcmd",
        "displayresourceid",
        "descriptionresourceid",
    ):
        if optional_int in widths and widths[optional_int][1]:
            return fail(
                "schema_unsupported", f"shortcut:{optional_int}_column_not_integer"
            )
    try:
        rows, cells = _decode_table_cells(payload or b"", columns)
    except ValueError as exc:
        return fail("unreadable", str(exc))
    inventory.rows_read = rows
    if rows > _MAX_SHORTCUT_ROWS:
        inventory.rows_truncated = True
    processed = min(rows, _MAX_SHORTCUT_ROWS)

    # Reference bases: two reused bounded decodes — the Component
    # inventory via _decode_component_table, plus minimal key/name bases
    # for File and Directory that never leave this module.
    component_names, (component_status, _detail, _rr, _rd, _rt), _dir_rel, _ck = (
        _decode_component_table(
            reader, strings, blocks, declared=declared
        )
    )
    component_folded = (
        {name.casefold() for name in component_names}
        if component_status in ("decoded", "empty")
        else set()
    )
    component_known = component_status in ("decoded", "empty")
    inventory.component_names_known = len(component_names) if component_known else 0

    file_keys, file_status, _fdetail, file_count = _decode_file_keys(
        reader, strings, blocks
    )
    inventory.file_basis_status = (
        file_status if file_status != "file_table_absent" else "unavailable"
    )
    # Directory basis: a decoded **or declared-valid-empty** complete
    # inventory is a usable resolution basis; a truncated decode is not —
    # a partial view can never support a "definitively missing" claim.
    if (
        directories.status in ("decoded", "empty")
        and not directories.rows_truncated
    ):
        directory_keys = directories._key_counts
        inventory.directory_basis_status = "decoded"
    else:
        directory_keys = None
        inventory.directory_basis_status = (
            "directory_table_absent"
            if directories.status == "directory_table_absent"
            else "unavailable"
        )
    inventory.directory_names_known = len(directory_keys) if directory_keys else 0
    if file_keys is not None:
        inventory.file_keys_known = file_count

    inventory.feature_basis_status = (
        "decoded" if feature_basis is not None else "unavailable"
    )
    if feature_basis is not None:
        inventory.feature_keys_known = len(feature_basis)

    show_cmd_counts: dict[str, int] = {}
    seen_shortcuts: set[str] = set()
    for row_index in range(processed):
        try:
            shortcut_key = _string_cell(cells["shortcut"][row_index], strings)
        except ValueError:
            inventory.rows_invalid += 1  # Shortcut is the primary key
            continue
        try:
            directory_text = _string_cell(cells["directory_"][row_index], strings)
        except ValueError:
            directory_text = None
        try:
            name_text = _string_cell(cells["name"][row_index], strings)
        except ValueError:
            name_text = None
        try:
            component_text = _string_cell(cells["component_"][row_index], strings)
        except ValueError:
            component_text = None
        try:
            target_text = _string_cell(cells["target"][row_index], strings)
        except ValueError:
            target_text = None
        if (
            shortcut_key is None
            or directory_text is None
            or name_text is None
            or component_text is None
            or target_text is None
        ):
            # Shortcut, Directory_, Name, Component_ and Target are all
            # required (non-null per the table)
            inventory.rows_invalid += 1
            continue
        folded_key = shortcut_key.casefold()
        if folded_key in seen_shortcuts:
            inventory.duplicate_shortcut_rows += 1
        else:
            seen_shortcuts.add(folded_key)

        # Name: documented Filename encoding "short|long".
        if "|" in name_text:
            short_part, long_part = name_text.split("|", 1)
            display_name = long_part or short_part
            name_representation = "short_and_long"
        else:
            display_name = name_text
            name_representation = "short_only"

        # Target: documented Shortcut column — bracketed Formatted
        # identifiers only resolve per the table docs ([#filekey] →
        # File-table record); a bare identifier can be an advertised
        # Feature key or a plain literal, which this decoder does not
        # resolve to without the Feature table.
        target_category = "unknown"
        target_status: str | None = None
        stripped = target_text.strip()
        if stripped == "":
            target_category = "unknown"
            inventory.targets_unknown += 1
        elif len(stripped) > 2 and stripped.startswith("[#") and stripped.endswith("]"):
            target_category = "file_table_reference"
            if file_keys is None:
                target_status = "unavailable"
                inventory.targets_file_unknown_basis += 1
            else:
                file_key = (
                    stripped[2:-1].casefold()
                )
                if file_key in file_keys:
                    target_status = "resolved"
                    inventory.targets_file_resolved += 1
                else:
                    target_status = "unresolved"
                    inventory.targets_file_missing += 1
        elif "[" in stripped:
            target_category = "formatted_property_reference"
            inventory.targets_formatted += 1
        else:
            # documented Shortcut-table semantics: an unbracketed Target
            # is interpreted as an Identifier and must be a valid foreign
            # key into the Feature table
            target_category = "advertised_feature_reference"
            if feature_basis is None:
                target_status = "unavailable"
                inventory.targets_feature_unavailable_basis += 1
            else:
                feature_count = feature_basis.get(stripped.casefold(), 0)
                if feature_count == 1:
                    target_status = "resolved"
                    inventory.targets_feature_resolved += 1
                elif feature_count > 1:
                    target_status = "ambiguous"
                    inventory.targets_feature_ambiguous += 1
                else:
                    target_status = "unresolved"
                    inventory.targets_feature_missing += 1

        arguments_status: str | None = (
            _service_ref_status(cells["arguments"][row_index], strings)
            if "arguments" in widths
            else None
        )
        icon_status: str | None = (
            _service_ref_status(cells["icon_"][row_index], strings)
            if "icon_" in widths
            else None
        )
        if icon_status == "present_not_exposed":
            inventory.icon_present_rows += 1

        hotkey_value: int | None = (
            _int_cell(cells["hotkey"][row_index], widths["hotkey"][0])
            if "hotkey" in widths
            else None
        )
        hotkey_status: str | None
        if "hotkey" not in widths:
            hotkey_status = None
        else:
            # presence only: the virtual-key/modifier encoding is never
            # interpreted per the task policy
            hotkey_status = "absent" if hotkey_value is None else "present"
        if hotkey_status == "present":
            inventory.hotkey_present_rows += 1

        icon_index: int | None = (
            _int_cell(cells["iconindex"][row_index], widths["iconindex"][0])
            if "iconindex" in widths
            else None
        )

        show_cmd: int | None = (
            _int_cell(cells["showcmd"][row_index], widths["showcmd"][0])
            if "showcmd" in widths
            else None
        )
        show_cmd_label: str | None = None
        if show_cmd is None:
            show_cmd_status = "absent"
        else:
            show_cmd_label = SHORTCUT_SHOW_CMD_VALUES.get(show_cmd)
            show_cmd_status = "decoded" if show_cmd_label is not None else "unknown"
            if show_cmd_label is None:
                inventory.unknown_show_cmd_rows += 1
            else:
                show_cmd_counts[show_cmd_label] = (
                    show_cmd_counts.get(show_cmd_label, 0) + 1
                )

        description: str | None = None
        description_status: str | None
        if "description" in widths:
            try:
                raw_description = _string_cell(
                    cells["description"][row_index], strings
                )
            except ValueError:
                description_status = "unavailable"
            else:
                if raw_description is None:
                    description_status = "absent"
                else:
                    description = _sanitize_text(
                        raw_description, _MAX_DESCRIPTION_LENGTH
                    )
                    description_status = "decoded"
        else:
            description_status = None

        if directory_keys is None:
            directory_ref_status = "unavailable"
            inventory.directory_references_unavailable += 1
        else:
            directory_occurrences = directory_keys.get(
                directory_text.casefold(), 0
            )
            if directory_occurrences == 1:
                directory_ref_status = "resolved"
                inventory.directory_references_resolved += 1
            elif directory_occurrences > 1:
                directory_ref_status = "ambiguous"
                inventory.directory_references_ambiguous += 1
            else:
                directory_ref_status = "unresolved"
                inventory.directory_references_unresolved += 1

        working_directory_status: str | None
        if "wkdir" in widths:
            try:
                wkdir_text = _string_cell(cells["wkdir"][row_index], strings)
            except ValueError:
                working_directory_status = "unavailable"
            else:
                if wkdir_text is None:
                    working_directory_status = "absent"
                elif directory_keys is None:
                    working_directory_status = "unavailable"
                else:
                    wkdir_occurrences = directory_keys.get(
                        wkdir_text.casefold(), 0
                    )
                    if wkdir_occurrences == 1:
                        working_directory_status = "resolved"
                    elif wkdir_occurrences > 1:
                        working_directory_status = "ambiguous"
                    else:
                        working_directory_status = "unresolved"
        else:
            working_directory_status = None

        if not component_known:
            component_ref_status = "unknown"
            inventory.component_references_unknown += 1
        elif component_text.casefold() in component_folded:
            component_ref_status = "resolved"
            inventory.component_references_resolved += 1
        else:
            component_ref_status = "unresolved"
            inventory.component_references_missing += 1

        inventory.rows_decoded += 1
        if len(inventory.entries) < _MAX_SHORTCUT_ENTRIES:
            inventory.entries.append(
                {
                    "name": _sanitize_text(
                        display_name, _MAX_SHORTCUT_NAME_LENGTH
                    ),
                    "name_representation": name_representation,
                    "description": description,
                    "description_status": description_status,
                    "directory_status": directory_ref_status,
                    "component_status": component_ref_status,
                    "target_category": target_category,
                    "target_status": target_status,
                    "arguments_status": arguments_status,
                    "icon_status": icon_status,
                    "icon_index_value": icon_index,
                    "show_cmd_status": show_cmd_status,
                    "show_cmd_label": show_cmd_label,
                    "hotkey_status": hotkey_status,
                    "working_directory_status": working_directory_status,
                }
            )
        else:
            inventory.entries_truncated = True
    inventory.show_cmd_counts = show_cmd_counts
    inventory.decoded = True
    if declared_empty:
        inventory.status = "empty"
    return inventory


def _service_decoders(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
) -> tuple[ServiceInstallInventory, ServiceControlInventory]:
    """Decode both service tables; installs provide the mapping basis."""
    installs = _decode_service_installs(reader, strings, payloads)
    return installs, _decode_service_controls(reader, strings, payloads, installs)


def _decode_custom_actions_table(
    reader: _BoundedCfbReader, strings: list[str], blocks: list[list[int]]
) -> CustomActionInventory:
    """Decode the bounded CustomAction table and both sequence mappings."""
    inventory = CustomActionInventory(
        attempted=True, decoded=False, status="decoded"
    )

    # ---- InstallExecuteSequence / InstallUISequence decode first so the
    # CustomAction table's own fate never hides declared sequence data ----
    sequence_decoded: dict[
        str, tuple[dict[str, object], list[tuple[str, int | None]]]
    ] = {}
    for prefix, logical in (
        ("execute", "installexecutesequence"),
        ("ui", "installuisequence"),
    ):
        report = _decode_one_sequence_table(reader, strings, blocks, logical)
        actions = report.pop("actions")
        setattr(inventory, f"{prefix}_status", report.pop("status"))
        setattr(inventory, f"{prefix}_detail", report.pop("detail"))
        setattr(inventory, f"{prefix}_rows", report.pop("rows"))
        setattr(
            inventory,
            f"{prefix}_rows_truncated_sample",
            report.pop("rows_truncated_sample"),
        )
        for field_name, value in report.items():
            setattr(inventory, f"{prefix}_{field_name}", value)
        sequence_decoded[prefix] = (report, actions)
        # every decoded sequence row starts unclassified: the CustomAction
        # table decides per-row resolution next
        setattr(
            inventory,
            f"{prefix}_unresolved_rows",
            report["rows_decoded"],
        )

    try:
        payload = reader.read("customaction")
    except ValueError as exc:
        detail = str(exc) or exc.__class__.__name__
        inventory.status = (
            "limit_exceeded" if "over_budget" in detail else "unreadable"
        )
        inventory.detail = detail
        inventory.resolution_status = "unavailable"
        return inventory
    if payload is None:
        inventory.status = "custom_action_table_absent"
        inventory.resolution_status = "unavailable"
        return inventory
    try:
        columns = _table_schema(strings, blocks, "customaction")
    except ValueError as exc:
        inventory.status = "schema_unsupported"
        inventory.detail = str(exc)
        inventory.resolution_status = "unavailable"
        return inventory
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "action" not in widths or not widths["action"][1]:
        inventory.status = "schema_unsupported"
        inventory.detail = "customaction:action_column_missing_or_not_string"
        inventory.resolution_status = "unavailable"
        return inventory
    if "type" not in widths or widths["type"][1]:
        inventory.status = "schema_unsupported"
        inventory.detail = "customaction:type_column_missing_or_not_integer"
        inventory.resolution_status = "unavailable"
        return inventory
    for optional in ("source", "target"):
        if optional in widths and not widths[optional][1]:
            inventory.status = "schema_unsupported"
            inventory.detail = (
                f"customaction:{optional}_column_not_string"
            )
            inventory.resolution_status = "unavailable"
            return inventory

    try:
        rows, cells = _decode_table_cells(payload, columns)
    except ValueError as exc:
        inventory.status = "unreadable"
        inventory.detail = str(exc)
        inventory.resolution_status = "unavailable"
        return inventory
    inventory.rows_read = rows
    if rows > _MAX_CUSTOM_ACTION_ROWS:
        inventory.rows_truncated = True
    processed = min(rows, _MAX_CUSTOM_ACTION_ROWS)

    action_cells = cells["action"]
    type_cells = cells["type"]
    type_width = widths["type"][0]
    has_source = "source" in widths
    has_target = "target" in widths
    source_cells = cells["source"] if has_source else None
    target_cells = cells["target"] if has_target else None

    entries: list[dict[str, object]] = []
    decoded_rows: list[tuple[str, int]] = []  # (folded action, type)
    for row_index in range(processed):
        try:
            action_text = _string_cell(action_cells[row_index], strings)
        except ValueError:
            inventory.rows_invalid += 1  # Action is the primary key
            continue
        type_value = _int_cell(type_cells[row_index], type_width)
        if type_value is None:
            inventory.rows_invalid += 1  # Type is required
            continue
        source_status: str | None = None
        source_length: int | None = None
        if not has_source:
            source_status = None
        else:
            try:
                source_text = _string_cell(source_cells[row_index], strings)
            except ValueError:
                source_status = "unavailable"
            else:
                if source_text is None:
                    source_status = "absent"
                else:
                    source_status = "present_not_exposed"
                    source_length = len(source_text)
        target_status: str | None = None
        target_length: int | None = None
        if not has_target:
            target_status = None
        else:
            try:
                target_text = _string_cell(target_cells[row_index], strings)
            except ValueError:
                target_status = "unavailable"
            else:
                if target_text is None:
                    target_status = "absent"
                else:
                    target_status = "present_not_exposed"
                    target_length = len(target_text)
        source_category, target_category, semantics = _custom_action_semantics(
            type_value
        )
        inventory.rows_decoded += 1
        if len(entries) < _MAX_CUSTOM_ACTION_ENTRIES:
            entries.append(
                {
                    "action_id": _sanitize_text(
                        action_text, _MAX_ACTION_ID_LENGTH
                    ),
                    "type_value": type_value,
                    "source_category": source_category,
                    "target_category": target_category,
                    "source_status": source_status,
                    "target_status": target_status,
                    "source_length": source_length,
                    "target_length": target_length,
                    "decoded_semantics": semantics,
                }
            )
        else:
            inventory.entries_truncated = True
        decoded_rows.append((action_text.casefold(), type_value))

    inventory.entries = entries

    # ---- cross-table resolution ----
    inventory.decoded = True
    name_indexes: dict[str, list[int]] = {}
    for row_index, (folded, _type_value) in enumerate(decoded_rows):
        name_indexes.setdefault(folded, []).append(row_index)
    for prefix in ("execute", "ui"):
        report, actions = sequence_decoded[prefix]
        ref_slots: list[list[int | None]] = [[] for _ in decoded_rows]
        ref_counts = [0] * len(decoded_rows)
        resolved = 0
        for folded, sequence_number in actions:
            indexes = name_indexes.get(folded)
            if not indexes:
                continue
            resolved += 1
            for row_index in indexes:
                ref_counts[row_index] += 1
                if ref_counts[row_index] <= _MAX_SEQUENCE_REFS_PER_ACTION:
                    ref_slots[row_index].append(sequence_number)
        setattr(inventory, f"{prefix}_resolved_rows", resolved)
        setattr(
            inventory,
            f"{prefix}_unresolved_rows",
            report["rows_decoded"] - resolved,
        )
        for position, refs in enumerate(ref_slots):
            if not refs or position >= len(entries):
                continue
            entries[position][f"{prefix}_sequence"] = {
                "referenced": True,
                "sequence_numbers": refs,
                "references_truncated": ref_counts[position]
                > _MAX_SEQUENCE_REFS_PER_ACTION,
            }
    truncation_flags = (
        inventory.rows_truncated
        or inventory.execute_rows_truncated
        or inventory.ui_rows_truncated
    )
    inventory.resolution_status = (
        "partial" if truncation_flags else "mapped"
    )
    return inventory


def _decode_file_inventory(
    reader: _BoundedCfbReader,
    payloads: dict[str, bytes],
    strings: list[str],
    declared: set[str] | None = None,
    directory_keys: dict[str, int] | None = None,
) -> tuple[FileTableInventory, MediaInventory]:
    """Decode the bounded File-table inventory and the Media mapping."""

    def refuse(
        status: str, detail: str | None = None
    ) -> tuple[FileTableInventory, MediaInventory]:
        return (
            FileTableInventory(
                attempted=True, decoded=False, status=status, detail=detail
            ),
            MediaInventory(
                attempted=True, decoded=False, status=status, detail=detail
            ),
        )

    columns_payload = payloads["_columns"]
    rows = len(columns_payload) // 8
    if len(columns_payload) % 8 or rows == 0:
        return refuse("unreadable", "column_rows_misaligned")
    blocks = [
        list(struct.unpack_from(f"<{rows}H", columns_payload, index * 2 * rows))
        for index in range(4)
    ]
    # Media decoding is independent of the File table's fate: attempt it
    # first so every outcome below still reports the media status honestly.
    media = _decode_media_table(reader, strings, blocks)
    payload = None
    try:
        payload = reader.read("file")
    except ValueError as exc:
        detail = str(exc) or exc.__class__.__name__
        status = "limit_exceeded" if "over_budget" in detail else "unreadable"
        files, _ = refuse(status, detail)
        media.mapping_detail = "file_rows_unavailable"
        return files, media
    if payload is None:
        files, _ = refuse("file_table_absent")
        media.mapping_detail = "file_table_absent"
        return files, media
    try:
        columns = _table_schema(strings, blocks, "file")
    except ValueError as exc:
        return refuse("schema_unsupported", str(exc))
    widths = {name: (width, is_str) for name, width, is_str in columns}
    if "filename" not in widths or not widths["filename"][1]:
        return refuse(
            "schema_unsupported", "file:filename_column_missing_or_not_string"
        )
    if "filesize" in widths and widths["filesize"][1]:
        return refuse("schema_unsupported", "file:filesize_column_not_integer")

    (
        component_ids,
        component_report,
        component_dir_rel,
        component_key_counts,
    ) = _decode_component_table(
        reader, strings, blocks, declared=declared, directory_keys=directory_keys
    )
    inventory = FileTableInventory(
        attempted=True,
        decoded=False,
        status="decoded",
        component_status=component_report[0],
        component_detail=component_report[1],
        component_rows_read=component_report[2],
        component_rows_decoded=component_report[3],
        component_rows_truncated=component_report[4],
        components_known=len(component_ids),
        component_directory_status=str(component_dir_rel["status"]),
        component_directory_detail=(
            str(component_dir_rel["detail"])
            if component_dir_rel["detail"] is not None
            else None
        ),
        component_directory_rows_inspected=int(component_dir_rel["rows_inspected"]),
        component_directory_resolved=int(component_dir_rel["resolved"]),
        component_directory_unresolved=int(component_dir_rel["unresolved"]),
        component_directory_ambiguous=int(component_dir_rel["ambiguous"]),
        component_directory_absent=int(component_dir_rel["absent"]),
        component_directory_invalid=int(component_dir_rel["invalid"]),
        component_directory_unavailable=int(component_dir_rel["unavailable"]),
        component_directory_inventory_complete=bool(
            component_dir_rel["inventory_complete"]
        ),
    )

    if "component_" not in widths or not widths["component_"][1]:
        inventory.component_status = "unchecked"
        inventory.component_detail = "file:component_column_missing_or_not_string"
        component_ref_known = False
    else:
        component_ref_known = component_report[0] in ("decoded", "empty")

    try:
        rows, cells = _decode_table_cells(payload, columns)
    except ValueError as exc:
        inventory.status = "unreadable"
        inventory.detail = str(exc)
        media.mapping_detail = "file_rows_unavailable"
        return inventory, media
    inventory.rows_read = rows
    if rows > _MAX_FILE_ROWS:
        inventory.rows_truncated = True
    processed = min(rows, _MAX_FILE_ROWS)

    filename_refs = cells["filename"]
    component_refs = cells.get("component_")
    size_cells = cells.get("filesize")
    size_width = widths["filesize"][0] if size_cells is not None else None
    # Sequence cells feed the Media mapping but are never exposed.
    sequence_ok = "sequence" in widths and not widths["sequence"][1]
    sequence_cells = cells["sequence"] if sequence_ok else None
    sequence_width = widths["sequence"][0] if sequence_ok else None
    if not sequence_ok:
        media.mapping_detail = "file:sequence_column_missing_or_not_integer"

    entries: list[dict[str, object]] = []
    counts: dict[str, int] = {}
    decoded_sequences: list[int | None] = []
    size_total = 0
    for row_index in range(processed):
        try:
            display_raw = _string_cell(filename_refs[row_index], strings)
        except ValueError:
            inventory.rows_invalid += 1
            continue
        if display_raw is None:
            inventory.rows_invalid += 1
            continue
        short_name: str | None = None
        if "|" in display_raw:
            short_first, long_part = display_raw.split("|", 1)
            display = long_part or short_first
            short_name = _sanitize_text(short_first, _MAX_FILENAME_LENGTH)
            if short_name == "":
                short_name = None
        else:
            display = display_raw
        name = _sanitize_text(display, _MAX_FILENAME_LENGTH)
        extension = name.rsplit(".", 1)[1].lower() if "." in name else ""
        if len(extension) > _MAX_EXTENSION_LENGTH:
            extension = ""
        entry: dict[str, object] = {"name": name, "extension": extension}
        if short_name is not None and short_name != name:
            entry["short_name"] = short_name
        declared_size: int | None = None
        if size_cells is not None:
            declared_size = _int_cell(size_cells[row_index], size_width)
        entry["declared_size_bytes"] = declared_size

        component_state = "unchecked"
        if component_ref_known and component_refs is not None:
            try:
                component_name = _string_cell(component_refs[row_index], strings)
            except ValueError:
                component_name = None
            if component_name is None:
                # File.Component_ is a required key: a row that cannot be
                # resolved to a component reference is malformed.
                inventory.rows_invalid += 1
                continue
            if component_name in component_ids:
                component_state = "resolved"
                inventory.references_resolved += 1
            else:
                component_state = "unresolved"
                inventory.references_missing += 1
        entry["component_status"] = component_state

        inventory.rows_decoded += 1
        decoded_sequences.append(
            _int_cell(sequence_cells[row_index], sequence_width)
            if sequence_cells is not None
            else None
        )
        if declared_size is not None and not inventory.declared_size_capped:
            size_total += declared_size
            if size_total > _MAX_DECLARED_SIZE_TOTAL:
                size_total = _MAX_DECLARED_SIZE_TOTAL
                inventory.declared_size_capped = True
        if (
            extension not in counts
            and len(counts) >= _MAX_DISTINCT_EXTENSIONS
        ):
            inventory.extension_count_overflow = True
        key = (
            extension
            if extension in counts or len(counts) < _MAX_DISTINCT_EXTENSIONS
            else "__other__"
        )
        counts[key] = counts.get(key, 0) + 1
        if len(entries) < _MAX_FILE_INVENTORY_ENTRIES:
            entries.append(entry)
        else:
            inventory.entries_truncated = True

    inventory.entries = entries
    inventory.extension_counts = counts
    inventory.declared_size_total = size_total
    if size_cells is None:
        inventory.detail = "file:filesize_column_missing"
    inventory.complete = not inventory.rows_truncated
    inventory.decoded = True
    _apply_media_mapping(
        media, decoded_sequences, inventory.rows_truncated, sequence_ok
    )
    return inventory, media


def _decode_custom_actions(
    reader: _BoundedCfbReader,
    strings: list[str],
    payloads: dict[str, bytes],
) -> CustomActionInventory:
    """Decode the bounded CustomAction and installation-sequence tables."""
    blocks = _column_blocks(payloads)
    if blocks is None:
        return CustomActionInventory(
            attempted=True,
            decoded=False,
            status="unreadable",
            detail="column_rows_misaligned",
        )
    return _decode_custom_actions_table(reader, strings, blocks)


def decode_database_inventory(window: bytes) -> DatabaseInventory:
    """Decode everything this module reports from one analysis window."""
    reader, payloads, strings, shared = _open_database(window)
    if shared is not None:
        result = DatabaseInventory(
            shared,
            FileTableInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            MediaInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            CustomActionInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            LaunchConditionInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            UpgradeInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            RegistryInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            ServiceInstallInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            ServiceControlInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            ShortcutInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            FeatureComponentsInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            CreateFolderInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            RemoveFileInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            RemoveFolderInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            IniFileInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            RemoveIniFileInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            EnvironmentInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            ProgIdInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            ExtensionInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            VerbInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            MsiFileHashInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            IconInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            ClassInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            MimeInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            TypeLibInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            AppIdInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            SelfRegInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            FeatureTableInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
            DirectoryInventory(
                attempted=True,
                decoded=False,
                status=shared.status,
                detail=shared.detail,
            ),
        )
        result.consistency = ConsistencyReport(
            attempted=True,
            decoded=False,
            status="shared_failure",
            detail=shared.status,
        )
        return result
    assert reader is not None and payloads is not None and strings is not None
    # The _Tables catalog (when readable) distinguishes declared-but-empty
    # tables from genuinely absent ones; an unavailable catalog keeps the
    # established stream-presence convention everywhere.
    declared = _declared_tables(reader, strings)
    directories = _decode_directories(reader, strings, payloads, declared)
    directory_keys: dict[str, int] | None = (
        directories._key_counts
        if directories.status in ("decoded", "empty")
        and not directories.rows_truncated
        else None
    )
    files, media = _decode_file_inventory(
        reader, payloads, strings, declared, directory_keys
    )
    features, feature_basis = _decode_features(
        reader, strings, payloads, declared, directory_keys
    )
    feature_components = _decode_feature_components(
        reader, strings, payloads, declared, feature_basis
    )
    create_folder = _decode_create_folder(
        reader, strings, payloads, declared, directory_keys
    )
    remove_files = _decode_remove_file(
        reader, strings, payloads, declared, directory_keys
    )
    remove_folders = _decode_remove_folder(
        reader, strings, payloads, declared, directory_keys
    )
    ini_files = _decode_ini_file(
        reader, strings, payloads, declared, directory_keys
    )
    remove_ini_files = _decode_remove_ini_file(
        reader, strings, payloads, declared, directory_keys
    )
    environment = _decode_environment(reader, strings, payloads, declared)
    prog_ids, progid_keys = _decode_prog_ids(
        reader, strings, payloads, declared
    )
    extensions, extension_keys = _decode_extensions(
        reader,
        strings,
        payloads,
        declared,
        progid_keys=progid_keys,
        feature_keys=feature_basis,
    )
    verbs = _decode_verbs(
        reader, strings, payloads, declared, extension_keys=extension_keys
    )
    msi_file_hash = _decode_msi_file_hash(
        reader, strings, payloads, declared
    )
    icons, icon_keys = _decode_icons(reader, strings, payloads, declared)
    app_ids, appid_keys = _decode_app_ids(reader, strings, payloads, declared)
    classes, class_keys = _decode_classes(
        reader,
        strings,
        payloads,
        declared,
        progid_keys=progid_keys,
        feature_keys=feature_basis,
        appid_keys=appid_keys,
        icon_keys=icon_keys,
    )
    mime = _decode_mime(
        reader,
        strings,
        payloads,
        declared,
        extension_keys=extension_keys,
        class_keys=class_keys,
    )
    typelib = _decode_typelibs(
        reader,
        strings,
        payloads,
        declared,
        directory_keys=directory_keys,
        feature_keys=feature_basis,
    )
    selfreg = _decode_selfreg(reader, strings, payloads, declared)
    result = DatabaseInventory(
        _decode_properties(payloads, strings),
        files,
        media,
        _decode_custom_actions(reader, strings, payloads),
        _decode_launch_conditions(reader, strings, payloads),
        _decode_upgrade(reader, strings, payloads),
        _decode_registry(reader, strings, payloads),
        *_service_decoders(reader, strings, payloads),
        _decode_shortcuts(
            reader, strings, payloads, directories, feature_basis, declared
        ),
        feature_components,
        create_folder,
        remove_files,
        remove_folders,
        ini_files,
        remove_ini_files,
        environment,
        prog_ids,
        extensions,
        verbs,
        msi_file_hash,
        icons,
        classes,
        mime,
        typelib,
        app_ids,
        selfreg,
        features,
        directories,
    )
    result.consistency = _consistency_report(result)
    return result


def decode_package_properties(window: bytes) -> PackageProperties:
    """Decode the allowlisted product properties from one analysis window."""
    return decode_database_inventory(window).properties
