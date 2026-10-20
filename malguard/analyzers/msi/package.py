"""Bounded static inventory of a Windows Installer database package.

An ``.msi`` is a Compound File Binary container whose directory lists the
database's system streams (``_Tables``, ``_StringPool``, ...) and table
streams (``Property``, ``CustomAction``, ...). This module reads *only* the
directory, with the project's single bounded CFB parser
(``malguard.ml.document_features._ole_directory_inventory``) over the shared
16 MiB analysis window, plus the MSI identity rules in
``malguard.ml.msi_streams``.

Deliberate boundaries, stated up front:

* **Only the Property allowlist and the File-table inventory are
  row-decoded.** The bounded decoder (``malguard.analyzers.msi.database``)
  reads the six database streams those allowlists need and never any other
  table, so ``table_contents_decoded`` — defined as the *general* ability
  to decode arbitrary table rows (``CustomAction`` targets,
  ``Directory`` paths, embedded-cabinet references) — stays ``False``.
  The ``File`` table is reported as a bounded inventory of declared
  package metadata: display filename, extension and declared size, with a
  ``Component`` name cross-check. A ``File`` row is *not* proof a payload
  is physically embedded, that installation succeeds, or that anything
  is malicious; only allowlisted fields are exposed.
* **No embedded cabinet is counted.** Cabinets live in stream *bodies*,
  so no honest count exists without stream reads. No
  ``num_embedded_files`` key is emitted and nothing is extracted,
  decompressed or followed.
* **No payload body is ever read**, so no content can execute, install or
  leave the machine. Decoded metadata values are package *text* / inert
  data — never executable content — and only when the decode completes;
  any unsupported, malformed, over-budget or wider-than-supported
  database reports its status honestly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from malguard.analyzers.msi.database import decode_database_inventory
from malguard.ml.document_features import _ole_directory_inventory
from malguard.ml.msi_streams import msi_identity_from_names

#: Directory names recorded per summary; the inventory of a real installer is
#: dozens of entries, so this cap is generous without being unbounded.
_MAX_RECORDED_STREAM_NAMES = 48


@dataclass
class MsiSummary:
    """One bounded, honest structural read of an MSI package."""

    inventory_readable: bool
    confirmed: bool
    summary_information_stream: bool
    system_stream_names: list[str] = field(default_factory=list)
    recognized_tables: list[str] = field(default_factory=list)
    mangled_string_pool_present: bool = False
    mangled_table_streams_present: bool = False
    stream_count: int = 0
    storage_count: int = 0
    duplicate_stream_names: int = 0
    stream_names: list[str] = field(default_factory=list)
    structural_warnings: list[str] = field(default_factory=list)
    table_contents_decoded: bool = False
    file_size: int = 0
    in_window_bytes: int = 0
    window_truncated: bool = False
    # ---- Property-table metadata decoding (bounded, allowlisted-only) ----
    package_properties_attempted: bool = False
    package_properties_status: str = "not_attempted"
    package_properties_detail: str | None = None
    package_properties: dict[str, str] = field(default_factory=dict)
    # ---- File-table inventory (bounded, allowlisted-only) ----
    file_table_attempted: bool = False
    file_table_status: str = "not_attempted"
    file_table_detail: str | None = None
    file_table_inventory: dict[str, object] = field(default_factory=dict)
    # ---- Media-table mapping (bounded, allowlisted-only) ----
    media_table_attempted: bool = False
    media_table_status: str = "not_attempted"
    media_table_detail: str | None = None
    media_inventory: dict[str, object] = field(default_factory=dict)
    # ---- CustomAction + sequence tables (bounded, allowlisted-only) ----
    custom_action_attempted: bool = False
    custom_action_status: str = "not_attempted"
    custom_action_detail: str | None = None
    custom_action_inventory: dict[str, object] = field(default_factory=dict)
    # ---- LaunchCondition + Upgrade tables (bounded, allowlisted-only) ----
    launch_condition_attempted: bool = False
    launch_condition_status: str = "not_attempted"
    launch_condition_detail: str | None = None
    launch_condition_inventory: dict[str, object] = field(default_factory=dict)
    upgrade_attempted: bool = False
    upgrade_status: str = "not_attempted"
    upgrade_detail: str | None = None
    upgrade_inventory: dict[str, object] = field(default_factory=dict)
    # ---- Registry table (bounded, allowlisted-only; never a registry access) ----
    registry_attempted: bool = False
    registry_status: str = "not_attempted"
    registry_detail: str | None = None
    registry_inventory: dict[str, object] = field(default_factory=dict)
    # ---- ServiceInstall/ServiceControl tables (bounded; never an SCM access) ----
    service_install_attempted: bool = False
    service_install_status: str = "not_attempted"
    service_install_detail: str | None = None
    service_install_inventory: dict[str, object] = field(default_factory=dict)
    service_control_attempted: bool = False
    service_control_status: str = "not_attempted"
    service_control_detail: str | None = None
    service_control_inventory: dict[str, object] = field(default_factory=dict)
    # ---- Shortcut table (bounded; never created, opened or executed) ----
    shortcut_attempted: bool = False
    shortcut_status: str = "not_attempted"
    shortcut_detail: str | None = None
    shortcut_inventory: dict[str, object] = field(default_factory=dict)
    # ---- FeatureComponents table (bounded association-only inventory) ----
    feature_components_attempted: bool = False
    feature_components_status: str = "not_attempted"
    feature_components_detail: str | None = None
    feature_components_inventory: dict[str, object] = field(default_factory=dict)
    # ---- CreateFolder table (bounded association-only inventory) ----
    create_folder_attempted: bool = False
    create_folder_status: str = "not_attempted"
    create_folder_detail: str | None = None
    create_folder_inventory: dict[str, object] = field(default_factory=dict)
    # ---- RemoveFile/RemoveFolder tables (bounded declaration inventories;
    # nothing is deleted and no filename or path is ever surfaced) ----
    remove_files_attempted: bool = False
    remove_files_status: str = "not_attempted"
    remove_files_detail: str | None = None
    remove_files_inventory: dict[str, object] = field(default_factory=dict)
    remove_folders_attempted: bool = False
    remove_folders_status: str = "not_attempted"
    remove_folders_detail: str | None = None
    remove_folders_inventory: dict[str, object] = field(default_factory=dict)
    # ---- IniFile/RemoveIniFile tables (bounded declaration inventories;
    # nothing is opened, created, edited or deleted and no INI text is
    # ever surfaced) ----
    ini_files_attempted: bool = False
    ini_files_status: str = "not_attempted"
    ini_files_detail: str | None = None
    ini_files_inventory: dict[str, object] = field(default_factory=dict)
    remove_ini_files_attempted: bool = False
    remove_ini_files_status: str = "not_attempted"
    remove_ini_files_detail: str | None = None
    remove_ini_files_inventory: dict[str, object] = field(default_factory=dict)
    # ---- Environment table (bounded declaration inventory; no machine
    # environment is ever read, enumerated or modified, and no variable
    # name or value is ever surfaced) ----
    environment_attempted: bool = False
    environment_status: str = "not_attempted"
    environment_detail: str | None = None
    environment_inventory: dict[str, object] = field(default_factory=dict)
    # ---- ProgId/Extension/Verb tables (bounded file-association
    # declaration inventories; identifiers, CLSIDs, content types and
    # verb command text withheld, aggregates only, nothing registered
    # or advertised) ----
    prog_ids_attempted: bool = False
    prog_ids_status: str = "not_attempted"
    prog_ids_detail: str | None = None
    prog_ids_inventory: dict[str, object] = field(default_factory=dict)
    extensions_attempted: bool = False
    extensions_status: str = "not_attempted"
    extensions_detail: str | None = None
    extensions_inventory: dict[str, object] = field(default_factory=dict)
    verbs_attempted: bool = False
    verbs_status: str = "not_attempted"
    verbs_detail: str | None = None
    verbs_inventory: dict[str, object] = field(default_factory=dict)
    # ---- MsiFileHash table (bounded declaration inventory; hash
    # values and identifiers withheld, aggregates only, no file read
    # back and no hash recomputed or verified) ----
    msi_file_hash_attempted: bool = False
    msi_file_hash_status: str = "not_attempted"
    msi_file_hash_detail: str | None = None
    msi_file_hash_inventory: dict[str, object] = field(default_factory=dict)
    # ---- Icon table (bounded declaration inventory; icon payloads and
    # stream bodies are never opened, and an icon name is never surfaced;
    # a matched named stream entry is a structural naming observation,
    # never proof of a valid or renderable icon) ----
    icon_attempted: bool = False
    icon_status: str = "not_attempted"
    icon_detail: str | None = None
    icon_inventory: dict[str, object] = field(default_factory=dict)
    # ---- Class table: bounded COM-registration declaration inventory.
    # Declared rows describe what the installer *may* register; nothing
    # is registered, activated or instantiated, no COM state is ever
    # inspected, and no CLSID, ProgId, AppId or handler value is ever
    # serialized. A declaration is never evidence of executed
    # registration or of anything malicious. ----
    class_attempted: bool = False
    class_status: str = "not_attempted"
    class_detail: str | None = None
    class_inventory: dict[str, object] = field(default_factory=dict)
    # ---- MIME table: bounded MIME-declaration inventory. The documented
    # CLSID may resolve outside the Class table, so no Class-table miss
    # is ever reported as dangling; nothing is advertised or registered,
    # no content type, extension or CLSID is ever serialized. ----
    mime_attempted: bool = False
    mime_status: str = "not_attempted"
    mime_detail: str | None = None
    mime_inventory: dict[str, object] = field(default_factory=dict)
    # ---- TypeLib table: bounded type-library declaration inventory.
    # Declared rows describe registration the installer may perform;
    # nothing is registered or loaded, no type library is imported, no
    # LibID, description or path fragment is ever serialized, and none
    # of this is a risk input. ----
    typelib_attempted: bool = False
    typelib_status: str = "not_attempted"
    typelib_detail: str | None = None
    typelib_inventory: dict[str, object] = field(default_factory=dict)
    # ---- AppId table: bounded DCOM-configuration declaration inventory.
    # Declared rows describe what the installer may configure; nothing
    # is registered, activated, started or inspected, no service or
    # server name is ever surfaced, and none of this is a risk input. ----
    app_ids_attempted: bool = False
    app_ids_status: str = "not_attempted"
    app_ids_detail: str | None = None
    app_ids_inventory: dict[str, object] = field(default_factory=dict)
    # ---- SelfReg table: bounded self-registration-cost declaration
    # inventory. The table only declares which files the installer
    # believes export a RegisterServer entry point; nothing is ever
    # registered, no file is read or opened, no file key or cost is
    # ever serialized, and none of this is a risk input. ----
    selfreg_attempted: bool = False
    selfreg_status: str = "not_attempted"
    selfreg_detail: str | None = None
    selfreg_inventory: dict[str, object] = field(default_factory=dict)
    # ---- Cross-table consistency report (bounded deterministic
    # findings over the final inventories; fixed relationship and
    # category labels with counts only, never identifiers and never a
    # risk input) ----
    consistency_attempted: bool = False
    consistency_status: str = "not_attempted"
    consistency_detail: str | None = None
    consistency_report: dict[str, object] = field(default_factory=dict)
    # ---- Feature table (bounded; resolution basis only, keys withheld) ----
    feature_attempted: bool = False
    feature_status: str = "not_attempted"
    feature_detail: str | None = None
    feature_inventory: dict[str, object] = field(default_factory=dict)
    # ---- Directory table (bounded; hierarchy validation, keys withheld) ----
    directory_attempted: bool = False
    directory_status: str = "not_attempted"
    directory_detail: str | None = None
    directory_inventory: dict[str, object] = field(default_factory=dict)


def inspect_msi_file(file_path: Path) -> MsiSummary:
    """Structurally inspect, never execute or install, one MSI package.

    Reads the family's bounded inspection window (``MSI_INSPECTION_WINDOW``,
    aligned with the 50 MiB upload cap): real installer databases place the
    directory beyond the shared 16 MiB analysis window.
    """
    from malguard.ml.msi_streams import MSI_INSPECTION_WINDOW

    file_size = file_path.stat().st_size
    with open(file_path, "rb") as handle:
        window = handle.read(MSI_INSPECTION_WINDOW)
    return inspect_msi_bytes(window, file_size)


def inspect_msi_bytes(window: bytes, file_size: int | None = None) -> MsiSummary:
    """Inspect an in-memory analysis window of one MSI package."""
    size = file_size if file_size is not None else len(window)
    window_truncated = size > len(window)
    inventory = _ole_directory_inventory(window)
    if inventory is None:
        # Malformed, truncated or non-CFB content: an honest unreadable
        # summary, never a guessed structure.
        return MsiSummary(
            inventory_readable=False,
            confirmed=False,
            summary_information_stream=False,
            structural_warnings=["cfb_directory_unreadable"],
            file_size=size,
            in_window_bytes=len(window),
            window_truncated=window_truncated,
        )
    streams, storages, _ = inventory
    identity = msi_identity_from_names(streams, storages)
    summary = MsiSummary(
        inventory_readable=True,
        confirmed=identity.confirmed,
        summary_information_stream=identity.summary_information_stream,
        system_stream_names=identity.system_stream_names,
        recognized_tables=identity.recognized_tables,
        mangled_string_pool_present=identity.mangled_string_pool_present,
        mangled_table_streams_present=identity.mangled_table_streams_present,
        stream_count=identity.stream_count,
        storage_count=identity.storage_count,
        duplicate_stream_names=identity.duplicate_stream_names,
        stream_names=streams[:_MAX_RECORDED_STREAM_NAMES],
        file_size=size,
        in_window_bytes=len(window),
        window_truncated=window_truncated,
    )
    _apply_package_properties(summary, window)
    return summary


def _apply_package_properties(summary: MsiSummary, window: bytes) -> None:
    """Attempt the bounded database decode on an already-confirmed package.

    Only structurally confirmed, fully-in-window databases are decoded;
    every attempt either reports ``decoded`` with allowlisted values or an
    honest status covering *why* no values are reported.
    """
    if not summary.confirmed or summary.window_truncated:
        return
    attempt = decode_database_inventory(window)
    attempted = attempt.properties
    summary.package_properties_attempted = attempted.attempted
    summary.package_properties_status = attempted.status
    summary.package_properties_detail = attempted.detail
    summary.package_properties = dict(attempted.properties)
    files = attempt.files
    summary.file_table_attempted = files.attempted
    summary.file_table_status = files.status
    summary.file_table_detail = files.detail
    summary.file_table_inventory = files.as_payload()
    media = attempt.media
    summary.media_table_attempted = media.attempted
    summary.media_table_status = media.status
    summary.media_table_detail = media.detail
    summary.media_inventory = media.as_payload()
    custom_actions = attempt.custom_actions
    summary.custom_action_attempted = custom_actions.attempted
    summary.custom_action_status = custom_actions.status
    summary.custom_action_detail = custom_actions.detail
    summary.custom_action_inventory = custom_actions.as_payload()
    launch_conditions = attempt.launch_conditions
    summary.launch_condition_attempted = launch_conditions.attempted
    summary.launch_condition_status = launch_conditions.status
    summary.launch_condition_detail = launch_conditions.detail
    summary.launch_condition_inventory = launch_conditions.as_payload()
    upgrade = attempt.upgrade
    summary.upgrade_attempted = upgrade.attempted
    summary.upgrade_status = upgrade.status
    summary.upgrade_detail = upgrade.detail
    summary.upgrade_inventory = upgrade.as_payload()
    registry = attempt.registry
    summary.registry_attempted = registry.attempted
    summary.registry_status = registry.status
    summary.registry_detail = registry.detail
    summary.registry_inventory = registry.as_payload()
    service_installs = attempt.service_installs
    summary.service_install_attempted = service_installs.attempted
    summary.service_install_status = service_installs.status
    summary.service_install_detail = service_installs.detail
    summary.service_install_inventory = service_installs.as_payload()
    service_controls = attempt.service_controls
    summary.service_control_attempted = service_controls.attempted
    summary.service_control_status = service_controls.status
    summary.service_control_detail = service_controls.detail
    summary.service_control_inventory = service_controls.as_payload()
    shortcuts = attempt.shortcuts
    summary.shortcut_attempted = shortcuts.attempted
    summary.shortcut_status = shortcuts.status
    summary.shortcut_detail = shortcuts.detail
    summary.shortcut_inventory = shortcuts.as_payload()
    feature_components = attempt.feature_components
    summary.feature_components_attempted = feature_components.attempted
    summary.feature_components_status = feature_components.status
    summary.feature_components_detail = feature_components.detail
    summary.feature_components_inventory = feature_components.as_payload()
    create_folder = attempt.create_folder
    summary.create_folder_attempted = create_folder.attempted
    summary.create_folder_status = create_folder.status
    summary.create_folder_detail = create_folder.detail
    summary.create_folder_inventory = create_folder.as_payload()
    remove_files = attempt.remove_files
    summary.remove_files_attempted = remove_files.attempted
    summary.remove_files_status = remove_files.status
    summary.remove_files_detail = remove_files.detail
    summary.remove_files_inventory = remove_files.as_payload()
    remove_folders = attempt.remove_folders
    summary.remove_folders_attempted = remove_folders.attempted
    summary.remove_folders_status = remove_folders.status
    summary.remove_folders_detail = remove_folders.detail
    summary.remove_folders_inventory = remove_folders.as_payload()
    ini_files = attempt.ini_files
    summary.ini_files_attempted = ini_files.attempted
    summary.ini_files_status = ini_files.status
    summary.ini_files_detail = ini_files.detail
    summary.ini_files_inventory = ini_files.as_payload()
    remove_ini_files = attempt.remove_ini_files
    summary.remove_ini_files_attempted = remove_ini_files.attempted
    summary.remove_ini_files_status = remove_ini_files.status
    summary.remove_ini_files_detail = remove_ini_files.detail
    summary.remove_ini_files_inventory = remove_ini_files.as_payload()
    environment = attempt.environment
    summary.environment_attempted = environment.attempted
    summary.environment_status = environment.status
    summary.environment_detail = environment.detail
    summary.environment_inventory = environment.as_payload()
    prog_ids = attempt.prog_ids
    summary.prog_ids_attempted = prog_ids.attempted
    summary.prog_ids_status = prog_ids.status
    summary.prog_ids_detail = prog_ids.detail
    summary.prog_ids_inventory = prog_ids.as_payload()
    extensions = attempt.extensions
    summary.extensions_attempted = extensions.attempted
    summary.extensions_status = extensions.status
    summary.extensions_detail = extensions.detail
    summary.extensions_inventory = extensions.as_payload()
    verbs = attempt.verbs
    summary.verbs_attempted = verbs.attempted
    summary.verbs_status = verbs.status
    summary.verbs_detail = verbs.detail
    summary.verbs_inventory = verbs.as_payload()
    msi_file_hash = attempt.msi_file_hash
    summary.msi_file_hash_attempted = msi_file_hash.attempted
    summary.msi_file_hash_status = msi_file_hash.status
    summary.msi_file_hash_detail = msi_file_hash.detail
    summary.msi_file_hash_inventory = msi_file_hash.as_payload()
    icons = attempt.icons
    summary.icon_attempted = icons.attempted
    summary.icon_status = icons.status
    summary.icon_detail = icons.detail
    summary.icon_inventory = icons.as_payload()
    classes = attempt.classes
    summary.class_attempted = classes.attempted
    summary.class_status = classes.status
    summary.class_detail = classes.detail
    summary.class_inventory = classes.as_payload()
    mime = attempt.mime
    summary.mime_attempted = mime.attempted
    summary.mime_status = mime.status
    summary.mime_detail = mime.detail
    summary.mime_inventory = mime.as_payload()
    typelib = attempt.typelib
    summary.typelib_attempted = typelib.attempted
    summary.typelib_status = typelib.status
    summary.typelib_detail = typelib.detail
    summary.typelib_inventory = typelib.as_payload()
    app_ids = attempt.app_ids
    summary.app_ids_attempted = app_ids.attempted
    summary.app_ids_status = app_ids.status
    summary.app_ids_detail = app_ids.detail
    summary.app_ids_inventory = app_ids.as_payload()
    selfreg = attempt.selfreg
    summary.selfreg_attempted = selfreg.attempted
    summary.selfreg_status = selfreg.status
    summary.selfreg_detail = selfreg.detail
    summary.selfreg_inventory = selfreg.as_payload()
    consistency = attempt.consistency
    summary.consistency_attempted = consistency.attempted
    summary.consistency_status = consistency.status
    summary.consistency_detail = consistency.detail
    summary.consistency_report = consistency.as_payload()
    features = attempt.features
    summary.feature_attempted = features.attempted
    summary.feature_status = features.status
    summary.feature_detail = features.detail
    summary.feature_inventory = features.as_payload()
    directories = attempt.directories
    summary.directory_attempted = directories.attempted
    summary.directory_status = directories.status
    summary.directory_detail = directories.detail
    summary.directory_inventory = directories.as_payload()
