"""Feature vector for one MSI package: bounded, honest database observations.

Same ``static_heuristic`` convention as the OOXML, legacy-Office, RTF, ODF and
ELF paths. Every key is a structural observation or explicitly allowlisted
package metadata; the honesty keys state the boundaries outright:

* ``package_properties`` carries the *only* decoded property values — the
  five allowlisted product metadata rows (``ProductName``,
  ``Manufacturer``, ``ProductVersion``, ``ProductCode``, ``UpgradeCode``)
  from a real read of the database structures, never from a byte-string
  scan. ``decoded`` is ``True`` only when the decode completed;
  ``status``/``detail``/``attempted`` report every other outcome honestly.
  These are package *text*: they are never evidence of publisher identity
  (Authenticode is) and they never contribute to a risk score.
* ``file_table_inventory`` carries the bounded File-table inventory the
  same way: display filename, extension, declared size and a
  component-reference status for a capped sample of ``File`` rows, plus
  aggregates over every processed row. A ``File`` row is *not* proof a
  payload is physically embedded, that installation succeeds, or that an
  executable extension is malicious; extensions and sizes have no risk
  rule and no verdict semantics.
* ``media_inventory`` carries the bounded Media mapping: validated
  ``DiskId``/``LastSequence`` boundaries, sequence starts and per-record
  mapped-file counts, plus cabinet references classified by the
  database's own declaration (``#`` prefix = embedded). An embedded
  declaration is a *declaration*: cabinet payloads are never read,
  extracted or decompressed, and a name-matched CFB directory entry is a
  structural observation only. External references are inert metadata
  never resolved against filesystems or networks. Nothing here is a risk
  input.
* ``custom_action_inventory`` carries the bounded CustomAction metadata:
  sanitized action identifiers, raw numeric ``Type`` values with
  documented Microsoft-semantics categories (source/target mechanism,
  immediate/deferred/rollback/commit scheduling, documented option bits)
  and the fact that the database *declares* an InstallExecuteSequence or
  InstallUISequence reference. Raw ``Source``/``Target`` payloads and
  sequence ``Condition`` expressions are never exposed or evaluated; a
  declared reference does not prove anything runs in a real install;
  an unresolved or unknown-type reference is never a risk input either.
* ``launch_condition_inventory`` carries the bounded LaunchCondition
  metadata: condition presence, a sanitized bounded length and the
  sanitized user-facing description as inert text. Condition expressions
  are never decoded, exposed, expanded or evaluated — presence is not
  satisfaction or failure, and nothing here is a risk input.
* ``upgrade_inventory`` carries the bounded Upgrade metadata: validated
  GUID upgrade codes, sanitized version-bound strings distinguished from
  undecodable text, the documented-only Attributes decomposition, numeric
  LANGID lists, bounded Remove entry counts and validated ActionProperty
  identifiers. No registry is consulted, no installed product is
  inspected and no upgrade is detected or performed; nothing here is a
  risk input.
* ``registry_inventory`` carries the bounded Registry-table metadata:
  documented Root labels, sanitized inert key paths, value-name
  presence (NULL means the documented default-value declaration),
  value payload presence with bounded length and documented prefix
  categories (contents never exposed), conservative declared-operation
  labels and Component_ relationship statuses against the existing
  Component inventory. The local Windows Registry is never read,
  written, enumerated or resolved; nothing here is a risk input.
* ``service_install_inventory`` carries the bounded ServiceInstall
  declarations: sanitized service/display names, documented-only
  ServiceType/StartType/ErrorControl decomposition with unknown values
  preserved, ``[~]``-null-separated dependency token counts (names
  withheld), LoadOrderGroup as sanitized inert text and
  presence-only StartName/Password/Arguments statuses established from
  the raw string references alone. No service manager is contacted, no
  account identity or credential is exposed, nothing is installed; none
  of this is a risk input.
* ``service_control_inventory`` carries the bounded ServiceControl
  declarations: sanitized service-name references, the documented
  install-time/uninstall-time event bits with unknown bits flagged,
  presence-only Arguments and the documented null/0/1 Wait semantics.
  References map against the decoded ServiceInstall names only, and an
  unmatched control row is never a malicious verdict — services may be
  managed elsewhere; nothing here is a risk input.
* ``shortcut_inventory`` carries the bounded Shortcut declarations:
  sanitized names honoring the documented ``short|long`` filename
  encoding, inert bounded descriptions, documented-only Target
  classification (``[#filekey]`` resolved against the File-key basis,
  bracketed Formatted references withheld, bare identifiers honestly
  unknown) and ShowCmd categories. Arguments and icon references are
  presence-only via raw string references, icon payloads are never read,
  Hotkey is presence-only, and Directory/WkDir relationships map against
  a minimal internal Directory-name basis without ever constructing a
  path; nothing here is a risk input.
* ``feature_inventory`` carries the bounded Feature-table summary that
  backs the documented unbracketed Shortcut.Target semantics: primary
  keys are validated against the documented 38-character maximum and
  kept strictly internal, duplicates and invalid keys are counted, and
  Feature_Parent relationships are folded into aggregate counts only.
  Resolution never implies that a Feature is installed, selected or
  advertised; nothing here is a risk input.
* ``directory_inventory`` carries the bounded Directory-table summary
  that validates the package's declared directory hierarchy against the
  documented conventions: keys and parent identifiers are withheld,
  roots follow the documented null-or-self-parent rule without being
  rewritten, DefaultDir values are parsed as syntax classes only
  (short|long pairs, ``target:source`` splits, the ``.`` marker,
  property-shaped tokens) and never resolved or joined into paths, and
  parent cycles are counted by a bounded iterative walk. Nothing here
  is a risk input and nothing implies a host directory exists.
* ``table_contents_decoded`` is still always ``False`` — defined as the
  *general* ability to decode arbitrary table rows (``CustomAction``
  targets, ``Directory`` paths, embedded-cabinet references), which no
  decoder implements.
* There is deliberately NO ``num_embedded_files`` key and NO
  ``network_indicators`` key: embedded cabinets, ``File`` table payloads and
  URL-like references live in stream bodies the inventory never reads and
  no risk rule consumes.

Nothing here turns an observation into a malware verdict: a ``CustomAction``
or ``InstallExecuteSequence`` table is as ordinary in legitimate installers
as it is in malicious ones, so none of the existing risk rules is applied.
"""

from __future__ import annotations

from pathlib import Path

from malguard.analyzers.msi.package import inspect_msi_file
from malguard.common.types import FeatureVector

MSI_ANALYSIS_MODE = "static_heuristic"

_HEADLINE_TABLES = (
    "property",
    "file",
    "component",
    "media",
    "binary",
    "customaction",
    "installexecutesequence",
    "installuisequence",
)


def extract_msi_features(file_path: Path) -> FeatureVector:
    summary = inspect_msi_file(file_path)
    recognized = set(summary.recognized_tables)
    return {
        "analysis_mode": MSI_ANALYSIS_MODE,
        "msi_cfb_inventory_readable": summary.inventory_readable,
        "msi_structurally_confirmed": summary.confirmed,
        "summary_information_stream_present": summary.summary_information_stream,
        "system_stream_count": len(summary.system_stream_names),
        "system_stream_names": summary.system_stream_names,
        "recognized_table_count": len(summary.recognized_tables),
        # headliner bools: observations only, never a verdict
        **{
            f"has_{table}_table": table in recognized
            for table in _HEADLINE_TABLES
        },
        "mangled_string_pool_present": summary.mangled_string_pool_present,
        "mangled_table_streams_present": summary.mangled_table_streams_present,
        "directory_stream_count": summary.stream_count,
        "directory_storage_count": summary.storage_count,
        "duplicate_stream_names": summary.duplicate_stream_names,
        "directory_stream_names": summary.stream_names,
        # ---- honesty keys: beyond the Property allowlist nothing is read ----
        "table_contents_decoded": summary.table_contents_decoded,
        # ---- allowlisted static package metadata (never a risk input) ----
        "package_properties_attempted": summary.package_properties_attempted,
        "package_properties_status": summary.package_properties_status,
        "package_properties_decoded": summary.package_properties_status == "decoded",
        "package_properties": dict(summary.package_properties),
        # ---- bounded File-table inventory (never a risk input) ----
        "file_table_attempted": summary.file_table_attempted,
        "file_table_status": summary.file_table_status,
        "file_table_decoded": summary.file_table_status == "decoded",
        "file_table_inventory": dict(summary.file_table_inventory),
        # ---- bounded Media mapping with cabinet classification (never a
        # risk input; a declared embedded cabinet is not a payload check) ----
        "media_table_attempted": summary.media_table_attempted,
        "media_table_status": summary.media_table_status,
        "media_table_decoded": summary.media_table_status == "decoded",
        "media_inventory": dict(summary.media_inventory),
        # ---- bounded CustomAction/sequence metadata (never a risk input;
        # a declared sequence reference is not proof anything executes) ----
        "custom_action_attempted": summary.custom_action_attempted,
        "custom_action_status": summary.custom_action_status,
        "custom_action_decoded": summary.custom_action_status == "decoded",
        "custom_action_inventory": dict(summary.custom_action_inventory),
        # ---- bounded LaunchCondition/Upgrade declarations (never a risk
        # input; presence is not satisfaction, and a declared upgrade rule
        # is not a detected or performed upgrade) ----
        "launch_condition_attempted": summary.launch_condition_attempted,
        "launch_condition_status": summary.launch_condition_status,
        "launch_condition_decoded": summary.launch_condition_status == "decoded",
        "launch_condition_inventory": dict(summary.launch_condition_inventory),
        "upgrade_attempted": summary.upgrade_attempted,
        "upgrade_status": summary.upgrade_status,
        "upgrade_decoded": summary.upgrade_status == "decoded",
        "upgrade_inventory": dict(summary.upgrade_inventory),
        # ---- bounded Registry-table declarations (never a risk input;
        # no registry is read or written, and a declared row is not a
        # performed write) ----
        "registry_attempted": summary.registry_attempted,
        "registry_status": summary.registry_status,
        "registry_decoded": summary.registry_status == "decoded",
        "registry_inventory": dict(summary.registry_inventory),
        # ---- bounded ServiceInstall/ServiceControl declarations (never a
        # risk input; a declared service is not an installed one, a service-
        # control bit is not an executed event, and account/password cells
        # are presence-only via their raw string references) ----
        "service_install_attempted": summary.service_install_attempted,
        "service_install_status": summary.service_install_status,
        "service_install_decoded": summary.service_install_status == "decoded",
        "service_install_inventory": dict(summary.service_install_inventory),
        "service_control_attempted": summary.service_control_attempted,
        "service_control_status": summary.service_control_status,
        "service_control_decoded": summary.service_control_status == "decoded",
        "service_control_inventory": dict(summary.service_control_inventory),
        # ---- bounded Shortcut declarations (never a risk input; a declared
        # shortcut is not a created one, Target text and Arguments are never
        # exposed, icon payloads are never read, and no path is ever built) ----
        "shortcut_attempted": summary.shortcut_attempted,
        "shortcut_status": summary.shortcut_status,
        # declared-valid-empty tables count as decoded presence: the
        # database's own _Tables catalog proves the table exists with
        # zero rows (never a missing-stream inference)
        "shortcut_decoded": summary.shortcut_status in ("decoded", "empty"),
        "shortcut_inventory": dict(summary.shortcut_inventory),
        # ---- bounded Feature inventory (resolution basis for the documented
        # unbracketed Shortcut.Target semantics; keys withheld, parent counts
        # aggregate-only, never a risk input and never evaluated for
        # selection or installation state) ----
        "feature_attempted": summary.feature_attempted,
        "feature_status": summary.feature_status,
        "feature_decoded": summary.feature_status in ("decoded", "empty"),
        "feature_inventory": dict(summary.feature_inventory),
        # ---- bounded FeatureComponents inventory (documented Feature↔
        # Component association pairs resolved against the decoded
        # inventories; identifiers and raw pairs withheld, aggregates
        # only, never a risk input, never installation evidence) ----
        "feature_components_attempted": summary.feature_components_attempted,
        "feature_components_status": summary.feature_components_status,
        "feature_components_decoded": summary.feature_components_status
        in ("decoded", "empty"),
        "feature_components_inventory": dict(summary.feature_components_inventory),
        # ---- bounded CreateFolder inventory (documented Directory↔
        # Component folder-creation associations resolved against the
        # decoded inventories; identifiers, raw pairs and paths withheld,
        # aggregates only, never a risk input, nothing really created) ----
        "create_folder_attempted": summary.create_folder_attempted,
        "create_folder_status": summary.create_folder_status,
        "create_folder_decoded": summary.create_folder_status
        in ("decoded", "empty"),
        "create_folder_inventory": dict(summary.create_folder_inventory),
        # ---- bounded RemoveFile/RemoveFolder declaration inventories
        # (documented removal declarations classified only; filenames,
        # wildcards, directory properties and identifiers withheld,
        # aggregates only, never a risk input, nothing really removed) ----
        "remove_files_attempted": summary.remove_files_attempted,
        "remove_files_status": summary.remove_files_status,
        "remove_files_decoded": summary.remove_files_status
        in ("decoded", "empty"),
        "remove_files_inventory": dict(summary.remove_files_inventory),
        "remove_folders_attempted": summary.remove_folders_attempted,
        "remove_folders_status": summary.remove_folders_status,
        "remove_folders_decoded": summary.remove_folders_status
        in ("decoded", "empty"),
        "remove_folders_inventory": dict(summary.remove_folders_inventory),
        # ---- bounded IniFile/RemoveIniFile declaration inventories
        # (documented separate Action enums, Formatted markers counted
        # as opaque presence; filenames, sections, keys, values and
        # identifiers withheld, aggregates only, nothing really changed) ----
        "ini_files_attempted": summary.ini_files_attempted,
        "ini_files_status": summary.ini_files_status,
        "ini_files_decoded": summary.ini_files_status
        in ("decoded", "empty"),
        "ini_files_inventory": dict(summary.ini_files_inventory),
        "remove_ini_files_attempted": summary.remove_ini_files_attempted,
        "remove_ini_files_status": summary.remove_ini_files_status,
        "remove_ini_files_decoded": summary.remove_ini_files_status
        in ("decoded", "empty"),
        "remove_ini_files_inventory": dict(summary.remove_ini_files_inventory),
        # ---- bounded Environment declaration inventory (documented
        # prefix operations and [~] markers counted as opaque presence;
        # variable names, values and identifiers withheld, aggregates
        # only, nothing read or changed on any machine) ----
        "environment_attempted": summary.environment_attempted,
        "environment_status": summary.environment_status,
        "environment_decoded": summary.environment_status
        in ("decoded", "empty"),
        "environment_inventory": dict(summary.environment_inventory),
        # ---- bounded ProgId/Extension/Verb declaration inventories
        # (aggregates and fixed classification labels only: no
        # identifier, CLSID, content type or verb text is ever
        # serialized, and no registration or advertisement action is
        # evaluated) ----
        "prog_ids_attempted": summary.prog_ids_attempted,
        "prog_ids_status": summary.prog_ids_status,
        "prog_ids_decoded": summary.prog_ids_status in ("decoded", "empty"),
        "prog_ids_inventory": dict(summary.prog_ids_inventory),
        "extensions_attempted": summary.extensions_attempted,
        "extensions_status": summary.extensions_status,
        "extensions_decoded": summary.extensions_status
        in ("decoded", "empty"),
        "extensions_inventory": dict(summary.extensions_inventory),
        "verbs_attempted": summary.verbs_attempted,
        "verbs_status": summary.verbs_status,
        "verbs_decoded": summary.verbs_status in ("decoded", "empty"),
        "verbs_inventory": dict(summary.verbs_inventory),
        # ---- bounded MsiFileHash declaration inventory (aggregates and
        # fixed classification labels only: no hash value, no file name
        # and no identifier is ever serialized; no file is read back
        # and no hash is recomputed, compared or verified) ----
        "msi_file_hash_attempted": summary.msi_file_hash_attempted,
        "msi_file_hash_status": summary.msi_file_hash_status,
        "msi_file_hash_decoded": summary.msi_file_hash_status
        in ("decoded", "empty"),
        "msi_file_hash_inventory": dict(summary.msi_file_hash_inventory),
        # ---- bounded Icon declaration inventory (naming-convention
        # stream association counted as structure only: no icon payload
        # or stream body is ever opened, no icon name is ever serialized,
        # and one matched entry never proves a valid or renderable icon) --
        "icon_attempted": summary.icon_attempted,
        "icon_status": summary.icon_status,
        "icon_decoded": summary.icon_status in ("decoded", "empty"),
        "icon_inventory": dict(summary.icon_inventory),
        # ---- bounded Class declaration inventory: documented COM-server
        # registration declarations only. Nothing is registered or
        # activated; no CLSID, ProgId, AppId, handler value or argument
        # text is ever serialized; a declared row is never evidence of
        # executed registration and never a risk input. ----
        "class_attempted": summary.class_attempted,
        "class_status": summary.class_status,
        "class_decoded": summary.class_status in ("decoded", "empty"),
        "class_inventory": dict(summary.class_inventory),
        # ---- bounded MIME declaration inventory: the documented CLSID
        # may already exist on the user's machine, so a Class-table miss
        # is never a dangling claim; nothing is advertised or registered
        # and no MIME value is ever serialized. ----
        "mime_attempted": summary.mime_attempted,
        "mime_status": summary.mime_status,
        "mime_decoded": summary.mime_status in ("decoded", "empty"),
        "mime_inventory": dict(summary.mime_inventory),
        # ---- bounded TypeLib declaration inventory: declared type-library
        # registrations only. Nothing is registered or loaded; no LibID,
        # description or path fragment is ever serialized; a declared row
        # is never evidence of executed registration or a risk input. ----
        "typelib_attempted": summary.typelib_attempted,
        "typelib_status": summary.typelib_status,
        "typelib_decoded": summary.typelib_status in ("decoded", "empty"),
        "typelib_inventory": dict(summary.typelib_inventory),
        # ---- bounded AppId declaration inventory: documented DCOM
        # configuration declarations only. Nothing is registered,
        # activated or started; no AppId GUID, server name or service
        # name is ever serialized; a declared row is never evidence of
        # executed configuration and never a risk input. ----
        "app_ids_attempted": summary.app_ids_attempted,
        "app_ids_status": summary.app_ids_status,
        "app_ids_decoded": summary.app_ids_status in ("decoded", "empty"),
        "app_ids_inventory": dict(summary.app_ids_inventory),
        # ---- bounded SelfReg declaration inventory: declared
        # self-registration *cost declarations* only. Nothing is
        # registered, no file is read or opened, no file key or cost
        # value is ever serialized; a declared row is never evidence of
        # executed self-registration and never a risk input. ----
        "selfreg_attempted": summary.selfreg_attempted,
        "selfreg_status": summary.selfreg_status,
        "selfreg_decoded": summary.selfreg_status in ("decoded", "empty"),
        "selfreg_inventory": dict(summary.selfreg_inventory),
        # ---- bounded cross-table consistency report (fixed
        # relationship/category labels and aggregate counts only; the
        # DirProperty relationships are excluded because they can
        # lawfully resolve outside the Directory table; never a risk
        # input and no verdict is ever attached) ----
        "consistency_attempted": summary.consistency_attempted,
        "consistency_status": summary.consistency_status,
        "consistency_decoded": summary.consistency_status == "decoded",
        "consistency_report": dict(summary.consistency_report),
        # ---- bounded Directory inventory (documented hierarchy validation;
        # keys withheld, parent/root/cycle aggregates only, no path
        # construction, never a risk input) ----
        "directory_attempted": summary.directory_attempted,
        "directory_status": summary.directory_status,
        "directory_decoded": summary.directory_status in ("decoded", "empty"),
        "directory_inventory": dict(summary.directory_inventory),
        # ---- structural validation and window honesty ----
        "structural_warnings": summary.structural_warnings,
        "file_size": summary.file_size,
        "in_window_bytes": summary.in_window_bytes,
        "window_truncated": summary.window_truncated,
    }
