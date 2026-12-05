"""Check androguard APK and Analysis methods for token extraction."""

import sys
import types

util_stub = types.ModuleType("androguard.util")


def get_certificate_name_string(name, short=False):
    return str(name)


def read_at(buffer, offset, size):
    return buffer[offset : offset + size]


def readFile(path):
    with open(path, "rb") as fh:
        return fh.read()


util_stub.get_certificate_name_string = get_certificate_name_string
util_stub.read_at = read_at
util_stub.readFile = readFile
sys.modules["androguard.util"] = util_stub

from androguard.core.apk import APK

for m in [
    "get_activities",
    "get_main_activities",
    "get_main_activity",
    "get_services",
    "get_receivers",
    "get_providers",
    "get_features",
    "get_intent_filters",
    "get_permissions",
    "get_files_list",
    "get_files",
]:
    print(f"APK.{m}: {hasattr(APK, m)}")

try:
    from androguard.core.analysis import analysis as analysis_mod

    a_cls = analysis_mod.Analysis
    print("\nAnalysis module: OK")
    get_methods = [m for m in dir(a_cls) if m.startswith("get") and not m.startswith("__")]
    print("Analysis.get methods:", get_methods)
except Exception as e:
    print(f"\nAnalysis error: {e}")

try:
    print("\nDEX module: OK")
except Exception as e:
    print(f"\nDEX error: {e}")
