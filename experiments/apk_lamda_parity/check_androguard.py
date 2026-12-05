"""Check androguard API availability for LAMDA adapter (using sys.modules shim)."""

import sys
import types

# Shim missing androguard.util module via sys.modules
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

import inspect

from androguard.misc import AnalyzeAPK

src = inspect.getsource(AnalyzeAPK)

methods = [
    "get_permissions", "get_activities", "get_services", "get_receivers",
    "get_providers", "get_features", "get_intent_filters",
    "get_min_sdk_version", "get_target_sdk_version",
    "get_files_list", "get_files_types",
]
for method in methods:
    found = f"def {method}" in src or f'"{method}"' in src or f"'{method}'" in src
    print(f"APK.{method}: {'FOUND' if found else 'NOT FOUND'}")

# Check DEX methods
try:
    from androguard.core.dex import dex as dex_mod
    dex_src = inspect.getsource(dex_mod)
    dex_methods = ["get_classes", "get_methods", "get_strings"]
    for method in dex_methods:
        found = f"def {method}" in dex_src
        print(f"DEX.{method}: {'FOUND' if found else 'NOT FOUND'}")
except Exception as e:
    print(f"DEX module error: {e}")

# Check Analysis methods
try:
    from androguard.core.analysis import analysis as analysis_mod
    analysis_src = inspect.getsource(analysis_mod)
    analysis_methods = ["get_tainted_methods", "get_method", "find_method", "get_classes"]
    for method in analysis_methods:
        found = f"def {method}" in analysis_src
        print(f"Analysis.{method}: {'FOUND' if found else 'NOT FOUND'}")
except Exception as e:
    print(f"Analysis module error: {e}")

print("\nAndroguard import successful with sys.modules shim!")
