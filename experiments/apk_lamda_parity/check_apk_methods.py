"""Inspect androguard APK class methods available for token extraction."""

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


from androguard.misc import AnalyzeAPK  # noqa: E402

apk_class = AnalyzeAPK.__globals__.get("APK") if hasattr(AnalyzeAPK, "__globals__") else None
if apk_class is None:
    # Try to find the APK class
    import androguard.core.apk as apk_mod  # noqa: E402

    apk_class = apk_mod.APK

print("APK class methods (public, non-dunder):")
methods = [
    m for m in dir(apk_class) if not m.startswith("__") and callable(getattr(apk_class, m, None))
]
for m in sorted(methods):
    print(f"  {m}")
