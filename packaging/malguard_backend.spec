# PyInstaller spec for MalGuard desktop backend.
# Builds a one-folder bundle: dist/backend/MalGuardBackend.exe + _internal/.
#
# Usage (from repo root):
#   .\.venv\Scripts\python.exe -m PyInstaller --noconfirm packaging\malguard_backend.spec

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from PyInstaller.utils.hooks import (
    collect_data_files,
    collect_dynamic_libs,
    collect_submodules,
)


REPO_ROOT = Path(SPECPATH).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def modules(package: str) -> list[str]:
    try:
        return collect_submodules(package, on_error="warn")
    except TypeError:  # older PyInstaller without on_error
        try:
            return collect_submodules(package)
        except Exception:
            return []
    except Exception:
        return []


def data(relative: str) -> str:
    return str(REPO_ROOT / relative)


# Only the runtime subset of experiments/: the full tree is 7 GB of datasets.
APK = "experiments/apk_lamda_parity"
CAPA = "experiments/security_intelligence/operational_verification"

datas: list[tuple[str, str]] = [
    (data("alembic.ini"), "."),
    (data("config"), "config"),
    (data("malguard/dashboard/templates"), "malguard/dashboard/templates"),
    (data("malguard/dashboard/static"), "malguard/dashboard/static"),
    (data("malguard/db/migrations"), "malguard/db/migrations"),
    (data("malguard/report/fonts"), "malguard/report/fonts"),
    # Third-party font licences. The copies inside the fonts folder travel with
    # the fonts themselves; the repo-root set is bundled too, so the shipped
    # licence folder matches the repository exactly.
    (data("LICENSES"), "LICENSES"),
    (data("frontend/dist"), "frontend/dist"),
    # APK inference assets (active v0.3.0 artifact, vocabulary, mapping, jar).
    (data(f"{APK}/__init__.py"), APK),
    (data(f"{APK}/tools/apktool.jar"), f"{APK}/tools"),
    (data(f"{APK}/extractors"), f"{APK}/extractors"),
    (data(f"{APK}/security"), f"{APK}/security"),
    (data(f"{APK}/vectorizers"), f"{APK}/vectorizers"),
    (data(f"{APK}/sources/extractor.py"), f"{APK}/sources"),
    (data(f"{APK}/sources/feature_mapping.csv"), f"{APK}/sources"),
    (data(f"{APK}/sources/vocabulary_selected.txt"), f"{APK}/sources"),
    (data(f"{APK}/sources/SmallCasePScoutPermApiDict.json"), f"{APK}/sources"),
    # Dedicated APK and PowerShell candidates live in models/ with the rest of
    # the deployed model artifacts. APK runtime assets (active v0.3.0 artifact,
    # vocabulary, mapping, jar) are bundled under their existing paths.
    (data("models/apk_candidate_v0.3.0.joblib"), "models"),
    (data("models/apk_candidate_v0.3.0.json"), "models"),
    (data("models/powershell_candidate_v0.1.0.joblib"), "models"),
    (data("models/powershell_candidate_v0.1.0.sidecar.json"), "models"),
    # ATT&CK STIX dataset (52 MB), a runtime dependency of the coverage API.
    (data(f"{CAPA}/enterprise-attack.json"), CAPA),
]

# Capa is an optional external engine; bundle it only when the operator has
# staged the binary and rules, so a build without CAPA still succeeds.
_capa_binary = Path(data(f"{CAPA}/capa-v10.0.0/capa.exe"))
_capa_rules = Path(data(f"{CAPA}/capa-rules-master/capa-rules-master"))
if _capa_binary.is_file():
    datas.append((str(_capa_binary), "capa"))
if _capa_rules.is_dir():
    datas.append((str(_capa_rules), "capa-rules"))

# Package-owned non-Python data that PyInstaller does not infer.
for _package in (
    "signify",
    "mscerts",
    "certifi",
    "tldextract",
    "arabic_reshaper",
    "bidi",
    "reportlab",
    "magic",
    "stix2",
    "pytz",
    "xgboost",
):
    try:
        datas += collect_data_files(_package)
    except Exception:
        pass

binaries = []
# xgboost loads its DLL by path at import time, so it must sit next to the package.
for _package in ("magic", "xgboost"):
    try:
        binaries += collect_dynamic_libs(_package)
    except Exception:
        pass

# Optional YARA/YARA-X/MISP packages may be absent from a minimal install.
optional_hiddenimports = []
for _optional in ("yara", "yara_x", "pymisp"):
    if importlib.util.find_spec(_optional) is not None:
        optional_hiddenimports.append(_optional)
hiddenimports = (
    modules("malguard")
    + modules("config")
    + modules("experiments.apk_lamda_parity")
    # scipy._external is a namespace package, so collect_submodules("scipy")
    # misses it; its numpy/__init__ also imports linalg/fft through __import__().
    + modules("scipy")
    + modules("scipy._external.array_api_compat")
    + modules("sklearn.externals.array_api_compat")
    + [
        "dnfile",
        "lief",
        *optional_hiddenimports,
        "tldextract",
        "extractor",
        # Uvicorn loads these through import strings, so static analysis misses them.
        "uvicorn.logging",
        "uvicorn.loops",
        "uvicorn.loops.auto",
        "uvicorn.loops.asyncio",
        "uvicorn.protocols",
        "uvicorn.protocols.http",
        "uvicorn.protocols.http.auto",
        "uvicorn.protocols.http.h11_impl",
        "uvicorn.protocols.http.httptools_impl",
        "uvicorn.protocols.websockets",
        "uvicorn.protocols.websockets.auto",
        "uvicorn.protocols.websockets.websockets_impl",
        "uvicorn.protocols.websockets.wsproto_impl",
        "uvicorn.lifespan",
        "uvicorn.lifespan.on",
        "uvicorn.lifespan.off",
    ]
)

a = Analysis(
    [str(REPO_ROOT / "packaging" / "backend_entry.py")],
    pathex=[
        str(REPO_ROOT),
        str(REPO_ROOT / "experiments" / "apk_lamda_parity" / "sources"),
    ],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "tests"],
    # scipy's package __init__ modules delete their `_doc_*` globals inside an
    # exec() loop. Loaded from the PYZ, that loop deletes the loop variable too
    # and raises NameError; loading scipy from source files avoids it.
    module_collection_mode={"scipy": "py"},
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="MalGuardBackend",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="backend",
)
